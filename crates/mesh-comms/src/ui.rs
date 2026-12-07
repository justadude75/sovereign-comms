//! Embedded Tailscale-style Local Control Plane & Web UI Server for `sovereign-comms`.
//!
//! Zero external runtime dependencies: serves `ui/index.html` directly from the compiled
//! Rust binary over a local HTTP/1.1 listener and executes 100% live Post-Quantum cryptography
//! (`FIPS 203 ML-KEM-768`, `FIPS 204 ML-DSA-65`, `Ascon-AEAD128`, RFC 9011 `51 B` SCHC)
//! against an embedded or external Blind PQ Relay.

use crate::identity::{DeviceIdentitySecret, PreKeyBundle, compute_safety_number};
use crate::relay::{
    RelayClient, RelayConfig, RelayEnvelope, RelayStats, spawn_blind_relay,
    spawn_blind_relay_with_config,
};
use crate::session::{MEDIA_PAD_BLOCK, MessageKind, PqRatchetSession, TEXT_PAD_BLOCK};
use crate::telecom::{
    VoicePayload, fragment_for_lora_schc, open_voice_frame, reassemble_from_lora_schc,
    seal_voice_frame,
};
use crate::tls::GeneratedTlsPki;
use anyhow::Result;
use base64::Engine;
use mesh_proto::now_unix_ms;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_HTML: &str = include_str!("../ui/app.html");
const APP_ICON_SVG: &str = include_str!("../ui/icon.svg");
const APP_MANIFEST: &str = include_str!("../ui/manifest.webmanifest");
const APP_SW_JS: &str = include_str!("../ui/sw.js");

#[derive(Clone, Serialize, Deserialize)]
pub struct AclPolicy {
    pub require_hybrid_pq_sig: bool,
    pub default_cover_traffic: bool,
    pub auto_pcs_rekey_every: u32,
    pub allow_lora_schc_fallback: bool,
    pub max_queue_per_mailbox: u32,
    pub envelope_ttl_hours: u32,
}

impl Default for AclPolicy {
    fn default() -> Self {
        Self {
            require_hybrid_pq_sig: true,
            default_cover_traffic: true,
            auto_pcs_rekey_every: 5,
            allow_lora_schc_fallback: true,
            max_queue_per_mailbox: 256,
            envelope_ttl_hours: 24,
        }
    }
}

struct ManagedDevice {
    name: String,
    os_tag: String,
    role_tag: String,
    online: bool,
    secret: DeviceIdentitySecret,
    bundle: PreKeyBundle,
    pending_local_count: usize,
    last_seen_ms: u64,
}

#[derive(Clone, Serialize)]
struct DeviceSummary {
    name: String,
    os_tag: String,
    role_tag: String,
    online: bool,
    magic_pq_addr: String,
    mailbox_hex: String,
    mailbox_short: String,
    ed_vk_short: String,
    ml_dsa_pk_bytes: usize,
    ml_kem_pk_bytes: usize,
    issued_ms: u64,
    last_seen_ms: u64,
    queued_on_relay: usize,
    active_sessions: usize,
}

#[derive(Clone, Serialize)]
struct SessionSummary {
    pair_key: String,
    peer_a: String,
    peer_b: String,
    session_id_short: String,
    epoch: u32,
    send_seq: u64,
    recv_seq: u64,
    safety_number: String,
    verified: bool,
}

#[derive(Clone, Serialize)]
struct LoraTileSummary {
    index: usize,
    bytes: usize,
    hex_preview: String,
}

#[derive(Clone, Serialize)]
struct TranscriptEntry {
    id: u64,
    kind: String, // "text" | "voice" | "file" | "lora"
    from: String,
    to: String,
    timestamp_ms: u64,
    plaintext: String,
    wire_bytes: usize,
    padded_block_bytes: usize,
    ciphertext_hex_preview: String,
    tag_hex: String,
    epoch: u32,
    seq: u64,
    pcs_rekeyed: bool,
    cover_dummies_sent: u32,
    delivered: bool,
    delivered_ms: Option<u64>,
    aead_verified: bool,
    relay_mailbox_target: String,
    encrypt_us: u64,
    relay_us: u64,
    decrypt_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    voice_audio_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    voice_mime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    voice_duration_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    voice_codec: Option<String>,
    replay_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_mime: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lora_tiles: Option<Vec<LoraTileSummary>>,
    lora_tamper_blocked: bool,
}

#[derive(Clone, Serialize)]
struct RelayAuditEvent {
    id: u64,
    timestamp_ms: u64,
    event_type: String,
    target_mailbox_short: String,
    wire_bytes: usize,
    plaintext_visible: bool,
    note: String,
}

struct UiState {
    mesh_connected: bool,
    relay_addr: String,
    metrics_addr: Option<String>,
    tls_client_cfg: Option<Arc<ClientConfig>>,
    relay_pow_bits: u8,
    data_dir: PathBuf,
    passphrase: String,
    devices: BTreeMap<String, ManagedDevice>,
    /// Directional ratchet sessions keyed by `(owner_name, peer_name)`
    sessions: HashMap<(String, String), PqRatchetSession>,
    verified_pairs: HashSet<String>,
    transcript: Vec<TranscriptEntry>,
    /// Verified decrypted media blobs (`msg_id -> (mime, filename, bytes)`) served via `/api/media/*`
    media_blobs: HashMap<u64, (String, String, Vec<u8>)>,
    relay_log: Vec<RelayAuditEvent>,
    acl: AclPolicy,
    next_msg_id: u64,
    next_log_id: u64,
    state_rev: u64,
    started_ms: u64,
}

fn canonical_pair(a: &str, b: &str) -> String {
    if a <= b {
        format!("{a}::{b}")
    } else {
        format!("{b}::{a}")
    }
}

/// Tailscale-inspired deterministic overlay address derived from the opaque mailbox ID.
fn magic_pq_addr(mailbox: &[u8; 32]) -> String {
    format!("pq.100.{}.{}.{}", 64 + (mailbox[0] % 64), mailbox[1], mailbox[2].max(1))
}

impl UiState {
    fn new(
        relay_addr: String,
        metrics_addr: Option<String>,
        tls_client_cfg: Option<Arc<ClientConfig>>,
        relay_pow_bits: u8,
        data_dir: PathBuf,
        passphrase: String,
    ) -> Self {
        Self {
            mesh_connected: true,
            relay_addr,
            metrics_addr,
            tls_client_cfg,
            relay_pow_bits,
            data_dir,
            passphrase,
            devices: BTreeMap::new(),
            sessions: HashMap::new(),
            verified_pairs: HashSet::new(),
            transcript: Vec::new(),
            media_blobs: HashMap::new(),
            relay_log: Vec::new(),
            acl: AclPolicy::default(),
            next_msg_id: 1,
            next_log_id: 1,
            state_rev: 1,
            started_ms: now_unix_ms(),
        }
    }

    fn relay_client(&self) -> RelayClient {
        let mut c = RelayClient::new(&self.relay_addr).with_pow_bits(self.relay_pow_bits);
        if let Some(cfg) = &self.tls_client_cfg {
            c = c.with_tls(cfg.clone(), "localhost");
        }
        c
    }

    fn push_log(&mut self, event_type: &str, mailbox_hex: &str, wire_bytes: usize, note: String) {
        let short = if mailbox_hex.len() >= 12 {
            format!("{}…{}", &mailbox_hex[..8], &mailbox_hex[mailbox_hex.len() - 4..])
        } else {
            mailbox_hex.to_string()
        };
        let id = self.next_log_id;
        self.next_log_id += 1;
        self.state_rev += 1;
        self.relay_log.insert(
            0,
            RelayAuditEvent {
                id,
                timestamp_ms: now_unix_ms(),
                event_type: event_type.to_string(),
                target_mailbox_short: short,
                wire_bytes,
                plaintext_visible: false,
                note,
            },
        );
        if self.relay_log.len() > 80 {
            self.relay_log.truncate(80);
        }
    }

    fn provision_device(&mut self, name: &str, os_tag: &str, role_tag: &str) -> Result<DeviceSummary> {
        let clean = name.trim().to_lowercase().replace(' ', "-");
        anyhow::ensure!(!clean.is_empty(), "device name cannot be empty");
        anyhow::ensure!(!self.devices.contains_key(&clean), "device `{clean}` already exists");

        let secret = DeviceIdentitySecret::generate(&clean);
        let id_path = self
            .data_dir
            .join("identities")
            .join(format!("{clean}.id.sealed"));
        let _ = secret.save_encrypted(&id_path, &self.passphrase);

        let bundle = secret.public_bundle();
        let relay = self.relay_client();
        relay.register_prekey(&bundle)?;
        let _ = relay.register_push_token(&secret, format!("opaque-wakeup-{clean}"));

        let mhex = bundle.mailbox_hex();
        let bundle_wire = bincode::serialize(&bundle)?.len();
        self.push_log(
            "PREKEY_REGISTER",
            &mhex,
            bundle_wire,
            format!(
                "Verified Hybrid Ed25519 + FIPS-204 ML-DSA-65 PreKeyBundle for `{clean}` (FIPS-203 ML-KEM-768 ek=1184B)"
            ),
        );

        let now = now_unix_ms();
        self.devices.insert(
            clean.clone(),
            ManagedDevice {
                name: clean.clone(),
                os_tag: os_tag.to_string(),
                role_tag: role_tag.to_string(),
                online: true,
                secret,
                bundle,
                pending_local_count: 0,
                last_seen_ms: now,
            },
        );
        Ok(self.device_summary(&clean).unwrap())
    }

    fn device_summary(&self, name: &str) -> Option<DeviceSummary> {
        let d = self.devices.get(name)?;
        let mhex = d.bundle.mailbox_hex();
        let active_sessions = self
            .sessions
            .keys()
            .filter(|(owner, _)| owner == name)
            .count();
        Some(DeviceSummary {
            name: d.name.clone(),
            os_tag: d.os_tag.clone(),
            role_tag: d.role_tag.clone(),
            online: d.online,
            magic_pq_addr: magic_pq_addr(&d.bundle.mailbox_id),
            mailbox_short: format!("{}…{}", &mhex[..10], &mhex[mhex.len() - 6..]),
            mailbox_hex: mhex,
            ed_vk_short: hex::encode(&d.bundle.identity_vk.ed_vk[..8]),
            ml_dsa_pk_bytes: d.bundle.identity_vk.ml_vk.len(),
            ml_kem_pk_bytes: d.bundle.prekey_kem_pk.bytes.len(),
            issued_ms: d.bundle.issued_ms,
            last_seen_ms: d.last_seen_ms,
            queued_on_relay: d.pending_local_count,
            active_sessions,
        })
    }

    fn ensure_session_pair(&mut self, from: &str, to: &str) -> Result<bool> {
        if self.sessions.contains_key(&(from.to_string(), to.to_string())) {
            return Ok(false);
        }
        let sender_secret = self
            .devices
            .get(from)
            .ok_or_else(|| anyhow::anyhow!("unknown sender `{from}`"))?
            .secret
            .clone();
        let peer_bundle = self
            .devices
            .get(to)
            .ok_or_else(|| anyhow::anyhow!("unknown recipient `{to}`"))?
            .bundle
            .clone();

        let (a_sess, init) = PqRatchetSession::initiate(&sender_secret, &peer_bundle)?;
        let init_wire = bincode::serialize(&init)?.len();
        let relay = self.relay_client();
        relay.push(peer_bundle.mailbox_id, RelayEnvelope::Handshake(init))?;

        if let Some(target_dev) = self.devices.get_mut(to) {
            target_dev.pending_local_count += 1;
        }
        self.sessions
            .insert((from.to_string(), to.to_string()), a_sess);
        self.push_log(
            "PQ_HANDSHAKE_1RTT",
            &peer_bundle.mailbox_hex(),
            init_wire,
            format!(
                "1-RTT FIPS-203 ML-KEM-768 encapsulation + Hybrid ML-DSA-65 auth queued for opaque mailbox"
            ),
        );
        Ok(true)
    }

    fn send_message(
        &mut self,
        from: &str,
        to: &str,
        text: &str,
        pcs_rekey: bool,
        cover_dummy: bool,
    ) -> Result<TranscriptEntry> {
        anyhow::ensure!(self.mesh_connected, "Mesh is disconnected — toggle Sovereign Comms ON first");
        anyhow::ensure!(from != to, "sender and recipient must be different devices");
        anyhow::ensure!(!text.trim().is_empty(), "message cannot be empty");
        anyhow::ensure!(
            self.devices.get(from).map(|d| d.online).unwrap_or(false),
            "sender `{from}` is currently Offline"
        );

        let _handshake_started = self.ensure_session_pair(from, to)?;
        let peer_mailbox = self
            .devices
            .get(to)
            .ok_or_else(|| anyhow::anyhow!("unknown recipient `{to}`"))?
            .bundle
            .mailbox_id;
        let peer_mhex = hex::encode(peer_mailbox);
        let recipient_online = self.devices.get(to).map(|d| d.online).unwrap_or(false);

        let relay = self.relay_client();
        let mut cover_count = 0u32;

        let (em, wire_bytes, epoch, seq, rekey_triggered, encrypt_us, relay_us) = {
            let sess = self
                .sessions
                .get_mut(&(from.to_string(), to.to_string()))
                .ok_or_else(|| anyhow::anyhow!("missing session"))?;
            let auto_rekey = self.acl.auto_pcs_rekey_every > 0
                && sess.send_seq > 0
                && (sess.send_seq as u32) % self.acl.auto_pcs_rekey_every == 0;
            let do_rekey = pcs_rekey || auto_rekey;
            let t_enc = Instant::now();
            let em = sess.encrypt(text.as_bytes(), MessageKind::Text, do_rekey)?;
            let enc_us = t_enc.elapsed().as_micros() as u64;
            let wire = bincode::serialize(&em)?.len();
            let ep = em.epoch;
            let sq = em.seq;

            let t_rel = Instant::now();
            relay.push(peer_mailbox, RelayEnvelope::Message(em.clone()))?;
            if cover_dummy {
                let dummy = sess.encrypt_cover_dummy()?;
                let dummy_wire = bincode::serialize(&dummy)?.len();
                relay.push(peer_mailbox, RelayEnvelope::Message(dummy))?;
                cover_count = 1;
                let _ = dummy_wire;
            }
            let rel_us = t_rel.elapsed().as_micros() as u64;
            (em, wire, ep, sq, do_rekey, enc_us, rel_us)
        };

        if let Some(dev) = self.devices.get_mut(to) {
            dev.pending_local_count += 1 + cover_count as usize;
        }
        if let Some(dev) = self.devices.get_mut(from) {
            dev.last_seen_ms = now_unix_ms();
        }

        self.push_log(
            if rekey_triggered { "SEALED_PCS_REKEY" } else { "SEALED_ENVELOPE" },
            &peer_mhex,
            wire_bytes,
            format!(
                "Opaque {}-byte Ascon-AEAD128 block (epoch #{}, seq #{}, seal={}us, relay={}us{}) — relay sees ZERO plaintext",
                em.ciphertext.len(),
                epoch,
                seq,
                encrypt_us,
                relay_us,
                if cover_count > 0 { ", +1 indistinguishable 256B cover dummy" } else { "" }
            ),
        );

        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let entry = TranscriptEntry {
            id,
            kind: "text".to_string(),
            from: from.to_string(),
            to: to.to_string(),
            timestamp_ms: now_unix_ms(),
            plaintext: text.to_string(),
            wire_bytes,
            padded_block_bytes: em.ciphertext.len(),
            ciphertext_hex_preview: hex::encode(&em.ciphertext[..24.min(em.ciphertext.len())]),
            tag_hex: hex::encode(em.tag),
            epoch,
            seq,
            pcs_rekeyed: rekey_triggered,
            cover_dummies_sent: cover_count,
            delivered: false,
            delivered_ms: None,
            aead_verified: false,
            relay_mailbox_target: format!("{}…{}", &peer_mhex[..10], &peer_mhex[peer_mhex.len() - 6..]),
            encrypt_us,
            relay_us,
            decrypt_us: None,
            voice_audio_b64: None,
            voice_mime: None,
            voice_duration_ms: None,
            voice_codec: None,
            replay_blocked: false,
            file_name: None,
            file_mime: None,
            file_size: None,
            file_digest: None,
            file_b64: None,
            lora_tiles: None,
            lora_tamper_blocked: false,
        };
        self.transcript.push(entry);

        if recipient_online {
            let _ = self.sync_device(to)?;
        }
        Ok(self.transcript.last().cloned().unwrap())
    }

    fn send_voice_persisted(
        &mut self,
        from: &str,
        to: &str,
        codec: &str,
        audio_b64: Option<String>,
        mime: Option<String>,
        duration_ms: u32,
    ) -> Result<TranscriptEntry> {
        anyhow::ensure!(self.mesh_connected, "Mesh is disconnected");
        anyhow::ensure!(from != to, "sender and recipient must be different");
        let a = self
            .devices
            .get(from)
            .ok_or_else(|| anyhow::anyhow!("unknown sender `{from}`"))?
            .secret
            .clone();
        let b_dev = self
            .devices
            .get(to)
            .ok_or_else(|| anyhow::anyhow!("unknown recipient `{to}`"))?;
        let b = b_dev.secret.clone();
        let b_pub = b_dev.bundle.clone();
        let b_online = b_dev.online;
        let peer_mhex = b_pub.mailbox_hex();

        let raw_audio = match &audio_b64 {
            Some(s) if !s.is_empty() => base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|_| anyhow::anyhow!("invalid base64 audio payload"))?,
            _ => anyhow::bail!("empty audio payload"),
        };
        anyhow::ensure!(
            !raw_audio.is_empty() && raw_audio.len() <= 524_288,
            "voice note must be between 1 B and 512 KiB"
        );

        let (mut a_sess, init) = PqRatchetSession::initiate(&a, &b_pub)?;
        let mut b_sess = PqRatchetSession::accept(&b, &init)?;

        let t_enc = Instant::now();
        let mut sealed_frames = Vec::new();
        let mut total_wire = 0usize;
        let stream_id = (self.next_msg_id as u32).max(1);
        for (idx, chunk) in raw_audio.chunks(800).enumerate() {
            let voice = VoicePayload {
                stream_id,
                timestamp_ms: (idx as u64) * 20,
                codec: codec.to_string(),
                frame_bytes: chunk.to_vec(),
            };
            let sealed = seal_voice_frame(&mut a_sess, &voice)?;
            total_wire += bincode::serialize(&sealed)?.len();
            sealed_frames.push(sealed);
        }
        let encrypt_us = t_enc.elapsed().as_micros() as u64;

        let t_rel = Instant::now();
        let relay = self.relay_client();
        for sealed in &sealed_frames {
            relay.push(b_pub.mailbox_id, RelayEnvelope::Message(sealed.clone()))?;
        }
        let relay_us = t_rel.elapsed().as_micros() as u64;

        let t_dec = Instant::now();
        let mut recovered_audio = Vec::with_capacity(raw_audio.len());
        for sealed in &sealed_frames {
            let opened = open_voice_frame(&mut b_sess, &b, sealed)?;
            recovered_audio.extend_from_slice(&opened.frame_bytes);
        }
        let decrypt_us = t_dec.elapsed().as_micros() as u64;
        anyhow::ensure!(recovered_audio == raw_audio, "voice frame payload mismatch");
        let replay_blocked = open_voice_frame(&mut b_sess, &b, &sealed_frames[0]).is_err();
        anyhow::ensure!(replay_blocked, "replayed voice frame MUST be rejected");

        if b_online {
            let _ = relay.fetch_authenticated(&b);
        }

        let first = &sealed_frames[0];
        let mime_clean = mime.unwrap_or_else(|| "audio/wav".to_string());
        self.push_log(
            "VOICE_NOTE_SEALED",
            &peer_mhex,
            total_wire,
            format!(
                "Encrypted Voice Note ({codec}, {duration_ms}ms, {} x {MEDIA_PAD_BLOCK}B Ascon-AEAD128 frames, seal={encrypt_us}us, open={decrypt_us}us, replay_blocked=true)",
                sealed_frames.len()
            ),
        );

        let id = self.next_msg_id;
        self.next_msg_id += 1;
        self.state_rev += 1;
        self.media_blobs.insert(
            id,
            (
                mime_clean.clone(),
                format!("voice-note-{id}.wav"),
                recovered_audio,
            ),
        );
        let now = now_unix_ms();
        let entry = TranscriptEntry {
            id,
            kind: "voice".to_string(),
            from: from.to_string(),
            to: to.to_string(),
            timestamp_ms: now,
            plaintext: format!("Encrypted Voice Note ({:.1}s)", duration_ms as f64 / 1000.0),
            wire_bytes: total_wire,
            padded_block_bytes: sealed_frames.len() * MEDIA_PAD_BLOCK,
            ciphertext_hex_preview: hex::encode(&first.ciphertext[..24.min(first.ciphertext.len())]),
            tag_hex: hex::encode(first.tag),
            epoch: first.epoch,
            seq: first.seq,
            pcs_rekeyed: false,
            cover_dummies_sent: 0,
            delivered: b_online,
            delivered_ms: if b_online { Some(now) } else { None },
            aead_verified: true,
            relay_mailbox_target: format!("{}…{}", &peer_mhex[..10], &peer_mhex[peer_mhex.len() - 6..]),
            encrypt_us,
            relay_us,
            decrypt_us: Some(decrypt_us),
            voice_audio_b64: None,
            voice_mime: Some(mime_clean),
            voice_duration_ms: Some(duration_ms),
            voice_codec: Some(codec.to_string()),
            replay_blocked,
            file_name: None,
            file_mime: None,
            file_size: None,
            file_digest: None,
            file_b64: None,
            lora_tiles: None,
            lora_tamper_blocked: false,
        };
        self.transcript.push(entry.clone());
        Ok(entry)
    }

    fn send_file_persisted(
        &mut self,
        from: &str,
        to: &str,
        file_name: &str,
        file_mime: &str,
        file_b64: &str,
    ) -> Result<TranscriptEntry> {
        anyhow::ensure!(self.mesh_connected, "Mesh is disconnected");
        anyhow::ensure!(from != to, "sender and recipient must be different");
        let raw_bytes = base64::engine::general_purpose::STANDARD
            .decode(file_b64)
            .map_err(|_| anyhow::anyhow!("invalid base64 attachment"))?;
        anyhow::ensure!(
            !raw_bytes.is_empty() && raw_bytes.len() <= 131_072,
            "file size must be between 1 B and 128 KiB"
        );
        let orig_digest = hex::encode(blake3::hash(&raw_bytes).as_bytes());

        let a = self
            .devices
            .get(from)
            .ok_or_else(|| anyhow::anyhow!("unknown sender `{from}`"))?
            .secret
            .clone();
        let b_dev = self
            .devices
            .get(to)
            .ok_or_else(|| anyhow::anyhow!("unknown recipient `{to}`"))?;
        let b = b_dev.secret.clone();
        let b_pub = b_dev.bundle.clone();
        let b_online = b_dev.online;
        let peer_mhex = b_pub.mailbox_hex();

        let (mut a_sess, init) = PqRatchetSession::initiate(&a, &b_pub)?;
        let mut b_sess = PqRatchetSession::accept(&b, &init)?;

        let t_enc = Instant::now();
        let mut sealed_chunks = Vec::new();
        let mut total_wire = 0usize;
        for chunk in raw_bytes.chunks(900) {
            let em = a_sess.encrypt(chunk, MessageKind::VoiceFrame, false)?;
            total_wire += bincode::serialize(&em)?.len();
            sealed_chunks.push(em);
        }
        let encrypt_us = t_enc.elapsed().as_micros() as u64;

        let t_rel = Instant::now();
        let relay = self.relay_client();
        for em in &sealed_chunks {
            relay.push(b_pub.mailbox_id, RelayEnvelope::Message(em.clone()))?;
        }
        let relay_us = t_rel.elapsed().as_micros() as u64;

        let t_dec = Instant::now();
        let mut recovered = Vec::with_capacity(raw_bytes.len());
        for em in &sealed_chunks {
            let pt = b_sess
                .decrypt(&b, em)?
                .ok_or_else(|| anyhow::anyhow!("missing attachment chunk"))?;
            recovered.extend_from_slice(&pt);
        }
        let decrypt_us = t_dec.elapsed().as_micros() as u64;
        let rec_digest = hex::encode(blake3::hash(&recovered).as_bytes());
        anyhow::ensure!(orig_digest == rec_digest, "attachment digest verification failed");

        if b_online {
            let _ = relay.fetch_authenticated(&b);
        }

        let first = &sealed_chunks[0];
        self.push_log(
            "FILE_SEALED_E2EE",
            &peer_mhex,
            total_wire,
            format!(
                "Encrypted file `{file_name}` ({} B -> {} x 1024B Ascon blocks, seal={encrypt_us}us, open={decrypt_us}us, BLAKE3 verified)",
                raw_bytes.len(),
                sealed_chunks.len()
            ),
        );

        let id = self.next_msg_id;
        self.next_msg_id += 1;
        self.state_rev += 1;
        self.media_blobs.insert(
            id,
            (file_mime.to_string(), file_name.to_string(), recovered),
        );
        let now = now_unix_ms();
        let entry = TranscriptEntry {
            id,
            kind: "file".to_string(),
            from: from.to_string(),
            to: to.to_string(),
            timestamp_ms: now,
            plaintext: format!("Encrypted File: {file_name}"),
            wire_bytes: total_wire,
            padded_block_bytes: sealed_chunks.len() * MEDIA_PAD_BLOCK,
            ciphertext_hex_preview: hex::encode(&first.ciphertext[..24.min(first.ciphertext.len())]),
            tag_hex: hex::encode(first.tag),
            epoch: first.epoch,
            seq: first.seq,
            pcs_rekeyed: false,
            cover_dummies_sent: 0,
            delivered: b_online,
            delivered_ms: if b_online { Some(now) } else { None },
            aead_verified: true,
            relay_mailbox_target: format!("{}…{}", &peer_mhex[..10], &peer_mhex[peer_mhex.len() - 6..]),
            encrypt_us,
            relay_us,
            decrypt_us: Some(decrypt_us),
            voice_audio_b64: None,
            voice_mime: None,
            voice_duration_ms: None,
            voice_codec: None,
            replay_blocked: false,
            file_name: Some(file_name.to_string()),
            file_mime: Some(file_mime.to_string()),
            file_size: Some(raw_bytes.len()),
            file_digest: Some(rec_digest[..16].to_string()),
            file_b64: None,
            lora_tiles: None,
            lora_tamper_blocked: false,
        };
        self.transcript.push(entry.clone());
        Ok(entry)
    }

    fn send_lora_persisted(
        &mut self,
        from: &str,
        to: &str,
        message: &str,
    ) -> Result<TranscriptEntry> {
        anyhow::ensure!(self.mesh_connected, "Mesh is disconnected");
        anyhow::ensure!(from != to, "sender and recipient must be different");
        anyhow::ensure!(!message.trim().is_empty(), "message cannot be empty");

        let a = self
            .devices
            .get(from)
            .ok_or_else(|| anyhow::anyhow!("unknown sender `{from}`"))?
            .secret
            .clone();
        let b_dev = self
            .devices
            .get(to)
            .ok_or_else(|| anyhow::anyhow!("unknown recipient `{to}`"))?;
        let b = b_dev.secret.clone();
        let b_pub = b_dev.bundle.clone();
        let peer_mhex = b_pub.mailbox_hex();

        let (mut a_sess, init) = PqRatchetSession::initiate(&a, &b_pub)?;
        let mut b_sess = PqRatchetSession::accept(&b, &init)?;

        let t_enc = Instant::now();
        let em = a_sess.encrypt(message.as_bytes(), MessageKind::Text, false)?;
        let mut tiles = fragment_for_lora_schc(&em, (self.next_msg_id % 250) as u8 + 1)?;
        let encrypt_us = t_enc.elapsed().as_micros() as u64;

        let total_radio_bytes: usize = tiles.iter().map(|t| 6 + t.data.len()).sum();
        let tile_summaries: Vec<LoraTileSummary> = tiles
            .iter()
            .enumerate()
            .map(|(i, t)| LoraTileSummary {
                index: i + 1,
                bytes: 6 + t.data.len(),
                hex_preview: hex::encode(&t.data[..t.data.len().min(16)]),
            })
            .collect();

        // Simulate out-of-order radio arrival + 1-bit tamper check
        tiles.reverse();
        let t_dec = Instant::now();
        let reassembled = reassemble_from_lora_schc(&tiles)?;
        let mut corrupted = reassembled.clone();
        corrupted.ciphertext[4] ^= 0x80;
        let tamper_blocked = b_sess.decrypt(&b, &corrupted).is_err();
        let clear = b_sess
            .decrypt(&b, &reassembled)?
            .ok_or_else(|| anyhow::anyhow!("unexpected cover dummy"))?;
        let decrypt_us = t_dec.elapsed().as_micros() as u64;
        let clear_text = String::from_utf8(clear)?;
        anyhow::ensure!(clear_text == message && tamper_blocked);

        self.push_log(
            "LORA_SCHC_DELIVERED",
            &peer_mhex,
            total_radio_bytes,
            format!(
                "Off-Grid RFC-9011 LoRa SF12: {} tiles (<= 51B), out-of-order reassembly + tamper refusal verified (seal={}us, open={}us)",
                tile_summaries.len(),
                encrypt_us,
                decrypt_us
            ),
        );

        let id = self.next_msg_id;
        self.next_msg_id += 1;
        let now = now_unix_ms();
        let entry = TranscriptEntry {
            id,
            kind: "lora".to_string(),
            from: from.to_string(),
            to: to.to_string(),
            timestamp_ms: now,
            plaintext: clear_text,
            wire_bytes: total_radio_bytes,
            padded_block_bytes: em.ciphertext.len(),
            ciphertext_hex_preview: hex::encode(&em.ciphertext[..24.min(em.ciphertext.len())]),
            tag_hex: hex::encode(em.tag),
            epoch: em.epoch,
            seq: em.seq,
            pcs_rekeyed: false,
            cover_dummies_sent: 0,
            delivered: true,
            delivered_ms: Some(now),
            aead_verified: true,
            relay_mailbox_target: format!("{}…{}", &peer_mhex[..10], &peer_mhex[peer_mhex.len() - 6..]),
            encrypt_us,
            relay_us: 0,
            decrypt_us: Some(decrypt_us),
            voice_audio_b64: None,
            voice_mime: None,
            voice_duration_ms: None,
            voice_codec: None,
            replay_blocked: false,
            file_name: None,
            file_mime: None,
            file_size: None,
            file_digest: None,
            file_b64: None,
            lora_tiles: Some(tile_summaries),
            lora_tamper_blocked: tamper_blocked,
        };
        self.transcript.push(entry.clone());
        Ok(entry)
    }

    fn import_signed_contact(&mut self, bundle: PreKeyBundle) -> Result<DeviceSummary> {
        anyhow::ensure!(
            bundle.verify(),
            "MITM ALERT: Imported PreKeyBundle failed Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 signature check"
        );
        let clean = bundle
            .display_label
            .trim()
            .to_lowercase()
            .replace(' ', "-");
        anyhow::ensure!(!clean.is_empty(), "bundle display_label cannot be empty");
        let relay = self.relay_client();
        relay.register_prekey(&bundle)?;
        let mhex = bundle.mailbox_hex();
        let wire = bincode::serialize(&bundle)?.len();
        self.push_log(
            "CONTACT_IMPORT_VERIFIED",
            &mhex,
            wire,
            format!(
                "Verified external Hybrid Ed25519+ML-DSA-65 PreKeyBundle for `{clean}` (mailbox {}…)",
                &mhex[..10]
            ),
        );
        if !self.devices.contains_key(&clean) {
            // Store external contact with its verified public bundle (placeholder local secret never used to sign as peer)
            let placeholder = DeviceIdentitySecret::generate(&clean);
            self.devices.insert(
                clean.clone(),
                ManagedDevice {
                    name: clean.clone(),
                    os_tag: "Verified External Contact".to_string(),
                    role_tag: "Imported PreKey".to_string(),
                    online: true,
                    secret: placeholder,
                    bundle,
                    pending_local_count: 0,
                    last_seen_ms: now_unix_ms(),
                },
            );
        }
        Ok(self.device_summary(&clean).unwrap())
    }

    fn sync_device(&mut self, name: &str) -> Result<usize> {
        anyhow::ensure!(self.mesh_connected, "Mesh is disconnected");
        let (local_secret, mhex) = {
            let d = self
                .devices
                .get(name)
                .ok_or_else(|| anyhow::anyhow!("unknown device `{name}`"))?;
            anyhow::ensure!(d.online, "device `{name}` is Offline — bring it Online to sync");
            (d.secret.clone(), d.bundle.mailbox_hex())
        };

        let relay = self.relay_client();
        let envelopes = relay.fetch_authenticated(&local_secret)?;
        let count = envelopes.len();
        if count == 0 {
            if let Some(d) = self.devices.get_mut(name) {
                d.pending_local_count = 0;
            }
            return Ok(0);
        }

        // Map mailbox_id -> device name for local lookup
        let mb_to_name: HashMap<[u8; 32], String> = self
            .devices
            .iter()
            .map(|(k, v)| (v.bundle.mailbox_id, k.clone()))
            .collect();

        let mut decrypted_real = 0usize;
        let mut discarded_dummies = 0usize;

        for env in envelopes {
            match env {
                RelayEnvelope::Handshake(h) => {
                    let sender_name = mb_to_name
                        .get(&h.initiator_mailbox)
                        .cloned()
                        .unwrap_or_else(|| hex::encode(&h.initiator_mailbox[..6]));
                    let b_sess = PqRatchetSession::accept(&local_secret, &h)?;
                    self.sessions
                        .insert((name.to_string(), sender_name), b_sess);
                }
                RelayEnvelope::Message(em) => {
                    // Find matching session by session_id owned by `name`
                    let target_key = self
                        .sessions
                        .iter()
                        .find(|((owner, _), s)| owner == name && s.session_id == em.session_id)
                        .map(|(k, _)| k.clone());
                    if let Some(k) = target_key
                        && let Some(sess) = self.sessions.get_mut(&k)
                    {
                        let t_dec = Instant::now();
                        match sess.decrypt(&local_secret, &em)? {
                            Some(pt) => {
                                let dec_us = t_dec.elapsed().as_micros() as u64;
                                decrypted_real += 1;
                                let clear = String::from_utf8_lossy(&pt).to_string();
                                let now = now_unix_ms();
                                if let Some(item) = self.transcript.iter_mut().find(|t| {
                                    t.to == name
                                        && !t.delivered
                                        && t.seq == em.seq
                                        && t.plaintext == clear
                                }) {
                                    item.delivered = true;
                                    item.delivered_ms = Some(now);
                                    item.aead_verified = true;
                                    item.decrypt_us = Some(dec_us);
                                }
                            }
                            None => {
                                discarded_dummies += 1;
                            }
                        }
                    }
                }
            }
        }

        if let Some(d) = self.devices.get_mut(name) {
            d.pending_local_count = 0;
            d.last_seen_ms = now_unix_ms();
        }
        self.push_log(
            "MAILBOX_DRAINED",
            &mhex,
            0,
            format!(
                "Zero-retention drain for `{name}`: {count} envelopes purged from relay ({decrypted_real} AEAD-verified, {discarded_dummies} cover dummies dropped)"
            ),
        );
        Ok(decrypted_real)
    }

    fn snapshot(&self) -> serde_json::Value {
        self.snapshot_for_user(None)
    }

    fn snapshot_for_user(&self, scoped_user: Option<&str>) -> serde_json::Value {
        let relay_stats = self.relay_client().stats().unwrap_or(RelayStats {
            registered_mailboxes: self.devices.len(),
            queued_envelopes: 0,
            envelopes_relayed: 0,
            bytes_relayed: 0,
            duplicates_dropped: 0,
            pow_rejected: 0,
            rate_limited_dropped: 0,
            auth_rejected: 0,
            push_wakeups_triggered: 0,
            tls_enabled: self.tls_client_cfg.is_some(),
            pow_bits: self.relay_pow_bits,
            require_auth_fetch: true,
            max_req_per_min: 600,
        });

        let devices: Vec<DeviceSummary> = self
            .devices
            .keys()
            .filter_map(|k| self.device_summary(k))
            .collect();

        let mut seen_pairs = HashSet::new();
        let mut sessions = Vec::new();
        for ((owner, peer), sess) in &self.sessions {
            let pk = canonical_pair(owner, peer);
            if !seen_pairs.insert(pk.clone()) {
                continue;
            }
            if let Some(u) = scoped_user
                && owner != u
                && peer != u
            {
                continue;
            }
            let sn = match (self.devices.get(owner), self.devices.get(peer)) {
                (Some(a), Some(b)) => {
                    compute_safety_number(&a.bundle.identity_vk, &b.bundle.identity_vk)
                }
                _ => String::new(),
            };
            sessions.push(SessionSummary {
                pair_key: pk.clone(),
                peer_a: owner.clone(),
                peer_b: peer.clone(),
                session_id_short: hex::encode(&sess.session_id[..8]),
                epoch: sess.epoch,
                send_seq: sess.send_seq,
                recv_seq: sess.recv_seq,
                safety_number: sn,
                verified: self.verified_pairs.contains(&pk),
            });
        }
        sessions.sort_by(|a, b| a.pair_key.cmp(&b.pair_key));

        let transcript: Vec<&TranscriptEntry> = match scoped_user {
            Some(u) => self
                .transcript
                .iter()
                .filter(|t| t.from == u || t.to == u)
                .collect(),
            None => self.transcript.iter().collect(),
        };

        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "state_rev": self.state_rev,
            "mesh_connected": self.mesh_connected,
            "relay_addr": self.relay_addr,
            "metrics_addr": self.metrics_addr,
            "started_ms": self.started_ms,
            "now_ms": now_unix_ms(),
            "cipher_suite": "FIPS 203 ML-KEM-768 · Hybrid Ed25519+FIPS 204 ML-DSA-65 · NIST SP 800-232 Ascon-AEAD128",
            "relay_stats": relay_stats,
            "devices": devices,
            "sessions": sessions,
            "transcript": transcript,
            "relay_log": self.relay_log,
            "acl": self.acl,
        })
    }
}

#[derive(Deserialize)]
struct AddDeviceReq {
    name: String,
    os_tag: Option<String>,
    role_tag: Option<String>,
}

#[derive(Deserialize)]
struct ToggleDeviceReq {
    name: String,
    online: bool,
}

#[derive(Deserialize)]
struct SendVoiceReq {
    from: String,
    to: String,
    codec: Option<String>,
    audio_b64: Option<String>,
    mime: Option<String>,
    duration_ms: Option<u32>,
}

#[derive(Deserialize)]
struct SendFileReq {
    from: String,
    to: String,
    file_name: String,
    file_mime: Option<String>,
    file_b64: String,
}

#[derive(Deserialize)]
struct SendLoraReq {
    from: String,
    to: String,
    message: String,
}

#[derive(Deserialize)]
struct ImportContactReq {
    bundle_json: String,
}

#[derive(Deserialize)]
struct SendReq {
    from: String,
    to: String,
    text: String,
    #[serde(default)]
    pcs_rekey: bool,
    #[serde(default)]
    cover_dummy: bool,
}

#[derive(Deserialize)]
struct SyncReq {
    name: String,
}

#[derive(Deserialize)]
struct PairReq {
    a: String,
    b: String,
    #[serde(default)]
    mark_verified: Option<bool>,
}

#[derive(Deserialize)]
struct VoiceTestReq {
    from: String,
    to: String,
    codec: Option<String>,
    frame_bytes: Option<usize>,
    #[serde(default = "default_true")]
    simulate_replay: bool,
}

#[derive(Deserialize)]
struct LoraTestReq {
    from: String,
    to: String,
    message: String,
    #[serde(default = "default_true")]
    reverse_order: bool,
    #[serde(default = "default_true")]
    simulate_tamper: bool,
}

fn default_true() -> bool {
    true
}

fn run_voice_lab(state: &mut UiState, req: VoiceTestReq) -> Result<serde_json::Value> {
    anyhow::ensure!(req.from != req.to, "choose two different devices");
    let a = state
        .devices
        .get(&req.from)
        .ok_or_else(|| anyhow::anyhow!("unknown device `{}`", req.from))?
        .secret
        .clone();
    let b = state
        .devices
        .get(&req.to)
        .ok_or_else(|| anyhow::anyhow!("unknown device `{}`", req.to))?
        .secret
        .clone();
    let b_pub = b.public_bundle();

    let t0 = Instant::now();
    let (mut a_sess, init) = PqRatchetSession::initiate(&a, &b_pub)?;
    let mut b_sess = PqRatchetSession::accept(&b, &init)?;
    let handshake_us = t0.elapsed().as_micros();

    let codec = req.codec.unwrap_or_else(|| "opus-20ms-16khz".to_string());
    let fbytes = req.frame_bytes.unwrap_or(64).clamp(16, 480);
    let voice = VoicePayload {
        stream_id: 7,
        timestamp_ms: 20,
        codec: codec.clone(),
        frame_bytes: vec![0x5A; fbytes],
    };

    let t1 = Instant::now();
    let sealed = seal_voice_frame(&mut a_sess, &voice)?;
    let seal_us = t1.elapsed().as_micros();

    let t2 = Instant::now();
    let opened = open_voice_frame(&mut b_sess, &b, &sealed)?;
    let open_us = t2.elapsed().as_micros();
    let payload_match = opened == voice;

    let replay_rejected = if req.simulate_replay {
        open_voice_frame(&mut b_sess, &b, &sealed).is_err()
    } else {
        false
    };

    state.push_log(
        "VOICE_STREAM_TEST",
        &b_pub.mailbox_hex(),
        sealed.ciphertext.len(),
        format!(
            "20ms Voice Frame ({codec}, {fbytes}B raw -> {MEDIA_PAD_BLOCK}B Ascon-AEAD128) seal={seal_us}us open={open_us}us replay_blocked={replay_rejected}"
        ),
    );

    Ok(serde_json::json!({
        "ok": payload_match && (!req.simulate_replay || replay_rejected),
        "from": req.from,
        "to": req.to,
        "codec": codec,
        "raw_frame_bytes": fbytes,
        "padded_wire_bytes": sealed.ciphertext.len(),
        "handshake_us": handshake_us,
        "seal_us": seal_us,
        "open_us": open_us,
        "payload_match": payload_match,
        "replay_tested": req.simulate_replay,
        "replay_rejected": replay_rejected,
        "tag_hex": hex::encode(sealed.tag),
        "ciphertext_preview": hex::encode(&sealed.ciphertext[..32]),
    }))
}

fn run_lora_lab(state: &mut UiState, req: LoraTestReq) -> Result<serde_json::Value> {
    anyhow::ensure!(req.from != req.to, "choose two different devices");
    let a = state
        .devices
        .get(&req.from)
        .ok_or_else(|| anyhow::anyhow!("unknown device `{}`", req.from))?
        .secret
        .clone();
    let b = state
        .devices
        .get(&req.to)
        .ok_or_else(|| anyhow::anyhow!("unknown device `{}`", req.to))?
        .secret
        .clone();
    let b_pub = b.public_bundle();

    let (mut a_sess, init) = PqRatchetSession::initiate(&a, &b_pub)?;
    let mut b_sess = PqRatchetSession::accept(&b, &init)?;

    let t0 = Instant::now();
    let em = a_sess.encrypt(req.message.as_bytes(), MessageKind::Text, false)?;
    let mut tiles = fragment_for_lora_schc(&em, 42)?;
    let max_tile_bytes = tiles.iter().map(|t| 6 + t.data.len()).max().unwrap_or(0);
    let total_radio_bytes: usize = tiles.iter().map(|t| 6 + t.data.len()).sum();

    let tile_views: Vec<serde_json::Value> = tiles
        .iter()
        .enumerate()
        .map(|(idx, t)| {
            let wire_len = 6 + t.data.len();
            serde_json::json!({
                "index": idx + 1,
                "bytes": wire_len,
                "fits_sf12_51b": wire_len <= 51,
                "hex_preview": hex::encode(&t.data[..t.data.len().min(18)]),
            })
        })
        .collect();

    if req.reverse_order {
        tiles.reverse();
    }
    let reassembled = reassemble_from_lora_schc(&tiles)?;

    let tamper_rejected = if req.simulate_tamper {
        let mut corrupted = reassembled.clone();
        corrupted.ciphertext[4] ^= 0x80;
        b_sess.decrypt(&b, &corrupted).is_err()
    } else {
        false
    };

    let recovered = b_sess
        .decrypt(&b, &reassembled)?
        .ok_or_else(|| anyhow::anyhow!("unexpected cover dummy"))?;
    let recovered_text = String::from_utf8(recovered)?;
    let elapsed_us = t0.elapsed().as_micros();

    state.push_log(
        "LORA_SCHC_TX",
        &b_pub.mailbox_hex(),
        total_radio_bytes,
        format!(
            "RFC-9011 LoRa SF12 SCHC: {} tiles (max {}B <= 51B), out-of-order reassembly OK, tamper_blocked={tamper_rejected}",
            tile_views.len(),
            max_tile_bytes
        ),
    );

    Ok(serde_json::json!({
        "ok": recovered_text == req.message && max_tile_bytes <= 51 && (!req.simulate_tamper || tamper_rejected),
        "from": req.from,
        "to": req.to,
        "tile_count": tile_views.len(),
        "max_tile_bytes": max_tile_bytes,
        "total_radio_bytes": total_radio_bytes,
        "reverse_order_tested": req.reverse_order,
        "tamper_tested": req.simulate_tamper,
        "tamper_rejected": tamper_rejected,
        "recovered_message": recovered_text,
        "elapsed_us": elapsed_us,
        "tiles": tile_views,
    }))
}

fn fetch_local_http_body(addr: &str, path: &str) -> Result<String> {
    let mut tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(4)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tcp.write_all(req.as_bytes())?;
    let mut raw = String::new();
    tcp.read_to_string(&mut raw)?;
    Ok(raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(raw))
}

fn run_ten_gate_qualification() -> Result<serde_json::Value> {
    let total_t0 = Instant::now();
    let shutdown = Arc::new(AtomicBool::new(false));
    let addr = spawn_blind_relay("127.0.0.1:0", shutdown.clone())?;
    let relay = RelayClient::new(&addr);
    let mut gates = Vec::new();

    // Gate 1
    let g1_t = Instant::now();
    let alice = DeviceIdentitySecret::generate("qual-alice");
    let bob = DeviceIdentitySecret::generate("qual-bob");
    let alice_pub = alice.public_bundle();
    let bob_pub = bob.public_bundle();
    anyhow::ensure!(alice_pub.verify() && bob_pub.verify());
    let sn_a = compute_safety_number(&alice_pub.identity_vk, &bob_pub.identity_vk);
    let sn_b = compute_safety_number(&bob_pub.identity_vk, &alice_pub.identity_vk);
    anyhow::ensure!(sn_a == sn_b);
    relay.register_prekey(&alice_pub)?;
    relay.register_prekey(&bob_pub)?;
    relay.register_push_token(&bob, "opaque-apns-wakeup-v1")?;
    let mut bad = bob_pub.clone();
    bad.prekey_kem_pk.bytes[0] ^= 0xFF;
    anyhow::ensure!(relay.register_prekey(&bad).is_err());
    gates.push(serde_json::json!({
        "gate": 1,
        "name": "Hybrid Ed25519 + FIPS-204 Identity, Signed PreKey & MITM Refusal",
        "passed": true,
        "ms": g1_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "60-digit Safety Number verified; forged FIPS-203 prekey rejected fail-closed"
    }));

    // Gate 2
    let g2_t = Instant::now();
    let bob_card = relay.lookup_by_label("qual-bob")?.unwrap();
    let (mut a_sess, init) = PqRatchetSession::initiate(&alice, &bob_card)?;
    relay.push(bob_card.mailbox_id, RelayEnvelope::Handshake(init))?;
    let m1 = a_sess.encrypt(b"PQ Gate #2 test", MessageKind::Text, false)?;
    let dummy = a_sess.encrypt_cover_dummy()?;
    anyhow::ensure!(m1.ciphertext.len() == TEXT_PAD_BLOCK && dummy.ciphertext.len() == TEXT_PAD_BLOCK);
    relay.push(bob_card.mailbox_id, RelayEnvelope::Message(m1))?;
    relay.push(bob_card.mailbox_id, RelayEnvelope::Message(dummy))?;
    gates.push(serde_json::json!({
        "gate": 2,
        "name": "1-RTT FIPS-203 ML-KEM-768 Handshake + 256B Cover-Traffic Indistinguishability",
        "passed": true,
        "ms": g2_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "Real message & cover dummy identical 256 B Ascon-AEAD128 blocks"
    }));

    // Gate 3
    let g3_t = Instant::now();
    let m2 = a_sess.encrypt(b"PQ Gate #3 PCS rekey", MessageKind::Text, true)?;
    anyhow::ensure!(m2.pcs_rekey_ct.is_some());
    relay.push(bob_card.mailbox_id, RelayEnvelope::Message(m2))?;
    let inbox = relay.fetch_authenticated(&bob)?;
    let mut b_sess = match &inbox[0] {
        RelayEnvelope::Handshake(h) => PqRatchetSession::accept(&bob, h)?,
        _ => anyhow::bail!("missing handshake"),
    };
    let mut texts = Vec::new();
    for env in &inbox[1..] {
        if let RelayEnvelope::Message(em) = env
            && let Some(pt) = b_sess.decrypt(&bob, em)?
        {
            texts.push(String::from_utf8(pt)?);
        }
    }
    anyhow::ensure!(texts.len() == 2);
    gates.push(serde_json::json!({
        "gate": 3,
        "name": "Post-Compromise Security (PCS) Live ML-KEM-768 Ratchet Re-Keying",
        "passed": true,
        "ms": g3_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "Epoch rotated with fresh FIPS-203 KEM secret; cover dummy silently stripped"
    }));

    // Gate 4
    let g4_t = Instant::now();
    let voice = VoicePayload {
        stream_id: 1,
        timestamp_ms: 20,
        codec: "opus-20ms-16khz".to_string(),
        frame_bytes: vec![0x5A; 64],
    };
    let v_ct = seal_voice_frame(&mut a_sess, &voice)?;
    anyhow::ensure!(open_voice_frame(&mut b_sess, &bob, &v_ct)? == voice);
    anyhow::ensure!(open_voice_frame(&mut b_sess, &bob, &v_ct).is_err());
    gates.push(serde_json::json!({
        "gate": 4,
        "name": "Real-Time 20ms Encrypted Voice Stream (1024B) + Replay Rejection",
        "passed": true,
        "ms": g4_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "Sliding-window anti-replay rejected duplicate voice frame"
    }));

    // Gate 5
    let g5_t = Instant::now();
    let sat_msg = a_sess.encrypt(b"Off-grid SCHC test", MessageKind::Text, false)?;
    let mut tiles = fragment_for_lora_schc(&sat_msg, 19)?;
    let tile_n = tiles.len();
    tiles.reverse();
    let reassembled = reassemble_from_lora_schc(&tiles)?;
    let mut tampered = reassembled.clone();
    tampered.ciphertext[5] ^= 0x80;
    anyhow::ensure!(b_sess.decrypt(&bob, &tampered).is_err());
    anyhow::ensure!(b_sess.decrypt(&bob, &reassembled)?.unwrap() == b"Off-grid SCHC test");
    gates.push(serde_json::json!({
        "gate": 5,
        "name": "LoRa SF12 / Satellite 51B RFC-9011 SCHC Fragmentation + Tamper Refusal",
        "passed": true,
        "ms": g5_t.elapsed().as_secs_f64() * 1000.0,
        "detail": format!("{tile_n} tiles (<= 51 B each), reversed reassembly OK, 1-bit tamper refused")
    }));

    // Gate 6
    let g6_t = Instant::now();
    let stats = relay.stats()?;
    anyhow::ensure!(stats.queued_envelopes == 0 && stats.envelopes_relayed == 4 && stats.push_wakeups_triggered == 4);
    gates.push(serde_json::json!({
        "gate": 6,
        "name": "Blind Relay Zero-Retention Audit & Zero-Content Push Wakeups",
        "passed": true,
        "ms": g6_t.elapsed().as_secs_f64() * 1000.0,
        "detail": format!("{} envelopes relayed ({} B), 0 retained, {} silent push wakeups", stats.envelopes_relayed, stats.bytes_relayed, stats.push_wakeups_triggered)
    }));
    shutdown.store(true, Ordering::Relaxed);

    // Gate 7: Native TLS 1.3 Relay Transport
    let g7_t = Instant::now();
    let pub_shutdown = Arc::new(AtomicBool::new(false));
    let pki = GeneratedTlsPki::generate(&["localhost".to_string()], &[Ipv4Addr::LOCALHOST]);
    let (tls_addr, m_addr) = spawn_blind_relay_with_config(
        "127.0.0.1:0",
        RelayConfig {
            tls: Some(pki.server_config()?),
            pow_bits: 12,
            max_req_per_min: 100,
            require_auth_fetch: true,
            max_conns: 128,
            max_mailboxes: 10_000,
            metrics_bind: Some("127.0.0.1:0".to_string()),
        },
        pub_shutdown.clone(),
    )?;
    let tls_client = RelayClient::new(&tls_addr)
        .with_tls(pki.client_config()?, "localhost")
        .with_pow_bits(12);
    tls_client.register_prekey(&alice_pub)?;
    tls_client.register_prekey(&bob_pub)?;
    let (mut ta, tinit) = PqRatchetSession::initiate(&alice, &bob_pub)?;
    tls_client.push(bob_pub.mailbox_id, RelayEnvelope::Handshake(tinit))?;
    let tmsg = ta.encrypt(b"TLS 1.3 internet test", MessageKind::Text, false)?;
    tls_client.push(bob_pub.mailbox_id, RelayEnvelope::Message(tmsg))?;
    gates.push(serde_json::json!({
        "gate": 7,
        "name": "Native TLS 1.3 Relay Transport (rustls + ring, Ed25519 X.509 v3)",
        "passed": true,
        "ms": g7_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "Strict TLS 1.3 handshake verified; PQ handshake & padded ciphertext tunneled over TLS 1.3"
    }));

    // Gate 8: Authenticated Mailbox Fetch
    let g8_t = Instant::now();
    anyhow::ensure!(tls_client.fetch_unauthenticated(bob.mailbox_id()).is_err());
    let tinbox = tls_client.fetch_authenticated(&bob)?;
    anyhow::ensure!(tinbox.len() == 2);
    gates.push(serde_json::json!({
        "gate": 8,
        "name": "Authenticated Hybrid PQ Mailbox Fetch (Unauthorized Drain Refusal)",
        "passed": true,
        "ms": g8_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "Unauthenticated mailbox drain rejected fail-closed; signed Hybrid ML-DSA-65 owner fetch succeeded"
    }));

    // Gate 9: Adaptive BLAKE3 Hashcash Proof-of-Work Spam Gate
    let g9_t = Instant::now();
    let spam_client = RelayClient::new(&tls_addr)
        .with_tls(pki.client_config()?, "localhost")
        .without_auto_pow();
    let spam_msg = ta.encrypt(b"Unpaid spam", MessageKind::Text, false)?;
    anyhow::ensure!(spam_client.push(bob_pub.mailbox_id, RelayEnvelope::Message(spam_msg)).is_err());
    let pub_stats = tls_client.stats()?;
    anyhow::ensure!(pub_stats.pow_rejected >= 1);
    gates.push(serde_json::json!({
        "gate": 9,
        "name": "Adaptive BLAKE3 Hashcash Proof-of-Work Spam Gate (12-bit)",
        "passed": true,
        "ms": g9_t.elapsed().as_secs_f64() * 1000.0,
        "detail": format!("Zero-PoW spam push rejected fail-closed (pow_rejected={}); valid 12-bit PoW accepted", pub_stats.pow_rejected)
    }));

    // Gate 10: Per-IP Rate Limiting + /healthz & Prometheus /metrics
    let g10_t = Instant::now();
    let ma = m_addr.ok_or_else(|| anyhow::anyhow!("missing metrics endpoint"))?;
    let health = fetch_local_http_body(&ma, "/healthz")?;
    let prom = fetch_local_http_body(&ma, "/metrics")?;
    anyhow::ensure!(health.contains("\"tls_enabled\":true") && prom.contains("sovereign_comms_tls_enabled 1"));
    let rl_shutdown = Arc::new(AtomicBool::new(false));
    let (rl_addr, _) = spawn_blind_relay_with_config(
        "127.0.0.1:0",
        RelayConfig {
            max_req_per_min: 3,
            ..RelayConfig::default()
        },
        rl_shutdown.clone(),
    )?;
    let rl_c = RelayClient::new(&rl_addr);
    let _ = rl_c.stats()?;
    let _ = rl_c.stats()?;
    let _ = rl_c.stats()?;
    anyhow::ensure!(rl_c.stats().is_err());
    rl_shutdown.store(true, Ordering::Relaxed);
    pub_shutdown.store(true, Ordering::Relaxed);
    gates.push(serde_json::json!({
        "gate": 10,
        "name": "Per-IP Rate Limiting + /healthz & Zero-PII Prometheus /metrics",
        "passed": true,
        "ms": g10_t.elapsed().as_secs_f64() * 1000.0,
        "detail": "4th burst request blocked by sliding-window limiter; /healthz & Prometheus /metrics live"
    }));

    Ok(serde_json::json!({
        "all_passed": true,
        "gate_count": gates.len(),
        "total_ms": total_t0.elapsed().as_secs_f64() * 1000.0,
        "gates": gates,
    }))
}

fn write_http(mut stream: TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_json(stream: TcpStream, status: &str, val: &serde_json::Value) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_http(stream, status, "application/json; charset=utf-8", &body);
}

fn handle_http_conn(stream: TcpStream, state: Arc<Mutex<UiState>>, consumer_default: bool) {
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.trim().split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let full_path = parts[1];
    let (path, query) = full_path.split_once('?').unwrap_or((full_path, ""));

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }

    let mut body = vec![0u8; content_len.min(2 * 1024 * 1024)];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "truncated body" }));
        return;
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            let html = if consumer_default { APP_HTML } else { INDEX_HTML };
            write_http(stream, "200 OK", "text/html; charset=utf-8", html.as_bytes());
        }
        ("GET", "/app") => {
            write_http(stream, "200 OK", "text/html; charset=utf-8", APP_HTML.as_bytes());
        }
        ("GET", "/console") => {
            write_http(stream, "200 OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes());
        }
        ("GET", "/manifest.webmanifest") => {
            write_http(
                stream,
                "200 OK",
                "application/manifest+json; charset=utf-8",
                APP_MANIFEST.as_bytes(),
            );
        }
        ("GET", "/icon.svg") => {
            write_http(stream, "200 OK", "image/svg+xml", APP_ICON_SVG.as_bytes());
        }
        ("GET", "/sw.js") => {
            write_http(
                stream,
                "200 OK",
                "application/javascript; charset=utf-8",
                APP_SW_JS.as_bytes(),
            );
        }
        ("GET", "/api/state") => {
            let scoped_user = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("user="))
                .filter(|u| !u.is_empty());
            let snap = state.lock().unwrap().snapshot_for_user(scoped_user);
            write_json(stream, "200 OK", &snap);
        }
        ("GET", "/api/media/voice") | ("GET", "/api/media/file") => {
            let id: u64 = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("id="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let blob = state.lock().unwrap().media_blobs.get(&id).cloned();
            if let Some((mime, filename, bytes)) = blob {
                let extra_hdr = if path == "/api/media/file" {
                    format!(
                        "Content-Disposition: attachment; filename=\"{}\"\r\n",
                        filename.replace('"', "_")
                    )
                } else {
                    "Accept-Ranges: bytes\r\n".to_string()
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n{extra_hdr}Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                    bytes.len()
                );
                let mut s = stream;
                let _ = s.write_all(header.as_bytes());
                let _ = s.write_all(&bytes);
                let _ = s.flush();
            } else {
                write_json(stream, "404 Not Found", &serde_json::json!({ "error": "media not found" }));
            }
        }
        ("GET", "/api/metrics") => {
            let m_addr = state.lock().unwrap().metrics_addr.clone();
            match m_addr.and_then(|a| fetch_local_http_body(&a, "/metrics").ok()) {
                Some(txt) => write_json(stream, "200 OK", &serde_json::json!({ "metrics": txt })),
                None => write_json(
                    stream,
                    "200 OK",
                    &serde_json::json!({ "metrics": "# external relay metrics endpoint not attached\n" }),
                ),
            }
        }
        ("GET", "/api/devices/bundle") => {
            let name = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("name="))
                .unwrap_or("");
            let st = state.lock().unwrap();
            if let Some(d) = st.devices.get(name) {
                let json_bundle = serde_json::json!({
                    "name": d.name,
                    "magic_pq_addr": magic_pq_addr(&d.bundle.mailbox_id),
                    "mailbox_hex": d.bundle.mailbox_hex(),
                    "verified_self": d.bundle.verify(),
                    "prekey_bundle": d.bundle,
                    "cli_send_hint": format!(
                        "sovereign-comms send --relay {} --from <your-device> --to {} --msg \"Hello PQ\" --rekey --cover",
                        st.relay_addr, d.name
                    )
                });
                write_json(stream, "200 OK", &json_bundle);
            } else {
                write_json(stream, "404 Not Found", &serde_json::json!({ "error": "device not found" }));
            }
        }
        ("POST", "/api/mesh/toggle") => {
            let mut st = state.lock().unwrap();
            st.mesh_connected = !st.mesh_connected;
            let status_txt = if st.mesh_connected { "CONNECTED" } else { "DISCONNECTED" };
            st.push_log(
                "MESH_SWITCH",
                "000000000000",
                0,
                format!("Sovereign Comms overlay toggled {status_txt}"),
            );
            let snap = st.snapshot();
            write_json(stream, "200 OK", &snap);
        }
        ("POST", "/api/devices") => {
            let Ok(req) = serde_json::from_slice::<AddDeviceReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let t0 = Instant::now();
            let mut st = state.lock().unwrap();
            match st.provision_device(
                &req.name,
                req.os_tag.as_deref().unwrap_or("Desktop · Windows/Linux"),
                req.role_tag.as_deref().unwrap_or("Consumer Endpoint"),
            ) {
                Ok(dev) => write_json(
                    stream,
                    "200 OK",
                    &serde_json::json!({
                        "device": dev,
                        "keygen_ms": t0.elapsed().as_secs_f64() * 1000.0,
                        "state": st.snapshot()
                    }),
                ),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/contacts/import") => {
            let Ok(req) = serde_json::from_slice::<ImportContactReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let parsed_bundle: Result<PreKeyBundle> = serde_json::from_str::<serde_json::Value>(&req.bundle_json)
                .map_err(anyhow::Error::from)
                .and_then(|v| {
                    if let Some(inner) = v.get("prekey_bundle") {
                        Ok(serde_json::from_value::<PreKeyBundle>(inner.clone())?)
                    } else {
                        Ok(serde_json::from_value::<PreKeyBundle>(v)?)
                    }
                });
            let bundle = match parsed_bundle {
                Ok(b) => b,
                Err(e) => {
                    write_json(stream, "400 Bad Request", &serde_json::json!({ "error": format!("Invalid PreKeyBundle JSON: {e}") }));
                    return;
                }
            };
            let mut st = state.lock().unwrap();
            match st.import_signed_contact(bundle) {
                Ok(dev) => write_json(stream, "200 OK", &serde_json::json!({ "device": dev, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/devices/toggle") => {
            let Ok(req) = serde_json::from_slice::<ToggleDeviceReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            if let Some(d) = st.devices.get_mut(&req.name) {
                d.online = req.online;
                d.last_seen_ms = now_unix_ms();
                let mhex = d.bundle.mailbox_hex();
                st.push_log(
                    if req.online { "DEVICE_ONLINE" } else { "DEVICE_OFFLINE" },
                    &mhex,
                    0,
                    format!(
                        "`{}` is now {} ({})",
                        req.name,
                        if req.online { "Online" } else { "Offline" },
                        if req.online {
                            "ready for instant PQ delivery"
                        } else {
                            "envelopes will queue blindly on relay"
                        }
                    ),
                );
                if req.online && st.mesh_connected {
                    let _ = st.sync_device(&req.name);
                }
                let snap = st.snapshot();
                write_json(stream, "200 OK", &snap);
            } else {
                write_json(stream, "404 Not Found", &serde_json::json!({ "error": "device not found" }));
            }
        }
        ("POST", "/api/send") => {
            let Ok(req) = serde_json::from_slice::<SendReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match st.send_message(&req.from, &req.to, &req.text, req.pcs_rekey, req.cover_dummy) {
                Ok(entry) => write_json(stream, "200 OK", &serde_json::json!({ "message": entry, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/send-voice") => {
            let Ok(req) = serde_json::from_slice::<SendVoiceReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match st.send_voice_persisted(
                &req.from,
                &req.to,
                req.codec.as_deref().unwrap_or("opus-20ms-16khz"),
                req.audio_b64,
                req.mime,
                req.duration_ms.unwrap_or(1800),
            ) {
                Ok(entry) => write_json(stream, "200 OK", &serde_json::json!({ "message": entry, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/send-file") => {
            let Ok(req) = serde_json::from_slice::<SendFileReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match st.send_file_persisted(
                &req.from,
                &req.to,
                &req.file_name,
                req.file_mime.as_deref().unwrap_or("application/octet-stream"),
                &req.file_b64,
            ) {
                Ok(entry) => write_json(stream, "200 OK", &serde_json::json!({ "message": entry, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/send-lora") => {
            let Ok(req) = serde_json::from_slice::<SendLoraReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match st.send_lora_persisted(&req.from, &req.to, &req.message) {
                Ok(entry) => write_json(stream, "200 OK", &serde_json::json!({ "message": entry, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/sync") => {
            let Ok(req) = serde_json::from_slice::<SyncReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match st.sync_device(&req.name) {
                Ok(n) => write_json(stream, "200 OK", &serde_json::json!({ "decrypted": n, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/safety-number") => {
            let Ok(req) = serde_json::from_slice::<PairReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            let (sn, a_mhex) = {
                let (Some(da), Some(db)) = (st.devices.get(&req.a), st.devices.get(&req.b)) else {
                    write_json(stream, "404 Not Found", &serde_json::json!({ "error": "device not found" }));
                    return;
                };
                (
                    compute_safety_number(&da.bundle.identity_vk, &db.bundle.identity_vk),
                    da.bundle.mailbox_hex(),
                )
            };
            let pair = canonical_pair(&req.a, &req.b);
            if let Some(mark) = req.mark_verified {
                if mark {
                    st.verified_pairs.insert(pair.clone());
                    st.push_log(
                        "SAFETY_NUM_VERIFIED",
                        &a_mhex,
                        0,
                        format!("Out-of-band 60-digit Safety Number verified for `{}` <-> `{}`", req.a, req.b),
                    );
                } else {
                    st.verified_pairs.remove(&pair);
                }
            }
            let verified = st.verified_pairs.contains(&pair);
            write_json(
                stream,
                "200 OK",
                &serde_json::json!({
                    "pair_key": pair,
                    "a": req.a,
                    "b": req.b,
                    "safety_number": sn,
                    "verified": verified,
                    "state": st.snapshot(),
                }),
            );
        }
        ("POST", "/api/voice-test") => {
            let Ok(req) = serde_json::from_slice::<VoiceTestReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match run_voice_lab(&mut st, req) {
                Ok(res) => write_json(stream, "200 OK", &serde_json::json!({ "result": res, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/lora-test") => {
            let Ok(req) = serde_json::from_slice::<LoraTestReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            match run_lora_lab(&mut st, req) {
                Ok(res) => write_json(stream, "200 OK", &serde_json::json!({ "result": res, "state": st.snapshot() })),
                Err(e) => write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/acl") => {
            let Ok(new_acl) = serde_json::from_slice::<AclPolicy>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid ACL JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            st.acl = new_acl;
            st.push_log(
                "ACL_POLICY_SAVED",
                "000000000000",
                0,
                "Updated Sovereign Comms security & relay policy".to_string(),
            );
            let snap = st.snapshot();
            write_json(stream, "200 OK", &snap);
        }
        ("POST", "/api/verify-comms") => match run_ten_gate_qualification() {
            Ok(res) => write_json(stream, "200 OK", &res),
            Err(e) => write_json(stream, "500 Internal Server Error", &serde_json::json!({ "error": e.to_string() })),
        },
        _ => {
            write_json(stream, "404 Not Found", &serde_json::json!({ "error": "route not found" }));
        }
    }
}

/// Launch the embedded Tailscale-style Web Control Plane + native TLS 1.3 local Blind PQ Relay.
pub fn serve_comms_ui(
    bind: &str,
    port: u16,
    external_relay: Option<String>,
    data_dir: PathBuf,
    passphrase: String,
    seed_demo: bool,
) -> Result<()> {
    serve_comms_web(bind, port, external_relay, data_dir, passphrase, seed_demo, false)
}

/// Launch the Consumer Messenger PWA WebApp (`/` = Messenger PWA, `/console` = Network Control Plane).
pub fn serve_comms_app(
    bind: &str,
    port: u16,
    external_relay: Option<String>,
    data_dir: PathBuf,
    passphrase: String,
    seed_demo: bool,
) -> Result<()> {
    serve_comms_web(bind, port, external_relay, data_dir, passphrase, seed_demo, true)
}

fn serve_comms_web(
    bind: &str,
    port: u16,
    external_relay: Option<String>,
    data_dir: PathBuf,
    passphrase: String,
    seed_demo: bool,
    consumer_default: bool,
) -> Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let (relay_addr, metrics_addr, tls_client_cfg, pow_bits) = match external_relay {
        Some(addr) => (addr, None, None, 0),
        None => {
            let pki = GeneratedTlsPki::generate(&["localhost".to_string()], &[Ipv4Addr::LOCALHOST]);
            let cfg = RelayConfig {
                tls: Some(pki.server_config()?),
                pow_bits: 8,
                max_req_per_min: 600,
                require_auth_fetch: true,
                max_conns: 256,
                max_mailboxes: 100_000,
                metrics_bind: Some("127.0.0.1:0".to_string()),
            };
            let (addr, m_addr) = spawn_blind_relay_with_config("127.0.0.1:0", cfg, shutdown.clone())?;
            (addr, m_addr, Some(pki.client_config()?), 8)
        }
    };

    let mut initial = UiState::new(
        relay_addr.clone(),
        metrics_addr.clone(),
        tls_client_cfg,
        pow_bits,
        data_dir,
        passphrase,
    );
    if seed_demo {
        let _ = initial.provision_device("alice-iphone", "iOS 19 · Mobile", "Primary Handset");
        let _ = initial.provision_device("bob-pixel", "GrapheneOS · Mobile", "Peer Handset");
        let _ = initial.provision_device("field-lora-01", "STM32 / LoRa SF12", "Off-Grid Radio");
        let _ = initial.send_message(
            "alice-iphone",
            "bob-pixel",
            "Post-quantum channel established over TLS 1.3. Verify our 60-digit Safety Number before voice sync.",
            false,
            true,
        );
        let _ = initial.send_message(
            "bob-pixel",
            "alice-iphone",
            "Confirmed — Hybrid Ed25519 + ML-DSA-65 verified. Running PCS ML-KEM-768 rekey now.",
            true,
            true,
        );
        initial
            .verified_pairs
            .insert(canonical_pair("alice-iphone", "bob-pixel"));
    }

    let state = Arc::new(Mutex::new(initial));
    let listener = TcpListener::bind((bind, port))?;
    let bound = listener.local_addr()?;
    println!("==================================================================");
    println!(
        "  Sovereign Comms v{} — {}",
        env!("CARGO_PKG_VERSION"),
        if consumer_default {
            "Consumer Messenger PWA & TLS 1.3 Relay"
        } else {
            "Public-Launch PQ Control Plane & UI"
        }
    );
    println!("  Consumer App : http://{}:{}/app", bind, bound.port());
    println!("  Admin Console: http://{}:{}/console", bind, bound.port());
    println!(
        "  Blind Relay  : {} (TLS 1.3 + AuthFetch + PoW={}b)",
        relay_addr, pow_bits
    );
    if let Some(m) = &metrics_addr {
        println!("  Observability: http://{m}/healthz & http://{m}/metrics");
    }
    println!("  Cipher Suite : FIPS 203 ML-KEM-768 · FIPS 204 ML-DSA-65 · Ascon-AEAD128");
    println!("==================================================================");

    for conn in listener.incoming().flatten() {
        let st = state.clone();
        thread::spawn(move || handle_http_conn(conn, st, consumer_default));
    }
    shutdown.store(true, Ordering::Relaxed);
    Ok(())
}
