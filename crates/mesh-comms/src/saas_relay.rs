//! Mode C: 100% Blind Zero-Trust Public SaaS WebApp Relay (`sovereign-comms saas-relay`).
//!
//! Architectural Guarantee (Zero Server Trust):
//! - The server NEVER generates, receives, or stores ANY user private key (`private_keys_held = 0`).
//! - The server NEVER sees ANY plaintext message, voice audio, or file (`plaintext_stored = 0`).
//! - All NIST FIPS 203 `ML-KEM-768`, NIST SP 800-232 `Ascon-AEAD128`, WebCrypto ECDSA P-256
//!   signatures, and `IndexedDB` key sealing execute **100% inside each user's browser**.
//! - This server acts strictly as:
//!   1. Static host for the Zero-Trust Consumer PWA (`/`, `/pq-browser.js`, `/manifest.webmanifest`, `/icon.svg`, `/sw.js`)
//!   2. Public signed Pre-Key directory (`POST /blind/register`, `GET /blind/directory`, `GET /blind/lookup`)
//!   3. Blind store-and-forward ciphertext mailbox (`POST /blind/push`, `POST /blind/fetch`)
//!      protected by SHA-256 Hashcash Proof-of-Work, per-IP sliding-window rate limiting,
//!      ECDSA P-256 authenticated mailbox drains, drain-on-fetch zero retention, and
//!      real-time Server-Sent Events (`GET /blind/events?mailbox=...`) zero-content wakeup pings!

use anyhow::Result;
use base64::Engine;
use mesh_proto::now_unix_ms;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const SAAS_HTML: &str = include_str!("../ui/saas.html");
const PQ_BROWSER_JS: &str = include_str!("../ui/pq-browser.js");
const APP_ICON_SVG: &str = include_str!("../ui/icon.svg");
const APP_MANIFEST: &str = include_str!("../ui/manifest.webmanifest");
const APP_SW_JS: &str = include_str!("../ui/sw.js");

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB max opaque ciphertext body (supports voice/files)
const MAX_QUEUE_PER_MAILBOX: usize = 256;
const DEFAULT_TTL_MS: u64 = 24 * 3600 * 1000;
const AUTH_WINDOW_MS: u64 = 120_000;

/// Public-only Pre-Key Card registered by a user's browser (ZERO private material!).
#[derive(Clone, Serialize, Deserialize)]
pub struct BlindPreKeyCard {
    pub mailbox_id: String,         // 64 hex chars = SHA-256("SMESH-SAAS-MBOX-V1\0" || signing_pk_raw)
    pub display_name: String,
    pub device_label: String,
    pub signing_pk_b64: String,     // 65-byte uncompressed P-256 public key (SPKI raw EC point)
    pub kem_ek_b64: String,         // 1,184-byte NIST FIPS 203 ML-KEM-768 encapsulation key
    pub issued_ms: u64,
    pub signature_b64: String,      // 64-byte raw ECDSA P-256 (r||s) sig over canonical prekey transcript
    /// Optional NIST FIPS 204 ML-DSA-65 public key (1,952 B, from `mesh-wasm` browser bridge)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_mldsa65_vk_b64: Option<String>,
    /// Optional NIST FIPS 204 ML-DSA-65 signature (3,309 B) over canonical prekey transcript
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_mldsa65_sig_b64: Option<String>,
}

impl BlindPreKeyCard {
    fn verify(&self) -> Result<()> {
        let pk_raw = base64::engine::general_purpose::STANDARD
            .decode(&self.signing_pk_b64)
            .map_err(|_| anyhow::anyhow!("invalid signing_pk_b64"))?;
        anyhow::ensure!(pk_raw.len() == 65 && pk_raw[0] == 0x04, "expected 65-byte uncompressed P-256 public key");

        let kem_ek = base64::engine::general_purpose::STANDARD
            .decode(&self.kem_ek_b64)
            .map_err(|_| anyhow::anyhow!("invalid kem_ek_b64"))?;
        anyhow::ensure!(kem_ek.len() == 1184, "expected 1,184-byte NIST FIPS 203 ML-KEM-768 encapsulation key");

        // Verify mailbox_id derivation matches signing_pk_raw deterministically
        let mut mh = Sha256::new();
        mh.update(b"SMESH-SAAS-MBOX-V1\0");
        mh.update(&pk_raw);
        let expected_mb = hex::encode(mh.finalize());
        anyhow::ensure!(
            expected_mb == self.mailbox_id,
            "mailbox_id does not match signing public key"
        );

        let sig_raw = base64::engine::general_purpose::STANDARD
            .decode(&self.signature_b64)
            .map_err(|_| anyhow::anyhow!("invalid signature_b64"))?;
        anyhow::ensure!(sig_raw.len() == 64, "expected 64-byte P-256 signature");

        let transcript = format!(
            "SMESH-SAAS-PREKEY-V1|{}|{}|{}",
            self.mailbox_id, self.kem_ek_b64, self.issued_ms
        );
        let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pk_raw);
        verifier
            .verify(transcript.as_bytes(), &sig_raw)
            .map_err(|_| anyhow::anyhow!("MITM ALERT: PreKeyCard signature verification FAILED"))?;

        // If browser attached NIST FIPS 204 ML-DSA-65 hybrid attestation (via `mesh-wasm`), enforce it fail-closed!
        if let (Some(vk_b64), Some(sig_b64)) = (&self.pq_mldsa65_vk_b64, &self.pq_mldsa65_sig_b64) {
            let ml_vk = base64::engine::general_purpose::STANDARD
                .decode(vk_b64)
                .map_err(|_| anyhow::anyhow!("invalid pq_mldsa65_vk_b64"))?;
            let ml_sig = base64::engine::general_purpose::STANDARD
                .decode(sig_b64)
                .map_err(|_| anyhow::anyhow!("invalid pq_mldsa65_sig_b64"))?;
            let dummy_ed = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]);
            let ed_sig = ed25519_dalek::Signer::sign(&dummy_ed, transcript.as_bytes());
            let ok = mesh_proto::verify_hybrid_raw(
                &dummy_ed.verifying_key().to_bytes(),
                &ml_vk,
                transcript.as_bytes(),
                &ed_sig.to_bytes(),
                &ml_sig,
            );
            anyhow::ensure!(ok, "MITM ALERT: FIPS 204 ML-DSA-65 hybrid PreKeyCard signature FAILED");
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct OpaqueEnvelopeItem {
    id: String,
    received_ms: u64,
    expires_ms: u64,
    envelope: serde_json::Value, // 100% opaque browser-encrypted JSON envelope
}

#[derive(Deserialize)]
struct BlindRegisterReq {
    card: BlindPreKeyCard,
    #[serde(default)]
    pow_nonce: u64,
}

#[derive(Deserialize)]
struct BlindPushReq {
    to_mailbox: String,
    envelope: serde_json::Value,
    #[serde(default)]
    pow_nonce: u64,
}

#[derive(Deserialize)]
struct BlindFetchReq {
    mailbox_id: String,
    timestamp_ms: u64,
    signature_b64: String,
}

#[derive(Clone, Serialize)]
struct BlindRelayStats {
    mode: &'static str,
    private_keys_held: usize,
    plaintext_stored_bytes: usize,
    registered_mailboxes: usize,
    queued_envelopes: usize,
    envelopes_relayed: u64,
    bytes_relayed: u64,
    pow_bits: u8,
    pow_rejected: u64,
    auth_rejected: u64,
    rate_limited: u64,
    active_sse_subscribers: usize,
}

fn verify_sha256_pow(challenge: &str, nonce: u64, bits: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let mut h = Sha256::new();
    h.update(challenge.as_bytes());
    h.update(b":");
    h.update(nonce.to_string().as_bytes());
    let digest = h.finalize();
    let mut zeros = 0u8;
    for &b in digest.as_slice() {
        if b == 0 {
            zeros = zeros.saturating_add(8);
        } else {
            zeros = zeros.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    zeros >= bits
}

struct BlindSaasState {
    pow_bits: u8,
    max_req_per_min: u32,
    directory: BTreeMap<String, BlindPreKeyCard>,
    inboxes: BTreeMap<String, VecDeque<OpaqueEnvelopeItem>>,
    seen_fetch_sigs: HashSet<String>,
    ip_windows: HashMap<IpAddr, VecDeque<u64>>,
    /// Per-mailbox monotonic wakeup revision for zero-content SSE streaming
    mailbox_revs: HashMap<String, u64>,
    envelopes_relayed: u64,
    bytes_relayed: u64,
    pow_rejected: u64,
    auth_rejected: u64,
    rate_limited: u64,
    next_env_seq: u64,
    active_sse: usize,
}

impl BlindSaasState {
    fn new(pow_bits: u8, max_req_per_min: u32) -> Self {
        Self {
            pow_bits,
            max_req_per_min,
            directory: BTreeMap::new(),
            inboxes: BTreeMap::new(),
            seen_fetch_sigs: HashSet::new(),
            ip_windows: HashMap::new(),
            mailbox_revs: HashMap::new(),
            envelopes_relayed: 0,
            bytes_relayed: 0,
            pow_rejected: 0,
            auth_rejected: 0,
            rate_limited: 0,
            next_env_seq: 1,
            active_sse: 0,
        }
    }

    fn purge_expired(&mut self, now: u64) {
        for q in self.inboxes.values_mut() {
            q.retain(|item| item.expires_ms > now);
        }
    }

    fn check_rate(&mut self, ip: IpAddr, now: u64) -> bool {
        if self.max_req_per_min == 0 {
            return true;
        }
        let cutoff = now.saturating_sub(60_000);
        let q = self.ip_windows.entry(ip).or_default();
        while let Some(&front) = q.front() {
            if front < cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.max_req_per_min as usize {
            self.rate_limited += 1;
            return false;
        }
        q.push_back(now);
        true
    }

    fn stats(&self) -> BlindRelayStats {
        let queued: usize = self.inboxes.values().map(|q| q.len()).sum();
        BlindRelayStats {
            mode: "zero-trust-browser-e2ee",
            private_keys_held: 0,
            plaintext_stored_bytes: 0,
            registered_mailboxes: self.directory.len(),
            queued_envelopes: queued,
            envelopes_relayed: self.envelopes_relayed,
            bytes_relayed: self.bytes_relayed,
            pow_bits: self.pow_bits,
            pow_rejected: self.pow_rejected,
            auth_rejected: self.auth_rejected,
            rate_limited: self.rate_limited,
            active_sse_subscribers: self.active_sse,
        }
    }

    fn prometheus_text(&self) -> String {
        let s = self.stats();
        format!(
            concat!(
                "# HELP sovereign_saas_private_keys_held Private keys stored on server (always 0).\n",
                "# TYPE sovereign_saas_private_keys_held gauge\n",
                "sovereign_saas_private_keys_held 0\n",
                "# HELP sovereign_saas_registered_mailboxes Registered public PQ mailboxes.\n",
                "# TYPE sovereign_saas_registered_mailboxes gauge\n",
                "sovereign_saas_registered_mailboxes {}\n",
                "# HELP sovereign_saas_queued_envelopes Opaque ciphertext envelopes awaiting authenticated drain.\n",
                "# TYPE sovereign_saas_queued_envelopes gauge\n",
                "sovereign_saas_queued_envelopes {}\n",
                "# HELP sovereign_saas_envelopes_relayed_total Total opaque ciphertext envelopes relayed.\n",
                "# TYPE sovereign_saas_envelopes_relayed_total counter\n",
                "sovereign_saas_envelopes_relayed_total {}\n",
                "# HELP sovereign_saas_bytes_relayed_total Total ciphertext bytes relayed.\n",
                "# TYPE sovereign_saas_bytes_relayed_total counter\n",
                "sovereign_saas_bytes_relayed_total {}\n",
                "# HELP sovereign_saas_pow_rejected_total Requests rejected by SHA-256 Hashcash PoW.\n",
                "# TYPE sovereign_saas_pow_rejected_total counter\n",
                "sovereign_saas_pow_rejected_total {}\n",
                "# HELP sovereign_saas_auth_rejected_total Unauthorized mailbox drains blocked.\n",
                "# TYPE sovereign_saas_auth_rejected_total counter\n",
                "sovereign_saas_auth_rejected_total {}\n",
                "# HELP sovereign_saas_rate_limited_total Requests blocked by per-IP rate limit.\n",
                "# TYPE sovereign_saas_rate_limited_total counter\n",
                "sovereign_saas_rate_limited_total {}\n",
            ),
            s.registered_mailboxes,
            s.queued_envelopes,
            s.envelopes_relayed,
            s.bytes_relayed,
            s.pow_rejected,
            s.auth_rejected,
            s.rate_limited,
        )
    }
}

fn write_http(mut stream: TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Opener-Policy: same-origin\r\nPermissions-Policy: camera=(), geolocation=(), microphone=(self)\r\nConnection: close\r\n\r\n",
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

fn handle_sse_wakeup(
    mut stream: TcpStream,
    mailbox: String,
    state: Arc<Mutex<BlindSaasState>>,
    shutdown: Arc<AtomicBool>,
) {
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n: connected\n\n";
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }
    let _ = stream.flush();
    {
        state.lock().unwrap().active_sse += 1;
    }
    let mut last_rev = 0u64;
    let mut ticks = 0u32;
    while !shutdown.load(Ordering::Relaxed) {
        let (cur_rev, queued) = {
            let st = state.lock().unwrap();
            let rev = *st.mailbox_revs.get(&mailbox).unwrap_or(&0);
            let q = st.inboxes.get(&mailbox).map(|v| v.len()).unwrap_or(0);
            (rev, q)
        };
        if cur_rev != last_rev || (last_rev == 0 && queued > 0) {
            last_rev = cur_rev;
            let event = format!("event: wakeup\ndata: {{\"rev\":{cur_rev},\"queued\":{queued}}}\n\n");
            if stream.write_all(event.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
        } else if ticks % 40 == 0 {
            // Keepalive heartbeat every ~8s
            if stream.write_all(b": ping\n\n").is_err() || stream.flush().is_err() {
                break;
            }
        }
        ticks = ticks.wrapping_add(1);
        thread::sleep(Duration::from_millis(200));
    }
    let mut st = state.lock().unwrap();
    st.active_sse = st.active_sse.saturating_sub(1);
}

fn handle_saas_conn(
    stream: TcpStream,
    peer_ip: IpAddr,
    state: Arc<Mutex<BlindSaasState>>,
    shutdown: Arc<AtomicBool>,
) {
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

    if content_len > MAX_BODY_BYTES {
        write_json(stream, "413 Payload Too Large", &serde_json::json!({ "error": "envelope exceeds 2 MiB cap" }));
        return;
    }
    let mut body = vec![0u8; content_len];
    if !body.is_empty() && reader.read_exact(&mut body).is_err() {
        write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "truncated body" }));
        return;
    }

    // Static Zero-Trust Consumer PWA assets (zero server-side state)
    match (method, path) {
        ("GET", "/") | ("GET", "/app") | ("GET", "/index.html") => {
            write_http(stream, "200 OK", "text/html; charset=utf-8", SAAS_HTML.as_bytes());
            return;
        }
        ("GET", "/pq-browser.js") => {
            write_http(stream, "200 OK", "application/javascript; charset=utf-8", PQ_BROWSER_JS.as_bytes());
            return;
        }
        ("GET", "/icon.svg") => {
            write_http(stream, "200 OK", "image/svg+xml", APP_ICON_SVG.as_bytes());
            return;
        }
        ("GET", "/manifest.webmanifest") => {
            write_http(stream, "200 OK", "application/manifest+json; charset=utf-8", APP_MANIFEST.as_bytes());
            return;
        }
        ("GET", "/sw.js") => {
            write_http(stream, "200 OK", "application/javascript; charset=utf-8", APP_SW_JS.as_bytes());
            return;
        }
        ("GET", "/healthz") => {
            let stats = state.lock().unwrap().stats();
            write_json(stream, "200 OK", &serde_json::json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION"), "stats": stats }));
            return;
        }
        ("GET", "/readyz") => {
            write_json(
                stream,
                "200 OK",
                &serde_json::json!({
                    "ready": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "private_keys_held": 0,
                    "plaintext_stored_bytes": 0,
                }),
            );
            return;
        }
        ("GET", "/metrics") => {
            let txt = state.lock().unwrap().prometheus_text();
            write_http(stream, "200 OK", "text/plain; version=0.0.4; charset=utf-8", txt.as_bytes());
            return;
        }
        ("GET", "/blind/events") => {
            let mailbox = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("mailbox="))
                .unwrap_or("")
                .to_string();
            if mailbox.len() != 64 {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid mailbox hex" }));
                return;
            }
            let _ = stream.set_read_timeout(None);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
            handle_sse_wakeup(stream, mailbox, state, shutdown);
            return;
        }
        _ => {}
    }

    // Blind API endpoints (per-IP rate limited)
    let now = now_unix_ms();
    {
        let mut st = state.lock().unwrap();
        st.purge_expired(now);
        if !st.check_rate(peer_ip, now) {
            write_json(stream, "429 Too Many Requests", &serde_json::json!({ "error": "rate limit exceeded" }));
            return;
        }
    }

    match (method, path) {
        ("GET", "/blind/stats") => {
            let stats = state.lock().unwrap().stats();
            write_json(stream, "200 OK", &serde_json::to_value(stats).unwrap());
        }
        ("GET", "/blind/directory") => {
            let cards: Vec<BlindPreKeyCard> = state
                .lock()
                .unwrap()
                .directory
                .values()
                .cloned()
                .collect();
            write_json(stream, "200 OK", &serde_json::json!({ "directory": cards }));
        }
        ("GET", "/blind/lookup") => {
            let mb = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("mailbox="))
                .unwrap_or("");
            let card = state.lock().unwrap().directory.get(mb).cloned();
            match card {
                Some(c) => write_json(stream, "200 OK", &serde_json::json!({ "card": c })),
                None => write_json(stream, "404 Not Found", &serde_json::json!({ "error": "mailbox not found" })),
            }
        }
        ("POST", "/blind/register") => {
            let Ok(req) = serde_json::from_slice::<BlindRegisterReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            let pow_challenge = format!("REG|{}|{}", req.card.mailbox_id, req.card.issued_ms);
            if !verify_sha256_pow(&pow_challenge, req.pow_nonce, st.pow_bits) {
                st.pow_rejected += 1;
                write_json(
                    stream,
                    "402 Payment Required",
                    &serde_json::json!({ "error": "Hashcash PoW required", "pow_bits": st.pow_bits }),
                );
                return;
            }
            if let Err(e) = req.card.verify() {
                st.auth_rejected += 1;
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": e.to_string() }));
                return;
            }
            let mb = req.card.mailbox_id.clone();
            st.directory.insert(mb.clone(), req.card);
            let stats = st.stats();
            write_json(stream, "200 OK", &serde_json::json!({ "ok": true, "mailbox_id": mb, "stats": stats }));
        }
        ("POST", "/blind/push") => {
            let Ok(req) = serde_json::from_slice::<BlindPushReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            if !st.directory.contains_key(&req.to_mailbox) {
                write_json(stream, "404 Not Found", &serde_json::json!({ "error": "target mailbox not registered" }));
                return;
            }
            let env_str = serde_json::to_string(&req.envelope).unwrap_or_default();
            let tag_b64 = req
                .envelope
                .get("tag_b64")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ts_ms = req
                .envelope
                .get("timestamp_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let pow_challenge = format!("PUSH|{}|{}|{}", req.to_mailbox, tag_b64, ts_ms);
            if !verify_sha256_pow(&pow_challenge, req.pow_nonce, st.pow_bits) {
                st.pow_rejected += 1;
                write_json(
                    stream,
                    "402 Payment Required",
                    &serde_json::json!({ "error": "Hashcash PoW required", "pow_bits": st.pow_bits }),
                );
                return;
            }
            let env_id = format!("env-{}", st.next_env_seq);
            st.next_env_seq += 1;
            let q = st.inboxes.entry(req.to_mailbox.clone()).or_default();
            if q.len() >= MAX_QUEUE_PER_MAILBOX {
                q.pop_front();
            }
            q.push_back(OpaqueEnvelopeItem {
                id: env_id.clone(),
                received_ms: now,
                expires_ms: now + DEFAULT_TTL_MS,
                envelope: req.envelope,
            });
            st.envelopes_relayed += 1;
            st.bytes_relayed += env_str.len() as u64;
            let rev = st.mailbox_revs.entry(req.to_mailbox).or_insert(0);
            *rev += 1;
            let stats = st.stats();
            write_json(
                stream,
                "200 OK",
                &serde_json::json!({ "ok": true, "envelope_id": env_id, "wire_bytes": env_str.len(), "stats": stats }),
            );
        }
        ("POST", "/blind/fetch") => {
            let Ok(req) = serde_json::from_slice::<BlindFetchReq>(&body) else {
                write_json(stream, "400 Bad Request", &serde_json::json!({ "error": "invalid JSON" }));
                return;
            };
            let mut st = state.lock().unwrap();
            if now.abs_diff(req.timestamp_ms) > AUTH_WINDOW_MS {
                st.auth_rejected += 1;
                write_json(stream, "401 Unauthorized", &serde_json::json!({ "error": "expired fetch timestamp" }));
                return;
            }
            let Some(card) = st.directory.get(&req.mailbox_id).cloned() else {
                st.auth_rejected += 1;
                write_json(stream, "404 Not Found", &serde_json::json!({ "error": "unknown mailbox" }));
                return;
            };
            let Ok(pk_raw) = base64::engine::general_purpose::STANDARD.decode(&card.signing_pk_b64) else {
                st.auth_rejected += 1;
                write_json(stream, "401 Unauthorized", &serde_json::json!({ "error": "corrupt directory key" }));
                return;
            };
            let Ok(sig_raw) = base64::engine::general_purpose::STANDARD.decode(&req.signature_b64) else {
                st.auth_rejected += 1;
                write_json(stream, "401 Unauthorized", &serde_json::json!({ "error": "invalid fetch signature encoding" }));
                return;
            };
            let msg = format!("SMESH-SAAS-FETCH-V1|{}|{}", req.mailbox_id, req.timestamp_ms);
            let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &pk_raw);
            if verifier.verify(msg.as_bytes(), &sig_raw).is_err() {
                st.auth_rejected += 1;
                write_json(
                    stream,
                    "401 Unauthorized",
                    &serde_json::json!({ "error": "UNAUTHORIZED FETCH: mailbox ownership proof failed" }),
                );
                return;
            }
            let replay_key = format!("{}|{}", req.timestamp_ms, req.signature_b64);
            if !st.seen_fetch_sigs.insert(replay_key) {
                st.auth_rejected += 1;
                write_json(stream, "401 Unauthorized", &serde_json::json!({ "error": "REPLAYED FETCH TOKEN" }));
                return;
            }
            if st.seen_fetch_sigs.len() > 65_536 {
                st.seen_fetch_sigs.clear();
            }
            // Drain & permanently delete envelopes on fetch (zero retention!)
            let drained: Vec<OpaqueEnvelopeItem> = st
                .inboxes
                .remove(&req.mailbox_id)
                .map(|q| q.into_iter().collect())
                .unwrap_or_default();
            let stats = st.stats();
            write_json(stream, "200 OK", &serde_json::json!({ "envelopes": drained, "stats": stats }));
        }
        _ => {
            write_json(stream, "404 Not Found", &serde_json::json!({ "error": "route not found" }));
        }
    }
}

/// Launch Mode C: 100% Blind Zero-Trust Public SaaS WebApp + SSE Ciphertext Relay.
pub fn serve_blind_saas_webapp(
    bind: &str,
    port: u16,
    pow_bits: u8,
    rate_limit: u32,
) -> Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let state = Arc::new(Mutex::new(BlindSaasState::new(pow_bits, rate_limit)));
    let listener = TcpListener::bind((bind, port))?;
    let bound = listener.local_addr()?;
    println!("=========================================================================");
    println!("  Sovereign Comms v{} — Mode C: Zero-Trust Public SaaS WebApp & Blind Relay", env!("CARGO_PKG_VERSION"));
    println!("  Public WebApp : http://{}:{}/", bind, bound.port());
    println!("  Observability : http://{}:{}/healthz & /metrics", bind, bound.port());
    println!("  Server Trust  : ZERO private keys (0) · ZERO plaintext (0 B) · Drain-on-Fetch");
    println!("  Abuse Defense : Hashcash PoW={} bits · RateLimit={}/min/IP · Auth Fetch", pow_bits, rate_limit);
    println!("  Browser Crypto: NIST FIPS 203 ML-KEM-768 · NIST SP 800-232 Ascon-AEAD128 · ECDSA P-256");
    println!("=========================================================================");

    for conn in listener.incoming().flatten() {
        let peer_ip = conn
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        let _ = conn.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = conn.set_write_timeout(Some(Duration::from_secs(15)));
        let st = state.clone();
        let sd = shutdown.clone();
        thread::spawn(move || handle_saas_conn(conn, peer_ip, st, sd));
    }
    shutdown.store(true, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};

    #[test]
    fn hybrid_ecdsa_p256_and_fips204_mldsa65_prekey_card_verification() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pk_raw = kp.public_key().as_ref();

        let mut mh = Sha256::new();
        mh.update(b"SMESH-SAAS-MBOX-V1\0");
        mh.update(pk_raw);
        let mailbox_id = hex::encode(mh.finalize());

        let (kem_pk, _) = mesh_proto::PqKem768::keygen();
        let kem_ek_b64 = base64::engine::general_purpose::STANDARD.encode(&kem_pk.bytes);
        let issued_ms = now_unix_ms();
        let transcript = format!("SMESH-SAAS-PREKEY-V1|{mailbox_id}|{kem_ek_b64}|{issued_ms}");
        let sig = kp.sign(&rng, transcript.as_bytes()).unwrap();

        let hsk = mesh_proto::HybridSigningKey::from_seed(&[0x33u8; 32]);
        let hvk = hsk.verifying_key();
        let hsig = hsk.sign(transcript.as_bytes());

        let mut card = BlindPreKeyCard {
            mailbox_id,
            display_name: "Alice PQ".into(),
            device_label: "Browser+WASM".into(),
            signing_pk_b64: base64::engine::general_purpose::STANDARD.encode(pk_raw),
            kem_ek_b64,
            issued_ms,
            signature_b64: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
            pq_mldsa65_vk_b64: Some(base64::engine::general_purpose::STANDARD.encode(&hvk.ml_vk)),
            pq_mldsa65_sig_b64: Some(base64::engine::general_purpose::STANDARD.encode(&hsig.ml_sig)),
        };

        // Valid Hybrid ECDSA P-256 + NIST FIPS 204 ML-DSA-65 card passes!
        card.verify().unwrap();

        // Flip 1 byte in FIPS 204 ML-DSA-65 signature -> MUST fail closed!
        let mut bad_ml = hsig.ml_sig.clone();
        bad_ml[12] ^= 0xFF;
        card.pq_mldsa65_sig_b64 = Some(base64::engine::general_purpose::STANDARD.encode(&bad_ml));
        assert!(card.verify().is_err());
    }
}
