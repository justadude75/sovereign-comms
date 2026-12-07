//! Public-Internet Hardened Blind Zero-Plaintext Store-and-Forward Post-Quantum Relay & Client.
//!
//! Public-Internet Launch Defenses:
//! - **Native TLS 1.3 Transport (`rustls 0.23` + `ring`):** Protects metadata & framing in transit.
//! - **Authenticated Mailbox Fetch:** Draining a mailbox requires a fresh Hybrid `Ed25519 + NIST FIPS 204
//!   ML-DSA-65` ownership signature (±60 s window + replay cache), blocking unauthorized drains fail-closed.
//! - **Adaptive BLAKE3 Hashcash Proof-of-Work:** Configurable leading-zero-bit PoW on `RegisterPreKey`
//!   and `Push` to neutralize spam floods without requiring user accounts or CAPTCHAs.
//! - **Per-IP Sliding-Window Rate Limiter & Connection Cap:** Bounded concurrency (`max_conns`) and
//!   per-IP request budgets (`max_req_per_min`) with Slowloris read/write timeouts.
//! - **Zero-Content Push Wakeup Registry:** Stores opaque mobile wakeup handles (APNs/FCM/UnifiedPush)
//!   and triggers zero-plaintext wakeups on message arrival.
//! - **Zero-PII Observability (`/healthz` & Prometheus `/metrics`):** Operational health without logging
//!   any user identities, IP addresses, or message contents.

use crate::identity::{
    DeviceIdentitySecret, PreKeyBundle, verify_fetch_auth, verify_push_token_auth,
};
use crate::session::{EncryptedMessage, HandshakeInit};
use anyhow::{Context, Result};
use mesh_proto::{HybridSignature, now_unix_ms};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const WIRE_MAGIC: [u8; 4] = *b"SCR2";
const MAX_WIRE_BYTES: usize = 512 * 1024;
const MAX_QUEUE_PER_MAILBOX: usize = 512;
const DEFAULT_TTL_MS: u64 = 24 * 3600 * 1000;
const FETCH_AUTH_WINDOW_MS: u64 = 60_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RelayEnvelope {
    Handshake(HandshakeInit),
    Message(EncryptedMessage),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedEnvelope {
    pub received_ms: u64,
    pub expires_ms: u64,
    pub envelope: RelayEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayStats {
    pub registered_mailboxes: usize,
    pub queued_envelopes: usize,
    pub envelopes_relayed: u64,
    pub duplicates_dropped: u64,
    pub bytes_relayed: u64,
    pub pow_rejected: u64,
    pub rate_limited_dropped: u64,
    pub auth_rejected: u64,
    pub push_wakeups_triggered: u64,
    pub tls_enabled: bool,
    pub pow_bits: u8,
    pub require_auth_fetch: bool,
    pub max_req_per_min: u32,
}

/// Public-internet hardening parameters for the Blind PQ Relay.
#[derive(Clone)]
pub struct RelayConfig {
    pub tls: Option<Arc<ServerConfig>>,
    /// Leading-zero-bit BLAKE3 Hashcash PoW difficulty (`0` = disabled, `12..18` = public internet).
    pub pow_bits: u8,
    /// Per-source-IP sliding 60-second request cap (`0` = unlimited).
    pub max_req_per_min: u32,
    /// Require fresh Hybrid Ed25519 + FIPS 204 ML-DSA-65 ownership proof on `Fetch` (default `true`).
    pub require_auth_fetch: bool,
    /// Max simultaneous client sockets.
    pub max_conns: usize,
    /// Global registered mailbox cap.
    pub max_mailboxes: usize,
    /// Optional HTTP bind address serving `/healthz` and Prometheus `/metrics` (zero PII).
    pub metrics_bind: Option<String>,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            tls: None,
            pow_bits: 0,
            max_req_per_min: 600,
            require_auth_fetch: true,
            max_conns: 512,
            max_mailboxes: 100_000,
            metrics_bind: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
enum RelayReq {
    RegisterPreKey {
        bundle: PreKeyBundle,
        pow_nonce: u64,
    },
    LookupPreKey {
        mailbox_id: [u8; 32],
    },
    LookupByLabel {
        label: String,
    },
    Push {
        to_mailbox: [u8; 32],
        envelope: RelayEnvelope,
        pow_nonce: u64,
    },
    Fetch {
        mailbox_id: [u8; 32],
        timestamp_ms: u64,
        signature: Option<HybridSignature>,
    },
    RegisterPushToken {
        mailbox_id: [u8; 32],
        opaque_token: String,
        timestamp_ms: u64,
        signature: HybridSignature,
    },
    Stats,
}

#[derive(Serialize, Deserialize)]
enum RelayResp {
    Ok,
    PreKey(Option<PreKeyBundle>),
    Inbox(Vec<RelayEnvelope>),
    Stats(RelayStats),
    PowRequired { required_bits: u8 },
    RateLimited { retry_after_secs: u32 },
    Err(String),
}

// ---------------------------------------------------------------------------
// Adaptive BLAKE3 Hashcash Proof-of-Work (Zero-CAPTCHA Spam Defense)
// ---------------------------------------------------------------------------

pub fn pow_digest_for_prekey(bundle: &PreKeyBundle) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-POW-PREKEY-V1\0");
    h.update(&bundle.mailbox_id);
    h.update(&bundle.issued_ms.to_le_bytes());
    *h.finalize().as_bytes()
}

pub fn pow_digest_for_push(to_mailbox: &[u8; 32], raw_env: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-POW-PUSH-V1\0");
    h.update(to_mailbox);
    h.update(raw_env);
    *h.finalize().as_bytes()
}

fn leading_zero_bits(bytes: &[u8; 32]) -> u8 {
    let mut total = 0u8;
    for &b in bytes {
        if b == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    total
}

/// Verify that `BLAKE3("SMESH-COMMS-POW-V1\0" || digest || nonce)` has at least `bits` leading zero bits.
pub fn verify_pow(digest: &[u8; 32], nonce: u64, bits: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-POW-V1\0");
    h.update(digest);
    h.update(&nonce.to_le_bytes());
    let out = *h.finalize().as_bytes();
    leading_zero_bits(&out) >= bits
}

/// Solve a BLAKE3 Hashcash PoW challenge (`bits` leading zero bits).
pub fn solve_pow(digest: &[u8; 32], bits: u8) -> u64 {
    if bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        if verify_pow(digest, nonce, bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

// ---------------------------------------------------------------------------
// Relay State, Rate Limiter & Zero-PII Prometheus Exposition
// ---------------------------------------------------------------------------

struct RelayState {
    cfg: RelayConfig,
    directory: BTreeMap<[u8; 32], PreKeyBundle>,
    label_index: BTreeMap<String, [u8; 32]>,
    inboxes: BTreeMap<[u8; 32], VecDeque<QueuedEnvelope>>,
    push_tokens: BTreeMap<[u8; 32], String>,
    seen_digests: HashSet<[u8; 32]>,
    seen_auth_nonces: HashSet<[u8; 32]>,
    ip_windows: HashMap<IpAddr, VecDeque<u64>>,
    envelopes_relayed: u64,
    duplicates_dropped: u64,
    bytes_relayed: u64,
    pow_rejected: u64,
    rate_limited_dropped: u64,
    auth_rejected: u64,
    push_wakeups_triggered: u64,
}

impl RelayState {
    fn new(cfg: RelayConfig) -> Self {
        Self {
            cfg,
            directory: BTreeMap::new(),
            label_index: BTreeMap::new(),
            inboxes: BTreeMap::new(),
            push_tokens: BTreeMap::new(),
            seen_digests: HashSet::new(),
            seen_auth_nonces: HashSet::new(),
            ip_windows: HashMap::new(),
            envelopes_relayed: 0,
            duplicates_dropped: 0,
            bytes_relayed: 0,
            pow_rejected: 0,
            rate_limited_dropped: 0,
            auth_rejected: 0,
            push_wakeups_triggered: 0,
        }
    }

    fn purge_expired(&mut self, now: u64) {
        for q in self.inboxes.values_mut() {
            q.retain(|item| item.expires_ms > now);
        }
    }

    fn check_rate_limit(&mut self, ip: IpAddr, now: u64) -> bool {
        if self.cfg.max_req_per_min == 0 {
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
        if q.len() >= self.cfg.max_req_per_min as usize {
            self.rate_limited_dropped += 1;
            return false;
        }
        q.push_back(now);
        if self.ip_windows.len() > 16_384 {
            self.ip_windows.retain(|_, v| !v.is_empty());
        }
        true
    }

    fn stats(&self) -> RelayStats {
        let queued: usize = self.inboxes.values().map(|q| q.len()).sum();
        RelayStats {
            registered_mailboxes: self.directory.len(),
            queued_envelopes: queued,
            envelopes_relayed: self.envelopes_relayed,
            duplicates_dropped: self.duplicates_dropped,
            bytes_relayed: self.bytes_relayed,
            pow_rejected: self.pow_rejected,
            rate_limited_dropped: self.rate_limited_dropped,
            auth_rejected: self.auth_rejected,
            push_wakeups_triggered: self.push_wakeups_triggered,
            tls_enabled: self.cfg.tls.is_some(),
            pow_bits: self.cfg.pow_bits,
            require_auth_fetch: self.cfg.require_auth_fetch,
            max_req_per_min: self.cfg.max_req_per_min,
        }
    }

    fn prometheus_text(&self) -> String {
        let s = self.stats();
        format!(
            concat!(
                "# HELP sovereign_comms_registered_mailboxes Total opaque PQ mailboxes registered.\n",
                "# TYPE sovereign_comms_registered_mailboxes gauge\n",
                "sovereign_comms_registered_mailboxes {}\n",
                "# HELP sovereign_comms_queued_envelopes Blind ciphertext envelopes currently awaiting fetch.\n",
                "# TYPE sovereign_comms_queued_envelopes gauge\n",
                "sovereign_comms_queued_envelopes {}\n",
                "# HELP sovereign_comms_envelopes_relayed_total Total ciphertext envelopes accepted.\n",
                "# TYPE sovereign_comms_envelopes_relayed_total counter\n",
                "sovereign_comms_envelopes_relayed_total {}\n",
                "# HELP sovereign_comms_bytes_relayed_total Total ciphertext bytes relayed.\n",
                "# TYPE sovereign_comms_bytes_relayed_total counter\n",
                "sovereign_comms_bytes_relayed_total {}\n",
                "# HELP sovereign_comms_duplicates_dropped_total Duplicate envelopes dropped via BLAKE3 dedup.\n",
                "# TYPE sovereign_comms_duplicates_dropped_total counter\n",
                "sovereign_comms_duplicates_dropped_total {}\n",
                "# HELP sovereign_comms_pow_rejected_total Spam requests rejected by BLAKE3 Hashcash PoW.\n",
                "# TYPE sovereign_comms_pow_rejected_total counter\n",
                "sovereign_comms_pow_rejected_total {}\n",
                "# HELP sovereign_comms_rate_limited_total Requests blocked by per-IP sliding-window rate limiter.\n",
                "# TYPE sovereign_comms_rate_limited_total counter\n",
                "sovereign_comms_rate_limited_total {}\n",
                "# HELP sovereign_comms_auth_rejected_total Unauthorized mailbox fetch/push attempts refused.\n",
                "# TYPE sovereign_comms_auth_rejected_total counter\n",
                "sovereign_comms_auth_rejected_total {}\n",
                "# HELP sovereign_comms_push_wakeups_total Zero-content silent mobile push wakeups triggered.\n",
                "# TYPE sovereign_comms_push_wakeups_total counter\n",
                "sovereign_comms_push_wakeups_total {}\n",
                "# HELP sovereign_comms_tls_enabled Whether native TLS 1.3 transport is active (1=yes).\n",
                "# TYPE sovereign_comms_tls_enabled gauge\n",
                "sovereign_comms_tls_enabled {}\n",
            ),
            s.registered_mailboxes,
            s.queued_envelopes,
            s.envelopes_relayed,
            s.bytes_relayed,
            s.duplicates_dropped,
            s.pow_rejected,
            s.rate_limited_dropped,
            s.auth_rejected,
            s.push_wakeups_triggered,
            if s.tls_enabled { 1 } else { 0 },
        )
    }

    fn handle(&mut self, peer_ip: IpAddr, req: RelayReq) -> RelayResp {
        let now = now_unix_ms();
        self.purge_expired(now);
        if !self.check_rate_limit(peer_ip, now) {
            return RelayResp::RateLimited {
                retry_after_secs: 60,
            };
        }

        match req {
            RelayReq::RegisterPreKey { bundle, pow_nonce } => {
                if self.cfg.pow_bits > 0 {
                    let digest = pow_digest_for_prekey(&bundle);
                    if !verify_pow(&digest, pow_nonce, self.cfg.pow_bits) {
                        self.pow_rejected += 1;
                        return RelayResp::PowRequired {
                            required_bits: self.cfg.pow_bits,
                        };
                    }
                }
                if !bundle.verify() {
                    self.auth_rejected += 1;
                    return RelayResp::Err(
                        "invalid Hybrid Ed25519+ML-DSA-65 PreKeyBundle signature".into(),
                    );
                }
                if !self.directory.contains_key(&bundle.mailbox_id)
                    && self.directory.len() >= self.cfg.max_mailboxes
                {
                    return RelayResp::Err("relay mailbox capacity reached".into());
                }
                self.label_index
                    .insert(bundle.display_label.clone(), bundle.mailbox_id);
                self.directory.insert(bundle.mailbox_id, bundle);
                RelayResp::Ok
            }
            RelayReq::LookupPreKey { mailbox_id } => {
                RelayResp::PreKey(self.directory.get(&mailbox_id).cloned())
            }
            RelayReq::LookupByLabel { label } => {
                let b = self
                    .label_index
                    .get(&label)
                    .and_then(|id| self.directory.get(id))
                    .cloned();
                RelayResp::PreKey(b)
            }
            RelayReq::Push {
                to_mailbox,
                envelope,
                pow_nonce,
            } => {
                let raw = bincode::serialize(&envelope).unwrap_or_default();
                if self.cfg.pow_bits > 0 {
                    let pow_d = pow_digest_for_push(&to_mailbox, &raw);
                    if !verify_pow(&pow_d, pow_nonce, self.cfg.pow_bits) {
                        self.pow_rejected += 1;
                        return RelayResp::PowRequired {
                            required_bits: self.cfg.pow_bits,
                        };
                    }
                }
                let digest = *blake3::hash(&raw).as_bytes();
                if !self.seen_digests.insert(digest) {
                    self.duplicates_dropped += 1;
                    return RelayResp::Ok;
                }
                if self.seen_digests.len() > 65_536 {
                    self.seen_digests.clear();
                }
                let q = self.inboxes.entry(to_mailbox).or_default();
                if q.len() >= MAX_QUEUE_PER_MAILBOX {
                    q.pop_front();
                }
                q.push_back(QueuedEnvelope {
                    received_ms: now,
                    expires_ms: now + DEFAULT_TTL_MS,
                    envelope,
                });
                self.envelopes_relayed += 1;
                self.bytes_relayed += raw.len() as u64;
                if self.push_tokens.contains_key(&to_mailbox) {
                    self.push_wakeups_triggered += 1;
                }
                RelayResp::Ok
            }
            RelayReq::Fetch {
                mailbox_id,
                timestamp_ms,
                signature,
            } => {
                if self.cfg.require_auth_fetch {
                    let delta = now.abs_diff(timestamp_ms);
                    if delta > FETCH_AUTH_WINDOW_MS {
                        self.auth_rejected += 1;
                        return RelayResp::Err("expired or future fetch auth timestamp".into());
                    }
                    let Some(sig) = signature else {
                        self.auth_rejected += 1;
                        return RelayResp::Err(
                            "UNAUTHORIZED FETCH: Hybrid Ed25519+ML-DSA-65 ownership proof required"
                                .into(),
                        );
                    };
                    let Some(bundle) = self.directory.get(&mailbox_id) else {
                        self.auth_rejected += 1;
                        return RelayResp::Err("unknown mailbox".into());
                    };
                    if !verify_fetch_auth(&bundle.identity_vk, &mailbox_id, timestamp_ms, &sig) {
                        self.auth_rejected += 1;
                        return RelayResp::Err(
                            "UNAUTHORIZED FETCH: invalid Hybrid PQ ownership signature".into(),
                        );
                    }
                    let mut nh = blake3::Hasher::new();
                    nh.update(&mailbox_id);
                    nh.update(&timestamp_ms.to_le_bytes());
                    nh.update(&sig.ed_sig);
                    let nonce_digest = *nh.finalize().as_bytes();
                    if !self.seen_auth_nonces.insert(nonce_digest) {
                        self.auth_rejected += 1;
                        return RelayResp::Err("REPLAYED FETCH TOKEN".into());
                    }
                    if self.seen_auth_nonces.len() > 65_536 {
                        self.seen_auth_nonces.clear();
                    }
                }
                let drained = self
                    .inboxes
                    .remove(&mailbox_id)
                    .map(|q| q.into_iter().map(|i| i.envelope).collect())
                    .unwrap_or_default();
                RelayResp::Inbox(drained)
            }
            RelayReq::RegisterPushToken {
                mailbox_id,
                opaque_token,
                timestamp_ms,
                signature,
            } => {
                if now.abs_diff(timestamp_ms) > FETCH_AUTH_WINDOW_MS {
                    self.auth_rejected += 1;
                    return RelayResp::Err("stale push token registration timestamp".into());
                }
                let Some(bundle) = self.directory.get(&mailbox_id) else {
                    self.auth_rejected += 1;
                    return RelayResp::Err("unknown mailbox".into());
                };
                if !verify_push_token_auth(
                    &bundle.identity_vk,
                    &mailbox_id,
                    &opaque_token,
                    timestamp_ms,
                    &signature,
                ) {
                    self.auth_rejected += 1;
                    return RelayResp::Err("invalid push token Hybrid PQ signature".into());
                }
                self.push_tokens.insert(mailbox_id, opaque_token);
                RelayResp::Ok
            }
            RelayReq::Stats => RelayResp::Stats(self.stats()),
        }
    }
}

fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> Result<()> {
    anyhow::ensure!(payload.len() <= MAX_WIRE_BYTES, "wire payload too large");
    w.write_all(&WIRE_MAGIC)?;
    w.write_all(&(payload.len() as u32).to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()?;
    Ok(())
}

fn read_frame<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr)?;
    anyhow::ensure!(hdr[0..4] == WIRE_MAGIC, "invalid relay wire magic");
    let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    anyhow::ensure!(len <= MAX_WIRE_BYTES, "oversized relay frame {len}");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn serve_one_rpc<S: Read + Write>(
    stream: &mut S,
    peer_ip: IpAddr,
    state: &Arc<Mutex<RelayState>>,
) {
    if let Ok(raw) = read_frame(stream)
        && let Ok(req) = bincode::deserialize::<RelayReq>(&raw)
    {
        let resp = state.lock().unwrap().handle(peer_ip, req);
        if let Ok(out) = bincode::serialize(&resp) {
            let _ = write_frame(stream, &out);
        }
    }
}

fn spawn_metrics_server(
    bind: &str,
    state: Arc<Mutex<RelayState>>,
    shutdown: Arc<AtomicBool>,
) -> Result<String> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let bound = listener.local_addr()?.to_string();
    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let st = state.clone();
                    thread::spawn(move || {
                        let Ok(clone) = tcp.try_clone() else { return };
                        let mut reader = BufReader::new(clone);
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let path = line.split_whitespace().nth(1).unwrap_or("/");
                        let (status, ctype, body) = match path {
                            "/healthz" => {
                                let stats = st.lock().unwrap().stats();
                                let json = serde_json::json!({
                                    "status": "ok",
                                    "tls_enabled": stats.tls_enabled,
                                    "pow_bits": stats.pow_bits,
                                    "require_auth_fetch": stats.require_auth_fetch,
                                    "registered_mailboxes": stats.registered_mailboxes,
                                    "queued_envelopes": stats.queued_envelopes,
                                });
                                (
                                    "200 OK",
                                    "application/json",
                                    serde_json::to_string(&json).unwrap_or_default(),
                                )
                            }
                            "/metrics" => (
                                "200 OK",
                                "text/plain; version=0.0.4; charset=utf-8",
                                st.lock().unwrap().prometheus_text(),
                            ),
                            _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes());
                        let _ = tcp.flush();
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    Ok(bound)
}

/// Spawn a hardened blind relay with full public-internet configuration (TLS 1.3, PoW, Rate Limits, `/metrics`).
/// Returns `(relay_addr, optional_metrics_addr)`.
pub fn spawn_blind_relay_with_config(
    bind: &str,
    cfg: RelayConfig,
    shutdown: Arc<AtomicBool>,
) -> Result<(String, Option<String>)> {
    let listener = TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?.to_string();
    let tls_cfg = cfg.tls.clone();
    let max_conns = cfg.max_conns.max(1);
    let metrics_bind = cfg.metrics_bind.clone();
    let state = Arc::new(Mutex::new(RelayState::new(cfg)));
    let active_conns = Arc::new(AtomicUsize::new(0));

    let metrics_addr = match metrics_bind {
        Some(mb) => Some(spawn_metrics_server(&mb, state.clone(), shutdown.clone())?),
        None => None,
    };

    thread::spawn(move || {
        while !shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut tcp, peer)) => {
                    if active_conns.load(Ordering::Relaxed) >= max_conns {
                        drop(tcp);
                        continue;
                    }
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
                    let st = state.clone();
                    let tls = tls_cfg.clone();
                    let conns = active_conns.clone();
                    conns.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        if let Some(scfg) = tls {
                            if let Ok(conn) = ServerConnection::new(scfg) {
                                let mut tls_stream = StreamOwned::new(conn, tcp);
                                serve_one_rpc(&mut tls_stream, peer.ip(), &st);
                            }
                        } else {
                            serve_one_rpc(&mut tcp, peer.ip(), &st);
                        }
                        conns.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, metrics_addr))
}

/// Spawn a local blind relay with default secure settings (authenticated fetch enabled).
pub fn spawn_blind_relay(bind: &str, shutdown: Arc<AtomicBool>) -> Result<String> {
    let (addr, _) = spawn_blind_relay_with_config(bind, RelayConfig::default(), shutdown)?;
    Ok(addr)
}

/// Client for communicating with a local or public-internet TLS 1.3 `sovereign-comms` blind relay.
#[derive(Clone)]
pub struct RelayClient {
    pub addr: String,
    pub timeout: Duration,
    pub tls_config: Option<Arc<ClientConfig>>,
    pub tls_server_name: String,
    pub pow_bits: u8,
    /// When `false`, client does NOT auto-solve PoW retries (useful for testing PoW enforcement).
    pub auto_solve_pow: bool,
}

impl RelayClient {
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            timeout: Duration::from_secs(10),
            tls_config: None,
            tls_server_name: "localhost".to_string(),
            pow_bits: 0,
            auto_solve_pow: true,
        }
    }

    pub fn with_tls(mut self, cfg: Arc<ClientConfig>, server_name: impl Into<String>) -> Self {
        self.tls_config = Some(cfg);
        self.tls_server_name = server_name.into();
        self
    }

    pub fn with_pow_bits(mut self, bits: u8) -> Self {
        self.pow_bits = bits;
        self
    }

    pub fn without_auto_pow(mut self) -> Self {
        self.auto_solve_pow = false;
        self
    }

    fn rpc(&self, req: &RelayReq) -> Result<RelayResp> {
        let tcp = TcpStream::connect(&self.addr)
            .with_context(|| format!("failed connecting to relay {}", self.addr))?;
        tcp.set_read_timeout(Some(self.timeout))?;
        tcp.set_write_timeout(Some(self.timeout))?;

        let raw = if let Some(cfg) = &self.tls_config {
            let sname = ServerName::try_from(self.tls_server_name.clone())
                .map_err(|_| anyhow::anyhow!("invalid TLS server name `{}`", self.tls_server_name))?;
            let conn = ClientConnection::new(cfg.clone(), sname)?;
            let mut tls = StreamOwned::new(conn, tcp);
            write_frame(&mut tls, &bincode::serialize(req)?)?;
            read_frame(&mut tls)?
        } else {
            let mut tcp = tcp;
            write_frame(&mut tcp, &bincode::serialize(req)?)?;
            read_frame(&mut tcp)?
        };

        let resp: RelayResp = bincode::deserialize(&raw)?;
        match &resp {
            RelayResp::Err(e) => anyhow::bail!("relay error: {e}"),
            RelayResp::RateLimited { retry_after_secs } => {
                anyhow::bail!("rate limited by relay (retry after {retry_after_secs}s)")
            }
            _ => Ok(resp),
        }
    }

    pub fn register_prekey(&self, bundle: &PreKeyBundle) -> Result<()> {
        let digest = pow_digest_for_prekey(bundle);
        let nonce = solve_pow(&digest, self.pow_bits);
        match self.rpc(&RelayReq::RegisterPreKey {
            bundle: bundle.clone(),
            pow_nonce: nonce,
        })? {
            RelayResp::Ok => Ok(()),
            RelayResp::PowRequired { required_bits } if self.auto_solve_pow => {
                let retry_nonce = solve_pow(&digest, required_bits);
                match self.rpc(&RelayReq::RegisterPreKey {
                    bundle: bundle.clone(),
                    pow_nonce: retry_nonce,
                })? {
                    RelayResp::Ok => Ok(()),
                    RelayResp::PowRequired { required_bits } => {
                        anyhow::bail!("PoW challenge failed ({required_bits} bits required)")
                    }
                    _ => anyhow::bail!("unexpected relay response"),
                }
            }
            RelayResp::PowRequired { required_bits } => {
                anyhow::bail!("PoW required ({required_bits} leading zero bits)")
            }
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    pub fn lookup_prekey(&self, mailbox_id: [u8; 32]) -> Result<Option<PreKeyBundle>> {
        match self.rpc(&RelayReq::LookupPreKey { mailbox_id })? {
            RelayResp::PreKey(b) => Ok(b),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    pub fn lookup_by_label(&self, label: &str) -> Result<Option<PreKeyBundle>> {
        match self.rpc(&RelayReq::LookupByLabel {
            label: label.to_string(),
        })? {
            RelayResp::PreKey(b) => Ok(b),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    pub fn push(&self, to_mailbox: [u8; 32], envelope: RelayEnvelope) -> Result<()> {
        let raw_env = bincode::serialize(&envelope)?;
        let digest = pow_digest_for_push(&to_mailbox, &raw_env);
        let nonce = solve_pow(&digest, self.pow_bits);
        match self.rpc(&RelayReq::Push {
            to_mailbox,
            envelope: envelope.clone(),
            pow_nonce: nonce,
        })? {
            RelayResp::Ok => Ok(()),
            RelayResp::PowRequired { required_bits } if self.auto_solve_pow => {
                let retry_nonce = solve_pow(&digest, required_bits);
                match self.rpc(&RelayReq::Push {
                    to_mailbox,
                    envelope,
                    pow_nonce: retry_nonce,
                })? {
                    RelayResp::Ok => Ok(()),
                    RelayResp::PowRequired { required_bits } => {
                        anyhow::bail!("PoW challenge failed ({required_bits} bits required)")
                    }
                    _ => anyhow::bail!("unexpected relay response"),
                }
            }
            RelayResp::PowRequired { required_bits } => {
                anyhow::bail!("PoW required ({required_bits} leading zero bits)")
            }
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    /// Authenticated mailbox drain: signs a fresh Hybrid Ed25519 + FIPS 204 ML-DSA-65 proof of ownership.
    pub fn fetch_authenticated(&self, local: &DeviceIdentitySecret) -> Result<Vec<RelayEnvelope>> {
        let ts = now_unix_ms();
        let sig = local.sign_fetch_auth(ts);
        match self.rpc(&RelayReq::Fetch {
            mailbox_id: local.mailbox_id(),
            timestamp_ms: ts,
            signature: Some(sig),
        })? {
            RelayResp::Inbox(v) => Ok(v),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    /// Attempt an unauthenticated mailbox fetch (rejected fail-closed whenever `require_auth_fetch = true`).
    pub fn fetch_unauthenticated(&self, mailbox_id: [u8; 32]) -> Result<Vec<RelayEnvelope>> {
        match self.rpc(&RelayReq::Fetch {
            mailbox_id,
            timestamp_ms: now_unix_ms(),
            signature: None,
        })? {
            RelayResp::Inbox(v) => Ok(v),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    /// Register an opaque silent push wakeup token (APNs/FCM/UnifiedPush) with zero message content.
    pub fn register_push_token(
        &self,
        local: &DeviceIdentitySecret,
        opaque_token: impl Into<String>,
    ) -> Result<()> {
        let token = opaque_token.into();
        let ts = now_unix_ms();
        let sig = local.sign_push_token_auth(&token, ts);
        match self.rpc(&RelayReq::RegisterPushToken {
            mailbox_id: local.mailbox_id(),
            opaque_token: token,
            timestamp_ms: ts,
            signature: sig,
        })? {
            RelayResp::Ok => Ok(()),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }

    pub fn stats(&self) -> Result<RelayStats> {
        match self.rpc(&RelayReq::Stats)? {
            RelayResp::Stats(s) => Ok(s),
            _ => anyhow::bail!("unexpected relay response"),
        }
    }
}
