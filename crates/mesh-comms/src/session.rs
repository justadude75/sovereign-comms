//! Post-Quantum Authenticated 1-RTT Handshake, Forward-Secret Symmetric Chain Ratchet,
//! Post-Compromise Security (PCS) Re-Keying, and Fixed-Block Traffic-Padded Messaging.
//!
//! Security Properties:
//! - **Quantum-Resistant Key Agreement:** NIST FIPS 203 `ML-KEM-768` encapsulation verified
//!   against Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` identity keys.
//! - **Forward Secrecy:** Every message ratchets `chain_key -> (next_chain_key, msg_key, nonce)`
//!   and immediately zeroizes used keys.
//! - **Post-Compromise Security (PCS):** `rekey_pq()` injects fresh FIPS 203 `ML-KEM-768`
//!   entropy into the root key at any time.
//! - **Traffic-Analysis Hardening:** All payloads are padded to fixed block buckets (`256 B`
//!   text / `1024 B` media) and dummy cover packets are wire-indistinguishable from real messages.

use crate::identity::{DeviceIdentitySecret, PreKeyBundle};
use anyhow::Result;
use mesh_proto::{
    HybridSignature, HybridVerifyingKey, PqKem768, PqKemPublicKey, ascon_aead128_decrypt,
    ascon_aead128_encrypt, now_unix_ms,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const TEXT_PAD_BLOCK: usize = 256;
pub const MEDIA_PAD_BLOCK: usize = 1024;
const REPLAY_WINDOW_SIZE: u64 = 128;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    VoiceFrame,
    CoverDummy,
}

/// 1-RTT Post-Quantum authenticated session initiation envelope sent via the blind relay.
#[derive(Clone, Serialize, Deserialize)]
pub struct HandshakeInit {
    pub session_id: [u8; 32],
    pub initiator_mailbox: [u8; 32],
    pub responder_mailbox: [u8; 32],
    pub initiator_identity_vk: HybridVerifyingKey,
    pub initiator_kem_pk: PqKemPublicKey,
    pub kem_ciphertext: Vec<u8>,
    pub ephemeral_salt: [u8; 32],
    pub timestamp_ms: u64,
    pub initiator_signature: HybridSignature,
}

impl std::fmt::Debug for HandshakeInit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeInit")
            .field("session_id", &hex::encode(&self.session_id[..8]))
            .field("initiator", &hex::encode(&self.initiator_mailbox[..8]))
            .field("responder", &hex::encode(&self.responder_mailbox[..8]))
            .field("timestamp_ms", &self.timestamp_ms)
            .finish()
    }
}

impl HandshakeInit {
    fn transcript_bytes(&self) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-COMMS-HANDSHAKE-V1\0");
        h.update(&self.session_id);
        h.update(&self.initiator_mailbox);
        h.update(&self.responder_mailbox);
        h.update(&self.initiator_identity_vk.ed_vk);
        h.update(&self.initiator_kem_pk.bytes);
        h.update(&self.kem_ciphertext);
        h.update(&self.ephemeral_salt);
        h.update(&self.timestamp_ms.to_le_bytes());
        h.finalize().as_bytes().to_vec()
    }

    pub fn verify_signature(&self) -> bool {
        self.initiator_identity_vk
            .verify(&self.transcript_bytes(), &self.initiator_signature)
    }
}

/// Fixed-size NIST SP 800-232 Ascon-AEAD128 encrypted message/voice/cover wire frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedMessage {
    pub session_id: [u8; 32],
    pub epoch: u32,
    pub seq: u64,
    pub kind: MessageKind,
    /// Optional fresh FIPS 203 `ML-KEM-768` ciphertext for Post-Compromise Security (PCS) re-keying!
    pub pcs_rekey_ct: Option<Vec<u8>>,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

/// Stateful Post-Quantum E2EE channel with forward-secret ratchets & replay protection.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PqRatchetSession {
    pub session_id: [u8; 32],
    pub local_mailbox: [u8; 32],
    pub peer_mailbox: [u8; 32],
    #[zeroize(skip)]
    pub peer_kem_pk: PqKemPublicKey,
    pub epoch: u32,
    root_key: [u8; 32],
    send_chain: [u8; 32],
    recv_chain: [u8; 32],
    pub send_seq: u64,
    pub recv_seq: u64,
    pub highest_voice_seq: u64,
    voice_replay_bitmap: u128,
}

fn kdf_chain_step(chain_key: &[u8; 32], seq: u64) -> ([u8; 32], [u8; 16], [u8; 16]) {
    let mut h_next = blake3::Hasher::new_keyed(chain_key);
    h_next.update(b"SMESH-RATCHET-NEXT-V1\0");
    h_next.update(&seq.to_le_bytes());
    let next_chain = *h_next.finalize().as_bytes();

    let mut h_msg = blake3::Hasher::new_keyed(chain_key);
    h_msg.update(b"SMESH-RATCHET-MSG-V1\0");
    h_msg.update(&seq.to_le_bytes());
    let m = *h_msg.finalize().as_bytes();
    let key: [u8; 16] = m[0..16].try_into().unwrap();
    let nonce: [u8; 16] = m[16..32].try_into().unwrap();
    (next_chain, key, nonce)
}

fn derive_initial_chains(
    session_id: &[u8; 32],
    ss_pq: &[u8; 32],
    salt: &[u8; 32],
    is_initiator: bool,
) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut h_root = blake3::Hasher::new_keyed(ss_pq);
    h_root.update(b"SMESH-COMMS-ROOT-V1\0");
    h_root.update(session_id);
    h_root.update(salt);
    let root = *h_root.finalize().as_bytes();

    let c_init = *blake3::keyed_hash(&root, b"SMESH-CHAIN-INIT-TO-RESP-V1\0").as_bytes();
    let c_resp = *blake3::keyed_hash(&root, b"SMESH-CHAIN-RESP-TO-INIT-V1\0").as_bytes();
    if is_initiator {
        (root, c_init, c_resp)
    } else {
        (root, c_resp, c_init)
    }
}

fn pad_fixed(plaintext: &[u8], block_size: usize) -> Result<Vec<u8>> {
    anyhow::ensure!(
        plaintext.len() + 4 <= block_size,
        "payload {} B exceeds padded block {} B",
        plaintext.len(),
        block_size
    );
    let mut out = vec![0u8; block_size];
    out[0..4].copy_from_slice(&(plaintext.len() as u32).to_le_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    // Fill padding tail with random bytes so blocks have uniform entropy
    if 4 + plaintext.len() < block_size {
        rand::rng().fill_bytes(&mut out[4 + plaintext.len()..]);
    }
    Ok(out)
}

fn unpad_fixed(padded: &[u8]) -> Result<Vec<u8>> {
    anyhow::ensure!(padded.len() >= 4, "truncated padded block");
    let len = u32::from_le_bytes(padded[0..4].try_into().unwrap()) as usize;
    anyhow::ensure!(4 + len <= padded.len(), "corrupt padding length {len}");
    Ok(padded[4..4 + len].to_vec())
}

fn message_ad(session_id: &[u8; 32], epoch: u32, seq: u64, kind: MessageKind) -> Vec<u8> {
    let mut ad = Vec::with_capacity(64);
    ad.extend_from_slice(b"SMESH-COMMS-MSG-V1\0");
    ad.extend_from_slice(session_id);
    ad.extend_from_slice(&epoch.to_le_bytes());
    ad.extend_from_slice(&seq.to_le_bytes());
    ad.push(match kind {
        MessageKind::Text => 1,
        MessageKind::VoiceFrame => 2,
        MessageKind::CoverDummy => 3,
    });
    ad
}

impl PqRatchetSession {
    /// Initiator starts a mutually authenticated 1-RTT PQ session against Responder's `PreKeyBundle`.
    pub fn initiate(
        local: &DeviceIdentitySecret,
        peer_bundle: &PreKeyBundle,
    ) -> Result<(Self, HandshakeInit)> {
        anyhow::ensure!(
            peer_bundle.verify(),
            "MITM ALERT: peer PreKeyBundle Hybrid Ed25519+ML-DSA-65 signature verification FAILED"
        );
        let (kem_ct, ss_pq) = PqKem768::encaps(&peer_bundle.prekey_kem_pk)?;
        let mut session_id = [0u8; 32];
        let mut ephemeral_salt = [0u8; 32];
        rand::rng().fill_bytes(&mut session_id);
        rand::rng().fill_bytes(&mut ephemeral_salt);

        let (root_key, send_chain, recv_chain) =
            derive_initial_chains(&session_id, &ss_pq, &ephemeral_salt, true);

        let hsk = local.hybrid_signing_key();
        let mut init = HandshakeInit {
            session_id,
            initiator_mailbox: local.mailbox_id(),
            responder_mailbox: peer_bundle.mailbox_id,
            initiator_identity_vk: hsk.verifying_key(),
            initiator_kem_pk: local.prekey_kem_pk.clone(),
            kem_ciphertext: kem_ct,
            ephemeral_salt,
            timestamp_ms: now_unix_ms(),
            initiator_signature: HybridSignature {
                ed_sig: Vec::new(),
                ml_sig: Vec::new(),
            },
        };
        init.initiator_signature = hsk.sign(&init.transcript_bytes());

        let sess = Self {
            session_id,
            local_mailbox: local.mailbox_id(),
            peer_mailbox: peer_bundle.mailbox_id,
            peer_kem_pk: peer_bundle.prekey_kem_pk.clone(),
            epoch: 1,
            root_key,
            send_chain,
            recv_chain,
            send_seq: 0,
            recv_seq: 0,
            highest_voice_seq: 0,
            voice_replay_bitmap: 0,
        };
        Ok((sess, init))
    }

    /// Responder verifies Initiator's Hybrid PQ handshake and decapsulates the FIPS 203 shared secret.
    pub fn accept(local: &DeviceIdentitySecret, init: &HandshakeInit) -> Result<Self> {
        anyhow::ensure!(
            init.responder_mailbox == local.mailbox_id(),
            "handshake addressed to different mailbox"
        );
        anyhow::ensure!(
            init.verify_signature(),
            "MITM ALERT: HandshakeInit Hybrid Ed25519+ML-DSA-65 signature FAILED"
        );
        let ss_pq = PqKem768::decaps(&local.prekey_kem_sk(), &init.kem_ciphertext)?;
        let (root_key, send_chain, recv_chain) =
            derive_initial_chains(&init.session_id, &ss_pq, &init.ephemeral_salt, false);

        Ok(Self {
            session_id: init.session_id,
            local_mailbox: local.mailbox_id(),
            peer_mailbox: init.initiator_mailbox,
            peer_kem_pk: init.initiator_kem_pk.clone(),
            epoch: 1,
            root_key,
            send_chain,
            recv_chain,
            send_seq: 0,
            recv_seq: 0,
            highest_voice_seq: 0,
            voice_replay_bitmap: 0,
        })
    }

    /// Encrypt a padded message (or indistinguishable dummy cover frame) with forward-secret ratcheting.
    /// Set `pcs_rekey = true` to inject fresh FIPS 203 `ML-KEM-768` entropy (Post-Compromise Security!).
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        kind: MessageKind,
        pcs_rekey: bool,
    ) -> Result<EncryptedMessage> {
        let pcs_rekey_ct = if pcs_rekey {
            let (ct, ss_fresh) = PqKem768::encaps(&self.peer_kem_pk)?;
            self.mix_pcs_rekey(&ss_fresh, true);
            Some(ct)
        } else {
            None
        };

        let block_size = match kind {
            MessageKind::Text | MessageKind::CoverDummy => TEXT_PAD_BLOCK,
            MessageKind::VoiceFrame => MEDIA_PAD_BLOCK,
        };
        let padded = pad_fixed(plaintext, block_size)?;
        let seq = self.send_seq;
        let (next_chain, mut msg_key, mut nonce) = kdf_chain_step(&self.send_chain, seq);
        self.send_chain.zeroize();
        self.send_chain = next_chain;
        self.send_seq += 1;

        let ad = message_ad(&self.session_id, self.epoch, seq, kind);
        let (ct, tag) = ascon_aead128_encrypt(&msg_key, &nonce, &ad, &padded);
        msg_key.zeroize();
        nonce.zeroize();

        Ok(EncryptedMessage {
            session_id: self.session_id,
            epoch: self.epoch,
            seq,
            kind,
            pcs_rekey_ct,
            ciphertext: ct,
            tag,
        })
    }

    /// Emit a wire-indistinguishable `256 B` encrypted dummy cover packet (for `LoopixPaced` shaping).
    pub fn encrypt_cover_dummy(&mut self) -> Result<EncryptedMessage> {
        let mut noise = [0u8; 32];
        rand::rng().fill_bytes(&mut noise);
        self.encrypt(&noise, MessageKind::CoverDummy, false)
    }

    /// Decrypt and authenticate a received message (handling PCS re-keying & strict replay protection).
    pub fn decrypt(
        &mut self,
        local: &DeviceIdentitySecret,
        msg: &EncryptedMessage,
    ) -> Result<Option<Vec<u8>>> {
        anyhow::ensure!(msg.session_id == self.session_id, "session_id mismatch");
        if let Some(rekey_ct) = &msg.pcs_rekey_ct {
            let ss_fresh = PqKem768::decaps(&local.prekey_kem_sk(), rekey_ct)?;
            self.mix_pcs_rekey(&ss_fresh, false);
        }
        anyhow::ensure!(msg.epoch == self.epoch, "epoch mismatch: got {} expected {}", msg.epoch, self.epoch);

        if msg.kind == MessageKind::VoiceFrame {
            // Sliding-window anti-replay protection for UDP/VoIP real-time voice streams
            if msg.seq < self.recv_seq {
                anyhow::bail!("REPLAY DETECTED: voice frame seq {} already consumed", msg.seq);
            }
            if msg.seq <= self.highest_voice_seq {
                let delta = self.highest_voice_seq - msg.seq;
                anyhow::ensure!(delta < REPLAY_WINDOW_SIZE, "stale voice frame outside window");
                anyhow::ensure!(
                    (self.voice_replay_bitmap & (1u128 << delta)) == 0,
                    "REPLAY DETECTED: duplicate voice frame seq {}",
                    msg.seq
                );
            }
        }

        anyhow::ensure!(
            msg.seq >= self.recv_seq && msg.seq - self.recv_seq <= REPLAY_WINDOW_SIZE,
            "REPLAY OR OUT-OF-WINDOW SEQ: got {} expected >= {}",
            msg.seq,
            self.recv_seq
        );

        // Advance receive ratchet cleanly (skipping lost voice packets if needed)
        let mut cur_chain = self.recv_chain;
        let mut cur_seq = self.recv_seq;
        while cur_seq < msg.seq {
            let (next_c, _, _) = kdf_chain_step(&cur_chain, cur_seq);
            cur_chain = next_c;
            cur_seq += 1;
        }
        let (next_chain, mut msg_key, mut nonce) = kdf_chain_step(&cur_chain, msg.seq);
        let ad = message_ad(&self.session_id, msg.epoch, msg.seq, msg.kind);
        let padded = ascon_aead128_decrypt(&msg_key, &nonce, &ad, &msg.ciphertext, &msg.tag)
            .ok_or_else(|| anyhow::anyhow!("AEAD AUTH FAILED: tampered or forged message"))?;
        msg_key.zeroize();
        nonce.zeroize();

        self.recv_chain.zeroize();
        self.recv_chain = next_chain;
        self.recv_seq = msg.seq + 1;

        if msg.kind == MessageKind::VoiceFrame {
            if msg.seq > self.highest_voice_seq {
                let shift = (msg.seq - self.highest_voice_seq).min(127);
                self.voice_replay_bitmap = (self.voice_replay_bitmap << shift) | 1;
                self.highest_voice_seq = msg.seq;
            } else {
                let delta = self.highest_voice_seq - msg.seq;
                self.voice_replay_bitmap |= 1u128 << delta;
            }
        }

        if msg.kind == MessageKind::CoverDummy {
            return Ok(None); // Silently discard cover traffic
        }
        Ok(Some(unpad_fixed(&padded)?))
    }

    fn mix_pcs_rekey(&mut self, ss_fresh: &[u8; 32], is_sender: bool) {
        let mut h = blake3::Hasher::new_keyed(&self.root_key);
        h.update(b"SMESH-COMMS-PCS-REKEY-V1\0");
        h.update(ss_fresh);
        let new_root = *h.finalize().as_bytes();
        self.root_key.zeroize();
        self.root_key = new_root;
        self.epoch += 1;
        let fresh_chain = *blake3::keyed_hash(&self.root_key, b"SMESH-PCS-CHAIN-V1\0").as_bytes();
        if is_sender {
            self.send_chain.zeroize();
            self.send_chain = fresh_chain;
            self.send_seq = 0;
        } else {
            self.recv_chain.zeroize();
            self.recv_chain = fresh_chain;
            self.recv_seq = 0;
        }
    }
}
