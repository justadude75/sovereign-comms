# Architecture & Wire Protocol

This document describes the system architecture, session lifecycle, wire framing, and radio fragmentation layers implemented across `mesh-proto`, `mesh-edge`, and `mesh-comms`.

---

## 1. Identity & Addressing Model

Every endpoint generates an offline device identity (`DeviceIdentitySecret`) with zero central registration authority and zero personal identifiers (no phone numbers, email addresses, or usernames on the wire):

- **Long-Term Signing Key:** Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` derived deterministically from a 32-byte root seed (`identity_seed`).
- **Signed Pre-Key:** NIST FIPS 203 `ML-KEM-768` encapsulation key (`1,184 B`) stored locally as its standard 64-byte FIPS 203 `(d, z)` seed (zeroized on drop) and signed by the long-term Hybrid key to form a `PreKeyBundle`.
- **Opaque Mailbox ID:** `mailbox_id = BLAKE3("SMESH-COMMS-MBOX-V1\0" || ed_vk)` (32 bytes). The Blind Relay routes strictly by `mailbox_id`.
- **Local Control-Plane Display Alias (`MagicPQ`):** Deterministic `pq.100.(64 + m[0]%64).m[1].max(1, m[2])` overlay label used purely for human ergonomics in `sovereign-comms ui`.

---

## 2. 1-RTT Authenticated Handshake & Ratchet Lifecycle

```mermaid
sequenceDiagram
  participant A as Initiator (Alice)
  participant R as Blind PQ Relay (TLS 1.3)
  participant B as Responder (Bob)

  B->>R: RegisterPreKey(Bob PreKeyBundle, pow_nonce)
  Note over R: Verifies PoW + Hybrid Ed25519/ML-DSA-65 sig
  A->>R: LookupPreKey(bob_mailbox)
  R-->>A: Bob PreKeyBundle
  Note over A: Verify Hybrid sig (fail-closed)<br/>ML-KEM-768 Encaps(bob_ek) -> (ct, ss_pq)<br/>Derive (root_key, send_chain, recv_chain)
  A->>R: Push(bob_mailbox, HandshakeInit, pow_nonce)
  A->>R: Push(bob_mailbox, EncryptedMessage [256B], pow_nonce)
  A->>R: Push(bob_mailbox, CoverDummy [256B], pow_nonce)
  B->>R: Fetch(bob_mailbox, ts, HybridSig(owner))
  Note over R: Verifies timestamp (±60s), Hybrid sig & replay cache<br/>Drains & deletes envelopes immediately
  R-->>B: [HandshakeInit, EncryptedMessage, CoverDummy]
  Note over B: Verify HandshakeInit Hybrid sig<br/>ML-KEM-768 Decaps(dk, ct) -> ss_pq<br/>Decrypt Ascon-AEAD128; silently discard CoverDummy
```

### Forward Secrecy & Post-Compromise Security (PCS)
- **Per-Message Ratchet:** Each message advances `send_chain -> (next_chain, msg_key[16], nonce[16])` via keyed BLAKE3 and immediately zeroizes the previous chain key, message key, and nonce.
- **PCS Re-Keying (`--rekey` / auto-epoch):** At any message boundary, the sender runs a fresh `ML-KEM-768::encaps(peer_kem_pk)`, attaches the `1,088 B` ciphertext in `EncryptedMessage::pcs_rekey_ct`, increments `epoch`, and mixes the fresh post-quantum shared secret into `root_key`, `send_chain`, and `recv_chain`.

---

## 3. Blind Relay Wire Framing (`SCR2`)

All client-to-relay RPCs run over a length-prefixed binary frame inside a strict **TLS 1.3** stream:

```text
+---------------+---------------+-------------------------------+
| Magic (4 B)   | Length (4 B)  | Payload (bincode RelayReq/Resp)|
| "SCR2"        | u32 LE        | <= 512 KiB                    |
+---------------+---------------+-------------------------------+
```

### Server Enforcement Order (Fail-Closed)
1. **Connection Cap & Socket Timeouts:** Rejects new sockets beyond `max_conns` (default `512`); enforces `10 s` read/write timeouts to neutralize Slowloris attacks.
2. **TLS 1.3 Handshake:** Strictly `rustls::version::TLS13` (`ring` provider).
3. **Per-IP Sliding-Window Rate Limiter:** Tracks 60-second request timestamps per `IpAddr`; bursts beyond `max_req_per_min` return `RelayResp::RateLimited`.
4. **Adaptive Hashcash PoW (`RegisterPreKey`, `Push`):** Verifies `pow_bits` leading zero bits on `BLAKE3("SMESH-COMMS-POW-V1\0" || digest || nonce)`.
5. **Cryptographic Authorization (`RegisterPreKey`, `Fetch`, `RegisterPushToken`):** Fail-closed Hybrid `Ed25519 + ML-DSA-65` signature verification, ±60 s freshness window, and replay-token deduplication.
6. **Zero-Retention Queue:** Deduplicates envelopes by BLAKE3 digest, caps per-mailbox queues at 512 envelopes, expires entries after 24 hours, and deletes queued envelopes immediately upon authenticated `Fetch`.

---

## 4. Real-Time Voice & Denied-Link LoRa SF12 Radio Mode

- **Encrypted Voice (`VoicePayload`):** Encapsulates 20 ms Opus or Codec2 audio frames inside fixed `1024 B` `Ascon-AEAD128` envelopes (`MessageKind::VoiceFrame`) protected by a 128-packet sliding-window replay bitmap (`highest_voice_seq` + `voice_replay_bitmap`).
- **RFC 9011 SCHC Fragmentation (`fragment_for_lora_schc`):** Splits any serialized `EncryptedMessage` into `<= 51 B` tiles (`6 B` header: `rule_id`, `dtag`, `tile_idx`, `total_tiles`, `mic16` + `<= 45 B` ciphertext chunk), supporting out-of-order radio reassembly with MIC verification before `Ascon-AEAD128` decryption.
