# Threat Model & Security Boundaries

Security claims are only useful when paired with explicit assumptions and boundaries. This document defines what Sovereign Comms protects against today and what remains outside its threat model.

---

## 1. Threat Actors Considered

1. **Harvest-Now, Decrypt-Later (HNDL) Network Adversary:** Records TLS traffic and relay envelopes indefinitely with the goal of breaking classical cryptography using a future cryptographically relevant quantum computer (CRQC).
2. **Compromised or Subpoenaed Blind Relay Operator:** Full read/write/modify access to the relay server's memory, network interface, and directory.
3. **Active Network MITM:** Intercepts, alters, replays, or drops packets between endpoints and the relay (or over LoRa/satellite radio links).
4. **Internet-Scale Spam / DoS Attacker:** Attempts to exhaust relay memory, fill target mailboxes, steal queued envelopes, or saturate sockets via Slowloris floods.
5. **Post-Compromise Ephemeral Key Leak:** Temporarily observes a ratchet chain state and attempts to read past or future messages.

---

## 2. Security Guarantees Enforced

| Threat | Mitigation | Verification |
| --- | --- | --- |
| Quantum HNDL decryption | 1-RTT NIST FIPS 203 `ML-KEM-768` + `Ascon-AEAD128` | Gate 2, Gate 7 |
| Forged identity / pre-key substitution | Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` fail-closed verification + 60-digit Safety Numbers | Gate 1 |
| Compromised relay reads messages | Zero plaintext on relay; E2E `Ascon-AEAD128`; opaque 32-byte mailbox IDs; drain-on-fetch zero retention | Gate 3, Gate 6 |
| Unauthorized mailbox draining | Authenticated `Fetch` requiring fresh (±60 s) Hybrid PQ owner signature + replay cache | Gate 8 |
| Past/future message recovery | Forward-secret per-message ratchet with immediate `ZeroizeOnDrop`; on-demand PCS `ML-KEM-768` rekeying | Gate 2, Gate 3 |
| Voice or radio replay / bit-flip | 128-packet sliding-window replay bitmap; `Ascon-AEAD128` 128-bit auth tag + SCHC MIC16 | Gate 4, Gate 5 |
| Unpaid spam & socket exhaustion | Adaptive BLAKE3 Hashcash PoW, per-IP sliding-window rate limiter, `max_conns`, 10 s socket timeouts | Gate 9, Gate 10 |
| Payload-length traffic analysis | Fixed `256 B` (text/cover) and `1024 B` (voice) padded blocks + indistinguishable cover dummies | Gate 2 |

---

## 3. Explicit Non-Goals & Current Boundaries

- **Compromised Endpoint OS / Malware:** If an attacker controls a user's operating system, keyboard, or memory while unlocked, end-to-end encryption cannot protect plaintext displayed on that device.
- **Global Passive Traffic-Correlation Adversary:** A single Blind Relay reduces metadata (zero PII, fixed-size blocks, cover dummies), but an adversary monitoring **both** the sender's and recipient's ISP links simultaneously can still correlate connection timing unless traffic is routed through a multi-hop mixnet or Tor/I2P overlay.
- **Third-Party Push Notification Providers:** The relay stores only opaque push tokens and emits zero message content, but APNs/FCM providers still observe that a wakeup occurred for a device token at a given timestamp.
- **Formal Third-Party Cryptographic Audit:** The codebase has been verified with automated unit, FFI, and 10-gate integration tests against NIST FIPS 203/204 and SP 800-232 specifications, but has not yet undergone an independent external cryptographic audit. Evaluate accordingly before deploying in life-safety or classified environments.
- **Local Control Plane Exposure:** `sovereign-comms ui` is designed exclusively for `127.0.0.1` loopback access and is not hardened as a multi-user public web application.
