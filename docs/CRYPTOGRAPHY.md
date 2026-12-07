# Cryptographic Specification

This document specifies the exact cryptographic primitives, parameter sets, and domain-separated key derivations implemented in `mesh-proto`, `mesh-edge`, and `mesh-comms`.

---

## 1. Post-Quantum Key Encapsulation (`NIST FIPS 203 ML-KEM-768`)

Implemented in [`crates/mesh-proto/src/pq.rs`](../crates/mesh-proto/src/pq.rs) (`PqKem768`):

- **Ring & Parameters:** `n = 256`, `k = 3`, `q = 3329`, `eta_1 = 2`, `eta_2 = 2`, `d_u = 10`, `d_v = 4`, primitive root `zeta = 17`.
- **Sizes:** Encapsulation key `ek = 1,184 B`; Ciphertext `ct = 1,088 B`; Shared secret `K = 32 B`.
- **Hash & XOF Instantiation:**
  - `H`: `SHA3-256`
  - `G`: `SHA3-512`
  - `XOF` (`SampleNTT`): `SHAKE128`
  - `PRF_2` & `J`: `SHAKE256`
- **IND-CCA2 Implicit Rejection:** Decapsulation re-encrypts `m'` and selects between `K'` and `J(z || ct)` using a constant-time bytewise mask over `ct ^ ct'`.
- **Seed Storage:** Device identities store the FIPS 203 Section 7.1 64-byte `(d, z)` seed (`prekey_kem_d`, `prekey_kem_z`) inside a `ZeroizeOnDrop` struct and derive `dk` on demand via `PqKem768::keygen_derand`.

---

## 2. Hybrid Digital Signatures (`Ed25519 + NIST FIPS 204 ML-DSA-65`)

Implemented in [`crates/mesh-proto/src/pq.rs`](../crates/mesh-proto/src/pq.rs) (`HybridSigningKey` / `HybridVerifyingKey`):

- **Classical Component:** `Ed25519` (`ed25519-dalek 2.2`, `32 B` verifying key, `64 B` signature).
- **Post-Quantum Component:** `NIST FIPS 204 ML-DSA-65` (`ml-dsa 0.1.1`, 192-bit PQ security level, `1,952 B` verifying key, `3,309 B` signature), seeded via `BLAKE3_keyed(identity_seed, "SMESH-FIPS204-MLDSA65-SEED-V1\0")`.
- **Fail-Closed Verification:** Every signature check validates **both** the Ed25519 signature and the ML-DSA-65 signature; failure of either component rejects the message.

---

## 3. Authenticated Encryption (`NIST SP 800-232 Ascon-AEAD128`)

Implemented in [`crates/mesh-proto/src/ascon.rs`](../crates/mesh-proto/src/ascon.rs):

- **Parameters:** `128-bit` key, `128-bit` nonce, `128-bit` tag, `128-bit` rate, `p^12` initialization/finalization, `p^8` absorption/encryption, `IV = 0x0000_1000_808c_0001`.
- **Message Associated Data:**
  ```text
  AD = "SMESH-COMMS-MSG-V1\0" || session_id[32] || epoch[u32 LE] || seq[u64 LE] || kind[u8]
  ```
- **Fixed-Block Traffic Padding:** Plaintexts are length-prefixed (`u32 LE`) and zero-padded to `256 B` (`Text`, `CoverDummy`) or `1024 B` (`VoiceFrame`) prior to encryption so wire ciphertexts conceal message length and render dummy cover frames indistinguishable from real messages.

---

## 4. Domain-Separated BLAKE3 Key Derivations & Transcripts

| Purpose | Domain Separator |
| --- | --- |
| Opaque mailbox ID | `SMESH-COMMS-MBOX-V1\0` |
| Signed `PreKeyBundle` transcript | `SMESH-COMMS-PREKEY-V1\0` |
| 1-RTT `HandshakeInit` transcript | `SMESH-COMMS-HANDSHAKE-V1\0` |
| Authenticated `Fetch` proof | `SMESH-COMMS-FETCH-AUTH-V1\0` |
| Authenticated push wakeup registration | `SMESH-COMMS-PUSH-TOKEN-V1\0` |
| Local keyfile KDF (v2, 65,536 rounds) | `SMESH-COMMS-KDF-V2\0` |
| Local keyfile Ascon AD | `SMESH-COMMS-ID-V2` |
| Hashcash PoW (pre-key / push / verify) | `SMESH-COMMS-POW-PREKEY-V1\0` / `SMESH-COMMS-POW-PUSH-V1\0` / `SMESH-COMMS-POW-V1\0` |
| Symmetric 60-digit Safety Number | `SMESH-COMMS-SAFETY-NUM-V1\0` |
| Pure-symmetric PASTA-3 affine XOF | `SMESH-PASTA3-FULL4R-AFFINE-V2\0` |

---

## 5. Human-Verifiable 60-Digit Safety Numbers

`compute_safety_number(vk_a, vk_b)` sorts the two serialized Hybrid verifying keys lexicographically so both peers compute the exact same 60-digit fingerprint (twelve 5-digit blocks) regardless of who initiated the session. Comparing this fingerprint out-of-band detects active MITM pre-key substitution by a malicious relay.
