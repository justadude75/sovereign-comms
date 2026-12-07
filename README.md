# Sovereign Mesh Edge & Sovereign Comms (`v1.1.0`)

[![Release](https://img.shields.io/badge/release-v1.1.0-2563eb.svg)](https://github.com/justadude75/sovereign-comms/releases/tag/v1.1.0)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-059669.svg)](LICENSE)
[![Crypto](https://img.shields.io/badge/PQC-FIPS%20203%20%2B%20FIPS%20204%20%2B%20SP%20800--232-111827.svg)](#cryptographic-primitives)
[![Transport](https://img.shields.io/badge/transport-TLS%201.3%20%2B%20LoRa%20SF12%20SCHC-059669.svg)](#public-internet-deployment)

**Open-standard post-quantum communications, zero-plaintext blind relaying, and ultra-compact constrained-radio edge cryptography â€” permissively licensed (`MIT OR Apache-2.0`) for mass adoption.**

---

## Why This Exists

Modern messaging, voice, and IoT/radio stacks still rely on classical key exchange vulnerable to *Harvest Now, Decrypt Later* attacks, phone-number/email metadata graphs, or bloated wire formats that cannot traverse LoRaWAN SF12 (`51 B` MTU) or satellite links.

This repository delivers two battle-tested, zero-dependency Rust + C11 building blocks ready for immediate public deployment:

1. **Sovereign Comms (`sovereign-comms`)** â€” A single-binary **Post-Quantum Consumer Messaging & Telecom Suite** with:
   - An embedded **Tailscale-style Local Control Plane UI** (`sovereign-comms ui`)
   - A public-internet hardened **Blind PQ Relay** (native **TLS 1.3**, Hybrid PQ **Authenticated Mailbox Fetch**, adaptive **BLAKE3 Hashcash Proof-of-Work**, per-IP sliding-window **Rate Limiting**, zero-content mobile push wakeups, and zero-PII `/healthz` + Prometheus `/metrics`)
   - 1-RTT **NIST FIPS 203 `ML-KEM-768`** handshakes, **Post-Compromise Security (PCS)** live rekeying, 60-digit **Safety Numbers**, fixed `256 B` / `1024 B` traffic padding, indistinguishable cover dummies, replay-protected **20 ms encrypted voice frames**, and **`51 B` RFC 9011 LoRa SF12 SCHC** radio framing.
2. **Sovereign Mesh Edge SDK (`mesh-edge` + `mesh-proto`)** â€” A zero-bloat Tier-0 cryptographic emitter (`Rust`, `C99/C11` FFI `cdylib`/`staticlib`, and zero-dependency `Python ctypes`) emitting:
   - **`48 B` fixed Track 2 PASTA-3 frames** (fits inside a single LoRaWAN SF12 `51 B` payload!)
   - **`<= 124 B` Track 1 Ascon-AEAD128 + Ed25519 frames** (single LoRa SF7 packet or RFC 9011 `51 B` SCHC tiles)

---

## 30-Second Quick Start

### A. Launch Sovereign Comms (Tailscale-Style Control Plane + TLS 1.3 Blind Relay)

Download `sovereign-mesh-comms-v1.1.0-<platform>.zip` from [Releases](https://github.com/justadude75/sovereign-comms/releases/tag/v1.1.0), or build from source:

```bash
cargo build --release -p mesh-comms
./target/release/sovereign-comms ui --port 8788
```

Open **http://127.0.0.1:8788/** to:
- Provision Post-Quantum devices (`MagicPQ` addresses + opaque 32-byte BLAKE3 mailboxes â€” zero phone numbers or emails)
- Verify **60-digit Safety Numbers** in the slide-over Device Inspector
- Exchange E2E encrypted messages with **PCS ML-KEM-768 rekeying**, cover traffic, and a live **"What the Blind Relay Saw"** wire inspector proving `0 bytes` of plaintext exposure
- Test real-time **20 ms encrypted voice frames** (with replay rejection) and **`51 B` LoRa SF12 SCHC** tile fragmentation (with out-of-order reassembly & 1-bit tamper refusal)
- Inspect live **Prometheus `/metrics`** and run the **10-Gate Public Launch Qualification**

### B. Verify All 10 Cryptographic & Public-Launch Gates

```bash
./target/release/sovereign-comms verify-comms
```

```text
[1/10] Hybrid Ed25519+FIPS-204 Identity + Signed FIPS-203 PreKey + Safety Number PASSED
[2/10] 1-RTT FIPS-203 ML-KEM-768 Handshake + 256B Padded Ratchet + Cover Traffic PASSED
[3/10] Post-Compromise Security (PCS) FIPS-203 Rekey + Zero-Retention Drain PASSED
[4/10] Real-Time 20ms Encrypted Voice Stream (1024B) + Replay Rejection PASSED
[5/10] LoRa SF12 / Satellite 51B RFC-9011 SCHC (8 tiles) + Tamper Refusal PASSED
[6/10] Blind Relay Zero-Retention + Zero-Content Push Wakeup Audit PASSED
[7/10] Native TLS 1.3 Encrypted Relay Transport (rustls + ring, Ed25519 X.509) PASSED
[8/10] Authenticated Hybrid PQ Mailbox Fetch (Unauthorized Drain Refused) PASSED
[9/10] Adaptive BLAKE3 Hashcash PoW Spam Gate (12-bit) PASSED
[10/10] Per-IP Sliding-Window Rate Limiting + /healthz & Prometheus /metrics PASSED
```

---

## Architecture

```mermaid
flowchart LR
  A["Device A (iOS / Desktop / LoRa)"] -->|"TLS 1.3 + 256B/1024B Ascon-AEAD128 + PoW"| R["Blind PQ Relay (Zero Plaintext)"]
  R -->|"Hybrid PQ Auth Fetch (Drain-on-Fetch)"| B["Device B (GrapheneOS / Desktop / Radio)"]
  A -.->|"Off-Grid 51B RFC-9011 SCHC Tiles"| B
  R -->|"Zero-PII /healthz & /metrics"| P["Prometheus / Alerts"]
  R -.->|"Zero-Content Wakeup Hook"| W["APNs / FCM / UnifiedPush"]
```

---

## Cryptographic Primitives

| Layer | Primitive | Standard / Property |
| --- | --- | --- |
| **Post-Quantum KEM** | Exact `ML-KEM-768` (`1,184 B` ek, `1,088 B` ct) | **NIST FIPS 203** (`SHA3-256`, `SHA3-512`, `SHAKE128/256`, constant-time FO implicit rejection) |
| **Hybrid Signatures** | `Ed25519 + ML-DSA-65` (fail-closed dual verify) | **RFC 8032 + NIST FIPS 204** |
| **Authenticated Encryption** | `Ascon-AEAD128` + BLAKE3 symmetric chain ratchet | **NIST SP 800-232** Â· `ZeroizeOnDrop` Â· fixed `256 B` / `1024 B` padding |
| **Transport Security** | Native `TLS 1.3` only (`rustls 0.23` + `ring`) | Let's Encrypt PEMs or built-in pure-Rust Ed25519 X.509 v3 (`tls-init`) |
| **Abuse & Drain Defense** | Hybrid PQ `Fetch` Auth + BLAKE3 Hashcash PoW + Per-IP Rate Limits | Zero-CAPTCHA spam defense; unauthorized mailbox drains refused fail-closed |
| **Constrained Radio** | `48 B` PASTA-3 + `<= 51 B` SCHC tile fragmentation | **RFC 9011** LoRaWAN SF12 / satellite compatible |

---

## Public-Internet Deployment

Production manifests and runbook live in [deploy/comms/](deploy/comms/):
- **Single Binary (Let's Encrypt TLS 1.3):**
  ```bash
  sovereign-comms relay \
    --bind 0.0.0.0:29443 \
    --tls-cert /etc/letsencrypt/live/relay.example.com/fullchain.pem \
    --tls-key /etc/letsencrypt/live/relay.example.com/privkey.pem \
    --pow-bits 14 --rate-limit 120 --metrics-bind 127.0.0.1:29090
  ```
- **Docker Compose:** `cd deploy/comms && docker compose up -d` ([docker-compose.yml](deploy/comms/docker-compose.yml))
- **Kubernetes (HPA, PDB, NetworkPolicy, non-root seccomp):** `kubectl apply -f deploy/comms/k8s-comms-relay.yaml` ([k8s-comms-relay.yaml](deploy/comms/k8s-comms-relay.yaml))
- **Bare-Metal Linux (`systemd`):** [sovereign-comms.service](deploy/comms/sovereign-comms.service)
- **Operator Runbook:** [PUBLIC_LAUNCH_RUNBOOK.md](deploy/comms/PUBLIC_LAUNCH_RUNBOOK.md)

---

## Workspace Crates & Bindings

- [`crates/mesh-proto`](crates/mesh-proto) â€” Wire schemas, NIST FIPS 203 `ML-KEM-768`, Hybrid `Ed25519 + FIPS 204 ML-DSA-65`, NIST SP 800-232 `Ascon-AEAD128`, sensor-side symmetric PASTA-3, traffic shaping.
- [`crates/mesh-edge`](crates/mesh-edge) â€” Tier-0 LoRa/Edge SDK (`rlib` + `cdylib` + `staticlib` + [`include/sovereign_mesh_edge.h`](crates/mesh-edge/include/sovereign_mesh_edge.h)).
- [`crates/mesh-comms`](crates/mesh-comms) â€” Sovereign Comms library, CLI, Tailscale-style Control Plane UI, and public-internet Blind PQ Relay.
- [`bindings/c`](bindings/c) & [`bindings/python`](bindings/python) â€” C99/C11 CMake/pkg-config examples and zero-dependency Python `ctypes` bindings.

---

## Enterprise Extensions

This repository publishes the complete open-standard Tier 1 edge protocol, post-quantum cryptography primitives, and public consumer communications suite under dual `MIT OR Apache-2.0`. Organizations requiring managed multi-party cryptographic clean rooms, verifiable threshold custody, differential-privacy governance, or HSM/KMS integration can contact the maintainers for commercial licensing.

## License

Dual-licensed under **MIT** or **Apache-2.0** at your option. See [LICENSE](LICENSE).

