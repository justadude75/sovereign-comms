<div align="center">

# Sovereign Comms & Edge SDK

**Post-quantum end-to-end encrypted messaging, zero-plaintext blind relaying, and constrained-radio cryptography in a single Rust binary and C11 SDK.**

[![CI](https://github.com/justadude75/sovereign-comms/actions/workflows/ci.yml/badge.svg)](https://github.com/justadude75/sovereign-comms/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/justadude75/sovereign-comms?color=2563eb)](https://github.com/justadude75/sovereign-comms/releases/tag/v1.2.0)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-059669.svg)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/rust-edition%202024-111827.svg)](Cargo.toml)

[Quick Start](#quick-start) · [Architecture](docs/ARCHITECTURE.md) · [Cryptography](docs/CRYPTOGRAPHY.md) · [Threat Model](docs/THREAT_MODEL.md) · [Edge SDK](docs/EDGE_SDK.md) · [Operations Runbook](deploy/comms/PUBLIC_LAUNCH_RUNBOOK.md)

</div>

---

## Overview

Sovereign Comms is an open-standard, permissively licensed (`MIT OR Apache-2.0`) communications and edge cryptography toolkit built on NIST-standardized post-quantum primitives:

- **NIST FIPS 203 `ML-KEM-768`** for 1-RTT post-quantum key agreement and on-demand Post-Compromise Security (PCS) re-keying.
- **Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`** fail-closed signatures for device identities, signed pre-key bundles, and authenticated mailbox drains.
- **NIST SP 800-232 `Ascon-AEAD128`** forward-secret ratchets with immediate key zeroization (`ZeroizeOnDrop`), fixed-size `256 B` / `1024 B` block padding, and wire-indistinguishable cover frames.
- **Zero-Plaintext Blind PQ Relay** over native **TLS 1.3** (`rustls` + `ring`) with opaque 32-byte BLAKE3 mailboxes (no phone numbers or email addresses), adaptive **BLAKE3 Hashcash Proof-of-Work**, per-IP sliding-window rate limiting, zero-content push wakeup hooks, and zero-PII `/healthz` + Prometheus `/metrics`.
- **Constrained Radio & Voice** support for replay-protected 20 ms encrypted voice frames and **RFC 9011 `51 B` LoRaWAN SF12 / satellite SCHC** fragmentation alongside a standalone **C99/C11 & Python Edge SDK** (`48 B` PASTA-3 / `124 B` Ascon).

- **Zero-Trust Multi-User SaaS WebApp (`sovereign-comms saas-relay`)** where **100% of NIST FIPS 203 `ML-KEM-768` + NIST SP 800-232 `Ascon-AEAD128` + WebCrypto `ECDSA P-256` (with optional `mesh-wasm` FIPS 204 `ML-DSA-65` hybrid parity) execute strictly inside each user's browser** (`0` private keys on server, `0` plaintext on server) with **Passkey/PRF & PBKDF2-encrypted `IndexedDB` key vaults**, **E2EE WebRTC SFrame live PQ calls**, real-time SSE wakeups, playable PCM WAV voice notes, encrypted file transfers, and shareable `?invite=` links.

<p align="center">
  <img src="docs/assets/zero-trust-saas-webapp.png" alt="Sovereign Comms Zero-Trust Multi-User SaaS WebApp" width="900" />
  <br />
  <em>Zero-Trust Multi-User SaaS WebApp (<code>sovereign-comms saas-relay</code>): 100% in-browser NIST FIPS 203 ML-KEM-768 + SP 800-232 Ascon-AEAD128 encryption, playable WAV voice notes, encrypted files, live SSE drain-on-fetch, and <code>0-Key Proof</code> server audit.</em>
</p>

<p align="center">
  <img src="docs/assets/consumer-messenger-app.png" alt="Sovereign Comms Consumer Messenger PWA" width="900" />
  <br />
  <em>Local-First Consumer Messenger PWA (<code>sovereign-comms app</code>): native Rust PQ engine, replay-protected Voice Notes, Off-Grid 51 B LoRa SF12 radio mode, Privacy Shield Safety Numbers, and zero-plaintext server proofs.</em>
</p>

<p align="center">
  <img src="docs/assets/devices-console.png" alt="Sovereign Comms Devices Console" width="900" />
  <br />
  <em>Embedded Network Control Plane (<code>sovereign-comms ui</code> / <code>/console</code>): MagicPQ addresses, opaque 32-byte BLAKE3 mailboxes, signed FIPS 203/204 identities, and live Blind Relay telemetry.</em>
</p>

---

## Quick Start

### 1. Run the Consumer Messenger WebApp or Network Console (Zero External Dependencies)

Download `sovereign-comms-webapp-v1.1.0-<platform>.zip` (double-click `Sovereign-Comms-App.bat` for frameless desktop app mode) from [Releases](https://github.com/justadude75/sovereign-comms/releases/tag/v1.1.0), or build from source:

```bash
cargo build --release -p mesh-comms

# Mode C — Zero-Trust Multi-User Public SaaS WebApp (0 private keys on server, http://127.0.0.1:8790/)
./target/release/sovereign-comms saas-relay --bind 0.0.0.0 --port 8790 --pow-bits 10

# Mode A/B — Local-First Consumer Messenger PWA (http://127.0.0.1:8789/, Admin Console at /console)
./target/release/sovereign-comms app --port 8789

# Network Control Plane (http://127.0.0.1:8788/)
./target/release/sovereign-comms ui --port 8788
```

For public HTTPS SaaS deployment behind automatic Let's Encrypt TLS 1.3:

```bash
DOMAIN=app.yourdomain.com docker compose -f deploy/comms/docker-compose.saas.yml up -d
```

Open **http://127.0.0.1:8788/** in your browser. The binary launches a local TLS 1.3 Blind PQ Relay automatically, provisions demo devices, and lets you inspect encrypted wire payloads, verify 60-digit Safety Numbers, test 20 ms voice replay rejection and `51 B` LoRa SCHC tile fragmentation, and view live Prometheus `/metrics`.

### 2. Verify All 10 Cryptographic & Public-Launch Gates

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

<p align="center">
  <img src="docs/assets/public-launch-qualification.png" alt="10-Gate Public Launch Qualification Dashboard" width="900" />
  <br />
  <em>Live 10-gate public-launch verification, TLS 1.3 transport status, authenticated mailbox fetch enforcement, and zero-PII Prometheus observability.</em>
</p>

### 3. Deploy a Public-Internet Blind PQ Relay

```bash
# Option A: Using Let's Encrypt / ACME PEM certificates
sovereign-comms relay \
  --bind 0.0.0.0:29443 \
  --tls-cert /etc/letsencrypt/live/relay.example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/relay.example.com/privkey.pem \
  --pow-bits 14 \
  --rate-limit 120 \
  --metrics-bind 127.0.0.1:29090

# Option B: Generate pure-Rust Ed25519 X.509 v3 PEM certificates for private/staging PKI
sovereign-comms tls-init --out-dir ./certs --dns relay.example.com --ip 127.0.0.1
```

Production container and orchestration manifests are included under [`deploy/comms/`](deploy/comms/):
- **Docker Compose:** [`deploy/comms/docker-compose.yml`](deploy/comms/docker-compose.yml) (non-root `UID 10001`, read-only rootfs, `cap_drop: [ALL]`)
- **Kubernetes:** [`deploy/comms/k8s-comms-relay.yaml`](deploy/comms/k8s-comms-relay.yaml) (`Deployment`, `HPA`, `PodDisruptionBudget`, strict `NetworkPolicy`, `/healthz` probes)
- **Linux `systemd`:** [`deploy/comms/sovereign-comms.service`](deploy/comms/sovereign-comms.service)
- **Operations Runbook:** [`deploy/comms/PUBLIC_LAUNCH_RUNBOOK.md`](deploy/comms/PUBLIC_LAUNCH_RUNBOOK.md)

---

## System Architecture

```mermaid
flowchart LR
  A["Device A (Mobile / Desktop / Radio)"] -->|"TLS 1.3 + 256B/1024B Ascon-AEAD128 + PoW"| R["Blind PQ Relay (Zero Plaintext)"]
  R -->|"Hybrid PQ Auth Fetch (Drain-on-Fetch)"| B["Device B (Mobile / Desktop / Radio)"]
  A -.->|"Denied-Link 51B RFC-9011 SCHC Tiles"| B
  R -->|"Zero-PII /healthz & /metrics"| P["Prometheus"]
  R -.->|"Zero-Content Wakeup Hook"| W["APNs / FCM / UnifiedPush"]
```

For wire layouts, handshake transcripts, and state machines, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Workspace Layout

| Path | Description | License |
| --- | --- | --- |
| [`crates/mesh-proto`](crates/mesh-proto) | NIST FIPS 203 `ML-KEM-768`, Hybrid `Ed25519 + FIPS 204 ML-DSA-65`, NIST SP 800-232 `Ascon-AEAD128`, sensor-side symmetric PASTA-3, wire framing, traffic shaping | `MIT OR Apache-2.0` |
| [`crates/mesh-edge`](crates/mesh-edge) | Tier-0 constrained edge SDK (`48 B` PASTA-3, `124 B` Ascon, `51 B` LoRa SF12 SCHC) exporting `cdylib`, `staticlib`, and [`sovereign_mesh_edge.h`](crates/mesh-edge/include/sovereign_mesh_edge.h) | `MIT OR Apache-2.0` |
| [`crates/mesh-comms`](crates/mesh-comms) | Sovereign Comms library, CLI, embedded Control Plane UI, native TLS 1.3 Blind PQ Relay, and 10-gate verifier | `MIT OR Apache-2.0` |
| [`bindings/c`](bindings/c) | C99/C11 edge sensor example, `CMakeLists.txt`, and `pkg-config` manifest | `MIT OR Apache-2.0` |
| [`bindings/python`](bindings/python) | Zero-dependency Python `ctypes` wrapper (`sovereign-mesh-edge`) for `libmesh_edge` | `MIT OR Apache-2.0` |
| [`deploy/comms`](deploy/comms) | Production `Dockerfile`, `docker-compose.yml`, Kubernetes manifests, `systemd` unit, and launch runbook | `MIT OR Apache-2.0` |

---

## Documentation

- [Architecture & Wire Protocol (`SCR2`, 1-RTT Handshake, SCHC)](docs/ARCHITECTURE.md)
- [Cryptographic Specification (FIPS 203, FIPS 204, SP 800-232, Domain Separators)](docs/CRYPTOGRAPHY.md)
- [Threat Model & Security Boundaries](docs/THREAT_MODEL.md)
- [Tier-0 Edge SDK Guide (C11, Python, LoRa SF12)](docs/EDGE_SDK.md)
- [Public-Internet Operations Runbook](deploy/comms/PUBLIC_LAUNCH_RUNBOOK.md)
- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Changelog](CHANGELOG.md) & [Contributing](CONTRIBUTING.md)

---

## Enterprise Extensions

This repository publishes the complete open-standard protocol, edge SDK, and public post-quantum communications suite under dual `MIT OR Apache-2.0`. Organizations needing managed multi-party cryptographic clean rooms, verifiable threshold custody, differential-privacy governance, or external HSM/KMS integration may contact the maintainers regarding commercial extensions.

## License

Dual-licensed under either of:
- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work shall be dual-licensed as above, without any additional terms or conditions.
