# Changelog

All notable changes to Sovereign Mesh Edge & Sovereign Comms (Public Tier 1) are documented here.

## [1.2.0] - 2026-12-07
### Added
- **Mode C Persistent Encrypted `IndexedDB` Key Vault:** Supports hardware **WebAuthn Passkey PRF** (`HKDF-SHA256 → AES-256-GCM`) and **PBKDF2-SHA256 (`310,000` rounds) + `AES-256-GCM`** passphrase persistence directly in the browser (`0` server keys).
- **WebAssembly FIPS 204 Bridge (`crates/mesh-wasm`) & Hybrid PreKey Verification:** Exposes Rust `ML-DSA-65`, `ML-KEM-768`, and `Ascon-AEAD128` via `wasm-bindgen`; `saas_relay.rs` enforces optional Hybrid `ECDSA P-256 + NIST FIPS 204 ML-DSA-65` PreKeyCard verification fail-closed.
- **E2EE WebRTC SFrame Voice Signaling (`PQ Call`):** Encrypts WebRTC SDP offers/answers and derives AES-128-GCM SFrame media keys directly from fresh `ML-KEM-768` encapsulations over the blind relay.

## [1.1.0] - 2026-12-06
### Added
- **`mesh-comms` (`sovereign-comms`)**: Complete public-internet-ready Post-Quantum Consumer Messaging & Telecom Suite.
  - Embedded Tailscale-style local Web Control Plane (`sovereign-comms ui`).
  - Native TLS 1.3 Blind PQ Relay (`rustls 0.23` + `ring`) + pure-Rust RFC 5280 Ed25519 PKI generator (`sovereign-comms tls-init`).
  - Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` authenticated mailbox fetch, adaptive BLAKE3 Hashcash PoW, per-IP sliding-window rate limiting, zero-content push wakeup registry, and zero-PII `/healthz` + Prometheus `/metrics`.
  - 10-gate automated public-launch & telecom qualification suite (`sovereign-comms verify-comms`).
  - Production deployment stack under `deploy/comms/` (Docker, Kubernetes, `systemd`, Runbook).
- **`mesh-proto` & `mesh-edge`**:
  - Decoupled sensor-side symmetric PASTA-3 cipher (`pasta_sym.rs`) so Tier 1 compiles 100% standalone.
  - C99/C11 FFI (`sovereign_mesh_edge.h` + `CMakeLists.txt`) and zero-dependency Python `ctypes` bindings (`bindings/python`).
  - Exact NIST FIPS 203 `ML-KEM-768`, Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`, NIST SP 800-232 `Ascon-AEAD128`, and RFC 9011 `51 B` LoRa SF12 SCHC tile fragmentation.
