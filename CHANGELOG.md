# Changelog

All notable changes to Sovereign Mesh Edge & Sovereign Comms (Public Tier 1) are documented here.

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
