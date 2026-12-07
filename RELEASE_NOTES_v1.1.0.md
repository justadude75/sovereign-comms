# Release Notes — Sovereign Comms & Edge SDK `v1.1.0`

**License:** Dual `MIT OR Apache-2.0`

## Highlights
- **Sovereign Comms (`sovereign-comms`):**
  - Embedded **Tailscale-style Web Control Plane (`sovereign-comms ui`)** with Devices, Encrypted Comms + live Blind Relay Wire Inspector, Voice & LoRa SCHC Lab, Access & Blind Relay ACLs, live Prometheus `/metrics` viewer, and one-click 10-gate verification.
  - **Public-Internet Hardened Blind PQ Relay:** Native **TLS 1.3** (`rustls 0.23` + `ring`), pure-Rust Ed25519 X.509 v3 certificate generator (`sovereign-comms tls-init`), **Hybrid PQ Authenticated Mailbox Fetch** (±60 s window + replay cache), adaptive **BLAKE3 Hashcash PoW** (`--pow-bits`), per-IP sliding-window **Rate Limiter** (`--rate-limit`), zero-content push wakeup hooks, and zero-PII `/healthz` + Prometheus `/metrics`.
  - **End-to-End Post-Quantum Cryptography:** Exact NIST FIPS 203 `ML-KEM-768` 1-RTT handshakes + live Post-Compromise Security (PCS) rekeying, Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` signed PreKeyBundles & 60-digit Safety Numbers, NIST SP 800-232 `Ascon-AEAD128` forward-secret ratchets (`ZeroizeOnDrop`), fixed `256 B` / `1024 B` block padding + indistinguishable cover dummies, replay-protected 20 ms voice frames, and `<= 51 B` RFC 9011 LoRa SF12 SCHC tiles.
  - **Turnkey Production Deployment Stack (`deploy/comms/`):** Non-root `Dockerfile`, `docker-compose.yml`, Kubernetes manifest (`HPA`, `PDB`, `NetworkPolicy`, read-only rootfs), sandboxed `systemd` unit, and `PUBLIC_LAUNCH_RUNBOOK.md`.
- **Sovereign Mesh Edge SDK (`mesh-edge` + `mesh-proto`):**
  - Zero-bloat C99/C11 FFI (`mesh_edge.dll`/`.lib` + `sovereign_mesh_edge.h`), Python `ctypes` package, `48 B` fixed PASTA-3 LoRa SF12 wire frames, `<= 124 B` Ascon-AEAD128 + Ed25519 packets, and RFC 9011 `51 B` SCHC fragmentation/reassembly.

## Verification
- `cargo test --release --workspace` passes with **0 compiler warnings**.
- `sovereign-comms verify-comms` passes **10/10** live end-to-end cryptographic, TLS 1.3, authenticated fetch, PoW, rate-limit, and Prometheus observability gates.

## Checksums
Verify downloaded release archives against `SHA256SUMS.txt`.
