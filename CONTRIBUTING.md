# Contributing

Contributions to `mesh-proto`, `mesh-edge`, `mesh-comms`, and the C/Python bindings are welcome under the dual `MIT OR Apache-2.0` license.

## Before Opening a Pull Request
1. Ensure zero compiler warnings across all crates:
   ```bash
   cargo build --release --workspace
   cargo test --release --workspace
   ```
2. Run the 10-gate public-launch & post-quantum qualification suite:
   ```bash
   ./target/release/sovereign-comms verify-comms
   ```
3. Keep wire formats (`48 B` PASTA-3, `<= 124 B` Ascon, `51 B` SCHC, `SCR2` relay frames) backward-compatible unless explicitly bumping protocol versions.
4. Any change touching cryptography (`mesh-proto/src/pq.rs`, `ascon.rs`, `mesh-comms/src/session.rs`, `tls.rs`) must include unit tests covering negative/tamper/replay cases.
