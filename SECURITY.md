# Security Policy

## Supported Versions
| Version | Supported |
| --- | --- |
| `1.1.x` | Yes |

## Cryptographic & Threat Model Scope
- **Post-Quantum E2EE:** NIST FIPS 203 `ML-KEM-768`, Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65`, NIST SP 800-232 `Ascon-AEAD128`.
- **Blind Relay Trust Boundary:** The relay is treated as **untrusted for confidentiality and integrity** — it routes strictly by opaque 32-byte BLAKE3 mailbox IDs, holds zero plaintext or PII, requires Hybrid PQ signatures for mailbox drains, and deletes envelopes on fetch (24 h max TTL).
- **Local Control Plane (`sovereign-comms ui`):** Intended exclusively for `127.0.0.1` loopback operation; never expose `:8788` to untrusted networks.

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) with:
1. Affected crate/subcommand and version (`sovereign-comms --version`).
2. Minimal reproduction steps or proof-of-concept test.
3. Estimated impact (key recovery, MITM bypass, unauthorized fetch, DoS/PoW bypass, etc.).

We acknowledge reports within 48 hours and coordinate responsible disclosure with credit upon fix release.
