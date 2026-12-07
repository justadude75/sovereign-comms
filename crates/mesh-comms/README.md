# `mesh-comms` (`sovereign-comms`) — Baseline-Secure Post-Quantum Consumer Messaging & Telecom Boilerplate

Drop-in starter crate & standalone CLI demonstrating how to build **post-quantum end-to-end encrypted consumer messaging, real-time voice, and off-grid LoRa/satellite telecom apps** on top of Sovereign Mesh's verified cryptography (`mesh-proto` + `mesh-edge`).

## Baseline Security Properties Included Out of the Box

| Layer | Implemented Primitive | Security Guarantee |
| --- | --- | --- |
| **Device Identity & MITM Check** | Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` + 60-digit Safety Numbers | Mutually authenticated identities; forged pre-keys rejected fail-closed. |
| **Key Agreement & PCS** | Exact **NIST FIPS 203 `ML-KEM-768`** (`1,184 B` PK, `1,088 B` CT) | Quantum-resistant 1-RTT session setup + on-demand Post-Compromise Security re-keying (`--rekey`). |
| **Message & Voice Encryption** | **NIST SP 800-232 `Ascon-AEAD128`** + BLAKE3 symmetric chain ratchet | Strict forward secrecy (used keys zeroized immediately), `256 B` text / `1024 B` voice fixed-block padding, sliding-window anti-replay. |
| **Metadata & Radio Hardening** | Opaque 32-byte mailbox IDs + `256 B` cover dummies + `51 B` RFC 9011 SCHC | Blind relay holds zero PII/plaintext and drains on fetch; radio mode fits LoRa SF12 `51 B` MTU. |

## Quick Start

### Option A: Tailscale-Style Web Control Plane (Zero External Dependencies)
```powershell
# Launch the embedded Tailscale-style Web Console + local Blind PQ Relay
.\sovereign-comms.exe ui --port 8788
# Open http://127.0.0.1:8788/
```

### Option B: Headless CLI & 6-Gate Qualification

```powershell
# 1. Run built-in 6-gate end-to-end PQ messaging, voice, LoRa SCHC & MITM verification
.\sovereign-comms.exe verify-comms

# 2. Run a blind store-and-forward relay (Terminal 1)
.\sovereign-comms.exe relay --bind 127.0.0.1:29000

# 3. Provision Alice & Bob and send a forward-secret PCS-rekeyed PQ message (Terminal 2)
.\sovereign-comms.exe keygen --name alice --relay 127.0.0.1:29000
.\sovereign-comms.exe keygen --name bob   --relay 127.0.0.1:29000
.\sovereign-comms.exe send --relay 127.0.0.1:29000 --from alice --to bob --msg "Hello Post-Quantum World" --rekey --cover
.\sovereign-comms.exe recv --relay 127.0.0.1:29000 --user bob
```

## Public-Internet Launch Capabilities Built In
- **Native TLS 1.3 (`rustls` + `ring`):** Point `--tls-cert` / `--tls-key` at Let's Encrypt PEMs or mint Ed25519 X.509 v3 certificates via `sovereign-comms tls-init`.
- **Authenticated Hybrid PQ Mailbox Fetch:** Draining a mailbox requires a fresh Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` ownership proof (±60 s window + replay cache).
- **Adaptive BLAKE3 Hashcash PoW & Per-IP Rate Limits:** `--pow-bits` and `--rate-limit` neutralize spam floods without accounts or CAPTCHAs.
- **Zero-PII Observability & Deploy Stack:** `/healthz` + Prometheus `/metrics`, plus turnkey Docker, Kubernetes (`HPA`, `PDB`, `NetworkPolicy`), `systemd`, and `PUBLIC_LAUNCH_RUNBOOK.md` under `deploy/comms/`.
- **Platform Client Integrations:** Wire device Opus/Codec2 audio hardware into `VoicePayload`, connect APNs/FCM/UnifiedPush workers to the zero-content push token registry, and store `DeviceIdentitySecret` in OS Keychain / Secure Enclave.
