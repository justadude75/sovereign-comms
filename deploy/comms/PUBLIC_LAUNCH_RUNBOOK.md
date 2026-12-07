# Sovereign Comms v1.1.0 — Public-Internet Launch & Operations Runbook

This runbook takes `sovereign-comms` from local evaluation to a hardened public-internet deployment.

---

## 1. Security Architecture Summary (Verified by 10-Gate Suite)
Run `sovereign-comms verify-comms` before every release cut. All 10 gates must pass:
1. **Hybrid PQ Identity & Signed PreKeys** (`Ed25519 + NIST FIPS 204 ML-DSA-65`, 60-digit Safety Numbers, forged pre-key MITM refusal)
2. **1-RTT NIST FIPS 203 `ML-KEM-768` Handshake** + fixed `256 B` `Ascon-AEAD128` padding + indistinguishable cover dummies
3. **Post-Compromise Security (PCS)** live ML-KEM-768 ratchet re-keying + zero-retention drain
4. **Real-Time 20 ms Encrypted Voice Stream (`1024 B`)** + sliding-window replay rejection
5. **LoRa SF12 / Satellite `51 B` RFC 9011 SCHC** out-of-order reassembly + 1-bit tamper refusal
6. **Zero-Retention Blind Relay + Zero-Content Push Wakeups**
7. **Native TLS 1.3 Transport (`rustls 0.23` + `ring`)** — strictly TLS 1.3 only
8. **Authenticated Hybrid PQ Mailbox Fetch** — unauthorized or forged drain attempts refused fail-closed (±60 s window + replay cache)
9. **Adaptive BLAKE3 Hashcash Proof-of-Work** — spam pushes without valid leading-zero-bit PoW rejected fail-closed
10. **Per-IP Sliding-Window Rate Limiting + `/healthz` & Zero-PII Prometheus `/metrics`**

---

## 2. DNS, Firewall & TLS 1.3 Certificate Setup

### Firewall Rules
| Port | Protocol | Exposure | Purpose |
| --- | --- | --- | --- |
| `29443` | TCP | **Public (`0.0.0.0/0`)** | Native TLS 1.3 Blind PQ Relay (`SCR2` binary framing) |
| `29090` | TCP | **Private / VPC / `127.0.0.1` ONLY** | `/healthz` probes & zero-PII Prometheus `/metrics` |

> **Never expose `sovereign-comms ui` (`:8788`) directly to the public internet.** `ui` is a local user workstation control plane bound to `127.0.0.1`.

### Option A: Public ACME / Let's Encrypt (Recommended for Internet Launch)
```bash
certbot certonly --standalone -d relay.yourdomain.com
sovereign-comms relay \
  --bind 0.0.0.0:29443 \
  --tls-cert /etc/letsencrypt/live/relay.yourdomain.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/relay.yourdomain.com/privkey.pem \
  --pow-bits 14 \
  --rate-limit 120 \
  --metrics-bind 127.0.0.1:29090
```

### Option B: Private / Enterprise PKI (`sovereign-comms tls-init`)
```bash
sovereign-comms tls-init --out-dir ./certs --dns relay.yourdomain.com --ip 127.0.0.1
```
Distribute **only `ca.pem`** to client devices (`--tls-ca ca.pem --tls-server-name relay.yourdomain.com`). Keep `server.key` (`0600`) strictly on the relay host.

---

## 3. Deployment Options
- **Docker Compose:** `cd deploy/comms && docker compose up -d`
- **Kubernetes (HPA + NetworkPolicy + PDB):**
  ```bash
  kubectl create namespace sovereign-comms
  kubectl -n sovereign-comms create secret tls sovereign-comms-relay-tls --cert=fullchain.pem --key=privkey.pem
  kubectl apply -f deploy/comms/k8s-comms-relay.yaml
  ```
- **Bare-Metal / VPS Linux (`systemd`):** Copy `deploy/comms/sovereign-comms.service` to `/etc/systemd/system/`, update cert paths, then `systemctl enable --now sovereign-comms`.

---

## 4. Abuse Mitigation & DDoS Tuning
| Traffic Condition | Recommended `--pow-bits` | Recommended `--rate-limit` | Client Solve Time (CPU) |
| --- | --- | --- | --- |
| Private / Team Relay | `8`–`10` | `300` req/min/IP | `< 1 ms` |
| Standard Public Launch | `12`–`14` | `120` req/min/IP | `1–5 ms` |
| Active Spam / Flood Event | `16`–`18` | `60` req/min/IP | `15–60 ms` |

---

## 5. Observability & Prometheus Alerts
Scrape `http://<internal-ip>:29090/metrics`. Zero user PII, zero IPs, and zero message contents are ever exported.
Recommended alerts:
- **Relay Down:** `up{job="sovereign-comms-relay"} == 0` for `1m`
- **PoW Flood Detected:** `rate(sovereign_comms_pow_rejected_total[5m]) > 10`
- **Rate-Limit Spike:** `rate(sovereign_comms_rate_limited_total[5m]) > 20`
- **Unauthorized Drain Probing:** `rate(sovereign_comms_auth_rejected_total[5m]) > 5`
- **Queue Growth (Stuck Clients):** `sovereign_comms_queued_envelopes > 50000`

---

## 6. Incident Response & Zero-Breach Posture
- Even under full relay server compromise, attackers obtain **zero private keys**, **zero plaintext messages**, **zero phone/email PII**, and **zero historical transcripts** (mailboxes drain on fetch and expire within 24 h).
- If a relay TLS private key is compromised: rotate `fullchain.pem`/`privkey.pem` immediately; E2E confidentiality remains protected by the inner `FIPS 203 ML-KEM-768` + `Ascon-AEAD128` forward-secret ratchet.
- If a user device is lost or compromised: revoke/replace the device identity and have peers re-verify the **60-digit Safety Number**; triggering a **PCS ML-KEM-768 Rekey** heals forward sessions.
