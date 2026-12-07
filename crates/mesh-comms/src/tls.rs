//! Native TLS 1.3 Transport Security (`rustls 0.23` + `ring`) & Pure-Rust RFC 5280 X.509 v3 PKI.
//!
//! Public-internet launch transport layer:
//! - Enforces **TLS 1.3 ONLY** (`rustls::version::TLS13`) on relay sockets.
//! - Loads standard PEM certificate chains & PKCS#8 private keys (compatible with Let's Encrypt /
//!   ACME / enterprise CAs) with zero extra dependencies.
//! - Provides a built-in pure-Rust Ed25519 X.509 v3 CA + leaf generator (`sovereign-comms tls-init`)
//!   supporting custom DNS and IPv4 SubjectAltNames for immediate turnkey TLS 1.3 deployment.

use anyhow::{Context, Result};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use rand::Rng;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Minimal RFC 5280 ASN.1 DER encoder (Ed25519 OID 1.3.101.112)
// ---------------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x30, &buf)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
    }
    der_tlv(0x31, &buf)
}

fn der_int_u64(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(7);
    let mut bytes = be[first_nz..].to_vec();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0x00);
    }
    der_tlv(0x02, &bytes)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + bytes.len());
    buf.push(0x00);
    buf.extend_from_slice(bytes);
    der_tlv(0x03, &buf)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | tag_num, inner)
}

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn ed25519_alg_id() -> Vec<u8> {
    der_seq(&[der_oid(OID_ED25519)])
}

fn der_name(cn: &str) -> Vec<u8> {
    let atv = der_seq(&[der_oid(OID_CN), der_utf8_string(cn)]);
    der_seq(&[der_set(&[atv])])
}

fn unix_to_generalized_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let s = format!("{year:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
    der_tlv(0x18, s.as_bytes())
}

fn encode_pkcs8_ed25519(sk: &SigningKey) -> Vec<u8> {
    let inner_seed = der_octet_string(&sk.to_bytes());
    der_seq(&[
        der_int_u64(0),
        ed25519_alg_id(),
        der_octet_string(&inner_seed),
    ])
}

#[allow(clippy::too_many_arguments)]
fn build_x509_v3(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    subject_pk: &[u8; 32],
    issuer_sk: &SigningKey,
    is_ca: bool,
    dns_sans: &[String],
    ip_sans: &[Ipv4Addr],
    not_before_secs: u64,
    not_after_secs: u64,
) -> Vec<u8> {
    let version = der_explicit(0, &der_int_u64(2));
    let validity = der_seq(&[
        unix_to_generalized_time(not_before_secs),
        unix_to_generalized_time(not_after_secs),
    ]);
    let spki = der_seq(&[ed25519_alg_id(), der_bit_string(subject_pk)]);

    let mut exts = Vec::new();
    let bc_val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    exts.push(der_seq(&[
        der_oid(OID_BASIC_CONSTRAINTS),
        der_tlv(0x01, &[0xff]),
        der_octet_string(&bc_val),
    ]));

    let ku_val = if is_ca {
        der_tlv(0x03, &[0x01, 0x06])
    } else {
        der_tlv(0x03, &[0x07, 0x80])
    };
    exts.push(der_seq(&[
        der_oid(OID_KEY_USAGE),
        der_tlv(0x01, &[0xff]),
        der_octet_string(&ku_val),
    ]));

    if !is_ca {
        let eku_val = der_seq(&[der_oid(OID_SERVER_AUTH)]);
        exts.push(der_seq(&[
            der_oid(OID_EXT_KEY_USAGE),
            der_octet_string(&eku_val),
        ]));
        let mut san_entries = Vec::new();
        for dns in dns_sans {
            san_entries.push(der_tlv(0x82, dns.as_bytes()));
        }
        for ip in ip_sans {
            san_entries.push(der_tlv(0x87, &ip.octets()));
        }
        if san_entries.is_empty() {
            san_entries.push(der_tlv(0x82, b"localhost"));
            san_entries.push(der_tlv(0x87, &[127, 0, 0, 1]));
        }
        let san_val = der_seq(&san_entries);
        exts.push(der_seq(&[der_oid(OID_SAN), der_octet_string(&san_val)]));
    }

    let ext_block = der_explicit(3, &der_seq(&exts));
    let tbs = der_seq(&[
        version,
        der_int_u64(serial),
        ed25519_alg_id(),
        der_name(issuer_cn),
        validity,
        der_name(subject_cn),
        spki,
        ext_block,
    ]);
    let sig = issuer_sk.sign(&tbs).to_bytes();
    der_seq(&[tbs, ed25519_alg_id(), der_bit_string(&sig)])
}

// ---------------------------------------------------------------------------
// Standard PEM Codec & Generated PKI Bundle
// ---------------------------------------------------------------------------

pub fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub fn decode_pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut blocks = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_b64 = String::new();
    for line in pem.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("-----BEGIN ")
            && let Some(label) = rest.strip_suffix("-----")
        {
            cur_label = Some(label.to_string());
            cur_b64.clear();
            continue;
        }
        if let Some(rest) = t.strip_prefix("-----END ")
            && rest.ends_with("-----")
        {
            if let Some(label) = cur_label.take() {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(cur_b64.as_bytes())
                    .with_context(|| format!("invalid base64 in PEM block `{label}`"))?;
                blocks.push((label, der));
            }
            cur_b64.clear();
            continue;
        }
        if cur_label.is_some() {
            cur_b64.push_str(t);
        }
    }
    Ok(blocks)
}

#[derive(Clone)]
pub struct GeneratedTlsPki {
    pub ca_cert_der: Vec<u8>,
    pub server_cert_der: Vec<u8>,
    pub server_key_pkcs8_der: Vec<u8>,
}

impl GeneratedTlsPki {
    /// Generate a fresh Ed25519 Root CA + TLS 1.3 server certificate valid for 365 days.
    pub fn generate(dns_sans: &[String], ip_sans: &[Ipv4Addr]) -> Self {
        let mut rng = rand::rng();
        let mut ca_seed = [0u8; 32];
        let mut srv_seed = [0u8; 32];
        rng.fill_bytes(&mut ca_seed);
        rng.fill_bytes(&mut srv_seed);
        let ca_sk = SigningKey::from_bytes(&ca_seed);
        let srv_sk = SigningKey::from_bytes(&srv_seed);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let not_before = now.saturating_sub(300);
        let not_after = now + 365 * 86_400;

        let ca_cert_der = build_x509_v3(
            1,
            "Sovereign Comms Root CA",
            "Sovereign Comms Root CA",
            &ca_sk.verifying_key().to_bytes(),
            &ca_sk,
            true,
            &[],
            &[],
            not_before,
            not_after,
        );

        let cn = dns_sans
            .first()
            .cloned()
            .unwrap_or_else(|| "localhost".to_string());
        let server_cert_der = build_x509_v3(
            2,
            "Sovereign Comms Root CA",
            &cn,
            &srv_sk.verifying_key().to_bytes(),
            &ca_sk,
            false,
            dns_sans,
            ip_sans,
            not_before,
            not_after,
        );

        Self {
            ca_cert_der,
            server_cert_der,
            server_key_pkcs8_der: encode_pkcs8_ed25519(&srv_sk),
        }
    }

    pub fn save_pem_dir(&self, dir: &Path) -> Result<()> {
        fs::create_dir_all(dir)?;
        fs::write(dir.join("ca.pem"), encode_pem("CERTIFICATE", &self.ca_cert_der))?;
        fs::write(
            dir.join("server.crt"),
            encode_pem("CERTIFICATE", &self.server_cert_der),
        )?;
        fs::write(
            dir.join("server.key"),
            encode_pem("PRIVATE KEY", &self.server_key_pkcs8_der),
        )?;
        Ok(())
    }

    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        build_tls13_server_config(
            vec![CertificateDer::from(self.server_cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_pkcs8_der.clone())),
        )
    }

    pub fn client_config(&self) -> Result<Arc<ClientConfig>> {
        build_tls13_client_config(vec![CertificateDer::from(self.ca_cert_der.clone())])
    }
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Build a strict **TLS 1.3-only** `rustls::ServerConfig`.
pub fn build_tls13_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>> {
    let cfg = ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    Ok(Arc::new(cfg))
}

/// Build a strict **TLS 1.3-only** `rustls::ClientConfig` trusting the provided root certificates.
pub fn build_tls13_client_config(
    roots: Vec<CertificateDer<'static>>,
) -> Result<Arc<ClientConfig>> {
    let mut store = RootCertStore::empty();
    for cert in roots {
        store.add(cert)?;
    }
    let cfg = ClientConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(store)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Load a strict TLS 1.3 `ServerConfig` from standard PEM files (Let's Encrypt, ACME, or `tls-init`).
pub fn load_server_config_pem(cert_path: &Path, key_path: &Path) -> Result<Arc<ServerConfig>> {
    let cert_pem = fs::read_to_string(cert_path)
        .with_context(|| format!("failed reading TLS cert {}", cert_path.display()))?;
    let key_pem = fs::read_to_string(key_path)
        .with_context(|| format!("failed reading TLS key {}", key_path.display()))?;

    let certs: Vec<CertificateDer<'static>> = decode_pem_blocks(&cert_pem)?
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE")
        .map(|(_, d)| CertificateDer::from(d))
        .collect();
    anyhow::ensure!(!certs.is_empty(), "no CERTIFICATE blocks in {}", cert_path.display());

    let key_der = decode_pem_blocks(&key_pem)?
        .into_iter()
        .find(|(l, _)| l.contains("PRIVATE KEY"))
        .map(|(_, d)| d)
        .ok_or_else(|| anyhow::anyhow!("no PRIVATE KEY block in {}", key_path.display()))?;

    build_tls13_server_config(
        certs,
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
    )
}

/// Load a strict TLS 1.3 `ClientConfig` trusting CA certs from a PEM file.
pub fn load_client_config_pem(ca_path: &Path) -> Result<Arc<ClientConfig>> {
    let ca_pem = fs::read_to_string(ca_path)
        .with_context(|| format!("failed reading TLS CA {}", ca_path.display()))?;
    let certs: Vec<CertificateDer<'static>> = decode_pem_blocks(&ca_pem)?
        .into_iter()
        .filter(|(l, _)| l == "CERTIFICATE")
        .map(|(_, d)| CertificateDer::from(d))
        .collect();
    anyhow::ensure!(!certs.is_empty(), "no CERTIFICATE blocks in {}", ca_path.display());
    build_tls13_client_config(certs)
}
