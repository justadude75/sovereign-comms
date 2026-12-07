//! Post-Quantum Device Identity, Signed FIPS 203 Pre-Key Bundles & Safety Numbers.
//!
//! Baseline-secure identity model:
//! - Long-term Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` signing identity
//! - Medium-term NIST FIPS 203 `ML-KEM-768` pre-key signed by the Hybrid identity key
//! - Opaque 32-byte `mailbox_id = BLAKE3("SMESH-COMMS-MBOX" || ed_vk)` (no phone/email PII!)
//! - Human-verifiable 60-digit symmetric Safety Number (Signal-style MITM verification)

use anyhow::Result;
use mesh_proto::{
    HybridSignature, HybridSigningKey, HybridVerifyingKey, PqKem768, PqKemPublicKey,
    PqKemSecretKey, ascon_aead128_decrypt, ascon_aead128_encrypt, now_unix_ms,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Public directory card published to the blind relay (contains ZERO private material).
#[derive(Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    pub mailbox_id: [u8; 32],
    pub display_label: String,
    pub identity_vk: HybridVerifyingKey,
    pub prekey_kem_pk: PqKemPublicKey,
    pub issued_ms: u64,
    pub prekey_signature: HybridSignature,
}

impl std::fmt::Debug for PreKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreKeyBundle")
            .field("mailbox_id", &hex::encode(&self.mailbox_id[..8]))
            .field("display_label", &self.display_label)
            .field("issued_ms", &self.issued_ms)
            .finish()
    }
}

impl PreKeyBundle {
    fn prekey_signing_bytes(
        mailbox_id: &[u8; 32],
        kem_pk: &PqKemPublicKey,
        issued_ms: u64,
    ) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"SMESH-COMMS-PREKEY-V1\0");
        h.update(mailbox_id);
        h.update(&kem_pk.bytes);
        h.update(&issued_ms.to_le_bytes());
        h.finalize().as_bytes().to_vec()
    }

    /// Fail-closed verification of mailbox derivation AND Hybrid `Ed25519 + FIPS 204 ML-DSA-65` pre-key sig.
    pub fn verify(&self) -> bool {
        if derive_mailbox_id(&self.identity_vk.ed_vk) != self.mailbox_id {
            return false;
        }
        let msg = Self::prekey_signing_bytes(&self.mailbox_id, &self.prekey_kem_pk, self.issued_ms);
        self.identity_vk.verify(&msg, &self.prekey_signature)
    }

    pub fn mailbox_hex(&self) -> String {
        hex::encode(self.mailbox_id)
    }
}

/// Private local device identity (zeroized on drop; persisted only under Ascon-AEAD128 encryption).
/// Stores NIST FIPS 203 `(d, z)` 64-byte KEM seed (FIPS 203 Section 7.1) so all secret material is zeroized cleanly.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DeviceIdentitySecret {
    pub display_label: String,
    pub identity_seed: [u8; 32],
    #[zeroize(skip)]
    pub prekey_kem_pk: PqKemPublicKey,
    pub prekey_kem_d: [u8; 32],
    pub prekey_kem_z: [u8; 32],
    pub prekey_issued_ms: u64,
}

impl DeviceIdentitySecret {
    pub fn generate(display_label: impl Into<String>) -> Self {
        let mut seed = [0u8; 32];
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut seed);
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);
        let (kem_pk, _) = PqKem768::keygen_derand(&d, &z);
        Self {
            display_label: display_label.into(),
            identity_seed: seed,
            prekey_kem_pk: kem_pk,
            prekey_kem_d: d,
            prekey_kem_z: z,
            prekey_issued_ms: now_unix_ms(),
        }
    }

    /// Reconstruct the NIST FIPS 203 `ML-KEM-768` decapsulation key on demand from the zeroized `(d, z)` seed.
    pub fn prekey_kem_sk(&self) -> PqKemSecretKey {
        PqKem768::keygen_derand(&self.prekey_kem_d, &self.prekey_kem_z).1
    }

    pub fn hybrid_signing_key(&self) -> HybridSigningKey {
        HybridSigningKey::from_seed(&self.identity_seed)
    }

    pub fn hybrid_verifying_key(&self) -> HybridVerifyingKey {
        self.hybrid_signing_key().verifying_key()
    }

    pub fn mailbox_id(&self) -> [u8; 32] {
        derive_mailbox_id(&self.hybrid_verifying_key().ed_vk)
    }

    /// Build a publicly verifiable signed `PreKeyBundle` for directory publication.
    pub fn public_bundle(&self) -> PreKeyBundle {
        let hsk = self.hybrid_signing_key();
        let identity_vk = hsk.verifying_key();
        let mailbox_id = derive_mailbox_id(&identity_vk.ed_vk);
        let msg = PreKeyBundle::prekey_signing_bytes(
            &mailbox_id,
            &self.prekey_kem_pk,
            self.prekey_issued_ms,
        );
        let prekey_signature = hsk.sign(&msg);
        PreKeyBundle {
            mailbox_id,
            display_label: self.display_label.clone(),
            identity_vk,
            prekey_kem_pk: self.prekey_kem_pk.clone(),
            issued_ms: self.prekey_issued_ms,
            prekey_signature,
        }
    }

    /// Sign a fresh Hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 proof of mailbox ownership for authenticated Fetch.
    pub fn sign_fetch_auth(&self, timestamp_ms: u64) -> HybridSignature {
        let msg = fetch_auth_bytes(&self.mailbox_id(), timestamp_ms);
        self.hybrid_signing_key().sign(&msg)
    }

    /// Sign an authenticated zero-content push wakeup token registration.
    pub fn sign_push_token_auth(&self, opaque_token: &str, timestamp_ms: u64) -> HybridSignature {
        let msg = push_token_auth_bytes(&self.mailbox_id(), opaque_token, timestamp_ms);
        self.hybrid_signing_key().sign(&msg)
    }

    /// Seal local identity to disk atomically using NIST SP 800-232 `Ascon-AEAD128` (65,536-round KDF).
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> Result<()> {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce);
        let key = derive_local_key_v2(passphrase, &salt);
        let pt = bincode::serialize(self)?;
        let (ct, tag) = ascon_aead128_encrypt(&key, &nonce, b"SMESH-COMMS-ID-V2", &pt);
        let blob = EncryptedIdentityFile {
            version: 2,
            salt,
            nonce,
            ciphertext: ct,
            tag,
        };
        let encoded = bincode::serialize(&blob)?;
        let tmp_path = path.with_extension("sealed.tmp");
        fs::write(&tmp_path, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn load_encrypted(path: &Path, passphrase: &str) -> Result<Self> {
        let raw = fs::read(path)?;
        if let Ok(blob) = bincode::deserialize::<EncryptedIdentityFile>(&raw)
            && blob.version == 2
        {
            let key = derive_local_key_v2(passphrase, &blob.salt);
            let pt = ascon_aead128_decrypt(
                &key,
                &blob.nonce,
                b"SMESH-COMMS-ID-V2",
                &blob.ciphertext,
                &blob.tag,
            )
            .ok_or_else(|| {
                anyhow::anyhow!("identity decryption failed (wrong passphrase or tampered file)")
            })?;
            return Ok(bincode::deserialize(&pt)?);
        }
        // Backward-compatible read for v1 sealed keyfiles
        let legacy: LegacyEncryptedIdentityFile = bincode::deserialize(&raw)?;
        let key = derive_local_key_v1(passphrase, &legacy.salt);
        let pt = ascon_aead128_decrypt(
            &key,
            &legacy.nonce,
            b"SMESH-COMMS-ID-V1",
            &legacy.ciphertext,
            &legacy.tag,
        )
        .ok_or_else(|| {
            anyhow::anyhow!("identity decryption failed (wrong passphrase or tampered file)")
        })?;
        Ok(bincode::deserialize(&pt)?)
    }
}

#[derive(Serialize, Deserialize)]
struct EncryptedIdentityFile {
    version: u8,
    salt: [u8; 16],
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct LegacyEncryptedIdentityFile {
    salt: [u8; 16],
    nonce: [u8; 16],
    ciphertext: Vec<u8>,
    tag: [u8; 16],
}

fn derive_local_key_v1(passphrase: &str, salt: &[u8; 16]) -> [u8; 16] {
    let mut init = blake3::Hasher::new();
    init.update(b"SMESH-COMMS-KDF-V1\0");
    init.update(salt);
    init.update(passphrase.as_bytes());
    let mut state = *init.finalize().as_bytes();
    for round in 0u32..4096 {
        let mut h = blake3::Hasher::new_keyed(&state);
        h.update(&round.to_le_bytes());
        h.update(salt);
        state = *h.finalize().as_bytes();
    }
    state[0..16].try_into().unwrap()
}

fn derive_local_key_v2(passphrase: &str, salt: &[u8; 16]) -> [u8; 16] {
    // Hardened 65,536-round domain-separated keyed BLAKE3 KDF for local at-rest sealing
    let mut init = blake3::Hasher::new();
    init.update(b"SMESH-COMMS-KDF-V2\0");
    init.update(salt);
    init.update(passphrase.as_bytes());
    let mut state = *init.finalize().as_bytes();
    for round in 0u32..65_536 {
        let mut h = blake3::Hasher::new_keyed(&state);
        h.update(&round.to_le_bytes());
        h.update(salt);
        state = *h.finalize().as_bytes();
    }
    state[0..16].try_into().unwrap()
}

pub fn fetch_auth_bytes(mailbox_id: &[u8; 32], timestamp_ms: u64) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-FETCH-AUTH-V1\0");
    h.update(mailbox_id);
    h.update(&timestamp_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

pub fn verify_fetch_auth(
    vk: &HybridVerifyingKey,
    mailbox_id: &[u8; 32],
    timestamp_ms: u64,
    sig: &HybridSignature,
) -> bool {
    if derive_mailbox_id(&vk.ed_vk) != *mailbox_id {
        return false;
    }
    let msg = fetch_auth_bytes(mailbox_id, timestamp_ms);
    vk.verify(&msg, sig)
}

pub fn push_token_auth_bytes(
    mailbox_id: &[u8; 32],
    opaque_token: &str,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-PUSH-TOKEN-V1\0");
    h.update(mailbox_id);
    h.update(opaque_token.as_bytes());
    h.update(&timestamp_ms.to_le_bytes());
    h.finalize().as_bytes().to_vec()
}

pub fn verify_push_token_auth(
    vk: &HybridVerifyingKey,
    mailbox_id: &[u8; 32],
    opaque_token: &str,
    timestamp_ms: u64,
    sig: &HybridSignature,
) -> bool {
    if derive_mailbox_id(&vk.ed_vk) != *mailbox_id {
        return false;
    }
    let msg = push_token_auth_bytes(mailbox_id, opaque_token, timestamp_ms);
    vk.verify(&msg, sig)
}

pub fn derive_mailbox_id(ed_vk: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-MBOX-V1\0");
    h.update(ed_vk);
    *h.finalize().as_bytes()
}

/// Compute a symmetric 60-digit human-verifiable Safety Number for two peers (Signal-style MITM check).
pub fn compute_safety_number(a: &HybridVerifyingKey, b: &HybridVerifyingKey) -> String {
    let mut a_bytes = Vec::with_capacity(32 + a.ml_vk.len());
    a_bytes.extend_from_slice(&a.ed_vk);
    a_bytes.extend_from_slice(&a.ml_vk);
    let mut b_bytes = Vec::with_capacity(32 + b.ml_vk.len());
    b_bytes.extend_from_slice(&b.ed_vk);
    b_bytes.extend_from_slice(&b.ml_vk);

    let (first, second) = if a_bytes <= b_bytes {
        (&a_bytes, &b_bytes)
    } else {
        (&b_bytes, &a_bytes)
    };
    let mut h = blake3::Hasher::new();
    h.update(b"SMESH-COMMS-SAFETY-NUM-V1\0");
    h.update(first);
    h.update(second);
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 48];
    xof.fill(&mut buf);

    // Format as 12 groups of 5 decimal digits = 60 digits
    let mut groups = Vec::with_capacity(12);
    for chunk in buf.chunks_exact(4) {
        let v = u32::from_le_bytes(chunk.try_into().unwrap()) % 100_000;
        groups.push(format!("{v:05}"));
    }
    groups.join(" ")
}
