//! WebAssembly (`wasm32`) Post-Quantum Cryptography Bridge (`mesh-wasm`).
//!
//! Exposes exact Rust NIST FIPS 204 `ML-DSA-65`, FIPS 203 `ML-KEM-768`, and NIST SP 800-232
//! `Ascon-AEAD128` primitives to zero-trust browsers via `wasm-bindgen`, giving Mode C browser
//! sessions 100% cryptographic parity with the native `sovereign-comms` binary.
//!
//! Build for browser deployment:
//! ```bash
//! rustup target add wasm32-unknown-unknown
//! wasm-pack build crates/mesh-wasm --target web --release
//! ```

use base64::Engine;
use mesh_proto::{
    HybridSignature, HybridSigningKey, HybridVerifyingKey, PqKem768, PqKemPublicKey,
    ascon_aead128_decrypt, ascon_aead128_encrypt,
};
use wasm_bindgen::prelude::*;

/// Generate a deterministic Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` keypair from a 32-byte seed.
#[wasm_bindgen]
pub fn hybrid_keygen_from_seed(seed_b64: &str) -> Result<String, JsValue> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(seed_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if raw.len() != 32 {
        return Err(JsValue::from_str("seed must be 32 bytes"));
    }
    let arr: [u8; 32] = raw.try_into().unwrap();
    let sk = HybridSigningKey::from_seed(&arr);
    let vk = sk.verifying_key();
    serde_json::to_string(&serde_json::json!({
        "ed_vk_b64": base64::engine::general_purpose::STANDARD.encode(vk.ed_vk),
        "ml_dsa65_vk_b64": base64::engine::general_purpose::STANDARD.encode(&vk.ml_vk),
        "ml_dsa65_vk_bytes": vk.ml_vk.len(),
    }))
    .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Sign a message with BOTH `Ed25519` (64 B) AND `NIST FIPS 204 ML-DSA-65` (3,309 B).
#[wasm_bindgen]
pub fn hybrid_sign_mldsa65(seed_b64: &str, message: &[u8]) -> Result<String, JsValue> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(seed_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    if raw.len() != 32 {
        return Err(JsValue::from_str("seed must be 32 bytes"));
    }
    let arr: [u8; 32] = raw.try_into().unwrap();
    let sk = HybridSigningKey::from_seed(&arr);
    let sig = sk.sign(message);
    serde_json::to_string(&serde_json::json!({
        "ed_sig_b64": base64::engine::general_purpose::STANDARD.encode(&sig.ed_sig),
        "ml_dsa65_sig_b64": base64::engine::general_purpose::STANDARD.encode(&sig.ml_sig),
        "ml_dsa65_sig_bytes": sig.ml_sig.len(),
    }))
    .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verify a Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` signature (fails closed unless BOTH pass).
#[wasm_bindgen]
pub fn hybrid_verify_mldsa65(
    ed_vk_b64: &str,
    ml_vk_b64: &str,
    message: &[u8],
    ed_sig_b64: &str,
    ml_sig_b64: &str,
) -> bool {
    let b64 = base64::engine::general_purpose::STANDARD;
    let (Ok(ed_vk_v), Ok(ml_vk), Ok(ed_sig), Ok(ml_sig)) = (
        b64.decode(ed_vk_b64),
        b64.decode(ml_vk_b64),
        b64.decode(ed_sig_b64),
        b64.decode(ml_sig_b64),
    ) else {
        return false;
    };
    let Ok(ed_vk): Result<[u8; 32], _> = ed_vk_v.try_into() else {
        return false;
    };
    let vk = HybridVerifyingKey { ed_vk, ml_vk };
    let sig = HybridSignature { ed_sig, ml_sig };
    vk.verify(message, &sig)
}

/// NIST FIPS 203 `ML-KEM-768` encapsulation returning `{ct_b64, shared_secret_b64}`.
#[wasm_bindgen]
pub fn ml_kem768_encaps_b64(ek_b64: &str) -> Result<String, JsValue> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(ek_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let pk = PqKemPublicKey { bytes };
    let (ct, ss) = PqKem768::encaps(&pk).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_json::to_string(&serde_json::json!({
        "ct_b64": base64::engine::general_purpose::STANDARD.encode(ct),
        "shared_secret_b64": base64::engine::general_purpose::STANDARD.encode(ss),
    }))
    .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// NIST SP 800-232 `Ascon-AEAD128` one-shot encrypt/decrypt helper for WASM callers.
#[wasm_bindgen]
pub fn ascon_seal_b64(key_b64: &str, nonce_b64: &str, ad: &[u8], pt: &[u8]) -> Result<String, JsValue> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let k: [u8; 16] = b64
        .decode(key_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?
        .try_into()
        .map_err(|_| JsValue::from_str("key must be 16 bytes"))?;
    let n: [u8; 16] = b64
        .decode(nonce_b64)
        .map_err(|e| JsValue::from_str(&e.to_string()))?
        .try_into()
        .map_err(|_| JsValue::from_str("nonce must be 16 bytes"))?;
    let (ct, tag) = ascon_aead128_encrypt(&k, &n, ad, pt);
    // Quick round-trip self-check
    debug_assert!(ascon_aead128_decrypt(&k, &n, ad, &ct, &tag).is_some());
    serde_json::to_string(&serde_json::json!({
        "ct_b64": b64.encode(ct),
        "tag_b64": b64.encode(tag),
    }))
    .map_err(|e| JsValue::from_str(&e.to_string()))
}
