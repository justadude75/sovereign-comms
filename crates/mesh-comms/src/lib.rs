//! `mesh-comms` — Baseline-Secure Post-Quantum Consumer Communications & Telecom Boilerplate.
//!
//! Built directly on `mesh-proto` and `mesh-edge`:
//! - **Identity:** Hybrid `Ed25519 + NIST FIPS 204 ML-DSA-65` + signed NIST FIPS 203 `ML-KEM-768`
//!   pre-keys + 60-digit Safety Numbers + Ascon-sealed local keyfiles.
//! - **Messaging & Voice:** 1-RTT PQ handshake, forward-secret symmetric chain ratchet with
//!   immediate zeroization, Post-Compromise Security (PCS) PQ re-keying, fixed-size block padding,
//!   wire-indistinguishable `LoopixPaced` cover frames, and replay-protected encrypted voice streams.
//! - **Constrained Radio / LoRa / Satellite:** RFC 9011 `51 B` SCHC tile fragmentation/reassembly.
//! - **Blind Relay:** Zero-plaintext store-and-forward relay keyed strictly by opaque mailbox IDs.

pub mod identity;
pub mod relay;
pub mod saas_relay;
pub mod session;
pub mod telecom;
pub mod tls;
pub mod ui;

pub use identity::*;
pub use relay::*;
pub use saas_relay::*;
pub use session::*;
pub use telecom::*;
pub use tls::*;
pub use ui::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn full_pq_consumer_comms_pcs_voice_schc_and_tamper_refusal() {
        let shutdown = Arc::new(AtomicBool::new(false));
        let addr = spawn_blind_relay("127.0.0.1:0", shutdown.clone()).unwrap();
        let client = RelayClient::new(addr);

        // 1. Provision Alice & Bob Hybrid PQ identities + verify matching 60-digit Safety Number
        let alice = DeviceIdentitySecret::generate("alice");
        let bob = DeviceIdentitySecret::generate("bob");
        let alice_pub = alice.public_bundle();
        let bob_pub = bob.public_bundle();
        assert!(alice_pub.verify() && bob_pub.verify());
        assert_eq!(
            compute_safety_number(&alice_pub.identity_vk, &bob_pub.identity_vk),
            compute_safety_number(&bob_pub.identity_vk, &alice_pub.identity_vk)
        );

        // Register on blind relay & confirm forged pre-key bundle is rejected fail-closed!
        client.register_prekey(&alice_pub).unwrap();
        client.register_prekey(&bob_pub).unwrap();
        let mut forged = bob_pub.clone();
        forged.prekey_kem_pk.bytes[0] ^= 0xFF;
        assert!(client.register_prekey(&forged).is_err());

        // 2. 1-RTT PQ Handshake + Forward-Secret Ratchet + Cover Traffic Indistinguishability
        let bob_fetched = client.lookup_by_label("bob").unwrap().unwrap();
        let (mut a_sess, init) = PqRatchetSession::initiate(&alice, &bob_fetched).unwrap();
        client
            .push(bob_fetched.mailbox_id, RelayEnvelope::Handshake(init))
            .unwrap();

        let msg1 = a_sess
            .encrypt(b"Meet at 19:00 UTC - confirm safety number", MessageKind::Text, false)
            .unwrap();
        let dummy = a_sess.encrypt_cover_dummy().unwrap();
        // Real message & cover dummy MUST have identical ciphertext length (fixed 256B padded block!)
        assert_eq!(msg1.ciphertext.len(), TEXT_PAD_BLOCK);
        assert_eq!(dummy.ciphertext.len(), TEXT_PAD_BLOCK);

        // PCS Live PQ Re-Keying on message 2!
        let msg2_pcs = a_sess
            .encrypt(b"Post-compromise FIPS-203 rekeyed message", MessageKind::Text, true)
            .unwrap();
        assert!(msg2_pcs.pcs_rekey_ct.is_some());

        client.push(bob_fetched.mailbox_id, RelayEnvelope::Message(msg1)).unwrap();
        client.push(bob_fetched.mailbox_id, RelayEnvelope::Message(dummy)).unwrap();
        client.push(bob_fetched.mailbox_id, RelayEnvelope::Message(msg2_pcs)).unwrap();

        // Bob fetches from blind relay with Hybrid PQ ownership proof & decrypts
        assert!(
            client.fetch_unauthenticated(bob.mailbox_id()).is_err(),
            "unauthenticated mailbox drain MUST be rejected fail-closed"
        );
        let inbox = client.fetch_authenticated(&bob).unwrap();
        assert_eq!(inbox.len(), 4);
        let mut b_sess = match &inbox[0] {
            RelayEnvelope::Handshake(h) => PqRatchetSession::accept(&bob, h).unwrap(),
            _ => panic!("expected handshake"),
        };
        let mut decoded = Vec::new();
        for env in &inbox[1..] {
            if let RelayEnvelope::Message(m) = env
                && let Some(pt) = b_sess.decrypt(&bob, m).unwrap()
            {
                decoded.push(String::from_utf8(pt).unwrap());
            }
        }
        assert_eq!(
            decoded,
            vec![
                "Meet at 19:00 UTC - confirm safety number",
                "Post-compromise FIPS-203 rekeyed message"
            ]
        );

        // 3. Real-Time Encrypted Voice Stream + Replay Rejection + Tamper Rejection
        let v_frame = VoicePayload {
            stream_id: 42,
            timestamp_ms: 1000,
            codec: "opus-20ms".into(),
            frame_bytes: vec![0xAA; 80],
        };
        let enc_v = seal_voice_frame(&mut a_sess, &v_frame).unwrap();
        assert_eq!(enc_v.ciphertext.len(), MEDIA_PAD_BLOCK);
        let dec_v = open_voice_frame(&mut b_sess, &bob, &enc_v).unwrap();
        assert_eq!(dec_v, v_frame);
        // Replay MUST fail closed!
        assert!(open_voice_frame(&mut b_sess, &bob, &enc_v).is_err());

        // 4. LoRa SF12 / Satellite `51 B` RFC 9011 SCHC Fragmentation + Out-of-Order Reassembly
        let lora_msg = a_sess
            .encrypt(b"SOS grid down - relay via LoRa SF12", MessageKind::Text, false)
            .unwrap();
        let mut tiles = fragment_for_lora_schc(&lora_msg, 7).unwrap();
        assert!(tiles.len() >= 6);
        tiles.reverse();
        let recovered_msg = reassemble_from_lora_schc(&tiles).unwrap();
        // Tampered ciphertext MUST fail Ascon-AEAD128 authentication!
        let mut tampered = recovered_msg.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(b_sess.decrypt(&bob, &tampered).is_err());
        let ok_lora = b_sess.decrypt(&bob, &recovered_msg).unwrap().unwrap();
        assert_eq!(ok_lora, b"SOS grid down - relay via LoRa SF12");

        shutdown.store(true, Ordering::Relaxed);
    }
}
