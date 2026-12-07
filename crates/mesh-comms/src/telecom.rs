//! Telecommunications Framing: Low-Latency Encrypted Voice Frames & `51 B` LoRa/Sat SCHC Mode.
//!
//! - **Encrypted Voice Stream (`VoicePacket`):** Encapsulates 20 ms Opus/Codec2 audio frames inside
//!   fixed `1024 B` Ascon-AEAD128 ratcheted `MessageKind::VoiceFrame` envelopes with anti-replay.
//! - **Constrained Radio / Satellite / LoRa SF12 Transport:** Splits any encrypted `EncryptedMessage`
//!   into `<= 51 B` RFC 9011 SCHC tiles via `mesh-edge` and reassembles out-of-order with MIC check.

use crate::identity::DeviceIdentitySecret;
use crate::session::{EncryptedMessage, MessageKind, PqRatchetSession};
use anyhow::Result;
use mesh_edge::{LORA_SF12_MTU, SchcTile, schc_fragment, schc_reassemble};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VoicePayload {
    pub stream_id: u32,
    pub timestamp_ms: u64,
    pub codec: String,
    pub frame_bytes: Vec<u8>,
}

/// Seal a real-time 20 ms voice codec frame into a fixed `1024 B` ratcheted PQ-E2EE envelope.
pub fn seal_voice_frame(
    session: &mut PqRatchetSession,
    voice: &VoicePayload,
) -> Result<EncryptedMessage> {
    let raw = bincode::serialize(voice)?;
    session.encrypt(&raw, MessageKind::VoiceFrame, false)
}

/// Decrypt and authenticate an incoming encrypted voice frame (rejects replays & tampered bytes).
pub fn open_voice_frame(
    session: &mut PqRatchetSession,
    local: &DeviceIdentitySecret,
    msg: &EncryptedMessage,
) -> Result<VoicePayload> {
    anyhow::ensure!(
        msg.kind == MessageKind::VoiceFrame,
        "expected VoiceFrame envelope"
    );
    let raw = session
        .decrypt(local, msg)?
        .ok_or_else(|| anyhow::anyhow!("unexpected cover dummy in voice stream"))?;
    Ok(bincode::deserialize(&raw)?)
}

/// Fragment an encrypted message into `<= 51 B` RFC 9011 SCHC tiles for LoRa SF12 / satellite links.
pub fn fragment_for_lora_schc(msg: &EncryptedMessage, dtag: u8) -> Result<Vec<SchcTile>> {
    let raw = bincode::serialize(msg)?;
    schc_fragment(2, dtag, &raw, LORA_SF12_MTU)
}

/// Reassemble out-of-order `51 B` SCHC tiles back into an `EncryptedMessage` with MIC verification.
pub fn reassemble_from_lora_schc(tiles: &[SchcTile]) -> Result<EncryptedMessage> {
    let raw = schc_reassemble(tiles)?;
    Ok(bincode::deserialize(&raw)?)
}
