#![forbid(unsafe_code)]
//! Fuzz Harness 3: `MaheChunkPacket` Pre-Allocation Bao Merkle Verification (`ADR-003`)

use hyperii_crypto::MaheChunkPacket;

pub fn fuzz_entry(data: &[u8]) {
    if let Ok(pkt) = MaheChunkPacket::from_wire_bytes(data) {
        let _ = pkt.verify_chunk();
    }
}
