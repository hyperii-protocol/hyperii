#![forbid(unsafe_code)]
//! Fuzz Harness 2: `HnxShortHeaderV3::decode` & Per-Path PN Reconstruction (`ADR-005`, `ADR-309`)

use hyperii_hnx::HnxShortHeaderV3;

pub fn fuzz_entry(data: &[u8]) {
    if data.len() < 16 {
        return;
    }
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&data[..16]);
    if let Ok(hdr) = HnxShortHeaderV3::decode(&raw) {
        let _full_pn = hdr.reconstruct_full_pn(1_000_000);
        let _nonce = hdr.build_aead_nonce(&[0x55; 12], 1_000_000);
    }
}
