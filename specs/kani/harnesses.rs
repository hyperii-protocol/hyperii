//! # Kani Rust Verifier — Bounded Model Checking Harnesses (`specs/kani/harnesses.rs`)
//!
//! Proves absence of panics, integer overflows, and out-of-bounds slice accesses
//! for arbitrary symbolic inputs across `HesArenaVerifier` (`ADR-315`) and
//! `HnxShortHeaderV3` (`ADR-005` / `ADR-309`).

#[cfg(kani)]
mod kani_proofs {
    use hyperii_hes::{HesArenaVerifier, HesStructView};
    use hyperii_hnx::HnxShortHeaderV3;

    #[kani::proof]
    fn proof_hnx_short_header_roundtrip_never_panics() {
        let raw: [u8; 16] = kani::any();
        if let Ok(decoded) = HnxShortHeaderV3::decode(&raw) {
            let mut reencoded = [0u8; 16];
            decoded.encode(&mut reencoded);
            let decoded_again = HnxShortHeaderV3::decode(&reencoded).unwrap();
            assert_eq!(decoded, decoded_again);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_hes_monotonic_verifier_never_out_of_bounds() {
        let buf: [u8; 32] = kani::any();
        let fixed_end: usize = kani::any();
        kani::assume(fixed_end <= buf.len());
        if let Ok(mut verifier) = HesArenaVerifier::new(&buf, fixed_end, 4) {
            let ptr_offset: usize = kani::any();
            let raw_ptr_word: u64 = kani::any();
            kani::assume(ptr_offset <= fixed_end);
            if let Ok(slice) = verifier.resolve_forward_slice(ptr_offset, raw_ptr_word) {
                assert!(slice.len() <= buf.len());
                assert!(verifier.high_water_mark() <= buf.len());
            }
        }
    }
}
