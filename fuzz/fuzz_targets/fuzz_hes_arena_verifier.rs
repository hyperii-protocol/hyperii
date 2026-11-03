#![forbid(unsafe_code)]
//! Fuzz Harness 1: `HesStructView` & `HesArenaVerifier` (`ADR-315` & `ADR-316`)

use hyperii_hes::{HesArenaVerifier, HesStructView};

pub fn fuzz_entry(data: &[u8]) {
    if data.len() < 24 {
        return;
    }
    if let Ok(view) = HesStructView::parse(data, 2) {
        if let Ok(mut verifier) = HesArenaVerifier::new(data, 24, 8) {
            if let Some(w0) = view.get_u64(0, 8) {
                let _ = verifier.resolve_forward_slice(8, w0);
            }
            if let Some(w1) = view.get_u64(1, 16) {
                let _ = verifier.resolve_forward_slice(16, w1);
            }
        }
    }
}
