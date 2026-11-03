#![forbid(unsafe_code)]
//! Fuzz Harness 4: HCS v3 Contract Parser & Linter

use hyperii_hcs::{lint_hcs_contract, parse_hcs_contract};

pub fn fuzz_entry(data: &[u8]) {
    if let Ok(s) = core::str::from_utf8(data) {
        if let Ok(ast) = parse_hcs_contract(s) {
            let _ = lint_hcs_contract(&ast);
        }
    }
}
