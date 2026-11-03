## Summary of Changes

- **Affected Layer / Crate:** (`hyperii-crypto` | `hyperii-hes` | `hyperii-hnx` | `hyperii-hds-hnr` | `hyperii-hcs` | `hyperii-ffi` | `hyperii-bridge` | `hyperii-sim` | `hyperii-cli`)
- **Related ADR(s):** (`ADR-xxx`)

## Conformance & Verification Checklist

- [ ] `#![forbid(unsafe_code)]` preserved across all non-FFI crates
- [ ] `cargo test --workspace` passes with 0 warnings
- [ ] `cargo run --release --bin hyperii -- verify-vectors` passes `TV-1..TV-4`
- [ ] `cargo run --release --bin hyperii -- sim 42 5000` holds all safety invariants
- [ ] Signed-off-by DCO 1.1 trailer included
