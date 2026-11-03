# HyperII v3.0 — Continuous Structure-Aware Fuzzing Suite (`fuzz/`)

This directory contains the `libFuzzer` / `cargo-fuzz` harnesses exercising all untrusted wire-parsing and contract-compilation entrypoints in HyperII v3.0:

1. **`fuzz_hes_arena_verifier.rs`**: Feeds arbitrary untrusted byte slices into `HesStructView::parse` and `HesArenaVerifier::resolve_forward_slice` (`ADR-315` & `ADR-316`), verifying that overlapping, backward, or out-of-bounds relative offsets never panic or read out of bounds.
2. **`fuzz_hnx_short_header.rs`**: Feeds arbitrary 16-byte headers into `HnxShortHeaderV3::decode` and `reconstruct_full_pn` (`ADR-005` & `ADR-309`).
3. **`fuzz_mahe_chunk_packet.rs`**: Feeds arbitrary network datagrams into `MaheChunkPacket::from_wire_bytes` and `verify_chunk` (`ADR-003`).
4. **`fuzz_hcs_contract_parser.rs`**: Feeds arbitrary UTF-8 strings and promise graphs into `parse_hcs_contract` and `validate_badp_pipeline` (`ADR-318`).
