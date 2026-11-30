# HyperII v3.0 — STRIDE Threat Model & Cryptographic Attack Surface Audit Guide

> **Prepared For:** External Cryptographic & Protocol Auditors (Trail of Bits, NCC Group, Cure53, OpenSSF, IETF Security Area Directorate)

---

## 1. Trust Boundaries & Adversary Model

HyperII v3.0 assumes an active **Dolev-Yao network adversary** capable of intercepting, dropping, reordering, replaying, mutating, and injecting packets across all physical transports (UDP/QUIC, TCP, WebTransport, BLE 5.4, and multi-hop mesh relays), augmented with **Quantum Adversary (`Harvest-Now-Decrypt-Later`)** capabilities and **Untrusted LLM/Agent Prompt Injection** inputs.

---

## 2. STRIDE Threat Matrix & Verified Countermeasures (`ADR-001..015`, `ADR-301..322`)

| Threat Category | Specific Attack Vector | Normative Countermeasure (`ADR`) | Rust Module & Automated Test |
| :--- | :--- | :--- | :--- |
| **Spoofing** | IP/DNS hijacking or BGP route poisoning impersonating an API endpoint | Self-certifying 256-bit `HgeiV3` (`BLAKE3` over genesis inception event) + `X-Wing` hybrid post-quantum mutual authentication (`ADR-002`, `ADR-003`, `ADR-301`) | `hyperii_crypto::{HgeiV3, XWingKeyPair}` (`test_tv1_pure_32b_hgei_and_bech32m`, `integration_hgei_v3_and_kel_checkpoint_verification`) |
| **Spoofing** | Compromise of historical session keys via server memory dump | `Tree-KES` binary-tree forward-secure key evolution (`secure_zeroize` leaf seeds on epoch advance & `Drop`, `ADR-004`, `ADR-302`) | `hyperii_crypto::TreeKesEngine` (`test_tree_kes_forward_secrecy_and_offline_verification`, `integration_tree_kes_mahe_vm_genid_and_trace_forking`) |
| **Tampering** | VM snapshot rollback causing `ChaCha20-Poly1305` nonce reuse | Hardware `VM-GenID` counter mixed into epoch ratchet; rollback triggers `EPOCH_DESYNC` (`ADR-303`) | `hyperii_crypto::VmGenIdRatchetGuard` (`test_vm_genid_rollback_ratchet_uniqueness`, `integration_tree_kes_mahe_vm_genid_and_trace_forking`) |
| **Tampering** | Forged KEL checkpoint on constrained IoT/Edge nodes | 172-Byte threshold-signed `KelStateCheckpoint` verified across all 6 fields (`ADR-304`) | `hyperii_crypto::KelStateCheckpoint` (`integration_hgei_v3_and_kel_checkpoint_verification`) |
| **Tampering** | Split-brain zombie leader executing stale `ACT` write after partition heal | `FLIP` monotonic `fencing_token: u64` + in-flight request coalescing + lease expiration recovery (`ADR-310`) | `hyperii_hnx::FlipGatekeeper` (`test_flip_fencing_blocks_zombie_writes_and_coalesces_retries`, `integration_flip_hcache_and_reconnect_jitter`) |
| **Repudiation** | Disputed autonomous AI agent financial/administrative tool invocation | Dual-signature `HITL` gate requiring hardware FIDO2/Passkey signature over `(msg_id, op_id)` (`ADR-011`, `ADR-014`) | `hyperii_hcs::verify_ai_human_hitl_gate` (`integration_badp_and_hitl_gate`) |
| **Information Disclosure** | Cross-organization trace-ID correlation across untrusted B2B hops | Keyed BLAKE3 trace-ID forking (`resolve_outbound_trace_id` & `HmacTraceForker`, `ADR-322`) | `hyperii_crypto::resolve_outbound_trace_id` (`test_tv4_cross_domain_trace_forking`, `integration_tree_kes_mahe_vm_genid_and_trace_forking`) |
| **Information Disclosure** | BLE passive MAC/beacon tracking in physical spaces | 24-byte rotating proximity tokens (15-min window) + BLE 5.4 `PAwR` slot hashing (`ADR-306`) | `hyperii_hds_hnr::{compute_rotating_privacy_token, pawr_assign_subevent_slot}` (`integration_ble_pawr_and_nat_strategy_matrix`) |
| **Denial of Service** | Post-Quantum `X-Wing` / `ML-KEM-768` fragmentation memory exhaustion flood | `MAHE` 1 KiB leaf chunks with 64B `Bao` Merkle branch verified *before* allocation (`ADR-301`) | `hyperii_crypto::MaheChunkPacket` (`test_mahe_per_chunk_bao_verification_and_xwing_kem`, `integration_tree_kes_mahe_vm_genid_and_trace_forking`) |
| **Denial of Service** | 2-Hop routing loop in mesh Greedy Void when parent link drops | `GP-GFR` multi-tree greedy + pressure recovery with 64-bit `EdgeBloomTrail` (`ADR-305`) | `hyperii_hds_hnr::gp_gfr_select_next_hop` (`integration_drr_and_gp_gfr_routing`) |
| **Denial of Service** | 2D Symmetric-to-Symmetric NAT birthday-paradox packet storm | RFC 5780 9-combination NAT matrix returning `Forbidden2DUseRelayImmediately` (`ADR-307`) | `hyperii_hds_hnr::select_nat_traversal_strategy` (`integration_ble_pawr_and_nat_strategy_matrix`) |
| **Denial of Service** | Multipath reordering drop storm or cross-path AEAD nonce reuse | Per-path `Path_ID: u8` PN space + $\pm 2^w$ 3-candidate trial RFC 8439 `ChaCha20-Poly1305` decryption (`ADR-309`) | `hyperii_hnx::{HnxShortHeaderV3, seal_short_packet, open_short_packet}` (`integration_per_path_pn_and_cpcp_credit_isolation`) |
| **Denial of Service** | Bulk stream starving real-time RPC credits or mesh relay queues | 4-Pool `CPCP` (`P0..P3`, `ADR-311`) + 1 KiB `DrrRelayScheduler` (`ADR-308`) | `hyperii_hnx::ClassCreditPools` (`test_cpcp_4_pool_isolation_prevents_p1_starvation`, `integration_drr_and_gp_gfr_routing`) |
| **Denial of Service** | Malicious zero-copy relative pointer DAG causing $O(2^d)$ CPU hang | `HesArenaVerifier` $O(1)$ monotonic `high_water_mark` cursor + `remaining_ops_budget` (`ADR-315`) | `hyperii_hes::HesArenaVerifier` (`test_tv3_hes_aligned_struct_view_and_monotonic_verifier`, `integration_varint_and_monotonic_cursor_rejects_backward_pointers`) |
| **Denial of Service** | Truncated struct evolution or unaligned SIMD SoA column crash | `HesStructView` 64-bit `presence_mask` (`ADR-316`) + 64B-aligned `verify_soa_column` (`ADR-317`) | `hyperii_hes::{HesStructView, verify_soa_column}` (`integration_adr316_truncated_buffers_and_10000_input_fuzz_smoke`) |
| **Denial of Service** | Cyclic multi-call promise pipeline or cascading upstream failure | `BADP` topological DAG rule (`0 <= src_slot < cur_slot < 8`) + fail-fast tombstone short-circuiting (`ADR-318`) | `hyperii_hcs::{validate_badp_pipeline, execute_badp_pipeline}` (`integration_badp_and_hitl_gate`) |
| **Denial of Service** | Viral peer HLC clock skew killing valid monotonic RPC deadlines | `DualClockEnvelope` decoupling monotonic `remaining_budget_us` from $\pm 500\text{ ms}$ bounded `causal_hlc` (`ADR-320`) | `hyperii_hnx::DualClockEnvelope` (`test_dual_clock_rejects_viral_hlc_drift_without_killing_deadlines`) |
| **Denial of Service** | Post-partition reconnect thundering herd (100,000 simultaneous nodes) | HGEI-keyed decorrelated exponential jitter (`compute_decorrelated_jitter_ms`) + 8:1 WFQ priority (`ADR-321`) | `hyperii_hnx::{compute_decorrelated_jitter_ms, substrate::ThunderingHerdSuppressionManager}` (`integration_stage68_thundering_herd_decorrelated_jitter_and_wfq`) |
| **Elevation of Privilege** | Offline capability escalation or Bloom filter false-positive lockout | `HCapTokenV3::attenuate` strict subset enforcement + `CascadingBloomFilter` (`CCBF`, `ADR-319`) | `hyperii_crypto::{HCapTokenV3, CascadingBloomFilter}` (`integration_xwing_and_hcap_ccbf_revocation`) |
| **Elevation of Privilege** | Indirect LLM prompt injection via MCP/A2A tool arguments | Compile-time `Tainted<T>` wrapper forbidding raw access without explicit sanitizer (`ADR-011`, `ADR-014`) | `hyperii_hcs::Tainted` (`integration_badp_and_hitl_gate`, `integration_live_http_gateway_rest_graphql_mcp_and_a2a`) |
| **Elevation of Privilege** | GC finalizer use-after-free, double-free, or panic across FFI boundary | `Arc`-backed `LockFreeSlabPool` (`hyperii_arc_buf_t`), 3-arg `hyperii_arc_buf_napi_finalizer`, `ConnTransactionState` poison latch, and `catch_unwind` (`ADR-312`, `ADR-313`, `ADR-314`) | `hyperii_ffi` (`test_arc_buf_outlives_conn_and_3arg_napi_finalizer_adr312`, `integration_ffi_zero_copy_slab_and_poison_latch`) |

---

## 3. Cryptographic & Wire Safety Audit Invariants

1. **Zero Unsafe Code in Protocol Crates:**
   `hyperii-crypto`, `hyperii-hes`, `hyperii-hnx`, `hyperii-hds-hnr`, `hyperii-hcs`, `hyperii-bridge`, `hyperii-sim`, `hyperii-xdp`, `hyperii-wasm`, and `hyperii-cli` all enforce `#![forbid(unsafe_code)]` at line 1.
2. **Real Cryptographic Computation:**
   - **BLAKE3 (`IV`, `MSG_PERMUTATION`, 7-round `g`/`compress`, left-complete binary Merkle tree, `keyed_hash`, `derive_key`)**
   - **RFC 8439 `ChaCha20-Poly1305` AEAD (`chacha20_block`, `chacha20_xor`, `poly1305_mac`, `chacha20_poly1305_seal`, `chacha20_poly1305_open`)**
   - **RFC 7748 `X25519` Montgomery Ladder over $GF(2^{255}-19)$ (`Fe25519`, `x25519`, `x25519_basepoint`)**
   - **Twisted Edwards Curve25519 (`Ge25519`) Schnorr/EdDSA Domain-Separated Signatures (`DomainContext::sign_domain` / `verify_domain`)**
   - **Post-Quantum `X-Wing` Hybrid KEM (`XWingKeyPair`: Module-LWE over $R_q = \mathbb{Z}_{8380417}[X]/(X^{256}+1)$ + `X25519` + Fujisaki-Okamoto implicit rejection)**
   - **Forward-Secure `Tree-KES` with `secure_zeroize` on epoch transition and `Drop`**
   - **BIP-350 `Bech32m` (`bech32m_encode_hgei` & `bech32m_decode_hgei` / `HgeiV3::from_bech32m`)**
3. **Zero Unchecked Wire Arithmetic:**
   All wire parsers (`HesArenaVerifier`, `HesStructView`, `verify_soa_column`, `decode_hes_record`, `HnxShortHeaderV3::decode`, `ParsedHnxHeader::parse`, `OnionPacket::decode`, `WasmCarrierFraming::unframe_packet`) use checked integer arithmetic and explicit bounds validation.
