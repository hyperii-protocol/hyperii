# Normative Index of Architectural Decision Records (`ADR-001` – `ADR-322`)

Every architectural decision in **HyperII v3.0 (`v3.0.0-FINAL`)** is backed by an executable implementation and automated regression test in this workspace.

## Part I: Core Architecture ADRs (`ADR-001` – `ADR-014`)

| ADR ID | Title | Normative Resolution | Implementation Crate & Symbol |
| :--- | :--- | :--- | :--- |
| **`ADR-001`** | Unified Sans-IO Core over Polyglot C-ABI | Single `#![forbid(unsafe_code)]` protocol core exposed via `#[repr(C)]` `hyperii_v3.h`. | `crates/hyperii-ffi/include/hyperii_v3.h` |
| **`ADR-002`** | Pure 256-Bit (32B) Self-Certifying HGEI Identity | `HGEI_bin_256` is a pure 32B BLAKE3 `derive_key` digest (`Bech32m` `hgei1...` in text). | `hyperii_crypto::HgeiV3` |
| **`ADR-003`** | `X-Wing` Hybrid PQ KEM + `MAHE` Per-Chunk `Bao` Verification | Split 1.2 KB PQ handshake flights into 1 KiB chunks with 64B `Bao` Merkle proofs verified pre-allocation. | `hyperii_crypto::MaheChunkPacket` |
| **`ADR-004`** | Forward-Secure `Tree-KES` Key Evolution | Binary-tree key evolution erasing past leaf seeds (`zeroize`) every 15 minutes. | `hyperii_crypto::TreeKesEngine` |
| **`ADR-005`** | 16-Byte Fixed `HNX v3` Short Header (+ 16B AEAD Tag) | Unifies `Flags: u8`, `Path_ID: u8`, `Key_Epoch_Lo: u16`, `DCID: u64`, `Truncated_PN: u32`. | `hyperii_hnx::HnxShortHeaderV3` |
| **`ADR-006`** | 4-Pool Class-Partitioned Credit Pools (`CPCP`) | Partition flow credits into `P0Control`, `P1RealtimeRpc`, `P2Interactive`, and `P3Bulk`. | `hyperii_hnx::ClassCreditPools` |
| **`ADR-007`** | Poly-Modal Wire Codec (`HES-Compact`, `HES-Aligned`, `HES-Columnar`) | Dynamically negotiate wire representation without changing `.hcs` application code. | `crates/hyperii-hes/src/lib.rs` |
| **`ADR-008`** | 5 Orthogonal HCS Interaction Dimensions | Replace 8 fragmented API styles with `GET`, `ACT`, `FLOW`, `SIGNAL`, and `SYNC`. | `hyperii_hcs::HcsVerb` |
| **`ADR-009`** | Bounded-DAG Promise Pipelining (`BADP`) | Chain dependent calls in a single network RTT using `PromiseRef(call_idx, field_tag)`. | `hyperii_hcs::validate_badp_pipeline` |
| **`ADR-010`** | Gravity-Pressure Greedy-Face Routing (`GP-GFR`) | 3-mode geometric + pressure routing escaping local voids without planar graph requirements. | `hyperii_hds_hnr::gp_gfr_select_next_hop` |
| **`ADR-011`** | Hybrid Logical-Physical Causal Clock (`HLC`) | Combine physical monotonic budgets with bounded causal HLC timestamps. | `hyperii_hnx::DualClockEnvelope` |
| **`ADR-012`** | `HCache` Zero-Trust Blind Edge Caching | Edge CDNs serve encrypted `Bao`-verified slices using `Cache_Key_Hash` without plaintext keys. | `hyperii_hnx::HCacheManifest` |
| **`ADR-013`** | `HCAP` Capability Tokens + `CCBF` Revocation | Stateless attenuated capabilities paired with 4-level Cascading Bloom Filter revocation. | `hyperii_crypto::HCapTokenV3` |
| **`ADR-014`** | `Tainted<T>` AI Prompt-Injection Guard & Dual-Signature `HITL` Gate | Compile-time type isolation for untrusted LLM/MCP inputs + hardware FIDO2/Passkey co-signing. | `hyperii_hcs::Tainted` |

## Part II: Deep Hardening & Seam-Resolution ADRs (`ADR-301` – `ADR-321`)

| ADR ID | Vulnerability / Seam Resolved | Normative Fix | Verification Test |
| :--- | :--- | :--- | :--- |
| **`ADR-301`** | Cross-Subsystem BLAKE3 KDF Collision | 9-entry `DomainContext` registry enforcing distinct ASCII contexts. | `test_tv1_pure_32b_hgei_and_bech32m` |
| **`ADR-302`** | Offline Signature Verification Failure After Key Erasure | Dual-Track Signing: `Tree-KES` for live sessions, long-term KEL keys for offline artifacts. | `test_tree_kes_forward_secrecy_and_offline_verification` |
| **`ADR-303`** | VM Snapshot Rollback AEAD Nonce Reuse | Hardware `VM-GenID` counter mixed into epoch ratchet; rollback triggers `EPOCH_DESYNC`. | `test_vm_genid_rollback_ratchet_uniqueness` |
| **`ADR-304`** | Unbounded KEL History Growth on IoT Nodes | 172-Byte witness co-signed `KelStateCheckpoint` pruning historical events in $O(1)$. | `KelStateCheckpoint::verify_structure` |
| **`ADR-305`** | 2-Hop Oscillation in `GP-GFR` Pressure Mode | Per-packet 64-bit `EdgeBloomTrail` + strictly decreasing potential requirement. | `test_gp_gfr_escapes_greedy_void_without_2hop_loop_adr305` |
| **`ADR-306`** | BLE Scan-Response Storm in Dense Crowds | BLE 5.4 `PAwR` deterministic subevent/slot hash (`H(Token || Subevent) mod Slots`). | `compute_ble_pawr_slot` |
| **`ADR-307`** | Birthday-Paradox Failure under 2D Random NATs | RFC 5780 4-class NAT matrix forbidding blind birthday probing when both sides are 2D random. | `test_rfc5780_nat_matrix_forbids_2d_birthday_probing` |
| **`ADR-308`** | Head-of-Line Blocking on Mesh Relays | 1 KiB Sub-Chunk Deficit Round-Robin (`DrrRelayScheduler`) preemption. | `test_drr_1kib_relay_preempts_jumbo_bulk_flow` |
| **`ADR-309`** | Multipath Anti-Replay Drop Storm & AEAD Nonce Desync | Explicit `Path_ID: u8` per-path PN space + $\pm 2^w$ trial decryption window. | `test_tv2_hnx_short_header_16b_and_aead_nonce` |
| **`ADR-310`** | Split-Brain Duplicate Execution on Retry | `FLIP` monotonic `fencing_token: u64` + `InFlightWaiters` request coalescing. | `test_flip_fencing_blocks_zombie_writes_and_coalesces_retries` |
| **`ADR-311`** | Bulk Upload Starving Real-Time RPC Credits | 4 isolated credit pools (`P0..P3`) with non-borrowable `P0`/`P1` minimums. | `test_cpcp_4_pool_isolation_prevents_p1_starvation` |
| **`ADR-312`** | GC Finalizer Use-After-Free & N-API Signature Mismatch | Global `LockFreeSlabPool` (`hyperii_arc_buf_t`) + 3-arg `hyperii_arc_buf_napi_finalizer`. | `test_arc_buf_outlives_conn_and_3arg_napi_finalizer_adr312` |
| **`ADR-313`** | Partial State Corruption on FFI Fault | `ConnTransactionState` poison latch returning `HYPERII_ERR_STATE_POISONED (-99)`. | `ConnTransactionState::enter` |
| **`ADR-314`** | Re-Entrant Callback Deadlock Across FFI | Zero callbacks during `ingest_batch`; returns `HYPERII_EVT_*` bitmask post-unlock. | `hyperii_conn_ingest_batch` |
| **`ADR-315`** | Malicious Overlapping Offset DAG Amplification | `HesArenaVerifier` monotonic `high_water_mark` cursor ($O(1)$ per field). | `test_tv3_hes_aligned_struct_view_and_monotonic_verifier` |
| **`ADR-316`** | Schema Evolution Breaking Fixed Zero-Copy Structs | 64-bit `presence_mask` header + `slot_count` bounds check for unknown trailing fields. | `HesStructView::parse` |
| **`ADR-317`** | Unaligned SIMD Tensor Faults | Mandatory 64-byte cache-line alignment check (`verify_soa_column`) for `HES-Columnar`. | `test_soa_64b_aligned_columns_adr317` |
| **`ADR-318`** | Cyclic Promise Graph Infinite Loop (`BADP`) | Strict topological rule (`call_idx < current_step_idx`) + `MAX_PIPELINE_NODES = 16`. | `test_badp_rejects_cycles_and_accepts_dag_adr318` |
| **`ADR-319`** | Cross-Organization Trace-ID Correlation Leak | Keyed BLAKE3 trace-ID forking across untrusted `HGEI` trust boundaries. | `test_tv4_cross_domain_trace_forking` |
| **`ADR-320`** | Viral HLC Clock-Push Killing Valid Deadlines | Decoupled `remaining_budget_us: u32` (monotonic) from `causal_hlc: u64` (500ms drift cap). | `test_dual_clock_rejects_viral_hlc_drift_without_killing_deadlines` |
| **`ADR-321`** | Post-Partition Reconnect Thundering Herd | Decorrelated exponential jitter keyed by `HGEI` (`compute_decorrelated_jitter_ms`). | `compute_decorrelated_jitter_ms` |
| **`ADR-322`** | Cross-Domain Trace Deanonymization & Call-Graph Leakage | `HmacTraceForker` blinded trace IDs under keyed BLAKE3 derivation (`hyperii.trace.fork.v3`). | `HmacTraceForker::fork_trace_id` |
