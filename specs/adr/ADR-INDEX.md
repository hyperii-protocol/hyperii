# Normative Index of Architectural Decision Records (`ADR-001` – `ADR-358`)

Every architectural decision in **HyperII v3.0 (`v3.0.0-FINAL`)** is backed by an executable `#![forbid(unsafe_code)]` implementation (with `unsafe` restricted strictly to the `hyperii-ffi` C-ABI boundary) and an automated adversarial regression test in this workspace.

## Part I: Core Architecture ADRs (`ADR-001` – `ADR-015`)

| ADR ID | Title | Normative Resolution | Implementation Crate & Symbol |
| :--- | :--- | :--- | :--- |
| **`ADR-001`** | Unified Sans-IO Core over Polyglot C-ABI | Single `#![forbid(unsafe_code)]` protocol core exposed via `#[repr(C)]` `hyperii_v3.h`. | `crates/hyperii-ffi/include/hyperii_v3.h` |
| **`ADR-002`** | Pure 256-Bit (32B) Self-Certifying HGEI Identity | `HGEI_bin_256` is a pure 32B BLAKE3 `derive_key` digest (`Bech32m` `hgei1...` in text). | `hyperii_crypto::HgeiV3` |
| **`ADR-003`** | `X-Wing` Hybrid PQ KEM + `MAHE` Per-Chunk `Bao` Verification | Split post-quantum handshake flights into 1 KiB chunks with 64B `Bao` Merkle proofs verified pre-allocation. | `hyperii_crypto::{XWingKeyPair, MaheChunkPacket}` |
| **`ADR-004`** | Forward-Secure `Tree-KES` Key Evolution & eBPF/XDP Offload | Binary-tree key evolution erasing past leaf seeds (`Drop` zeroize) + line-rate eBPF/XDP short-header steering. | `hyperii_crypto::TreeKesEngine`, `hyperii_xdp::XdpFilterEngine` |
| **`ADR-005`** | 16-Byte Fixed `HNX v3` Short Header (+ 16B RFC 8439 AEAD Tag) | Unifies `Flags: u8`, `Path_ID: u8`, `Key_Epoch_Lo: u16`, `DCID: u64`, `Truncated_PN: u32` (32B total overhead). | `hyperii_hnx::HnxShortHeaderV3` |
| **`ADR-006`** | 4-Pool Class-Partitioned Credit Pools (`CPCP`) | Partition flow credits into `P0Control`, `P1RealtimeRpc`, `P2Interactive`, and `P3Bulk`. | `hyperii_hnx::ClassCreditPools` |
| **`ADR-007`** | Poly-Modal Wire Codec (`Compact`, `Aligned`, `Deterministic`, `Text`) | Dynamically negotiate wire representation (`0x01..0x04`) without changing `.hcs` application code. | `hyperii_hes::HesProfile` |
| **`ADR-008`** | 8 Orthogonal HCS Interaction Primitives | Replace 8 fragmented API styles with `get`, `get watch`, `act`, `act task`, `flow`, `signal`, `blob`, `sync`. | `hyperii_hcs::HcsVerb` |
| **`ADR-009`** | Bounded-DAG Promise Pipelining (`BADP`) | Chain dependent calls in a single network RTT using `PipeRef(src_slot, field_tag_path)`. | `hyperii_hcs::{validate_badp_pipeline, execute_badp_pipeline}` |
| **`ADR-010`** | Gravity-Pressure Greedy-Fallback Routing (`GP-GFR`) | Multi-tree geometric + pressure routing escaping local voids with 64-bit `EdgeBloomTrail`. | `hyperii_hds_hnr::gp_gfr_select_next_hop` |
| **`ADR-011`** | AI Action Governance & Dual-Clock Causal Envelope | Hardware FIDO2/Passkey HITL co-signature + monotonic budget decoupled from bounded causal HLC. | `hyperii_hcs::verify_ai_human_hitl_gate`, `hyperii_hnx::DualClockEnvelope` |
| **`ADR-012`** | `HCache` Zero-Trust Blind Edge Caching | Edge CDNs serve encrypted `Bao`-verified slices using `Cache_Key_Hash` without plaintext keys. | `hyperii_hnx::{HCacheManifest, HCacheEngine}` |
| **`ADR-013`** | `HCAP` Capability Tokens + `CCBF` Revocation | Stateless attenuated capabilities paired with Cascading Bloom Filter revocation. | `hyperii_crypto::{HCapTokenV3, CascadingBloomFilter}` |
| **`ADR-014`** | `Tainted<T>` AI Prompt-Injection Guard & Dual-Signature `HITL` Gate | Compile-time type isolation for untrusted LLM/MCP inputs + hardware FIDO2/Passkey co-signing. | `hyperii_hcs::{Tainted, verify_ai_human_hitl_gate}` |
| **`ADR-015`** | High-Throughput Circular Span Telemetry (`HlogRingBuffer`) | Bounded lock-free circular ring buffer with native OTLP v1 batch export and Merkle batch digests. | `hyperii_bridge::telemetry::HlogRingBuffer` |

## Part II: Adversarial Resilience & Seam-Resolution ADRs (`ADR-301` – `ADR-322`)

| ADR ID | Vulnerability / Seam Resolved | Normative Fix | Verification Test |
| :--- | :--- | :--- | :--- |
| **`ADR-301`** | Post-Quantum Handshake Amplification & Cross-Subsystem KDF Collision | `MAHE` 1 KiB leaf chunks with 64B `Bao` Merkle branch verified *before* allocation + 9-entry `DomainContext` registry. | `test_mahe_per_chunk_bao_verification_and_xwing_kem`, `integration_tree_kes_mahe_vm_genid_and_trace_forking` |
| **`ADR-302`** | Offline Signature Verification Failure After Key Erasure | `Tree-KES` binary-tree forward-secure key evolution (`secure_zeroize` on past epochs & `Drop`) + `verify_leaf_against_root`. | `test_tree_kes_forward_secrecy_and_offline_verification`, `integration_tree_kes_mahe_vm_genid_and_trace_forking` |
| **`ADR-303`** | VM Snapshot Rollback AEAD Nonce Reuse | Hardware `VM-GenID` counter mixed into epoch ratchet (`VmGenIdRatchetGuard`); rollback triggers `EPOCH_DESYNC`. | `test_vm_genid_rollback_ratchet_uniqueness`, `integration_tree_kes_mahe_vm_genid_and_trace_forking` |
| **`ADR-304`** | Unbounded KEL History Growth on Constrained Edge/IoT Nodes | 172-Byte threshold witness co-signed `KelStateCheckpoint` pruning historical events in $O(1)$. | `integration_hgei_v3_and_kel_checkpoint_verification` |
| **`ADR-305`** | 2-Hop Oscillation in `GP-GFR` Pressure Recovery Mode | Per-packet 64-bit `EdgeBloomTrail` + strictly decreasing void exit distance requirement. | `integration_drr_and_gp_gfr_routing` |
| **`ADR-306`** | BLE Scan-Response Collision Storm & MAC Tracking | BLE 5.4 `PAwR` deterministic subevent slot hash (`pawr_assign_subevent_slot`) + 15-min 24B privacy token. | `integration_ble_pawr_and_nat_strategy_matrix` |
| **`ADR-307`** | Birthday-Paradox Port-Spray under 2D Random Symmetric NATs | RFC 5780 9-combination NAT matrix (`select_nat_traversal_strategy`) returning `Forbidden2DUseRelayImmediately`. | `integration_ble_pawr_and_nat_strategy_matrix` |
| **`ADR-308`** | Head-of-Line Blocking on Mesh & Oblivious Relays | 1 KiB Sub-Chunk Deficit Round-Robin (`DrrRelayScheduler`) preemption (`< 1 ms` control latency). | `integration_drr_and_gp_gfr_routing`, `integration_stage72_drr_1kib_preemptive_scheduling_under_bulk_flood` |
| **`ADR-309`** | Multipath Anti-Replay Drop Storm & AEAD Nonce Desync | Explicit `Path_ID: u8` per-path PN space + $\pm 2^w$ 3-candidate trial RFC 8439 ChaCha20-Poly1305 decryption. | `test_tv2_hnx_short_header_16b_and_aead_nonce`, `integration_per_path_pn_and_cpcp_credit_isolation` |
| **`ADR-310`** | Split-Brain Duplicate Execution & Zombie Leader Writes | `FLIP` monotonic `fencing_token: u64`, in-flight retry coalescing, parameter digest binding, and lease expiration recovery. | `test_flip_fencing_blocks_zombie_writes_and_coalesces_retries`, `integration_flip_hcache_and_reconnect_jitter` |
| **`ADR-311`** | Bulk Upload Starving Real-Time RPC Credits | 4 isolated `CPCP` credit pools (`P0Control=256KiB`, `P1RealtimeRpc=4MiB`, `P2Interactive=8MiB`, `P3Bulk=16MiB`; `48KiB` Micro). | `test_cpcp_4_pool_isolation_prevents_p1_starvation`, `integration_per_path_pn_and_cpcp_credit_isolation` |
| **`ADR-312`** | GC Finalizer Use-After-Free & N-API Signature Mismatch | `Arc`-backed `LockFreeSlabPool` (`hyperii_arc_buf_t`) outliving `hyperii_conn_t` + 3-arg `hyperii_arc_buf_napi_finalizer`. | `test_arc_buf_outlives_conn_and_3arg_napi_finalizer_adr312`, `integration_ffi_zero_copy_slab_and_poison_latch` |
| **`ADR-313`** | Partial State Corruption or Unwinding Panic Across FFI | `ConnTransactionState` poison latch + `catch_unwind` across all `extern "C"` exports returning `HYPERII_ERR_STATE_POISONED (-99)`. | `integration_ffi_zero_copy_slab_and_poison_latch` |
| **`ADR-314`** | Re-Entrant Callback Deadlock Across FFI | Zero callbacks during `ingest_batch`/`egress_batch`/`on_timeout`; returns `HYPERII_EVT_*` bitmask post-unlock. | `integration_ffi_zero_copy_slab_and_poison_latch` |
| **`ADR-315`** | 256B -> 34 GiB Zero-Copy DAG Pointer-Aliasing Bomb | `HesArenaVerifier` monotonic `high_water_mark` cursor ($O(1)$ per slice) + `remaining_ops_budget`. | `test_tv3_hes_aligned_struct_view_and_monotonic_verifier`, `integration_varint_and_monotonic_cursor_rejects_backward_pointers` |
| **`ADR-316`** | Schema Evolution Breaking Fixed Zero-Copy Structs | 64-bit `presence_mask` in Word 0 (`HesStructView::parse`) distinguishing absent fields (`None`) from explicit zero (`Some(0)`). | `integration_adr316_truncated_buffers_and_10000_input_fuzz_smoke` |
| **`ADR-317`** | Unaligned or Overlapping SIMD Tensor Columns | Mandatory 64-byte cache-line alignment & non-overlap check (`verify_soa_column` at `0x0040`, `0x1F80`, `0x2F40`). | `test_soa_64b_aligned_columns_adr317`, `integration_hes_compact_projection_and_soa_alignment` |
| **`ADR-318`** | Cyclic Promise Graph & Upstream Error Cascade (`BADP`) | Strict topological rule (`0 <= src_slot < cur_slot < 8`), `<= 64 KiB` arena cap, and fail-fast tombstone short-circuiting. | `integration_badp_and_hitl_gate` |
| **`ADR-319`** | Capability Escalation & Revocation False-Positive Lockout | Strict subset attenuation in `HCapTokenV3::attenuate` + `CascadingBloomFilter` (`CCBF`) revocation. | `integration_xwing_and_hcap_ccbf_revocation` |
| **`ADR-320`** | Viral HLC Clock-Push Killing Valid Deadlines | Decoupled `remaining_budget_us: u32` (monotonic) from `causal_hlc: u64` ($\pm 500\text{ ms}$ hard drift rejection). | `test_dual_clock_rejects_viral_hlc_drift_without_killing_deadlines`, `integration_flip_hcache_and_reconnect_jitter` |
| **`ADR-321`** | Post-Partition Reconnect Thundering Herd | Decorrelated exponential jitter keyed by `HGEI` (`compute_decorrelated_jitter_ms`) + 8:1 WFQ resumption priority. | `integration_flip_hcache_and_reconnect_jitter`, `integration_stage68_thundering_herd_decorrelated_jitter_and_wfq` |
| **`ADR-322`** | Cross-Domain Trace Deanonymization & Call-Graph Leakage | Keyed BLAKE3 trace-ID forking (`resolve_outbound_trace_id` & `HmacTraceForker`) across untrusted `HGEI` boundaries. | `test_tv4_cross_domain_trace_forking`, `integration_tree_kes_mahe_vm_genid_and_trace_forking` |

## Part III: Subsystem & Conformance Gate ADRs (`ADR-323` – `ADR-358`)

| ADR ID | Subsystem & Conformance Gate | Implementation Module | Verification Test |
| :--- | :--- | :--- | :--- |
| **`ADR-323`** | Succinct Zero-Knowledge Tool Receipt (`CONF-021`) | `hyperii_hcs::zk_receipt` | `integration_stage37_zk_private_financial_credit_risk_evaluation` |
| **`ADR-324`** | Cross-Cloud Anycast Peering & Lease Fencing (`CONF-022`) | `hyperii_hds_hnr::federation` | `integration_stage38_cross_cloud_lease_fencing_and_pruning` |
| **`ADR-325`** | Hardware Enclave Attestation & TPM 2.0 PCR Ladder (`CONF-023`) | `hyperii_crypto::enclave` | `integration_stage39_tpm2_pcr_ladder_and_composite_attestation` |
| **`ADR-326`** | 100 Mpps Vectorized XDP Batch Inspection & RSS Steering (`CONF-024`) | `hyperii_xdp::stress` | `integration_stage40_100mpps_line_rate_stress_gate` |
| **`ADR-327`** | Threshold Shamir MPC & Delegated Agent Credentials (`CONF-025`) | `hyperii_hcs::mpc` | `integration_stage41_shamir_lagrange_threshold_invariance` |
| **`ADR-328`** | Symbolic Bounded Model-Checking Harnesses (`CONF-026`) | `hyperii_sim::symbolic` | `integration_stage42_symbolic_model_checker_soundness` |
| **`ADR-329`** | Multi-Region Latency-Weighted Geo-Consensus (`CONF-027`) | `hyperii_hds_hnr::geo_consensus` | `integration_stage43_multi_region_weighted_quorum_and_global_settlement` |
| **`ADR-330`** | Post-Quantum Lattice Zero-Knowledge Ring Verifier (`CONF-028`) | `hyperii_crypto::lattice_zk` | `integration_stage44_lattice_ntt_algebraic_isomorphism_and_closure` |
| **`ADR-333`** | Zero-Copy Protocol Transcoding & Taint Propagation (`CONF-029`) | `hyperii_bridge::transcode` | `integration_stage47_untrusted_input_taint_propagation_adr014` |
| **`ADR-334`** | Quantum-Resilient Merkle-Bao Cold Storage Archive (`CONF-030`) | `hyperii_hds_hnr::archive` | `integration_stage48_archive_chunk_extraction_and_merkle_verification` |
| **`ADR-335`** | Speed-of-Light Optical Floor & Predictive Topology (`CONF-031`) | `hyperii_hds_hnr::topology_forecast` | `integration_stage49_haversine_speed_of_light_floor_and_ewma` |
| **`ADR-337`** | Local-First Semi-Lattice CRDT & Merkle DAG Sync (`CONF-032`) | `hyperii_hcs::sync_crdt` | `integration_stage51_multi_node_offline_counter_convergence` |
| **`ADR-338`** | RFC 9171 DTN Hop-by-Hop Custody & Sleepy-Node Buffer (`CONF-033`) | `hyperii_hds_hnr::dtn_bundle` | `integration_stage52_multi_hop_custody_transfer_and_storage_release` |
| **`ADR-339`** | Epoch Identity Blinding & Quantized Traffic Shaping (`CONF-034`) | `hyperii_crypto::privacy` | `integration_stage53_epoch_identity_blinding_forward_unlinkability` |
| **`ADR-340`** | SCION-Style Path-Aware Data Sovereignty Routing (`CONF-035`) | `hyperii_hds_hnr::path_policy` | `integration_stage54_scion_papr_path_selection_and_merkle_verification` |
| **`ADR-341`** | 4-Way Path Validation & Make-Before-Break Migration (`CONF-036`) | `hyperii_hnx::multipath` | `integration_stage55_multipath_4way_path_validation_and_standby_promotion` |
| **`ADR-342`** | Content-Addressed Contract Registry & Transparency Log (`CONF-037`) | `hyperii_hcs::registry` | `integration_stage56_contract_publishing_and_version_lineage` |
| **`ADR-343`** | Conformance Profile Bitmask Negotiation (`CONF-038`) | `hyperii_hnx::profiles` | `integration_stage57_end_to_end_profile_negotiation_lifecycle` |
| **`ADR-344`** | Cryptographic Agility, RFC 8701 GREASE & Anti-Downgrade (`CONF-039`) | `hyperii_crypto::agility` | `integration_stage58_anti_downgrade_prologue_transcript_binding` |
| **`ADR-345`** | Multi-Tenant Token-Bucket Quota & Usage Metering (`CONF-040`) | `hyperii_hcs::governance` | `integration_stage59_multi_tenant_quota_enforcement_and_bursts` |
| **`ADR-346`** | 3-Tier Petname Resolution, SAS & KEL Fork Audit (`CONF-041`) | `hyperii_crypto::naming` | `integration_stage60_petname_resolution_and_spoofing_resistance` |
| **`ADR-347`** | WebAssembly Component Fuel Metering & 16 MiB Sandbox (`CONF-042`) | `hyperii_wasm::plugin` | `integration_stage61_wasm_plugin_component_fuel_metering` |
| **`ADR-348`** | Visible Routing Envelopes & Intermediary Capabilities (`CONF-043`) | `hyperii_bridge::intermediary` | `integration_stage62_intermediary_capability_forwarding_and_hop_limits` |
| **`ADR-349`** | IEEE 1588 PTP Symmetric Clock Sync & Epoch Fence (`CONF-044`) | `hyperii_hnx::dntp` | `integration_stage63_dntp_symmetric_ptp_sync_and_skew_compensation` |
| **`ADR-350`** | Runtime TLA+ Trace Synthesis & Formal Proof Engine (`CONF-045`) | `hyperii_sim::formal_proof` | `integration_stage64_formal_proof_engine_all_5_invariants_verified` |
| **`ADR-351`** | Per-Path BBRv3 Pacing & Gradient2 Load Shedding (`CONF-046`) | `hyperii_hnx::congestion` | `integration_stage65_bbrv3_pacing_and_bandwidth_delay_product` |
| **`ADR-353`** | Dual-Track Hybrid Ed25519 + ML-DSA Signatures (`CONF-050`) | `hyperii_crypto::pqc_sig` | `integration_stage70_dual_track_hybrid_signing_and_verification` |
| **`ADR-354`** | End-to-End Industrial IoT Edge Wire Lifecycle (`CONF-053`) | `hyperii_hds_hnr::iot_lifecycle` | `integration_stage73_complete_walkthrough_execution` |
| **`ADR-355`** | Cross-Organization Federated AI Agent Workflow (`CONF-054`) | `hyperii_hcs::federated_agent` | `integration_stage74_complete_federated_workflow_execution` |
| **`ADR-356`** | Content-Addressed Blind Edge Caching & Delta-CRDT Sync (`CONF-055`) | `hyperii_hnx::blind_sync_walkthrough` | `integration_stage76_complete_blind_sync_walkthrough_execution` |
| **`ADR-357`** | Planetary Soak & Memory-Leak / Slab-Exhaustion Gate (`CONF-056`) | `hyperii_sim::planetary_soak` | `integration_stage79_complete_planetary_soak_execution` |
| **`ADR-358`** | Production Release SLSA Provenance & Adversarial Audit (`CONF-057`) | `hyperii_sim::{production_release, adversarial_audit}` | `integration_stage80_complete_production_release_execution`, `integration_stage82_complete_adversarial_security_audit` |
