# HyperII v3.0 — STRIDE Threat Model & Cryptographic Attack Surface Audit Guide

> **Prepared For:** External Cryptographic & Protocol Auditors (Trail of Bits, NCC Group, Cure53, OpenSSF, IETF Security Area Directorate)

---

## 1. Trust Boundaries & Adversary Model

HyperII v3.0 assumes an active **Dolev-Yao network adversary** capable of intercepting, dropping, reordering, replaying, mutating, and injecting packets across all physical transports (UDP/QUIC, TCP, WebTransport, BLE 5.4, and multi-hop mesh relays), augmented with **Quantum Adversary (`Harvest-Now-Decrypt-Later`)** capabilities and **Untrusted LLM/Agent Prompt Injection** inputs.

---

## 2. STRIDE Threat Matrix & Verified Countermeasures

| Threat Category | Specific Attack Vector | Normative Countermeasure (`ADR`) | Rust Module & Automated Test |
| :--- | :--- | :--- | :--- |
| **Spoofing** | IP/DNS hijacking or BGP route poisoning impersonating an API endpoint | Self-certifying 256-bit `HgeiV3` (`BLAKE3` over genesis inception event) + `Noise_XX_XWing` mutual authentication (`ADR-002`, `ADR-301`) | `hyperii_crypto::HgeiV3` (`test_tv1_pure_32b_hgei_and_bech32m`) |
| **Spoofing** | Compromise of historical session keys via server memory dump | `Tree-KES` binary-tree forward-secure key evolution (`zeroize` leaf seeds every 15 min, `ADR-302`) | `hyperii_crypto::TreeKesEngine` (`test_tree_kes_forward_secrecy_and_offline_verification`) |
| **Tampering** | VM snapshot rollback causing `ChaCha20-Poly1305` / `AES-GCM` nonce reuse | Hardware `VM-GenID` counter mixed into epoch ratchet; rollback triggers `EPOCH_DESYNC` (`ADR-303`) | `hyperii_crypto::VmGenIdRatchetGuard` (`test_vm_genid_rollback_ratchet_uniqueness`) |
| **Tampering** | Split-brain zombie leader executing stale `ACT` write after partition heal | `FLIP` monotonic `fencing_token: u64` + `InFlightWaiters` request coalescing (`ADR-310`) | `hyperii_hnx::FlipGatekeeper` (`test_flip_fencing_blocks_zombie_writes_and_coalesces_retries`) |
| **Repudiation** | Disputed autonomous AI agent financial/administrative tool invocation | Dual-signature `HITL` gate requiring hardware FIDO2/Passkey `HumanApprovalAssertion` over `action_digest` (`ADR-011`, `ADR-014`) | `hyperii_hcs::verify_ai_human_hitl_gate` (`integration_badp_and_hitl_gate`) |
| **Information Disclosure** | Cross-organization trace-ID correlation across untrusted B2B hops | Keyed BLAKE3 trace-ID forking (`resolve_outbound_trace_id`, `ADR-322`) | `hyperii_crypto::resolve_outbound_trace_id` (`test_tv4_cross_domain_trace_forking`) |
| **Information Disclosure** | BLE passive MAC/beacon tracking in physical spaces | 24-byte rotating proximity tokens + BLE 5.4 `PAwR` slot hashing (`ADR-306`) | `hyperii_hds_hnr::derive_proximity_token_24b` |
| **Denial of Service** | Post-Quantum `ML-KEM-768` fragmentation memory exhaustion flood | `MAHE` 1 KiB leaf chunks with 64B `Bao` Merkle branch verified *before* allocation (`ADR-301`) | `hyperii_crypto::MaheChunkPacket` (`test_mahe_per_chunk_bao_verification_rejects_tampering`) |
| **Denial of Service** | Malicious zero-copy relative pointer DAG causing $O(2^d)$ CPU hang | `HesArenaVerifier` $O(1)$ monotonic `high_water_mark` cursor (`ADR-315`) | `hyperii_hes::HesArenaVerifier` (`test_tv3_hes_aligned_struct_view_and_monotonic_verifier`) |
| **Denial of Service** | Bulk stream starving real-time RPC credits or mesh relay queues | 4-Pool `CPCP` (`P0..P3`, `ADR-311`) + 1 KiB `DrrRelayScheduler` (`ADR-308`) | `hyperii_hnx::ClassCreditPools` (`test_cpcp_4_pool_isolation_prevents_p1_starvation`) |
| **Elevation of Privilege** | Indirect LLM prompt injection via MCP/A2A tool arguments | Compile-time `Tainted<T>` wrapper forbidding raw access without explicit sanitizer (`ADR-011`, `ADR-014`) | `hyperii_hcs::Tainted` (`test_tainted_type_blocks_unsanitized_prompt_injection`) |
| **Elevation of Privilege** | GC finalizer use-after-free across FFI boundary | Global `LockFreeSlabPool` (`hyperii_arc_buf_t`) + 3-arg `hyperii_arc_buf_napi_finalizer` (`ADR-312`) | `hyperii_ffi` (`test_arc_buf_outlives_conn_and_3arg_napi_finalizer_adr312`) |
| **Tampering** | State machine invalid transition / credit overdraw (Stage 33) | CI-Bound TLA+ trace equivalence checking (`TlaTraceValidator`) & Kani symbolic proof (`ADR-310`, `ADR-311`) | `hyperii_sim::verify_simulation_trace_against_tlaplus` (`integration_tla_validator_rejects_cpcp_overdraw`) |
| **Denial of Service** | Line-rate L1/L2 UDP reflection flood & amplification DoS (Stage 34) | Hardware `eBPF/XDP` Stage-0 Initial <1200B drop check & bit-exact ELF steering (`ADR-004`, `ADR-005`, `ADR-309`) | `hyperii_xdp::XdpFilterEngine` (`integration_xdp_stage0_amplification_drop`, `integration_xdp_bpf_elf_attestation`) |
| **Information Disclosure** | Spoofed hardware rings or unauthenticated topology tampering (Stage 35) | Authenticated `/v3/telemetry/xdp` and RFC 6455 20 FPS WebSocket hardware matrix stream (`ADR-004`, `ADR-308`) | `hyperii_bridge` (`test_stage35_xdp_telemetry_and_topology_endpoint`) |
| **Spoofing / Tampering** | Rogue/compromised agent proposing forged state transitions or tool actions (Stage 36) | `FROST-BFT` threshold state-machine consensus ($N \ge 3f + 1$) + `FLIP` monotonic lease fencing (`ADR-302`, `ADR-310`, `ADR-318`) | `hyperii_hcs::consensus::FrostBftCluster` (`integration_stage36_bft_byzantine_fault_injection_resilience`) |
| **Information Disclosure** | Confidential tool execution arguments / PII leaked to consensus nodes (Stage 37) | `ZkToolReceipt` 128-byte succinct ZK-SNARK proof hiding private witness & inputs behind `witness_commitment` (`ADR-318`, `ADR-323`) | `hyperii_hcs::zk_receipt::ZkToolReceipt` (`integration_stage37_zk_private_financial_credit_risk_evaluation`) |
| **Elevation of Privilege / Spoofing** | Unauthorized BGP Anycast route injection & cross-cloud peering hijack (Stage 38) | Cryptographically signed `FederationPeeringLease` with monotonic epoch fencing & BLAKE3 MAC verification (`ADR-324`) | `hyperii_hds_hnr::federation::FederatedEdgeMesh` (`integration_stage38_cross_cloud_lease_fencing_and_pruning`) |
| **Elevation of Privilege / Spoofing** | Hypervisor compromise, key extraction, or unauthorized host code tampering (Stage 39) | Hardware remote attestation (`EnclaveAttestationQuote`) verifying TPM 2.0 PCR extensions & MRENCLAVE before admitting agent identity (`ADR-325`) | `hyperii_crypto::enclave::EnclavePolicyVerifier` (`integration_stage39_tpm2_pcr_ladder_and_composite_attestation`) |
| **Denial of Service** | 100 GbE line-rate burst flood saturating kernel network stack or CPU cache (Stage 40) | Cacheline-aligned vectorized 64-packet burst inspection (`XdpBatchEngine`) + RSS multi-queue AF_XDP ring steering (`ADR-326`) | `hyperii_xdp::stress::XdpBatchEngine` (`integration_stage40_batch_burst_anti_dos_suppression`, `integration_stage40_100mpps_line_rate_stress_gate`) |
