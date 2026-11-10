#![forbid(unsafe_code)]
//! # `hyperii-hcs` — HyperII v3 Contract System, `BADP` Pipelining & AI-Agent Governance
//!
//! 100% `#![forbid(unsafe_code)]` implementation of Chapter 9 & Appendix B of the HyperII v3.0 Spec:
//! - **8 Orthogonal Interaction Primitives/Extensions:** `get`, `get watch`, `act`, `act task`, `flow`, `signal`, `blob`, `sync`
//! - **`MessageEnvelopeV3` & 16-Category `CanonicalErrorCategory` (`0x01..0x10`)**
//! - **Bounded Acyclic Dataflow Pipelining (`BADP`, `ADR-318`):** `0 <= src_slot < cur_slot < 8`
//! - **Wire-Level AI Taint Tracking (`Tainted<T>`) & `@ai_tool` HITL Enclave Verification (`ADR-014`)**
//! - **Normative `.hcs` Parser, Linter, Compatibility Differ & Multi-Language Code Generator**

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, DomainContext, HgeiV3};

pub mod consensus;
pub use consensus::{
    BftAgentNode, BftConsensusConfig, BftError, BftVote, ConsensusReceipt, FrostBftCluster,
    SwarmProposal,
};

pub mod zk_receipt;
pub use zk_receipt::{Fp256, ZkConstraintType, ZkError, ZkProof, ZkToolReceipt, ZkVerificationKey};

pub mod mpc;
pub use mpc::{
    delegation_scope, DelegatedAgentCredential, MpcAggregator, MpcError, MpcExecutionAttestation,
    MpcSwarmSession, PartialSignatureShare, ShamirKeyShare, ShamirSecretSharing,
};

pub mod micropayment;
pub use micropayment::{
    ChannelStatus, HtlcContract, HtlcState, MicroPaymentChannel, PaymentError, PaymentVoucher,
    DOMAIN_HTLC_CONTRACT, DOMAIN_PAYMENT_CHANNEL, DOMAIN_PAYMENT_VOUCHER,
};

pub mod escrow;
pub use escrow::{
    ArbitrationVerdict, DisputeCase, DisputeClaimType, EscrowContract, EscrowError, EscrowStatus,
    JurorVote, VoteVerdict, DOMAIN_ARBITRATION_VERDICT, DOMAIN_DISPUTE_CASE,
    DOMAIN_ESCROW_CONTRACT, DOMAIN_JUROR_VOTE,
};

pub mod sync_crdt;
pub use sync_crdt::{
    CrdtType, LocalFirstSyncEngine, LwwRegister, MerkleDagNode, MerkleDagSync, OrSet, PnCounter,
    SyncError, SyncSessionDescriptor, DOMAIN_SYNC_CRDT, SYNC_MAGIC,
};

pub mod registry;
pub use registry::{
    ContractRegistry, ContractRegistryDescriptor, ContractTransparencyLog, HcsContractHash,
    RegisteredContract, RegistryError, SchemaConverter, TransparencyLogEntry,
    DOMAIN_CONTRACT_REGISTRY, REGISTRY_MAGIC,
};

pub mod governance;
pub use governance::{
    GovernanceEngine, GovernanceError, ResourceQuotaPolicy, TenantGovernanceAccount,
    TokenBucketLimiter, UsageMeteringReceipt, DOMAIN_USAGE_METERING, METERING_MAGIC,
    WIRE_LEN as METERING_WIRE_LEN,
};

pub mod federated_agent;
pub use federated_agent::{
    BadpBatchValidator, BadpPipeRef, BadpPipelineSlot, DelegatedHcapToken, FederatedAgentError,
    FederatedAgentWorkflowDescriptor, FederatedAgentWorkflowEngine, FederatedFlipGatekeeper,
    DOMAIN_FEDERATED_AGENT, DOMAIN_TRACE_FORK, FEDERATED_AGENT_MAGIC, FLAG_BADP_PIPELINE_VALID,
    FLAG_FLIP_COMMITTED, FLAG_HCAP_DELEGATED, FLAG_TRACE_FORKED, MAX_BADP_SLOTS,
    WIRE_LEN as FEDERATED_AGENT_WIRE_LEN,
};

pub mod financial_walkthrough;
pub use financial_walkthrough::{
    EmergencyLiquidityRequest, FinancialError, FinancialSettlementLifecycleDescriptor,
    FinancialWalkthroughEngine, SettlementInstruction, SettlementReceipt,
    DOMAIN_FINANCIAL_SETTLEMENT, FINANCIAL_SETTLEMENT_MAGIC, FLAG_CPCP_P1_RESERVED,
    FLAG_HITL_ENCLAVE_VERIFIED, FLAG_HTLC_ESCROW_RESOLVED, FLAG_RTGS_SETTLED,
    WIRE_LEN as FINANCIAL_SETTLEMENT_WIRE_LEN,
};

pub mod confidential_mpc_walkthrough;
pub use confidential_mpc_walkthrough::{
    ConfidentialEnclaveMpcDescriptor, ConfidentialMpcError, ConfidentialMpcWalkthroughEngine,
    DOMAIN_ENCLAVE_MPC, ENCLAVE_MPC_MAGIC, FLAG_CONFIDENTIAL_RECEIPT_VALID,
    FLAG_ENCLAVE_QUOTE_VERIFIED, FLAG_LATTICE_ZK_PROVEN, FLAG_MPC_THRESHOLD_RECONSTRUCTED,
    WIRE_LEN as ENCLAVE_MPC_WIRE_LEN,
};

pub mod zk_rollup;
pub use zk_rollup::{
    ZkRollupEngine, ZkRollupError, ZkRollupStateDescriptor, DOMAIN_ZK_ROLLUP,
    FLAG_FRAUD_PROOF_LATCHED, FLAG_ROLLUP_COMMITTED, FLAG_ROLLUP_FINALIZED,
    FLAG_ZK_BATCH_AGGREGATED, MAX_ROLLUP_BATCH_SIZE, MAX_ROLLUP_LATENCY_NS,
    WIRE_LEN as ZK_ROLLUP_WIRE_LEN, ZK_ROLLUP_MAGIC,
};

pub mod data_availability;
pub use data_availability::{
    DataAvailabilityDescriptor, DataAvailabilityEngine, DataAvailabilityError, DAS_CHUNK_SIZE,
    DAS_MAGIC, DOMAIN_DAS, FLAG_BLOB_AVAILABLE, FLAG_BLOB_CODED, FLAG_COMMITMENT_LATCHED,
    FLAG_SAMPLES_VERIFIED, MAX_DAS_LATENCY_NS, MIN_DAS_SAMPLES, WIRE_LEN as DAS_WIRE_LEN,
};

pub mod ai_split_inference;
pub use ai_split_inference::{
    AiSplitInferenceDescriptor, AiSplitInferenceEngine, AiSplitInferenceError,
    ACTIVATION_COLUMN_SIZE, AI_INFERENCE_MAGIC, DOMAIN_AI_INFERENCE,
    FLAG_ALL_COMPLETED as AI_FLAG_ALL_COMPLETED, FLAG_ENCLAVE_ATTESTED as AI_FLAG_ENCLAVE_ATTESTED,
    FLAG_INFERENCE_FINALIZED as AI_FLAG_INFERENCE_FINALIZED,
    FLAG_TAINT_VERIFIED as AI_FLAG_TAINT_VERIFIED,
    FLAG_TENSOR_PARTITIONED as AI_FLAG_TENSOR_PARTITIONED, MAX_AI_INFERENCE_LATENCY_NS,
    WIRE_LEN as AI_INFERENCE_WIRE_LEN,
};

pub mod storage_proof;
pub use storage_proof::{
    StorageProofDescriptor, StorageProofEngine, StorageProofError, DOMAIN_STORAGE_PROOF,
    FLAG_ALL_COMPLETED as STORAGE_FLAG_ALL_COMPLETED,
    FLAG_PROOF_EVALUATED as STORAGE_FLAG_PROOF_EVALUATED,
    FLAG_SECTOR_CHALLENGED as STORAGE_FLAG_SECTOR_CHALLENGED,
    FLAG_SPACETIME_LATCHED as STORAGE_FLAG_SPACETIME_LATCHED,
    FLAG_STORAGE_ACTIVE as STORAGE_FLAG_STORAGE_ACTIVE, MAX_STORAGE_AUDIT_LATENCY_NS,
    STORAGE_CHUNK_SIZE, STORAGE_PROOF_MAGIC, WIRE_LEN as STORAGE_PROOF_WIRE_LEN,
};

pub mod confidential_state_channel;
pub use confidential_state_channel::{
    ConfidentialChannelDescriptor, ConfidentialChannelError, ConfidentialStateChannelEngine,
    CONFIDENTIAL_CHANNEL_MAGIC, DOMAIN_CONFIDENTIAL_CHANNEL,
    FLAG_ALL_COMPLETED as CHANNEL_FLAG_ALL_COMPLETED,
    FLAG_CHANNEL_LATCHED as CHANNEL_FLAG_CHANNEL_LATCHED,
    FLAG_CHANNEL_OPENED as CHANNEL_FLAG_CHANNEL_OPENED,
    FLAG_CONSERVATION_PROVEN as CHANNEL_FLAG_CONSERVATION_PROVEN,
    FLAG_STATE_EVALUATED as CHANNEL_FLAG_STATE_EVALUATED, MAX_CHANNEL_LATENCY_NS,
    WIRE_LEN as CONFIDENTIAL_CHANNEL_WIRE_LEN,
};

pub mod fair_sequencing;
pub use fair_sequencing::{
    compute_sequencing_mac, FairSequencingDescriptor, FairSequencingEngine, FairSequencingError,
    DOMAIN_FAIR_SEQUENCING, FAIR_SEQUENCING_MAGIC, FAIR_SEQUENCING_WIRE_LEN,
    FLAG_ALL_COMPLETED as FAIR_FLAG_ALL_COMPLETED, FLAG_BATCH_DECRYPTED,
    FLAG_EPOCH_LATCHED as FAIR_FLAG_EPOCH_LATCHED, FLAG_ORDERS_ENCRYPTED, FLAG_PRECEDENCE_RANKED,
    MAX_DEFAULT_SLIPPAGE_BPS, MAX_SEQUENCING_LATENCY_NS,
};

pub mod constitutional_governance;
pub use constitutional_governance::{
    compute_governance_mac, ConstitutionalGovernanceDescriptor, ConstitutionalGovernanceEngine,
    ConstitutionalGovernanceError, CONSTITUTIONAL_GOVERNANCE_MAGIC,
    CONSTITUTIONAL_GOVERNANCE_WIRE_LEN, DOMAIN_CONSTITUTIONAL_GOVERNANCE,
    FLAG_ALL_COMPLETED as GOV_FLAG_ALL_COMPLETED, FLAG_CONSTITUTION_LATCHED,
    FLAG_PROPOSAL_INGESTED, FLAG_QUORUM_VERIFIED, FLAG_STAKE_TALLIED, MAX_GOVERNANCE_LATENCY_NS,
    SUPERMAJORITY_QUORUM_BPS, TOTAL_BASIS_POINTS as GOV_TOTAL_BASIS_POINTS,
};

pub mod liquidity_rebalance;
pub use liquidity_rebalance::{
    compute_liquidity_rebalance_mac, ChannelReserveCommitment, LiquidityRebalanceDescriptor,
    LiquidityRebalanceEngine, LiquidityRebalanceError, NettingDelta,
    FLAG_ALL_COMPLETED as LIQ_FLAG_ALL_COMPLETED, FLAG_MULTILATERAL_NETTED,
    FLAG_RESERVES_COMMITTED, FLAG_SETTLEMENT_LATCHED, FLAG_SOLVENCY_VERIFIED,
    LIQUIDITY_REBALANCE_DOMAIN, LIQUIDITY_REBALANCE_MAGIC, LIQUIDITY_REBALANCE_WIRE_LEN,
    MAX_REBALANCE_LATENCY_NS, MIN_COLLATERAL_RATIO_BPS, MIN_REBALANCE_CHANNELS,
    TOTAL_BASIS_POINTS as LIQ_TOTAL_BASIS_POINTS,
};

pub mod cross_rollup_relay;
pub use cross_rollup_relay::{
    CrossRollupError, CrossRollupRelayDescriptor, CrossRollupRelayEngine, CROSS_ROLLUP_MAGIC,
    CROSS_ROLLUP_WIRE_LEN, DOMAIN_CROSS_ROLLUP,
    FLAG_SETTLEMENT_LATCHED as FLAG_CROSS_ROLLUP_SETTLEMENT_LATCHED, FLAG_SOURCE_BATCH_COMMITTED,
    FLAG_STATE_TRANSITION_PROVED, FLAG_ZK_INCLUSION_VERIFIED, MAX_CROSS_ROLLUP_LATENCY_NS,
};

pub mod inter_ledger;
pub use inter_ledger::{
    InterLedgerDescriptor, InterLedgerEngine, InterLedgerError, DOMAIN_INTER_LEDGER,
    FLAG_CLEARING_WITNESS_VERIFIED, FLAG_ESCROW_RESERVE_LOCKED, FLAG_PREIMAGE_REVEALED,
    FLAG_SETTLEMENT_LATCHED as FLAG_INTER_LEDGER_SETTLEMENT_LATCHED, INTER_LEDGER_MAGIC,
    INTER_LEDGER_WIRE_LEN, MAX_INTER_LEDGER_LATENCY_NS,
};

pub mod account_abstraction;
pub use account_abstraction::{
    AccountAbstractionDescriptor, AccountAbstractionEngine, AccountAbstractionError,
    ACCOUNT_ABSTRACTION_MAGIC, ACCOUNT_ABSTRACTION_WIRE_LEN, DOMAIN_ACCOUNT_ABSTRACTION,
    FLAG_EXECUTION_BUNDLED, FLAG_SETTLEMENT_LATCHED as FLAG_AA_SETTLEMENT_LATCHED,
    FLAG_USER_OP_INGESTED, FLAG_VALIDATION_RULE_EVALUATED, MAX_ACCOUNT_ABSTRACTION_LATENCY_NS,
    RULE_ENCLAVE_BIOMETRIC, RULE_SESSION_KEY_DELEGATION, RULE_THRESHOLD_MULTISIG,
    RULE_WEBAUTHN_PASSKEY,
};

pub mod ai_weight_attestation;
pub use ai_weight_attestation::{
    AiWeightAttestationDescriptor, AiWeightAttestationEngine, AiWeightAttestationError,
    AI_WEIGHT_ATTESTATION_MAGIC, AI_WEIGHT_ATTESTATION_WIRE_LEN, DOMAIN_AI_WEIGHT_ATTESTATION,
    FLAG_ATTESTATION_SETTLEMENT_LATCHED, FLAG_INFERENCE_GUARD_PROVED, FLAG_QUANTIZATION_VERIFIED,
    FLAG_WEIGHT_HASH_COMMITTED, MAX_AI_WEIGHT_ATTESTATION_LATENCY_NS, QUANT_FP16_FULL,
    QUANT_FP8_E4M3, QUANT_INT4_AWQ, QUANT_INT8_SYMMETRIC,
};

pub mod centennial_finality;
pub use centennial_finality::{
    CentennialFinalityDescriptor, CentennialFinalityEngine, CentennialFinalityError,
    CentennialPhaseRootEntry, ValidatorWitnessShare, CENTENNIAL_FINALITY_MAGIC,
    CENTENNIAL_FINALITY_WIRE_LEN, DOMAIN_CENTENNIAL_FINALITY, FLAG_ALL_CENTENNIAL_STAGES,
    FLAG_CENTENNIAL_SEALED, FLAG_PHASE_ROOTS_ACCUMULATED, FLAG_QUORUM_CERTIFIED,
    FLAG_SUBSTRATES_ANCHORED, MAX_CENTENNIAL_FINALITY_LATENCY_NS, MIN_VALIDATORS_COUNT,
    TOTAL_CENTENNIAL_PHASES, TOTAL_CONFORMANCE_GATES,
};

pub mod neuromorphic_spike;
pub use neuromorphic_spike::{
    AerSpikeEventEntry, MembraneLayerReceipt, NeuromorphicSpikeDescriptor, NeuromorphicSpikeEngine,
    NeuromorphicSpikeError, DOMAIN_NEUROMORPHIC_SPIKE, FLAG_ALL_NEUROMORPHIC_SPIKE_STAGES,
    FLAG_HOMEOSTASIS_BOUND_VERIFIED, FLAG_MEMBRANE_POTENTIAL_EVALUATED,
    FLAG_NEUROMORPHIC_SETTLEMENT_LATCHED, FLAG_SPIKE_TRAIN_INGESTED, MAX_FIRING_RATE_HZ,
    MAX_NEUROMORPHIC_SPIKE_LATENCY_NS, MIN_REFRACTORY_PERIOD_US, NEUROMORPHIC_SPIKE_MAGIC,
    NEUROMORPHIC_SPIKE_WIRE_LEN, NEURON_MODEL_HODGKIN_HUXLEY_CONDUCTANCE,
    NEURON_MODEL_IZHIKEVICH_SPIKING, NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
    NEURON_MODEL_STDP_PLASTIC_SYNAPSE,
};

pub mod differential_privacy;
pub use differential_privacy::{
    ClientGradientEntry, DifferentialPrivacyDescriptor, DifferentialPrivacyEngine,
    DifferentialPrivacyError, DpNoiseInjectionEntry, DIFFERENTIAL_PRIVACY_MAGIC,
    DIFFERENTIAL_PRIVACY_VERSION, DIFFERENTIAL_PRIVACY_WIRE_LEN, DOMAIN_DIFFERENTIAL_PRIVACY,
    FLAG_ALL_DIFFERENTIAL_PRIVACY_STAGES, FLAG_BUDGET_VERIFIED, FLAG_DP_AGGREGATION_LATCHED,
    FLAG_DP_NOISE_INJECTED, FLAG_GRADIENT_CLIPPED, MAX_DIFFERENTIAL_PRIVACY_LATENCY_NS,
    MAX_EPSILON_PERMILLE, MAX_L2_CLIP_NORM_MILLICENTS, MECHANISM_DISCRETE_GEOMETRIC,
    MECHANISM_RENYI_GAUSSIAN, MECHANISM_TRUNCATED_LAPLACE, MECHANISM_ZK_SHUFFLE_LOCAL_DP,
    MIN_DELTA_LOG10_NEG, MIN_PARTICIPATING_CLIENTS,
};

pub mod blind_smr;
pub use blind_smr::{
    BlindSmrDescriptor, BlindSmrEngine, BlindSmrError, BlindedCommandProposalEntry,
    ThresholdValidatorShareEntry, BLIND_SMR_MAGIC, BLIND_SMR_VERSION, BLIND_SMR_WIRE_LEN,
    DOMAIN_BLIND_SMR, FLAG_ALL_BLIND_SMR_STAGES, FLAG_COMMANDS_BLINDED, FLAG_EXECUTION_ATTESTED,
    FLAG_SMR_EPOCH_LATCHED, FLAG_THRESHOLD_ORDERED, MAX_BLIND_BATCH_SIZE, MAX_BLIND_SMR_LATENCY_NS,
    MIN_SMR_VALIDATORS, MIN_THRESHOLD_SHARES, MIN_ZK_CIRCUIT_CONSTRAINTS,
    PROFILE_ASYNCHRONOUS_DAG_RIDER, PROFILE_CENTENNIAL_FINALITY_SMR, PROFILE_FROST_BLIND_PBFT,
    PROFILE_POST_QUANTUM_HOTSTUFF,
};

// ============================================================================
// 1. 16 CANONICAL ERROR CATEGORIES (Section 9.6)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CanonicalErrorCategory {
    InvalidArgument = 0x01,
    Unauthenticated = 0x02,
    PermissionDenied = 0x03,
    HumanApprovalRequired = 0x04,
    TaintPolicyViolation = 0x05,
    NotFound = 0x06,
    ConflictAlreadyExists = 0x07,
    PreconditionFailed = 0x08,
    BudgetOrQuotaExceeded = 0x09,
    DeadlineBudgetExpired = 0x0A,
    Cancelled = 0x0B,
    UnavailableTransient = 0x0C,
    ResidencyViolation = 0x0D,
    VersionOrProfileMismatch = 0x0E,
    OutcomeUnknown = 0x0F,
    InternalFault = 0x10,
}

impl CanonicalErrorCategory {
    pub const fn is_auto_retry_safe(self, is_flip_protected: bool) -> bool {
        match self {
            Self::UnavailableTransient => is_flip_protected,
            _ => false,
        }
    }
}

// ============================================================================
// 2. BOUNDED ACYCLIC DATAFLOW PIPELINING (BADP — Section 9.3 & ADR-318)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeRef {
    pub src_slot: u8,
    pub field_tag_path: Vec<u16>, // Max depth 4
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineSlot {
    pub slot_id: u8,
    pub operation_id: u32,
    pub pipe_refs: Vec<PipeRef>,
    pub estimated_output_bytes: usize,
    pub abort_on_upstream_error: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BadpError {
    EmptyOrOversizedBatch {
        count: usize,
    },
    NonSequentialSlotId {
        expected: u8,
        actual: u8,
    },
    PipelineCycleOrForwardRef {
        cur_slot: u8,
        src_slot: u8,
    },
    FieldPathTooDeep {
        depth: usize,
    },
    ArenaBudgetExceeded {
        total_bytes: usize,
        max_bytes: usize,
    },
}

/// Validate a `BADP` `PipelineBatch` in O(1) instructions per slot (`ADR-318`).
/// Mathematically guarantees zero cycles (`0 <= src_slot < cur_slot < 8`) and `<= 64 KiB` holding RAM.
pub fn validate_badp_pipeline(slots: &[PipelineSlot]) -> Result<(), BadpError> {
    if slots.is_empty() || slots.len() > 8 {
        return Err(BadpError::EmptyOrOversizedBatch { count: slots.len() });
    }
    let mut total_arena_bytes = 0usize;
    for (idx, slot) in slots.iter().enumerate() {
        let expected_id = idx as u8;
        if slot.slot_id != expected_id {
            return Err(BadpError::NonSequentialSlotId {
                expected: expected_id,
                actual: slot.slot_id,
            });
        }
        for pr in &slot.pipe_refs {
            if pr.src_slot >= slot.slot_id {
                return Err(BadpError::PipelineCycleOrForwardRef {
                    cur_slot: slot.slot_id,
                    src_slot: pr.src_slot,
                });
            }
            if pr.field_tag_path.len() > 4 {
                return Err(BadpError::FieldPathTooDeep {
                    depth: pr.field_tag_path.len(),
                });
            }
        }
        total_arena_bytes = total_arena_bytes.saturating_add(slot.estimated_output_bytes);
        if total_arena_bytes > 65_536 {
            return Err(BadpError::ArenaBudgetExceeded {
                total_bytes: total_arena_bytes,
                max_bytes: 65_536,
            });
        }
    }
    Ok(())
}

// ============================================================================
// 3. AI AGENT SAFETY: TAINT TRACKING & HARDWARE HITL GATES (ADR-014)
// ============================================================================

/// Wire-level `tainted<T>` wrapper tracking untrusted external data provenance (`ADR-014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tainted<T> {
    value: T,
    pub provenance_hgei: HgeiV3,
    sanitized_by_policy: bool,
}

impl<T> Tainted<T> {
    pub fn new_untrusted(value: T, provenance_hgei: HgeiV3) -> Self {
        Self {
            value,
            provenance_hgei,
            sanitized_by_policy: false,
        }
    }

    pub fn inspect_untrusted(&self) -> &T {
        &self.value
    }

    /// Attempt to pass value into a security-sensitive sink; fails with `TAINT_POLICY_VIOLATION` unless sanitized.
    pub fn into_trusted_sink(self) -> Result<T, CanonicalErrorCategory> {
        if self.sanitized_by_policy {
            Ok(self.value)
        } else {
            Err(CanonicalErrorCategory::TaintPolicyViolation)
        }
    }

    pub fn sanitize_with<F: FnOnce(&T) -> bool>(
        mut self,
        policy_fn: F,
    ) -> Result<Self, CanonicalErrorCategory> {
        if policy_fn(&self.value) {
            self.sanitized_by_policy = true;
            Ok(self)
        } else {
            Err(CanonicalErrorCategory::TaintPolicyViolation)
        }
    }
}

/// Verify `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` before executing high-risk AI actions (`Section 9.5`).
pub fn verify_ai_human_hitl_gate(
    requires_hitl: bool,
    human_approver_pk: &[u8; 32],
    msg_id: &[u8; 16],
    op_id: u32,
    human_hitl_sig: Option<&[u8; 64]>,
) -> Result<(), CanonicalErrorCategory> {
    if !requires_hitl {
        return Ok(());
    }
    let sig = human_hitl_sig.ok_or(CanonicalErrorCategory::HumanApprovalRequired)?;
    let mut payload = [0u8; 20];
    payload[0..16].copy_from_slice(msg_id);
    payload[16..20].copy_from_slice(&op_id.to_le_bytes());
    if DomainContext::HrsOpReceipt.verify_domain(human_approver_pk, &payload, sig) {
        Ok(())
    } else {
        Err(CanonicalErrorCategory::HumanApprovalRequired)
    }
}

// ============================================================================
// 4. HCS v3 CONTRACT PARSER, LINTER, DIFFER & CODE GENERATOR (Chapter 9.5 & App. B)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcsVerb {
    Get,
    GetWatch,
    Act,
    ActTask,
    Flow,
    Signal,
    Blob,
    Sync,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsFieldDecl {
    pub tag: u32,
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsStructDecl {
    pub name: String,
    pub fields: Vec<HcsFieldDecl>,
    pub reserved_tags: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsOperationDecl {
    pub verb: HcsVerb,
    pub name: String,
    pub signature_line: String,
    pub capability: Option<String>,
    pub is_ai_tool: bool,
    pub requires_hitl: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsContractAst {
    pub contract_name: String,
    pub version: String,
    pub structs: Vec<HcsStructDecl>,
    pub enums: Vec<String>,
    pub entity_name: String,
    pub operations: Vec<HcsOperationDecl>,
    pub schema_id: [u8; 32],
}

/// Parse an `.hcs` contract file conforming to Chapter 9.5 & Appendix B EBNF.
pub fn parse_hcs_contract(source: &str) -> Result<HcsContractAst, String> {
    let mut contract_name = String::new();
    let mut version = String::from("3.0.0");
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut entity_name = String::new();
    let mut operations = Vec::new();

    let mut current_struct: Option<HcsStructDecl> = None;
    let mut in_enum = false;

    for raw_line in source.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("contract ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                contract_name = parts[1].to_string();
            }
            if let Some(v_idx) = line.find("@version(\"") {
                let rest = &line[v_idx + 10..];
                if let Some(end_q) = rest.find('"') {
                    version = rest[..end_q].to_string();
                }
            }
        } else if line.starts_with("type ") && line.contains(" enum") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                enums.push(parts[1].to_string());
                in_enum = true;
            }
        } else if line.starts_with("type ") && line.contains(" struct") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                current_struct = Some(HcsStructDecl {
                    name: parts[1].to_string(),
                    fields: Vec::new(),
                    reserved_tags: Vec::new(),
                });
            }
        } else if line == "}" {
            if let Some(st) = current_struct.take() {
                structs.push(st);
            }
            in_enum = false;
        } else if let Some(ref mut st) = current_struct {
            if line.starts_with("reserved ") {
                let nums = line.trim_start_matches("reserved ").trim_end_matches(';');
                for part in nums.split(',') {
                    if let Ok(tag) = part.trim().parse::<u32>() {
                        st.reserved_tags.push(tag);
                    }
                }
            } else if let Some(colon_idx) = line.find(':') {
                let tag_str = line[..colon_idx].trim();
                if let Ok(tag) = tag_str.parse::<u32>() {
                    let rest: Vec<&str> = line[colon_idx + 1..].split_whitespace().collect();
                    if rest.len() >= 2 {
                        st.fields.push(HcsFieldDecl {
                            tag,
                            name: rest[0].to_string(),
                            ty: rest[1].trim_end_matches(';').to_string(),
                        });
                    }
                }
            }
        } else if !in_enum && line.starts_with("entity ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                entity_name = parts[1].trim_end_matches('{').to_string();
            }
        } else if !in_enum {
            let verb_and_name = if let Some(rest) = line.strip_prefix("get watch ") {
                Some((HcsVerb::GetWatch, rest))
            } else if let Some(rest) = line.strip_prefix("get ") {
                Some((HcsVerb::Get, rest))
            } else if let Some(rest) = line.strip_prefix("act task ") {
                Some((HcsVerb::ActTask, rest))
            } else if let Some(rest) = line.strip_prefix("act ") {
                Some((HcsVerb::Act, rest))
            } else if let Some(rest) = line.strip_prefix("flow ") {
                Some((HcsVerb::Flow, rest))
            } else if let Some(rest) = line.strip_prefix("signal ") {
                Some((HcsVerb::Signal, rest))
            } else if let Some(rest) = line.strip_prefix("blob ") {
                Some((HcsVerb::Blob, rest))
            } else {
                line.strip_prefix("sync ").map(|rest| (HcsVerb::Sync, rest))
            };
            if let Some((verb, rest)) = verb_and_name {
                let name = rest
                    .split(|c: char| c == '(' || c == '{' || c.is_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_string();
                operations.push(HcsOperationDecl {
                    verb,
                    name,
                    signature_line: line.to_string(),
                    capability: None,
                    is_ai_tool: false,
                    requires_hitl: false,
                });
            } else if let Some(rest) = line.strip_prefix("@capability(\"") {
                if let Some(last_op) = operations.last_mut() {
                    if let Some(end_q) = rest.find('"') {
                        last_op.capability = Some(rest[..end_q].to_string());
                    }
                }
            } else if line.starts_with("@ai_tool(") {
                if let Some(last_op) = operations.last_mut() {
                    last_op.is_ai_tool = true;
                }
            } else if line.contains("HUMAN_ENCLAVE_SIGNATURE") {
                if let Some(last_op) = operations.last_mut() {
                    last_op.requires_hitl = true;
                }
            }
        }
    }

    if contract_name.is_empty() {
        return Err("Missing `contract <qualified_ident>` header".to_string());
    }

    let schema_id = blake3_hash(source.as_bytes());
    Ok(HcsContractAst {
        contract_name,
        version,
        structs,
        enums,
        entity_name,
        operations,
        schema_id,
    })
}

/// Static contract linter verifying field tag ordering, reserved tag safety, and capability annotations.
pub fn lint_hcs_contract(ast: &HcsContractAst) -> Result<Vec<String>, Vec<String>> {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    for st in &ast.structs {
        let mut prev_tag = 0u32;
        for f in &st.fields {
            if f.tag <= prev_tag {
                errors.push(format!(
                    "Struct `{}` field `{}` tag {} is not in strictly ascending order",
                    st.name, f.name, f.tag
                ));
            }
            if st.reserved_tags.contains(&f.tag) {
                errors.push(format!(
                    "Struct `{}` field `{}` reuses reserved tag {}",
                    st.name, f.name, f.tag
                ));
            }
            prev_tag = f.tag;
        }
    }
    for op in &ast.operations {
        if op.capability.is_none() && op.verb != HcsVerb::Signal {
            warnings.push(format!(
                "Operation `{}` has no explicit `@capability(...)` annotation",
                op.name
            ));
        }
    }
    if errors.is_empty() {
        Ok(warnings)
    } else {
        Err(errors)
    }
}

/// Prove backward/forward wire compatibility between two contract revisions.
pub fn diff_hcs_contracts(
    old: &HcsContractAst,
    new: &HcsContractAst,
) -> Result<Vec<String>, Vec<String>> {
    let mut changes = Vec::new();
    let mut breaking = Vec::new();
    for old_st in &old.structs {
        if let Some(new_st) = new.structs.iter().find(|s| s.name == old_st.name) {
            for r_tag in &old_st.reserved_tags {
                if new_st.fields.iter().any(|f| f.tag == *r_tag) {
                    breaking.push(format!(
                        "BREAKING: Struct `{}` reused previously reserved tag {}",
                        new_st.name, r_tag
                    ));
                }
            }
            for old_f in &old_st.fields {
                if let Some(new_f) = new_st.fields.iter().find(|f| f.tag == old_f.tag) {
                    if new_f.ty != old_f.ty {
                        breaking.push(format!(
                            "BREAKING: Struct `{}` field tag {} changed type from `{}` to `{}`",
                            new_st.name, old_f.tag, old_f.ty, new_f.ty
                        ));
                    }
                } else if !new_st.reserved_tags.contains(&old_f.tag) {
                    breaking.push(format!(
                        "BREAKING: Struct `{}` removed field `{}` (tag {}) without adding `{}` to `reserved`",
                        new_st.name, old_f.name, old_f.tag, old_f.tag
                    ));
                }
            }
            if new_st.fields.len() > old_st.fields.len() {
                changes.push(format!(
                    "ADDITIVE: Struct `{}` added {} new field(s)",
                    new_st.name,
                    new_st.fields.len() - old_st.fields.len()
                ));
            }
        } else {
            breaking.push(format!("BREAKING: Removed struct `{}`", old_st.name));
        }
    }
    if breaking.is_empty() {
        Ok(changes)
    } else {
        Err(breaking)
    }
}

// ============================================================================
// 5. MULTI-LANGUAGE ZERO-COPY CONTRACT CODE GENERATOR (Section 9.5)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodegenTarget {
    Rust,
    TypeScript,
    Python,
    CSharp,
    C99,
}

impl CodegenTarget {
    pub fn from_name(name: &str) -> Result<Self, String> {
        match name.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Ok(Self::Rust),
            "typescript" | "ts" => Ok(Self::TypeScript),
            "python" | "py" => Ok(Self::Python),
            "csharp" | "cs" | "dotnet" => Ok(Self::CSharp),
            "c" | "c99" | "cpp" => Ok(Self::C99),
            other => Err(format!(
                "Unsupported codegen target `{other}` (expected: rust, ts, python, csharp, c99)"
            )),
        }
    }
}

fn schema_id_hex(schema_id: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in schema_id {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Generate zero-copy `HesStructView` accessors and typed service stubs for `Rust`, `TypeScript`, `Python`, `CSharp`, or `C99`.
pub fn generate_contract_code(ast: &HcsContractAst, target: CodegenTarget) -> String {
    let hex_id = schema_id_hex(&ast.schema_id);
    let mut out = String::with_capacity(2048);

    match target {
        CodegenTarget::Rust => {
            out.push_str(&format!(
                "// AUTO-GENERATED BY `hyperii contract codegen` — DO NOT EDIT\n\
                 // Contract: `{}` v{} | BLAKE3 Schema ID: `{}`\n\
                 #![forbid(unsafe_code)]\n\n\
                 pub const SCHEMA_ID_HEX: &str = \"{}\";\n\n",
                ast.contract_name, ast.version, hex_id, hex_id
            ));
            for st in &ast.structs {
                out.push_str(&format!(
                    "pub struct {}View<'a> {{\n    pub raw_hes_buf: &'a [u8],\n}}\n\nimpl<'a> {}View<'a> {{\n",
                    st.name, st.name
                ));
                for (idx, f) in st.fields.iter().enumerate() {
                    out.push_str(&format!(
                        "    /// Field tag `{}` (`{}: {}`) at zero-copy HES slot `{}`\n    pub const TAG_{}: u32 = {};\n    pub const SLOT_{}: usize = {};\n",
                        f.tag,
                        f.name,
                        f.ty,
                        idx,
                        f.name.to_ascii_uppercase(),
                        f.tag,
                        f.name.to_ascii_uppercase(),
                        idx
                    ));
                }
                out.push_str("}\n\n");
            }
            if !ast.entity_name.is_empty() {
                out.push_str(&format!(
                    "#[allow(non_snake_case)]\npub trait {}Service {{\n",
                    ast.entity_name
                ));
                for (op_idx, op) in ast.operations.iter().enumerate() {
                    let cap = op.capability.as_deref().unwrap_or("none");
                    out.push_str(&format!(
                        "    /// Verb: `{:?}` | OpID: `{}` | Capability: `{}` | AI Tool: `{}` | HITL Required: `{}`\n    fn op_{}(&mut self, payload: &[u8]) -> Result<Vec<u8>, &'static str>;\n",
                        op.verb,
                        op_idx + 1,
                        cap,
                        op.is_ai_tool,
                        op.requires_hitl,
                        op.name
                    ));
                }
                out.push_str("}\n");
            }
        }
        CodegenTarget::TypeScript => {
            out.push_str(&format!(
                "// AUTO-GENERATED BY `hyperii contract codegen` — DO NOT EDIT\n\
                 // Contract: `{}` v{} | BLAKE3 Schema ID: `{}`\n\n\
                 export const SCHEMA_ID_HEX = \"{}\";\n\n",
                ast.contract_name, ast.version, hex_id, hex_id
            ));
            for st in &ast.structs {
                out.push_str(&format!(
                    "export class {}View {{\n  constructor(public readonly hesBuffer: Uint8Array) {{}}\n",
                    st.name
                ));
                for (idx, f) in st.fields.iter().enumerate() {
                    out.push_str(&format!(
                        "  static readonly TAG_{} = {};\n  static readonly SLOT_{} = {}; // {} ({})\n",
                        f.name.to_ascii_uppercase(),
                        f.tag,
                        f.name.to_ascii_uppercase(),
                        idx,
                        f.name,
                        f.ty
                    ));
                }
                out.push_str("}\n\n");
            }
            if !ast.entity_name.is_empty() {
                out.push_str(&format!("export interface {}Client {{\n", ast.entity_name));
                for (op_idx, op) in ast.operations.iter().enumerate() {
                    out.push_str(&format!(
                        "  /** Verb: {:?} | OpID: {} | AI Tool: {} | HITL: {} */\n  {}(payload: Uint8Array): Promise<Uint8Array>;\n",
                        op.verb,
                        op_idx + 1,
                        op.is_ai_tool,
                        op.requires_hitl,
                        op.name
                    ));
                }
                out.push_str("}\n");
            }
        }
        CodegenTarget::Python => {
            out.push_str(&format!(
                "# AUTO-GENERATED BY `hyperii contract codegen` — DO NOT EDIT\n\
                 # Contract: `{}` v{} | BLAKE3 Schema ID: `{}`\n\n\
                 SCHEMA_ID_HEX = \"{}\"\n\n",
                ast.contract_name, ast.version, hex_id, hex_id
            ));
            for st in &ast.structs {
                out.push_str(&format!("class {}View:\n    def __init__(self, hes_buf: memoryview) -> None:\n        self.hes_buf = hes_buf\n", st.name));
                for (idx, f) in st.fields.iter().enumerate() {
                    out.push_str(&format!(
                        "    TAG_{} = {}\n    SLOT_{} = {}  # {}: {}\n",
                        f.name.to_ascii_uppercase(),
                        f.tag,
                        f.name.to_ascii_uppercase(),
                        idx,
                        f.name,
                        f.ty
                    ));
                }
                out.push('\n');
            }
            if !ast.entity_name.is_empty() {
                out.push_str(&format!("class {}Stub:\n", ast.entity_name));
                for (op_idx, op) in ast.operations.iter().enumerate() {
                    out.push_str(&format!(
                        "    OP_ID_{} = {}  # verb={:?}, ai_tool={}, hitl={}\n",
                        op.name.to_ascii_uppercase(),
                        op_idx + 1,
                        op.verb,
                        op.is_ai_tool,
                        op.requires_hitl
                    ));
                }
            }
        }
        CodegenTarget::CSharp => {
            out.push_str(&format!(
                "// AUTO-GENERATED BY `hyperii contract codegen` — DO NOT EDIT\n\
                 // Contract: `{}` v{} | BLAKE3 Schema ID: `{}`\n\
                 using System;\n\n\
                 namespace HyperII.Generated;\n\n\
                 public static class {}Contract {{\n    public const string SchemaIdHex = \"{}\";\n}}\n\n",
                ast.contract_name, ast.version, hex_id, ast.entity_name, hex_id
            ));
            for st in &ast.structs {
                out.push_str(&format!("public readonly ref struct {}View {{\n    public readonly ReadOnlySpan<byte> HesBuffer;\n    public {}View(ReadOnlySpan<byte> buf) => HesBuffer = buf;\n", st.name, st.name));
                for (idx, f) in st.fields.iter().enumerate() {
                    out.push_str(&format!(
                        "    public const uint Tag_{} = {};\n    public const int Slot_{} = {};\n",
                        f.name, f.tag, f.name, idx
                    ));
                }
                out.push_str("}\n");
            }
        }
        CodegenTarget::C99 => {
            let guard = format!(
                "HYPERII_GEN_{}_H",
                ast.contract_name.replace('.', "_").to_ascii_uppercase()
            );
            out.push_str(&format!(
                "/* AUTO-GENERATED BY `hyperii contract codegen` — DO NOT EDIT */\n\
                 #ifndef {}\n#define {}\n#include <stdint.h>\n\n\
                 #define HYPERII_SCHEMA_ID_HEX \"{}\"\n\n",
                guard, guard, hex_id
            ));
            for st in &ast.structs {
                for (idx, f) in st.fields.iter().enumerate() {
                    out.push_str(&format!(
                        "#define HYPERII_{}_TAG_{} {}u\n#define HYPERII_{}_SLOT_{} {}u\n",
                        st.name.to_ascii_uppercase(),
                        f.name.to_ascii_uppercase(),
                        f.tag,
                        st.name.to_ascii_uppercase(),
                        f.name.to_ascii_uppercase(),
                        idx
                    ));
                }
            }
            out.push_str(&format!("\n#endif /* {} */\n", guard));
        }
    }
    out
}

// ============================================================================
// 6. AUTONOMOUS AGENT-TO-AGENT (A2A) SWARM ENGINE (Stage 32)
// ============================================================================

/// Trust tier defining an agent's execution autonomy in the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentTrustTier {
    /// Routine agent execution without human intervention (read/analytical tasks).
    Autonomous,
    /// Mutating agent execution requiring automated policy evaluation.
    Supervised,
    /// Critical or financial state mutations requiring FIDO2 / hardware enclave signatures.
    EnclaveSecured,
}

/// Self-certifying identity and capability descriptor for an autonomous AI agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmAgentDescriptor {
    /// 256-bit HGEI identity.
    pub agent_hgei: HgeiV3,
    /// Human-readable agent moniker.
    pub moniker: String,
    /// Advertised contract capabilities.
    pub capabilities: Vec<String>,
    /// Trust tier assigned to this agent.
    pub trust_tier: AgentTrustTier,
    /// Network endpoint or mesh locator.
    pub endpoint: String,
}

/// Swarm DAG error categories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwarmError {
    /// Empty or oversized pipeline (exceeds 8 hops).
    OversizedPipeline {
        /// Number of steps attempted.
        count: usize,
    },
    /// Forward reference or cycle detected in agent dependency graph.
    CycleOrForwardDependency {
        /// Offending step ID.
        step_id: u8,
        /// Referenced invalid dependency ID.
        dependency_step: u8,
    },
    /// Step references an unknown or unregistered capability.
    UnregisteredCapability {
        /// Name of the capability missing.
        capability: String,
    },
    /// Tool invocation failed security taint policy.
    TaintBlocked,
    /// Cryptographic receipt verification failure.
    InvalidReceiptSignature,
}

/// A single step in a distributed multi-agent DAG pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmPipelineStep {
    /// Step sequence index (0..7).
    pub step_id: u8,
    /// Destination agent HGEI assigned to execute this step.
    pub target_agent: HgeiV3,
    /// Target capability or operation name.
    pub operation_name: String,
    /// Serialized input data payload for this step.
    pub input_data: Vec<u8>,
    /// List of earlier step IDs whose output promises are required inputs.
    pub promise_dependencies: Vec<u8>,
}

/// Multi-agent Bounded Acyclic Dataflow Pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwarmDagPipeline {
    /// Sequence of pipeline execution steps.
    pub steps: Vec<SwarmPipelineStep>,
}

impl SwarmDagPipeline {
    /// Maximum number of agent execution hops allowed in a single pipeline.
    pub const MAX_SWARM_HOPS: usize = 8;

    /// Validates the multi-agent DAG pipeline for acyclicity and bounds (BADP invariant, ADR-318).
    pub fn validate(&self) -> Result<(), SwarmError> {
        if self.steps.is_empty() || self.steps.len() > Self::MAX_SWARM_HOPS {
            return Err(SwarmError::OversizedPipeline {
                count: self.steps.len(),
            });
        }

        for (idx, step) in self.steps.iter().enumerate() {
            let expected_id = idx as u8;
            if step.step_id != expected_id {
                return Err(SwarmError::CycleOrForwardDependency {
                    step_id: step.step_id,
                    dependency_step: expected_id,
                });
            }
            for &dep in &step.promise_dependencies {
                if dep >= step.step_id {
                    return Err(SwarmError::CycleOrForwardDependency {
                        step_id: step.step_id,
                        dependency_step: dep,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Cryptographically verifiable execution receipt issued by an agent upon completing a tool invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiableToolReceipt {
    /// Unique 16-byte receipt identifier.
    pub receipt_id: [u8; 16],
    /// HGEI identity of the calling agent / entity.
    pub caller_hgei: HgeiV3,
    /// HGEI identity of the executing tool agent.
    pub executor_hgei: HgeiV3,
    /// Normative contract FQCN (e.g. `com.acme.commerce`).
    pub contract_fqcn: String,
    /// Invoked operation name (e.g. `RefundCustomer`).
    pub operation_name: String,
    /// BLAKE3 digest of the input payload.
    pub input_digest: [u8; 32],
    /// Bao Merkle root of the resulting output.
    pub output_bao_root: [u8; 32],
    /// Execution timestamp in UTC epoch seconds.
    pub timestamp_epoch_s: u64,
    /// 32-byte authentication MAC proving executor key attestation.
    pub receipt_mac: [u8; 32],
    /// Optional hardware FIDO2 / enclave co-signature.
    pub enclave_co_signature: Option<[u8; 64]>,
}

impl VerifiableToolReceipt {
    /// Generates a new cryptographic tool execution receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn generate(
        caller_hgei: HgeiV3,
        executor_hgei: HgeiV3,
        executor_secret_key: &[u8; 32],
        contract_fqcn: String,
        operation_name: String,
        input_data: &[u8],
        output_data: &[u8],
        timestamp_epoch_s: u64,
        enclave_co_signature: Option<[u8; 64]>,
    ) -> Self {
        let input_digest = blake3_hash(input_data);
        let output_bao_root = blake3_hash(output_data);

        let mut receipt_id = [0u8; 16];
        let rand_h = blake3_hash(&timestamp_epoch_s.to_le_bytes());
        receipt_id.copy_from_slice(&rand_h[..16]);

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&receipt_id);
        mac_input.extend_from_slice(&caller_hgei.0);
        mac_input.extend_from_slice(&executor_hgei.0);
        mac_input.extend_from_slice(contract_fqcn.as_bytes());
        mac_input.extend_from_slice(operation_name.as_bytes());
        mac_input.extend_from_slice(&input_digest);
        mac_input.extend_from_slice(&output_bao_root);
        mac_input.extend_from_slice(&timestamp_epoch_s.to_le_bytes());

        let receipt_mac = blake3_keyed_hash(executor_secret_key, &mac_input);

        Self {
            receipt_id,
            caller_hgei,
            executor_hgei,
            contract_fqcn,
            operation_name,
            input_digest,
            output_bao_root,
            timestamp_epoch_s,
            receipt_mac,
            enclave_co_signature,
        }
    }

    /// Verifies the authenticity and cryptographic integrity of the execution receipt.
    pub fn verify(&self, executor_secret_key: &[u8; 32]) -> bool {
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.receipt_id);
        mac_input.extend_from_slice(&self.caller_hgei.0);
        mac_input.extend_from_slice(&self.executor_hgei.0);
        mac_input.extend_from_slice(self.contract_fqcn.as_bytes());
        mac_input.extend_from_slice(self.operation_name.as_bytes());
        mac_input.extend_from_slice(&self.input_digest);
        mac_input.extend_from_slice(&self.output_bao_root);
        mac_input.extend_from_slice(&self.timestamp_epoch_s.to_le_bytes());

        let expected = blake3_keyed_hash(executor_secret_key, &mac_input);
        let mut diff = 0u8;
        for (&exp, &act) in expected.iter().zip(self.receipt_mac.iter()) {
            diff |= exp ^ act;
        }
        diff == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONTRACT: &str = include_str!("../../../specs/contracts/commerce_and_agent.hcs");

    #[test]
    fn test_parse_and_lint_normative_commerce_contract() {
        let ast = parse_hcs_contract(SAMPLE_CONTRACT).unwrap();
        assert_eq!(ast.contract_name, "com.acme.commerce");
        assert_eq!(ast.version, "3.0.0");
        assert_eq!(ast.entity_name, "OrderService");
        assert_eq!(ast.structs.len(), 1);
        assert_eq!(ast.structs[0].name, "OrderSummary");
        assert_eq!(ast.structs[0].fields.len(), 6);
        assert_eq!(ast.structs[0].reserved_tags, vec![7, 8]);
        assert_eq!(ast.operations.len(), 7);
        assert!(ast.operations[6].is_ai_tool);
        assert!(ast.operations[6].requires_hitl);

        let warnings = lint_hcs_contract(&ast).unwrap();
        assert!(warnings.is_empty());
    }

    #[test]
    fn test_badp_rejects_cycles_and_accepts_dag_adr318() {
        let valid_pipeline = vec![
            PipelineSlot {
                slot_id: 0,
                operation_id: 10,
                pipe_refs: vec![],
                estimated_output_bytes: 1024,
                abort_on_upstream_error: true,
            },
            PipelineSlot {
                slot_id: 1,
                operation_id: 20,
                pipe_refs: vec![PipeRef {
                    src_slot: 0,
                    field_tag_path: vec![1, 3],
                }],
                estimated_output_bytes: 2048,
                abort_on_upstream_error: true,
            },
        ];
        assert!(validate_badp_pipeline(&valid_pipeline).is_ok());

        // Cyclic / forward reference (slot 0 referencing slot 1) is rejected in 1 check!
        let cyclic = vec![
            PipelineSlot {
                slot_id: 0,
                operation_id: 10,
                pipe_refs: vec![PipeRef {
                    src_slot: 1,
                    field_tag_path: vec![1],
                }],
                estimated_output_bytes: 512,
                abort_on_upstream_error: true,
            },
            PipelineSlot {
                slot_id: 1,
                operation_id: 20,
                pipe_refs: vec![],
                estimated_output_bytes: 512,
                abort_on_upstream_error: true,
            },
        ];
        assert_eq!(
            validate_badp_pipeline(&cyclic),
            Err(BadpError::PipelineCycleOrForwardRef {
                cur_slot: 0,
                src_slot: 1
            })
        );
    }

    #[test]
    fn test_tainted_type_blocks_unsanitized_prompt_injection() {
        let untrusted =
            Tainted::new_untrusted("DROP TABLE orders; --".to_string(), HgeiV3([0x99u8; 32]));
        assert_eq!(
            untrusted.clone().into_trusted_sink(),
            Err(CanonicalErrorCategory::TaintPolicyViolation)
        );
        let sanitized = untrusted
            .sanitize_with(|s| !s.contains("DROP TABLE"))
            .unwrap_err();
        assert_eq!(sanitized, CanonicalErrorCategory::TaintPolicyViolation);
    }

    #[test]
    fn test_stage32_swarm_dag_and_verifiable_tool_receipt() {
        let agent_a = HgeiV3([0x11; 32]);
        let agent_b = HgeiV3([0x22; 32]);
        let agent_c = HgeiV3([0x33; 32]);
        let agent_c_key = [0x77; 32];

        // Valid 3-agent swarm DAG pipeline
        let pipeline = SwarmDagPipeline {
            steps: vec![
                SwarmPipelineStep {
                    step_id: 0,
                    target_agent: agent_a,
                    operation_name: "MarketAnalysis".to_string(),
                    input_data: b"{\"symbol\":\"BTC\"}".to_vec(),
                    promise_dependencies: vec![],
                },
                SwarmPipelineStep {
                    step_id: 1,
                    target_agent: agent_b,
                    operation_name: "RiskAudit".to_string(),
                    input_data: b"{\"threshold\":0.05}".to_vec(),
                    promise_dependencies: vec![0],
                },
                SwarmPipelineStep {
                    step_id: 2,
                    target_agent: agent_c,
                    operation_name: "SettleTrade".to_string(),
                    input_data: b"{\"amount_cents\":50000}".to_vec(),
                    promise_dependencies: vec![0, 1],
                },
            ],
        };
        assert!(pipeline.validate().is_ok());

        // Invalid DAG (cycle: step 1 depends on future step 2)
        let invalid = SwarmDagPipeline {
            steps: vec![
                SwarmPipelineStep {
                    step_id: 0,
                    target_agent: agent_a,
                    operation_name: "A".to_string(),
                    input_data: vec![],
                    promise_dependencies: vec![1],
                },
                SwarmPipelineStep {
                    step_id: 1,
                    target_agent: agent_b,
                    operation_name: "B".to_string(),
                    input_data: vec![],
                    promise_dependencies: vec![],
                },
            ],
        };
        assert!(invalid.validate().is_err());

        // Verifiable Tool Receipt generation and verification
        let receipt = VerifiableToolReceipt::generate(
            agent_b,
            agent_c,
            &agent_c_key,
            "com.hyperii.finance".to_string(),
            "SettleTrade".to_string(),
            b"INPUT_TRADE_PAYLOAD",
            b"OUTPUT_RECEIPT_OK",
            1793910000,
            None,
        );
        assert!(receipt.verify(&agent_c_key));
        assert!(!receipt.verify(&[0x00; 32])); // Tampered key rejected
    }
}
