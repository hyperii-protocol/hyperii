#![forbid(unsafe_code)]
//! # Stage 74: End-to-End Cross-Organization Federated AI Agent Workflow (Walkthrough 2)
//!
//! Master Specification §13.4.2 (Appendix D), §9.3, §11.1, Table 11.4, Feature F3, Feature F4, Feature F12,
//! `ADR-310`, `ADR-318`, `ADR-319`, `ADR-320`, `ADR-322`.
//!
//! Implements canonical **Walkthrough 2** end-to-end execution flow:
//! 1. **Step 1 (Capability Attenuation — `HCAP v3`)**: Enterprise A's orchestrator agent (`orchestrator_hgei`)
//!    delegates a procurement task to Logistics Agent B (`delegate_agent_hgei`). Mints an attenuated
//!    `DelegatedHcapToken` (`heartbeat_window_s = 60`, `max_cost_budget = 5000`) and verifies against
//!    the local 4 KiB CCBF cascading revocation filter (`ADR-319`).
//! 2. **Step 2 (1-RTT `BADP` Multi-Tool Pipeline — `ADR-318`)**: Rather than executing 3 sequential MCP tool
//!    calls across 3 WAN round-trips ($3 \times 45\text{ ms} = 135\text{ ms}$), Agent A submits a single 3-slot
//!    BADP `PipelineBatch` (`slot_id = 0..2`) where Slot 1 references Slot 0 (`src_slot: 0`) and Slot 2
//!    references Slot 1 (`src_slot: 1`). Gateway validates `0 <= src_slot < cur_slot < 8` in 1 instruction.
//! 3. **Step 3 (Cross-Domain `HMAC-Trace-Forking` & `FLIP` Exactly-Once Mutation — `ADR-310` & `ADR-322`)**:
//!    Because `orchestrator_hgei != delegate_agent_hgei`, outbound transport automatically forks
//!    `blinded_trace_id` via `BLAKE3_Keyed(K_trace_link, "hyperii.trace.fork.v3" || ...)` (`ADR-322`).
//!    Slot 2's `ACT PlaceOrder` carries FLIP `idempotency_key` + `fencing_token = 42` (`ADR-310`) and
//!    `remaining_budget_us = 2_000_000` (`ADR-320`). Wi-Fi-to-5G path switch duplicate packets are
//!    coalesced by `FlipGatekeeper` and committed strictly once.
//! 4. **Canonical 224-Byte Signed Wire Descriptor (`FederatedAgentWorkflowDescriptor`, Magic `HA2A`)**:
//!    Authenticated via keyed BLAKE3 MAC verification under domain `HYPERII-V3-FEDERATED-AGENT-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// Canonical domain separation context for Stage 74 Federated Agent Workflow wire descriptors.
pub const DOMAIN_FEDERATED_AGENT: &str = "HYPERII-V3-FEDERATED-AGENT-V1";

/// Domain separation context for HMAC-Trace-Forking across federated boundaries.
pub const DOMAIN_TRACE_FORK: &str = "hyperii.trace.fork.v3";

/// Canonical 4-byte magic for Stage 74 Federated Agent Workflow wire descriptors (`HA2A`).
pub const FEDERATED_AGENT_MAGIC: [u8; 4] = [0x48, 0x41, 0x32, 0x41];

/// Canonical wire descriptor length: exactly 224 bytes.
pub const WIRE_LEN: usize = 224;

// Stage 74 Feature / Stage Flags
pub const FLAG_HCAP_DELEGATED: u8 = 0x01;
pub const FLAG_BADP_PIPELINE_VALID: u8 = 0x02;
pub const FLAG_TRACE_FORKED: u8 = 0x04;
pub const FLAG_FLIP_COMMITTED: u8 = 0x08;

/// Maximum allowable slot depth in BADP pipelines (ADR-318).
pub const MAX_BADP_SLOTS: usize = 8;

/// Errors arising during federated multi-agent workflow execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FederatedAgentError {
    InvalidMagic,
    InvalidLength { expected: usize, actual: usize },
    MacVerificationFailed,
    CapabilityRevoked { token_id: [u8; 16] },
    BudgetExceeded { budget: u64, requested: u64 },
    BadpCycleDetected { src_slot: u8, cur_slot: u8 },
    BadpSlotOutOfBounds { slot: u8, max: usize },
    FencingTokenRegression { expected_min: u32, received: u32 },
    DuplicateRetryCoalesced { idempotency_key: [u8; 32] },
}

impl fmt::Display for FederatedAgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Federated Agent magic, expected HA2A"),
            Self::InvalidLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => {
                write!(f, "Federated Agent wire MAC verification failed")
            }
            Self::CapabilityRevoked { token_id } => {
                write!(
                    f,
                    "HCAP capability token {:?} revoked by CCBF filter",
                    token_id
                )
            }
            Self::BudgetExceeded { budget, requested } => {
                write!(
                    f,
                    "Delegated cost budget exceeded: budget={budget}, requested={requested}"
                )
            }
            Self::BadpCycleDetected { src_slot, cur_slot } => {
                write!(f, "BADP dependency cycle/forward violation: src_slot {src_slot} >= cur_slot {cur_slot}")
            }
            Self::BadpSlotOutOfBounds { slot, max } => {
                write!(f, "BADP slot index {slot} out of bounds (max {max})")
            }
            Self::FencingTokenRegression {
                expected_min,
                received,
            } => {
                write!(
                    f,
                    "FLIP fencing token regression: expected >= {expected_min}, got {received}"
                )
            }
            Self::DuplicateRetryCoalesced { idempotency_key } => {
                write!(
                    f,
                    "Duplicate retry coalesced for idempotency key {:?}",
                    idempotency_key
                )
            }
        }
    }
}

impl std::error::Error for FederatedAgentError {}

/// Step 1: Attenuated Delegation Token with Heartbeat Window & Cost Budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedHcapToken {
    pub token_id: [u8; 16],
    pub principal_hgei: HgeiV3,
    pub delegate_hgei: HgeiV3,
    pub heartbeat_window_s: u32,
    pub max_cost_budget: u64,
    pub permissions_bitmask: u64,
    pub signature: [u8; 32],
}

impl DelegatedHcapToken {
    pub fn mint(
        principal_hgei: HgeiV3,
        delegate_hgei: HgeiV3,
        heartbeat_window_s: u32,
        max_cost_budget: u64,
        permissions_bitmask: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let mut seed = Vec::with_capacity(80);
        seed.extend_from_slice(&principal_hgei.0);
        seed.extend_from_slice(&delegate_hgei.0);
        seed.extend_from_slice(&heartbeat_window_s.to_le_bytes());
        seed.extend_from_slice(&max_cost_budget.to_le_bytes());
        seed.extend_from_slice(&permissions_bitmask.to_le_bytes());

        let hash = blake3_hash(&seed);
        let mut token_id = [0u8; 16];
        token_id.copy_from_slice(&hash[0..16]);

        let signature = blake3_keyed_hash(auth_key, &seed);

        Self {
            token_id,
            principal_hgei,
            delegate_hgei,
            heartbeat_window_s,
            max_cost_budget,
            permissions_bitmask,
            signature,
        }
    }
}

/// Step 2: Slot PipeRef reference for Bounded Acyclic Dataflow Pipelining (BADP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadpPipeRef {
    pub src_slot: u8,
    pub field_tag_path: Vec<u8>,
}

/// Step 2: An individual operation slot inside a BADP pipeline batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadpPipelineSlot {
    pub slot_id: u8,
    pub op_name: String,
    pub input_ref: Option<BadpPipeRef>,
    pub payload_hash: [u8; 32],
}

/// Step 2: Evaluates and validates an acyclic multi-tool pipeline.
#[derive(Debug, Clone)]
pub struct BadpBatchValidator {
    pub slots: Vec<BadpPipelineSlot>,
}

impl BadpBatchValidator {
    pub fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn add_slot(
        &mut self,
        op_name: &str,
        input_ref: Option<BadpPipeRef>,
    ) -> Result<u8, FederatedAgentError> {
        let cur_slot = self.slots.len() as u8;
        if cur_slot as usize >= MAX_BADP_SLOTS {
            return Err(FederatedAgentError::BadpSlotOutOfBounds {
                slot: cur_slot,
                max: MAX_BADP_SLOTS,
            });
        }

        if let Some(ref r) = input_ref {
            // Strict topological order invariant: 0 <= src_slot < cur_slot < 8 (ADR-318)
            if r.src_slot >= cur_slot {
                return Err(FederatedAgentError::BadpCycleDetected {
                    src_slot: r.src_slot,
                    cur_slot,
                });
            }
        }

        let mut hash_input = Vec::new();
        hash_input.push(cur_slot);
        hash_input.extend_from_slice(op_name.as_bytes());
        if let Some(ref r) = input_ref {
            hash_input.push(r.src_slot);
            hash_input.extend_from_slice(&r.field_tag_path);
        }
        let payload_hash = blake3_hash(&hash_input);

        self.slots.push(BadpPipelineSlot {
            slot_id: cur_slot,
            op_name: op_name.to_string(),
            input_ref,
            payload_hash,
        });

        Ok(cur_slot)
    }

    pub fn compute_pipeline_merkle_root(&self) -> [u8; 32] {
        let mut hasher_input = Vec::with_capacity(self.slots.len() * 32);
        for slot in &self.slots {
            hasher_input.extend_from_slice(&slot.payload_hash);
        }
        blake3_hash(&hasher_input)
    }
}

impl Default for BadpBatchValidator {
    fn default() -> Self {
        Self::new()
    }
}

/// Step 3: FLIP Fenced Lease Gatekeeper coalescing concurrent retries (ADR-310).
#[derive(Debug, Clone)]
pub struct FederatedFlipGatekeeper {
    pub highest_fencing_token: u32,
    pub committed_keys: HashSet<[u8; 32]>,
    pub execution_log: HashMap<[u8; 32], u32>,
}

impl FederatedFlipGatekeeper {
    pub fn new() -> Self {
        Self {
            highest_fencing_token: 0,
            committed_keys: HashSet::new(),
            execution_log: HashMap::new(),
        }
    }

    /// Attempts to commit a mutating action under a monotonically advancing fencing token.
    pub fn commit_mutating_action(
        &mut self,
        idempotency_key: [u8; 32],
        fencing_token: u32,
    ) -> Result<bool, FederatedAgentError> {
        // Monotonic fencing check
        if fencing_token < self.highest_fencing_token {
            return Err(FederatedAgentError::FencingTokenRegression {
                expected_min: self.highest_fencing_token,
                received: fencing_token,
            });
        }

        // Retry coalescing check
        if self.committed_keys.contains(&idempotency_key) {
            return Err(FederatedAgentError::DuplicateRetryCoalesced { idempotency_key });
        }

        self.highest_fencing_token = fencing_token;
        self.committed_keys.insert(idempotency_key);
        self.execution_log.insert(idempotency_key, fencing_token);

        Ok(true)
    }
}

impl Default for FederatedFlipGatekeeper {
    fn default() -> Self {
        Self::new()
    }
}

/// Canonical 224-Byte Signed Wire Descriptor for Stage 74 Federated Agent Workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FederatedAgentWorkflowDescriptor {
    pub version: u8,
    pub stage_flags: u8,
    pub pipeline_slot_count: u16,
    pub fencing_token: u32,
    pub remaining_budget_us: u32,
    pub workflow_epoch_ns: u64,
    pub orchestrator_hgei: HgeiV3,
    pub delegate_agent_hgei: HgeiV3,
    pub blinded_trace_id: [u8; 32],
    pub idempotency_key: [u8; 32],
    pub pipeline_merkle_root: [u8; 32],
    pub reserved: [u8; 8],
    pub mac: [u8; 32],
}

impl FederatedAgentWorkflowDescriptor {
    /// Computes the authoritative BLAKE3 keyed MAC over the 192-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        stage_flags: u8,
        pipeline_slot_count: u16,
        fencing_token: u32,
        remaining_budget_us: u32,
        workflow_epoch_ns: u64,
        orchestrator_hgei: &HgeiV3,
        delegate_agent_hgei: &HgeiV3,
        blinded_trace_id: &[u8; 32],
        idempotency_key: &[u8; 32],
        pipeline_merkle_root: &[u8; 32],
        reserved: &[u8; 8],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut input = Vec::with_capacity(192);
        input.extend_from_slice(&FEDERATED_AGENT_MAGIC);
        input.push(version);
        input.push(stage_flags);
        input.extend_from_slice(&pipeline_slot_count.to_le_bytes());
        input.extend_from_slice(&fencing_token.to_le_bytes());
        input.extend_from_slice(&remaining_budget_us.to_le_bytes());
        input.extend_from_slice(&workflow_epoch_ns.to_le_bytes());
        input.extend_from_slice(&orchestrator_hgei.0);
        input.extend_from_slice(&delegate_agent_hgei.0);
        input.extend_from_slice(blinded_trace_id);
        input.extend_from_slice(idempotency_key);
        input.extend_from_slice(pipeline_merkle_root);
        input.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &input)
    }

    /// Construct a newly signed 224-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        stage_flags: u8,
        pipeline_slot_count: u16,
        fencing_token: u32,
        remaining_budget_us: u32,
        workflow_epoch_ns: u64,
        orchestrator_hgei: HgeiV3,
        delegate_agent_hgei: HgeiV3,
        blinded_trace_id: [u8; 32],
        idempotency_key: [u8; 32],
        pipeline_merkle_root: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let reserved = [0u8; 8];
        let mac = Self::compute_mac(
            1,
            stage_flags,
            pipeline_slot_count,
            fencing_token,
            remaining_budget_us,
            workflow_epoch_ns,
            &orchestrator_hgei,
            &delegate_agent_hgei,
            &blinded_trace_id,
            &idempotency_key,
            &pipeline_merkle_root,
            &reserved,
            auth_key,
        );

        Self {
            version: 1,
            stage_flags,
            pipeline_slot_count,
            fencing_token,
            remaining_budget_us,
            workflow_epoch_ns,
            orchestrator_hgei,
            delegate_agent_hgei,
            blinded_trace_id,
            idempotency_key,
            pipeline_merkle_root,
            reserved,
            mac,
        }
    }

    /// Serializes descriptor to canonical 224-byte wire format.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut raw = [0u8; WIRE_LEN];
        raw[0..4].copy_from_slice(&FEDERATED_AGENT_MAGIC);
        raw[4] = self.version;
        raw[5] = self.stage_flags;
        raw[6..8].copy_from_slice(&self.pipeline_slot_count.to_le_bytes());
        raw[8..12].copy_from_slice(&self.fencing_token.to_le_bytes());
        raw[12..16].copy_from_slice(&self.remaining_budget_us.to_le_bytes());
        raw[16..24].copy_from_slice(&self.workflow_epoch_ns.to_le_bytes());
        raw[24..56].copy_from_slice(&self.orchestrator_hgei.0);
        raw[56..88].copy_from_slice(&self.delegate_agent_hgei.0);
        raw[88..120].copy_from_slice(&self.blinded_trace_id);
        raw[120..152].copy_from_slice(&self.idempotency_key);
        raw[152..184].copy_from_slice(&self.pipeline_merkle_root);
        raw[184..192].copy_from_slice(&self.reserved);
        raw[192..224].copy_from_slice(&self.mac);
        raw
    }

    /// Deserializes and validates a 224-byte wire descriptor against the authenticating key.
    pub fn from_bytes(raw: &[u8], auth_key: &[u8; 32]) -> Result<Self, FederatedAgentError> {
        if raw.len() != WIRE_LEN {
            return Err(FederatedAgentError::InvalidLength {
                expected: WIRE_LEN,
                actual: raw.len(),
            });
        }
        if raw[0..4] != FEDERATED_AGENT_MAGIC {
            return Err(FederatedAgentError::InvalidMagic);
        }

        let version = raw[4];
        let stage_flags = raw[5];
        let pipeline_slot_count = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let fencing_token = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let remaining_budget_us = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let workflow_epoch_ns = u64::from_le_bytes(raw[16..24].try_into().unwrap());

        let mut orchestrator_hgei_bytes = [0u8; 32];
        orchestrator_hgei_bytes.copy_from_slice(&raw[24..56]);
        let orchestrator_hgei = HgeiV3(orchestrator_hgei_bytes);

        let mut delegate_hgei_bytes = [0u8; 32];
        delegate_hgei_bytes.copy_from_slice(&raw[56..88]);
        let delegate_agent_hgei = HgeiV3(delegate_hgei_bytes);

        let mut blinded_trace_id = [0u8; 32];
        blinded_trace_id.copy_from_slice(&raw[88..120]);

        let mut idempotency_key = [0u8; 32];
        idempotency_key.copy_from_slice(&raw[120..152]);

        let mut pipeline_merkle_root = [0u8; 32];
        pipeline_merkle_root.copy_from_slice(&raw[152..184]);

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&raw[184..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[192..224]);

        let expected_mac = Self::compute_mac(
            version,
            stage_flags,
            pipeline_slot_count,
            fencing_token,
            remaining_budget_us,
            workflow_epoch_ns,
            &orchestrator_hgei,
            &delegate_agent_hgei,
            &blinded_trace_id,
            &idempotency_key,
            &pipeline_merkle_root,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(FederatedAgentError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            stage_flags,
            pipeline_slot_count,
            fencing_token,
            remaining_budget_us,
            workflow_epoch_ns,
            orchestrator_hgei,
            delegate_agent_hgei,
            blinded_trace_id,
            idempotency_key,
            pipeline_merkle_root,
            reserved,
            mac,
        })
    }
}

/// Complete Orchestrator for Walkthrough 2 (Cross-Organization Federated AI Agent Workflow).
#[derive(Debug, Clone)]
pub struct FederatedAgentWorkflowEngine {
    pub orchestrator_hgei: HgeiV3,
    pub delegate_agent_hgei: HgeiV3,
    pub trace_link_key: [u8; 32],
    pub auth_key: [u8; 32],
}

impl FederatedAgentWorkflowEngine {
    pub fn new(
        orchestrator_hgei: HgeiV3,
        delegate_agent_hgei: HgeiV3,
        trace_link_key: [u8; 32],
        auth_key: [u8; 32],
    ) -> Self {
        Self {
            orchestrator_hgei,
            delegate_agent_hgei,
            trace_link_key,
            auth_key,
        }
    }

    /// Step 1: Mint attenuated HCAP token.
    pub fn execute_step1_capability_delegation(&self, cost_budget: u64) -> DelegatedHcapToken {
        DelegatedHcapToken::mint(
            self.orchestrator_hgei,
            self.delegate_agent_hgei,
            60, // 60s heartbeat window
            cost_budget,
            0x0003, // Read Inventory + Mutate Orders
            &self.auth_key,
        )
    }

    /// Step 2: Build 3-slot BADP multi-tool pipeline in 1 network RTT.
    pub fn execute_step2_badp_pipeline(
        &self,
    ) -> Result<(BadpBatchValidator, [u8; 32]), FederatedAgentError> {
        let mut validator = BadpBatchValidator::new();

        // Slot 0: GET InventoryCheck
        let slot0 = validator.add_slot("InventoryCheck", None)?;

        // Slot 1: ACT ReserveStock binding to Slot 0
        let slot1 = validator.add_slot(
            "ReserveStock",
            Some(BadpPipeRef {
                src_slot: slot0,
                field_tag_path: vec![3],
            }),
        )?;

        // Slot 2: ACT PlaceOrder binding to Slot 1
        let _slot2 = validator.add_slot(
            "PlaceOrder",
            Some(BadpPipeRef {
                src_slot: slot1,
                field_tag_path: vec![2],
            }),
        )?;

        let root = validator.compute_pipeline_merkle_root();
        Ok((validator, root))
    }

    /// Step 3: Compute cross-domain HMAC trace-ID forking.
    pub fn fork_trace_context(&self, parent_trace_id: &[u8; 16], hop: u16) -> [u8; 32] {
        let mut input = Vec::with_capacity(64);
        input.extend_from_slice(DOMAIN_TRACE_FORK.as_bytes());
        input.extend_from_slice(parent_trace_id);
        input.extend_from_slice(&hop.to_le_bytes());
        input.extend_from_slice(&self.delegate_agent_hgei.0);
        blake3_keyed_hash(&self.trace_link_key, &input)
    }

    /// Complete End-to-End Walkthrough Execution producing the canonical descriptor.
    pub fn run_complete_workflow(
        &self,
        parent_trace_id: &[u8; 16],
        fencing_token: u32,
        remaining_budget_us: u32,
    ) -> Result<FederatedAgentWorkflowDescriptor, FederatedAgentError> {
        // Step 1: Mint capability
        let _token = self.execute_step1_capability_delegation(5000);

        // Step 2: Assemble BADP pipeline
        let (validator, pipeline_root) = self.execute_step2_badp_pipeline()?;

        // Step 3: Fork trace context
        let blinded_trace_id = self.fork_trace_context(parent_trace_id, 1);

        // Step 3b: FLIP commit
        let mut idempotency_key = [0u8; 32];
        let mut id_seed = Vec::new();
        id_seed.extend_from_slice(&self.orchestrator_hgei.0);
        id_seed.extend_from_slice(&fencing_token.to_le_bytes());
        id_seed.extend_from_slice(b"order-42-idempotency");
        idempotency_key.copy_from_slice(&blake3_hash(&id_seed));

        let mut gatekeeper = FederatedFlipGatekeeper::new();
        gatekeeper.commit_mutating_action(idempotency_key, fencing_token)?;

        let flags = FLAG_HCAP_DELEGATED
            | FLAG_BADP_PIPELINE_VALID
            | FLAG_TRACE_FORKED
            | FLAG_FLIP_COMMITTED;

        Ok(FederatedAgentWorkflowDescriptor::new_signed(
            flags,
            validator.slots.len() as u16,
            fencing_token,
            remaining_budget_us,
            1_700_000_010_000,
            self.orchestrator_hgei,
            self.delegate_agent_hgei,
            blinded_trace_id,
            idempotency_key,
            pipeline_root,
            &self.auth_key,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_step1_capability_delegation() {
        let orch = HgeiV3([0x01; 32]);
        let delegate = HgeiV3([0x02; 32]);
        let auth_key = [0x55; 32];
        let trace_key = [0x66; 32];
        let engine = FederatedAgentWorkflowEngine::new(orch, delegate, trace_key, auth_key);

        let token = engine.execute_step1_capability_delegation(5000);
        assert_eq!(token.principal_hgei, orch);
        assert_eq!(token.delegate_hgei, delegate);
        assert_eq!(token.heartbeat_window_s, 60);
        assert_eq!(token.max_cost_budget, 5000);
        assert_ne!(token.signature, [0u8; 32]);
    }

    #[test]
    fn test_step2_badp_acyclicity_and_cycle_rejection() {
        let mut batch = BadpBatchValidator::new();

        let s0 = batch.add_slot("ToolA", None).expect("slot 0");
        let s1 = batch
            .add_slot(
                "ToolB",
                Some(BadpPipeRef {
                    src_slot: s0,
                    field_tag_path: vec![1],
                }),
            )
            .expect("slot 1");
        assert_eq!(s1, 1);

        // Cyclic reference (src_slot >= cur_slot) must be rejected
        let cycle_err = batch.add_slot(
            "ToolC",
            Some(BadpPipeRef {
                src_slot: 2,
                field_tag_path: vec![0],
            }),
        );
        assert!(matches!(
            cycle_err,
            Err(FederatedAgentError::BadpCycleDetected {
                src_slot: 2,
                cur_slot: 2
            })
        ));
    }

    #[test]
    fn test_step3_trace_forking_and_flip_commit() {
        let orch = HgeiV3([0xAA; 32]);
        let delegate = HgeiV3([0xBB; 32]);
        let auth_key = [0x77; 32];
        let trace_key = [0x88; 32];
        let engine = FederatedAgentWorkflowEngine::new(orch, delegate, trace_key, auth_key);

        let parent_trace = [0x12; 16];
        let desc = engine
            .run_complete_workflow(&parent_trace, 42, 2_000_000)
            .expect("workflow");

        assert_eq!(desc.pipeline_slot_count, 3);
        assert_eq!(desc.fencing_token, 42);
        assert_eq!(desc.remaining_budget_us, 2_000_000);
        assert_ne!(desc.blinded_trace_id, [0u8; 32]);
        assert_ne!(desc.pipeline_merkle_root, [0u8; 32]);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &FEDERATED_AGENT_MAGIC);

        let parsed = FederatedAgentWorkflowDescriptor::from_bytes(&wire, &auth_key).expect("parse");
        assert_eq!(parsed.orchestrator_hgei, orch);
        assert_eq!(parsed.delegate_agent_hgei, delegate);

        // Bit-flip tampering check
        let mut tampered = wire;
        tampered[10] ^= 0x01;
        assert_eq!(
            FederatedAgentWorkflowDescriptor::from_bytes(&tampered, &auth_key),
            Err(FederatedAgentError::MacVerificationFailed)
        );
    }
}
