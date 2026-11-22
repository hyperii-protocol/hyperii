#![forbid(unsafe_code)]
//! # Stage 267: Cryogenic Superconducting Nanowire Topological Anyonic Quorum-Attested Logical Readout & Distributed Quantum Verification Engine (`SNAQ`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-498: Topological Anyonic Quorum-Attested Logical Readout & Distributed Quantum Verification Engine (Stage 267)
//!
//! Conformance: CONF-249 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 267 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'Q' (0x53, 0x4E, 0x41, 0x51).
pub const SNAQ_LOGICAL_READOUT_QUORUM_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x51];

/// Canonical wire length: strictly 240 bytes.
pub const SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAQ_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAQ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAQ-LOGICAL-READOUT-QUORUM-V1";

// ============================================================================
// STAGE 267 PROFILES
// ============================================================================

/// Profile 1: Quorum Non-Demolition Logical Parity Readout Engine.
pub const PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT: u16 = 1;

/// Profile 2: Multi-Fridge Distributed Logical Qubit Measurement Fabric.
pub const PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT: u16 = 2;

/// Profile 3: Zero-Knowledge Classical Result Commitment Readout Engine.
pub const PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT: u16 = 3;

/// Profile 4: Fault-Tolerant Majorana Parity Verification Engine.
pub const PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION: u16 = 4;

// ============================================================================
// STAGE 267 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAQ_READOUT_QUORUM_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAQ_READOUT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAQ_STAGES: u8 = FLAG_SNAQ_READOUT_QUORUM_INITIALIZED
    | FLAG_SNAQ_READOUT_TELEMETRY_RESOLVED
    | FLAG_SNAQ_STATE_LATCHED
    | FLAG_SNAQ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 267 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAQ_READOUT_NODES: u32 = 1;
pub const MAX_SNAQ_READOUT_NODES: u32 = 1024;
pub const MIN_SNAQ_READOUT_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNAQ_READOUT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAQ_QUORUM_AGREEMENT_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAQ_QUORUM_AGREEMENT_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAQ_QUORUM_THRESHOLD_PERMILLE: u32 = 667; // > 2/3 BFT supermajority
pub const MAX_SNAQ_QUORUM_THRESHOLD_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAQ_INTEGRATION_WINDOW_NS: u32 = 50;
pub const MAX_SNAQ_INTEGRATION_WINDOW_NS: u32 = 5_000;
pub const MIN_SNAQ_PARITY_CODE_DISTANCE: u32 = 3;
pub const MAX_SNAQ_PARITY_CODE_DISTANCE: u32 = 63;
pub const MIN_SNAQ_ASSIGNMENT_ERROR_PPM: u32 = 1;
pub const MAX_SNAQ_ASSIGNMENT_ERROR_PPM: u32 = 5_000;
pub const MAX_SNAQ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single quorum-attested logical readout node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaqReadoutCalibrationEntry {
    pub node_id: u32,
    pub quorum_threshold_permille: u32,
    pub readout_integration_window_ns: u32,
    pub logical_parity_code_distance: u32,
}

/// Telemetry entry for logical readout fidelity, quorum agreement, and assignment error rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaqReadoutTelemetryEntry {
    pub node_id: u32,
    pub logical_readout_fidelity_permille: u32,
    pub quorum_consensus_agreement_permille: u32,
    pub readout_assignment_error_ppm: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_readout_nodes_count: u32,
    pub mean_logical_readout_fidelity_permille: u32,
    pub mean_quorum_consensus_agreement_permille: u32,
    pub mean_quorum_threshold_permille: u32,
    pub mean_readout_integration_window_ns: u32,
    pub mean_logical_parity_code_distance: u32,
    pub mean_readout_assignment_error_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub readout_quorum_merkle_root: [u8; 32],
    pub readout_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () =
    assert!(core::mem::size_of::<SnaqDescriptor>() == SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN);

impl SnaqDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN] {
        let mut out = [0u8; SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_readout_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_logical_readout_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_quorum_consensus_agreement_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_quorum_threshold_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_readout_integration_window_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_logical_parity_code_distance.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_readout_assignment_error_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.readout_quorum_merkle_root);
        out[144..176].copy_from_slice(&self.readout_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnaqLogicalReadoutError> {
        if bytes.len() != SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN {
            return Err(SnaqLogicalReadoutError::InvalidWireLength {
                expected: SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAQ_LOGICAL_READOUT_QUORUM_MAGIC {
            return Err(SnaqLogicalReadoutError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != SNAQ_WIRE_VERSION {
            return Err(SnaqLogicalReadoutError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_SNAQ_STAGES {
            return Err(SnaqLogicalReadoutError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT
            ..=PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(SnaqLogicalReadoutError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_snaq_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(SnaqLogicalReadoutError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_readout_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_logical_readout_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_quorum_consensus_agreement_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_quorum_threshold_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_readout_integration_window_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_logical_parity_code_distance =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_readout_assignment_error_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAQ_LATENCY_NS {
            return Err(SnaqLogicalReadoutError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_SNAQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnaqLogicalReadoutError::IdenticalEndpointIdentities);
        }

        let mut readout_quorum_merkle_root = [0u8; 32];
        readout_quorum_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut readout_telemetry_digest = [0u8; 32];
        readout_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_readout_nodes_count,
            mean_logical_readout_fidelity_permille,
            mean_quorum_consensus_agreement_permille,
            mean_quorum_threshold_permille,
            mean_readout_integration_window_ns,
            mean_logical_parity_code_distance,
            mean_readout_assignment_error_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            readout_quorum_merkle_root,
            readout_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical SNAQ descriptor prefix.
pub fn compute_snaq_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAQ_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAQ_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over readout quorum calibration entries.
pub fn compute_snaq_merkle_root(entries: &[SnaqReadoutCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-SNAQ-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"SNAQ");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.quorum_threshold_permille.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.readout_integration_window_ns.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.logical_parity_code_distance.to_le_bytes());
            blake3_hash(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(&buf));
        }
        level = next;
    }

    level[0]
}

/// Deterministic readout calibration node generator for testing & verification sweeps.
pub fn make_test_snaq_node(id: u32) -> SnaqReadoutCalibrationEntry {
    SnaqReadoutCalibrationEntry {
        node_id: id,
        quorum_threshold_permille: 750 + (id % 15) * 10,
        readout_integration_window_ns: 280 + (id % 20) * 15,
        logical_parity_code_distance: 9 + (id % 4) * 2,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnaqLogicalReadoutError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    QuorumThresholdOutOfBounds { threshold_permille: u32 },
    IntegrationWindowOutOfBounds { window_ns: u32 },
    ParityDistanceOutOfBounds { distance: u32 },
    ReadoutFidelityOutOfBounds { fidelity_permille: u32 },
    QuorumAgreementOutOfBounds { agreement_permille: u32 },
    AssignmentErrorOutOfBounds { error_ppm: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for SnaqLogicalReadoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNAQ wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid SNAQ wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SNAQ wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid SNAQ lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAQ profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid SNAQ readout node count: {count}")
            }
            Self::QuorumThresholdOutOfBounds { threshold_permille } => {
                write!(
                    f,
                    "Quorum threshold {threshold_permille} permille out of bounds ({MIN_SNAQ_QUORUM_THRESHOLD_PERMILLE}..={MAX_SNAQ_QUORUM_THRESHOLD_PERMILLE})"
                )
            }
            Self::IntegrationWindowOutOfBounds { window_ns } => {
                write!(
                    f,
                    "Readout integration window {window_ns} ns out of bounds ({MIN_SNAQ_INTEGRATION_WINDOW_NS}..={MAX_SNAQ_INTEGRATION_WINDOW_NS})"
                )
            }
            Self::ParityDistanceOutOfBounds { distance } => {
                write!(
                    f,
                    "Logical parity code distance {distance} out of bounds ({MIN_SNAQ_PARITY_CODE_DISTANCE}..={MAX_SNAQ_PARITY_CODE_DISTANCE})"
                )
            }
            Self::ReadoutFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Logical readout fidelity {fidelity_permille} permille out of bounds ({MIN_SNAQ_READOUT_FIDELITY_PERMILLE}..={MAX_SNAQ_READOUT_FIDELITY_PERMILLE})"
                )
            }
            Self::QuorumAgreementOutOfBounds { agreement_permille } => {
                write!(
                    f,
                    "Quorum consensus agreement {agreement_permille} permille out of bounds ({MIN_SNAQ_QUORUM_AGREEMENT_PERMILLE}..={MAX_SNAQ_QUORUM_AGREEMENT_PERMILLE})"
                )
            }
            Self::AssignmentErrorOutOfBounds { error_ppm } => {
                write!(
                    f,
                    "Readout assignment error {error_ppm} ppm out of bounds ({MIN_SNAQ_ASSIGNMENT_ERROR_PPM}..={MAX_SNAQ_ASSIGNMENT_ERROR_PPM})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Source master HGEI and target HGEI must be distinct identities"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic SNAQ epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "SNAQ execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNAQ Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid SNAQ lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnaqLogicalReadoutError {}

// ============================================================================
// STAGE 267 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Quorum-Attested Logical Readout & Distributed Quantum Verification Engine.
#[derive(Debug, Clone)]
pub struct SnaqLogicalReadoutQuorumEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_readout_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub readout_quorum_merkle_root: [u8; 32],
    pub readout_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_logical_readout_fidelity_permille: u32,
    pub mean_quorum_consensus_agreement_permille: u32,
    pub mean_quorum_threshold_permille: u32,
    pub mean_readout_integration_window_ns: u32,
    pub mean_logical_parity_code_distance: u32,
    pub mean_readout_assignment_error_ppm: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl SnaqLogicalReadoutQuorumEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT,
            evaluated_readout_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            readout_quorum_merkle_root: [0u8; 32],
            readout_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_logical_readout_fidelity_permille: 0,
            mean_quorum_consensus_agreement_permille: 0,
            mean_quorum_threshold_permille: 0,
            mean_readout_integration_window_ns: 0,
            mean_logical_parity_code_distance: 0,
            mean_readout_assignment_error_ppm: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize readout quorum lattice & compute calibration Merkle root.
    pub fn initialize_readout_quorum_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnaqReadoutCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnaqLogicalReadoutError> {
        if !(PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT
            ..=PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(SnaqLogicalReadoutError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnaqLogicalReadoutError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_SNAQ_READOUT_NODES as usize..=MAX_SNAQ_READOUT_NODES as usize).contains(&count) {
            return Err(SnaqLogicalReadoutError::InvalidNodeCount { count });
        }

        let mut sum_threshold = 0u64;
        let mut sum_window = 0u64;
        let mut sum_dist = 0u64;

        for entry in calibration {
            if !(MIN_SNAQ_QUORUM_THRESHOLD_PERMILLE..=MAX_SNAQ_QUORUM_THRESHOLD_PERMILLE)
                .contains(&entry.quorum_threshold_permille)
            {
                return Err(SnaqLogicalReadoutError::QuorumThresholdOutOfBounds {
                    threshold_permille: entry.quorum_threshold_permille,
                });
            }
            if !(MIN_SNAQ_INTEGRATION_WINDOW_NS..=MAX_SNAQ_INTEGRATION_WINDOW_NS)
                .contains(&entry.readout_integration_window_ns)
            {
                return Err(SnaqLogicalReadoutError::IntegrationWindowOutOfBounds {
                    window_ns: entry.readout_integration_window_ns,
                });
            }
            if !(MIN_SNAQ_PARITY_CODE_DISTANCE..=MAX_SNAQ_PARITY_CODE_DISTANCE)
                .contains(&entry.logical_parity_code_distance)
            {
                return Err(SnaqLogicalReadoutError::ParityDistanceOutOfBounds {
                    distance: entry.logical_parity_code_distance,
                });
            }
            sum_threshold += entry.quorum_threshold_permille as u64;
            sum_window += entry.readout_integration_window_ns as u64;
            sum_dist += entry.logical_parity_code_distance as u64;
        }

        let merkle_root = compute_snaq_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_readout_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.readout_quorum_merkle_root = merkle_root;
        self.mean_quorum_threshold_permille = (sum_threshold / count as u64) as u32;
        self.mean_readout_integration_window_ns = (sum_window / count as u64) as u32;
        self.mean_logical_parity_code_distance = (sum_dist / count as u64) as u32;
        self.lifecycle_flags = FLAG_SNAQ_READOUT_QUORUM_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve logical readout & quorum verification telemetry.
    pub fn resolve_readout_telemetry(
        &mut self,
        telemetry: &[SnaqReadoutTelemetryEntry],
    ) -> Result<[u8; 32], SnaqLogicalReadoutError> {
        if (self.lifecycle_flags & FLAG_SNAQ_READOUT_QUORUM_INITIALIZED) == 0 {
            return Err(SnaqLogicalReadoutError::InvalidLifecycleOrder {
                required: FLAG_SNAQ_READOUT_QUORUM_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_readout_nodes as usize {
            return Err(SnaqLogicalReadoutError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_agreement = 0u64;
        let mut sum_err = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.readout_quorum_merkle_root);

        for entry in telemetry {
            if !(MIN_SNAQ_READOUT_FIDELITY_PERMILLE..=MAX_SNAQ_READOUT_FIDELITY_PERMILLE)
                .contains(&entry.logical_readout_fidelity_permille)
            {
                return Err(SnaqLogicalReadoutError::ReadoutFidelityOutOfBounds {
                    fidelity_permille: entry.logical_readout_fidelity_permille,
                });
            }
            if !(MIN_SNAQ_QUORUM_AGREEMENT_PERMILLE..=MAX_SNAQ_QUORUM_AGREEMENT_PERMILLE)
                .contains(&entry.quorum_consensus_agreement_permille)
            {
                return Err(SnaqLogicalReadoutError::QuorumAgreementOutOfBounds {
                    agreement_permille: entry.quorum_consensus_agreement_permille,
                });
            }
            if !(MIN_SNAQ_ASSIGNMENT_ERROR_PPM..=MAX_SNAQ_ASSIGNMENT_ERROR_PPM)
                .contains(&entry.readout_assignment_error_ppm)
            {
                return Err(SnaqLogicalReadoutError::AssignmentErrorOutOfBounds {
                    error_ppm: entry.readout_assignment_error_ppm,
                });
            }

            sum_fidelity += entry.logical_readout_fidelity_permille as u64;
            sum_agreement += entry.quorum_consensus_agreement_permille as u64;
            sum_err += entry.readout_assignment_error_ppm as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.logical_readout_fidelity_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.quorum_consensus_agreement_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.readout_assignment_error_ppm.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_logical_readout_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_quorum_consensus_agreement_permille = (sum_agreement / count as u64) as u32;
        self.mean_readout_assignment_error_ppm = (sum_err / count as u64) as u32;
        self.readout_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAQ_READOUT_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnaqDescriptor, [u8; SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN]), SnaqLogicalReadoutError>
    {
        let required = FLAG_SNAQ_READOUT_QUORUM_INITIALIZED | FLAG_SNAQ_READOUT_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnaqLogicalReadoutError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnaqLogicalReadoutError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_SNAQ_LATENCY_NS {
            return Err(SnaqLogicalReadoutError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_SNAQ_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(SNAQ_DOMAIN_CONTEXT.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.readout_quorum_merkle_root);
        post_input.extend_from_slice(&self.readout_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_readout_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_logical_readout_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_quorum_consensus_agreement_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_quorum_threshold_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_readout_integration_window_ns.to_le_bytes());
        post_input.extend_from_slice(&self.mean_logical_parity_code_distance.to_le_bytes());
        post_input.extend_from_slice(&self.mean_readout_assignment_error_ppm.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_SNAQ_STAGES;

        let mut descriptor = SnaqDescriptor {
            magic: SNAQ_LOGICAL_READOUT_QUORUM_MAGIC,
            version: SNAQ_WIRE_VERSION,
            flags: FLAG_ALL_SNAQ_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_readout_nodes_count: self.evaluated_readout_nodes,
            mean_logical_readout_fidelity_permille: self.mean_logical_readout_fidelity_permille,
            mean_quorum_consensus_agreement_permille: self.mean_quorum_consensus_agreement_permille,
            mean_quorum_threshold_permille: self.mean_quorum_threshold_permille,
            mean_readout_integration_window_ns: self.mean_readout_integration_window_ns,
            mean_logical_parity_code_distance: self.mean_logical_parity_code_distance,
            mean_readout_assignment_error_ppm: self.mean_readout_assignment_error_ppm,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            readout_quorum_merkle_root: self.readout_quorum_merkle_root,
            readout_telemetry_digest: self.readout_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_snaq_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step SNAQ lifecycle atomically with execution latency measurement.
    pub fn execute_full_snaq_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnaqReadoutCalibrationEntry],
        telemetry: &[SnaqReadoutTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnaqDescriptor, [u8; SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN]), SnaqLogicalReadoutError>
    {
        let t0 = Instant::now();
        self.initialize_readout_quorum_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_readout_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage267_snaq_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnaqLogicalReadoutQuorumEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnaqReadoutCalibrationEntry> =
            (1..=16).map(make_test_snaq_node).collect();
        let telemetry: Vec<SnaqReadoutTelemetryEntry> = (1..=16)
            .map(|id| SnaqReadoutTelemetryEntry {
                node_id: id,
                logical_readout_fidelity_permille: 993 + (id % 7),
                quorum_consensus_agreement_permille: 960 + (id % 8) * 5,
                readout_assignment_error_ppm: 25 + (id % 15) * 4,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snaq_lifecycle(
                PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 267 SNAQ lifecycle failed");

        assert_eq!(wire.len(), SNAQ_LOGICAL_READOUT_QUORUM_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAQ_LOGICAL_READOUT_QUORUM_MAGIC);
        let decoded = SnaqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnaqDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage267_snaq_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snaq_node(1), make_test_snaq_node(2)];
        let telemetry = vec![
            SnaqReadoutTelemetryEntry {
                node_id: 1,
                logical_readout_fidelity_permille: 996,
                quorum_consensus_agreement_permille: 980,
                readout_assignment_error_ppm: 30,
            },
            SnaqReadoutTelemetryEntry {
                node_id: 2,
                logical_readout_fidelity_permille: 997,
                quorum_consensus_agreement_permille: 985,
                readout_assignment_error_ppm: 25,
            },
        ];

        let mut engine = SnaqLogicalReadoutQuorumEngine::new(5).with_auth_key(auth_key);

        assert!(matches!(
            engine.resolve_readout_telemetry(&telemetry),
            Err(SnaqLogicalReadoutError::InvalidLifecycleOrder { .. })
        ));

        assert!(matches!(
            engine.initialize_readout_quorum_and_calibration(
                PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT,
                &calibration,
                &tx,
                &tx,
            ),
            Err(SnaqLogicalReadoutError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_readout_quorum_and_calibration(
                PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_readout_telemetry(&telemetry)
            .expect("Telemetry failed");

        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(SnaqLogicalReadoutError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        assert!(matches!(
            engine.latch_state(6, MAX_SNAQ_LATENCY_NS + 1),
            Err(SnaqLogicalReadoutError::LatencySloExceeded { .. })
        ));

        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage267_snaq_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xA1u8; 32];
        let rx = [0xB2u8; 32];
        let calibration: Vec<SnaqReadoutCalibrationEntry> =
            (1..=8).map(make_test_snaq_node).collect();
        let telemetry: Vec<SnaqReadoutTelemetryEntry> = (1..=8)
            .map(|id| SnaqReadoutTelemetryEntry {
                node_id: id,
                logical_readout_fidelity_permille: 994 + (id % 6),
                quorum_consensus_agreement_permille: 965 + (id % 5) * 6,
                readout_assignment_error_ppm: 20 + (id % 8) * 3,
            })
            .collect();

        let profiles = [
            PROFILE_QUORUM_NON_DEMOLITION_PARITY_READOUT,
            PROFILE_MULTI_FRIDGE_DISTRIBUTED_LOGICAL_MEASUREMENT,
            PROFILE_ZK_CLASSICAL_RESULT_COMMITMENT_READOUT,
            PROFILE_FAULT_TOLERANT_MAJORANA_PARITY_VERIFICATION,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine =
                SnaqLogicalReadoutQuorumEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snaq_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = SnaqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
