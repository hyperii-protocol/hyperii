#![forbid(unsafe_code)]
//! # Stage 257: Cryogenic Superconducting Nanowire Topological Anyonic Surface Code Lattice Surgery & Transversal Fault-Tolerant Gate Synthesis Engine (`SNAS`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-488: Surface Code Lattice Surgery & Transversal Fault-Tolerant Gate Synthesis Engine (Stage 257)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 257 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Magic bytes: 'S', 'N', 'A', 'S' (0x53, 0x4E, 0x41, 0x53)
pub const SNAS_SURFACE_SURGERY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x53];

/// Canonical wire length: strictly 240 bytes.
pub const SNAS_SURFACE_SURGERY_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAS_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAS_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAS-SURFACE-SURGERY-V1";

// ============================================================================
// STAGE 257 PROFILES
// ============================================================================

/// Profile 1: Surface Code Boundary Patch Merging Engine.
pub const PROFILE_SURFACE_CODE_PATCH_MERGING: u16 = 1;

/// Profile 2: Twist Defect Transversal CNOT Gate Synthesis Fabric.
pub const PROFILE_TWIST_DEFECT_TRANSVERSAL_CNOT: u16 = 2;

/// Profile 3: Cryogenic Non-Abelian Braid Transduction Engine.
pub const PROFILE_CRYOGENIC_NON_ABELIAN_BRAID_TRANSDUCTION: u16 = 3;

/// Profile 4: Topological Magic State Injection Surgery Code Engine.
pub const PROFILE_TOPOLOGICAL_MAGIC_STATE_INJECTION: u16 = 4;

// ============================================================================
// STAGE 257 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAS_PATCH_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAS_SURGERY_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAS_STAGES: u8 = FLAG_SNAS_PATCH_LATTICE_INITIALIZED
    | FLAG_SNAS_SURGERY_TELEMETRY_RESOLVED
    | FLAG_SNAS_STATE_LATCHED
    | FLAG_SNAS_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 257 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAS_PATCH_NODES: u32 = 1;
pub const MAX_SNAS_PATCH_NODES: u32 = 1024;
pub const MIN_SNAS_PATCH_MERGE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAS_PATCH_MERGE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAS_TRANSVERSAL_GATE_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAS_TRANSVERSAL_GATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAS_BOUNDARY_COUPLING_MICRO_SIEMENS: u32 = 10;
pub const MAX_SNAS_BOUNDARY_COUPLING_MICRO_SIEMENS: u32 = 5000;
pub const MIN_SNAS_SYNDROME_ROUNDS: u32 = 1;
pub const MAX_SNAS_SYNDROME_ROUNDS: u32 = 1000;
pub const MIN_SNAS_CODE_DISTANCE: u32 = 3;
pub const MAX_SNAS_CODE_DISTANCE: u32 = 127;
pub const MIN_SNAS_THRESHOLD_MARGIN_PERMILLE: u32 = 50; // 5.0%
pub const MAX_SNAS_THRESHOLD_MARGIN_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNAS_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single surface code surgery patch node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnasPatchCalibrationEntry {
    pub node_id: u32,
    pub boundary_coupling_conductance_micro_siemens: u32,
    pub syndrome_extraction_rounds: u32,
    pub code_distance: u32,
}

/// Telemetry entry for patch merge fidelity, transversal gate fidelity, and fault-tolerant threshold margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnasPatchTelemetryEntry {
    pub node_id: u32,
    pub patch_merge_fidelity_permille: u32,
    pub transversal_gate_fidelity_permille: u32,
    pub fault_tolerant_threshold_margin_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnasDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_patch_nodes_count: u32,
    pub mean_patch_merge_fidelity_permille: u32,
    pub mean_transversal_gate_fidelity_permille: u32,
    pub mean_boundary_coupling_conductance_micro_siemens: u32,
    pub mean_syndrome_extraction_rounds: u32,
    pub mean_code_distance: u32,
    pub mean_fault_tolerant_threshold_margin_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub surface_surgery_merkle_root: [u8; 32],
    pub surgery_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnasDescriptor>() == SNAS_SURFACE_SURGERY_WIRE_LEN);

impl SnasDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAS_SURFACE_SURGERY_WIRE_LEN] {
        let mut out = [0u8; SNAS_SURFACE_SURGERY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_patch_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_patch_merge_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_transversal_gate_fidelity_permille.to_le_bytes());
        out[24..28].copy_from_slice(
            &self
                .mean_boundary_coupling_conductance_micro_siemens
                .to_le_bytes(),
        );
        out[28..32].copy_from_slice(&self.mean_syndrome_extraction_rounds.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_code_distance.to_le_bytes());
        out[36..40].copy_from_slice(
            &self
                .mean_fault_tolerant_threshold_margin_permille
                .to_le_bytes(),
        );
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.surface_surgery_merkle_root);
        out[144..176].copy_from_slice(&self.surgery_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNAS_SURFACE_SURGERY_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnasSurfaceSurgeryError> {
        if bytes[0..4] != SNAS_SURFACE_SURGERY_MAGIC {
            return Err(SnasSurfaceSurgeryError::MagicMismatch {
                expected: SNAS_SURFACE_SURGERY_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != SNAS_WIRE_VERSION {
            return Err(SnasSurfaceSurgeryError::VersionMismatch {
                expected: SNAS_WIRE_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_snas_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(SnasSurfaceSurgeryError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_patch_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_patch_merge_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_transversal_gate_fidelity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_boundary_coupling_conductance_micro_siemens =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_syndrome_extraction_rounds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_code_distance = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_fault_tolerant_threshold_margin_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut surface_surgery_merkle_root = [0u8; 32];
        surface_surgery_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut surgery_telemetry_digest = [0u8; 32];
        surgery_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_patch_nodes_count,
            mean_patch_merge_fidelity_permille,
            mean_transversal_gate_fidelity_permille,
            mean_boundary_coupling_conductance_micro_siemens,
            mean_syndrome_extraction_rounds,
            mean_code_distance,
            mean_fault_tolerant_threshold_margin_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            surface_surgery_merkle_root,
            surgery_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_snas_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(SNAS_DOMAIN_CONTEXT.len() + data.len());
    prefixed.extend_from_slice(SNAS_DOMAIN_CONTEXT.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snas_merkle_root(entries: &[SnasPatchCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.boundary_coupling_conductance_micro_siemens.to_le_bytes());
            buf[8..12].copy_from_slice(&e.syndrome_extraction_rounds.to_le_bytes());
            buf[12..16].copy_from_slice(&e.code_distance.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_hashes = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_hashes.push(blake3_hash(&combined));
            } else {
                next_hashes.push(chunk[0]);
            }
        }
        current_hashes = next_hashes;
    }

    current_hashes[0]
}

pub fn make_test_snas_node(id: u32) -> SnasPatchCalibrationEntry {
    SnasPatchCalibrationEntry {
        node_id: id,
        boundary_coupling_conductance_micro_siemens: 450 + (id % 15) * 10,
        syndrome_extraction_rounds: 12 + (id % 5),
        code_distance: 7 + (id % 5),
    }
}

// ============================================================================
// STAGE 257 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnasSurfaceSurgeryError {
    MagicMismatch {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    VersionMismatch {
        expected: u8,
        actual: u8,
    },
    MacVerificationFailed,
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    PatchNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    BoundaryCouplingOutOfBounds {
        conductance_micro_siemens: u32,
    },
    SyndromeRoundsOutOfBounds {
        rounds: u32,
    },
    CodeDistanceOutOfBounds {
        distance: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    PatchMergeFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    TransversalGateFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    ThresholdMarginOutOfBounds {
        margin_permille: u32,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current: u32,
        requested: u32,
    },
    ExecutionLatencyBudgetExceeded {
        latency_ns: u64,
        max_budget_ns: u64,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for SnasSurfaceSurgeryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "SNAS magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "SNAS version mismatch: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "SNAS Keyed BLAKE3 MAC verification failed"),
            Self::InvalidProfileId { profile_id } => write!(f, "Invalid SNAS profile ID: {profile_id}"),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::PatchNodesOutOfBounds { count } => {
                write!(f, "Patch nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::BoundaryCouplingOutOfBounds { conductance_micro_siemens } => {
                write!(
                    f,
                    "Boundary coupling conductance {conductance_micro_siemens} µS out of bounds"
                )
            }
            Self::SyndromeRoundsOutOfBounds { rounds } => {
                write!(f, "Syndrome extraction rounds {rounds} out of bounds")
            }
            Self::CodeDistanceOutOfBounds { distance } => {
                write!(f, "Code distance {distance} out of bounds")
            }
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => write!(
                f,
                "Entry count mismatch: {calibration_count} calibrations vs {telemetry_count} telemetries"
            ),
            Self::PatchMergeFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Patch merge fidelity {fidelity_permille}‰ out of bounds")
            }
            Self::TransversalGateFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Transversal gate fidelity {fidelity_permille}‰ out of bounds")
            }
            Self::ThresholdMarginOutOfBounds { margin_permille } => {
                write!(f, "Fault-tolerant threshold margin {margin_permille}‰ out of bounds")
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master and Target HGEI cannot be identical")
            }
            Self::NonMonotonicEpoch { current, requested } => write!(
                f,
                "Non-monotonic epoch requested: current {current}, requested {requested}"
            ),
            Self::ExecutionLatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => write!(
                f,
                "Execution latency {latency_ns} ns exceeded budget {max_budget_ns} ns"
            ),
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnasSurfaceSurgeryError {}

// ============================================================================
// STAGE 257 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Surface Code Lattice Surgery & Transversal Fault-Tolerant Gate Synthesis Engine.
#[derive(Debug, Clone)]
pub struct SnasSurfaceSurgeryEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_patch_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub surface_surgery_merkle_root: [u8; 32],
    pub surgery_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_patch_merge_fidelity_permille: u32,
    pub mean_transversal_gate_fidelity_permille: u32,
    pub mean_boundary_coupling_conductance_micro_siemens: u32,
    pub mean_syndrome_extraction_rounds: u32,
    pub mean_code_distance: u32,
    pub mean_fault_tolerant_threshold_margin_permille: u32,
}

impl SnasSurfaceSurgeryEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SURFACE_CODE_PATCH_MERGING,
            evaluated_patch_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            surface_surgery_merkle_root: [0u8; 32],
            surgery_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_patch_merge_fidelity_permille: 0,
            mean_transversal_gate_fidelity_permille: 0,
            mean_boundary_coupling_conductance_micro_siemens: 0,
            mean_syndrome_extraction_rounds: 0,
            mean_code_distance: 0,
            mean_fault_tolerant_threshold_margin_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize surface code surgery patch lattice and calibration.
    pub fn initialize_patch_lattice_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnasPatchCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnasSurfaceSurgeryError> {
        if !(PROFILE_SURFACE_CODE_PATCH_MERGING..=PROFILE_TOPOLOGICAL_MAGIC_STATE_INJECTION)
            .contains(&profile_id)
        {
            return Err(SnasSurfaceSurgeryError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnasSurfaceSurgeryError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAS_PATCH_NODES..=MAX_SNAS_PATCH_NODES).contains(&count) {
            return Err(SnasSurfaceSurgeryError::PatchNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnasSurfaceSurgeryError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_patch_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_coupling = 0u64;
        let mut sum_rounds = 0u64;
        let mut sum_distance = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(SnasSurfaceSurgeryError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_SNAS_BOUNDARY_COUPLING_MICRO_SIEMENS
                ..=MAX_SNAS_BOUNDARY_COUPLING_MICRO_SIEMENS)
                .contains(&e.boundary_coupling_conductance_micro_siemens)
            {
                return Err(SnasSurfaceSurgeryError::BoundaryCouplingOutOfBounds {
                    conductance_micro_siemens: e.boundary_coupling_conductance_micro_siemens,
                });
            }
            if !(MIN_SNAS_SYNDROME_ROUNDS..=MAX_SNAS_SYNDROME_ROUNDS)
                .contains(&e.syndrome_extraction_rounds)
            {
                return Err(SnasSurfaceSurgeryError::SyndromeRoundsOutOfBounds {
                    rounds: e.syndrome_extraction_rounds,
                });
            }
            if !(MIN_SNAS_CODE_DISTANCE..=MAX_SNAS_CODE_DISTANCE).contains(&e.code_distance) {
                return Err(SnasSurfaceSurgeryError::CodeDistanceOutOfBounds {
                    distance: e.code_distance,
                });
            }

            sum_coupling += e.boundary_coupling_conductance_micro_siemens as u64;
            sum_rounds += e.syndrome_extraction_rounds as u64;
            sum_distance += e.code_distance as u64;
        }

        let n = entries.len() as u64;
        self.mean_boundary_coupling_conductance_micro_siemens = (sum_coupling / n) as u32;
        self.mean_syndrome_extraction_rounds = (sum_rounds / n) as u32;
        self.mean_code_distance = (sum_distance / n) as u32;

        let merkle_root = compute_snas_merkle_root(entries);
        self.surface_surgery_merkle_root = merkle_root;
        self.lifecycle_flags |= FLAG_SNAS_PATCH_LATTICE_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Transduce surgery telemetry and fault-tolerant threshold resolution.
    pub fn resolve_surgery_telemetry(
        &mut self,
        telemetry: &[SnasPatchTelemetryEntry],
    ) -> Result<[u8; 32], SnasSurfaceSurgeryError> {
        if (self.lifecycle_flags & FLAG_SNAS_PATCH_LATTICE_INITIALIZED) == 0 {
            return Err(SnasSurfaceSurgeryError::InvalidLifecycleOrder {
                required: FLAG_SNAS_PATCH_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnasSurfaceSurgeryError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_patch_nodes {
            return Err(SnasSurfaceSurgeryError::MismatchedEntryCount {
                calibration_count: self.evaluated_patch_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_merge = 0u64;
        let mut sum_gate = 0u64;
        let mut sum_margin = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(SnasSurfaceSurgeryError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_SNAS_PATCH_MERGE_FIDELITY_PERMILLE..=MAX_SNAS_PATCH_MERGE_FIDELITY_PERMILLE)
                .contains(&t.patch_merge_fidelity_permille)
            {
                return Err(SnasSurfaceSurgeryError::PatchMergeFidelityOutOfBounds {
                    fidelity_permille: t.patch_merge_fidelity_permille,
                });
            }
            if !(MIN_SNAS_TRANSVERSAL_GATE_FIDELITY_PERMILLE
                ..=MAX_SNAS_TRANSVERSAL_GATE_FIDELITY_PERMILLE)
                .contains(&t.transversal_gate_fidelity_permille)
            {
                return Err(
                    SnasSurfaceSurgeryError::TransversalGateFidelityOutOfBounds {
                        fidelity_permille: t.transversal_gate_fidelity_permille,
                    },
                );
            }
            if !(MIN_SNAS_THRESHOLD_MARGIN_PERMILLE..=MAX_SNAS_THRESHOLD_MARGIN_PERMILLE)
                .contains(&t.fault_tolerant_threshold_margin_permille)
            {
                return Err(SnasSurfaceSurgeryError::ThresholdMarginOutOfBounds {
                    margin_permille: t.fault_tolerant_threshold_margin_permille,
                });
            }

            sum_merge += t.patch_merge_fidelity_permille as u64;
            sum_gate += t.transversal_gate_fidelity_permille as u64;
            sum_margin += t.fault_tolerant_threshold_margin_permille as u64;

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.patch_merge_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.transversal_gate_fidelity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.fault_tolerant_threshold_margin_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);
        }

        let n = telemetry.len() as u64;
        self.mean_patch_merge_fidelity_permille = (sum_merge / n) as u32;
        self.mean_transversal_gate_fidelity_permille = (sum_gate / n) as u32;
        self.mean_fault_tolerant_threshold_margin_permille = (sum_margin / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.surgery_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAS_SURGERY_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnasDescriptor, [u8; SNAS_SURFACE_SURGERY_WIRE_LEN]), SnasSurfaceSurgeryError>
    {
        let required = FLAG_SNAS_PATCH_LATTICE_INITIALIZED | FLAG_SNAS_SURGERY_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnasSurfaceSurgeryError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnasSurfaceSurgeryError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_SNAS_LATENCY_NS {
            return Err(SnasSurfaceSurgeryError::ExecutionLatencyBudgetExceeded {
                latency_ns,
                max_budget_ns: MAX_SNAS_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAS_STATE_LATCHED | FLAG_SNAS_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.surface_surgery_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.surgery_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80].copy_from_slice(&self.mean_patch_merge_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = SnasDescriptor {
            magic: SNAS_SURFACE_SURGERY_MAGIC,
            version: SNAS_WIRE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_patch_nodes_count: self.evaluated_patch_nodes,
            mean_patch_merge_fidelity_permille: self.mean_patch_merge_fidelity_permille,
            mean_transversal_gate_fidelity_permille: self.mean_transversal_gate_fidelity_permille,
            mean_boundary_coupling_conductance_micro_siemens: self
                .mean_boundary_coupling_conductance_micro_siemens,
            mean_syndrome_extraction_rounds: self.mean_syndrome_extraction_rounds,
            mean_code_distance: self.mean_code_distance,
            mean_fault_tolerant_threshold_margin_permille: self
                .mean_fault_tolerant_threshold_margin_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            surface_surgery_merkle_root: self.surface_surgery_merkle_root,
            surgery_telemetry_digest: self.surgery_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_snas_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snas_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnasPatchCalibrationEntry],
        telemetry: &[SnasPatchTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnasDescriptor, [u8; SNAS_SURFACE_SURGERY_WIRE_LEN]), SnasSurfaceSurgeryError>
    {
        let t0 = Instant::now();
        self.initialize_patch_lattice_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_surgery_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage257_snas_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<SnasDescriptor>(),
            SNAS_SURFACE_SURGERY_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = SnasSurfaceSurgeryEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_snas_node(1),
            make_test_snas_node(2),
            make_test_snas_node(3),
            make_test_snas_node(4),
        ];

        let telemetries = vec![
            SnasPatchTelemetryEntry {
                node_id: 1,
                patch_merge_fidelity_permille: 994,
                transversal_gate_fidelity_permille: 992,
                fault_tolerant_threshold_margin_permille: 150,
            },
            SnasPatchTelemetryEntry {
                node_id: 2,
                patch_merge_fidelity_permille: 995,
                transversal_gate_fidelity_permille: 993,
                fault_tolerant_threshold_margin_permille: 160,
            },
            SnasPatchTelemetryEntry {
                node_id: 3,
                patch_merge_fidelity_permille: 996,
                transversal_gate_fidelity_permille: 994,
                fault_tolerant_threshold_margin_permille: 170,
            },
            SnasPatchTelemetryEntry {
                node_id: 4,
                patch_merge_fidelity_permille: 997,
                transversal_gate_fidelity_permille: 995,
                fault_tolerant_threshold_margin_permille: 180,
            },
        ];

        let (desc, wire) = engine
            .execute_full_snas_lifecycle(
                PROFILE_SURFACE_CODE_PATCH_MERGING,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), SNAS_SURFACE_SURGERY_WIRE_LEN);
        assert_eq!(desc.magic, SNAS_SURFACE_SURGERY_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_patch_nodes_count, 4);

        let decoded = SnasDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                SnasDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage257_snas_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = SnasSurfaceSurgeryEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_snas_node(1)];
        let telemetries = vec![SnasPatchTelemetryEntry {
            node_id: 1,
            patch_merge_fidelity_permille: 992,
            transversal_gate_fidelity_permille: 990,
            fault_tolerant_threshold_margin_permille: 120,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_snas_lifecycle(
                    PROFILE_SURFACE_CODE_PATCH_MERGING,
                    &calibrations,
                    &telemetries,
                    &node,
                    &node,
                    6,
                )
                .is_err(),
            "Identical endpoints must be rejected"
        );

        let target = [0x44u8; 32];
        // Epoch regression check (requested 5 <= current 5)
        assert!(
            engine
                .execute_full_snas_lifecycle(
                    PROFILE_SURFACE_CODE_PATCH_MERGING,
                    &calibrations,
                    &telemetries,
                    &node,
                    &target,
                    5,
                )
                .is_err(),
            "Non-monotonic epoch must be rejected"
        );
    }

    #[test]
    fn test_stage257_snas_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_SURFACE_CODE_PATCH_MERGING,
            PROFILE_TWIST_DEFECT_TRANSVERSAL_CNOT,
            PROFILE_CRYOGENIC_NON_ABELIAN_BRAID_TRANSDUCTION,
            PROFILE_TOPOLOGICAL_MAGIC_STATE_INJECTION,
        ];

        let calibrations = vec![make_test_snas_node(10)];
        let telemetries = vec![SnasPatchTelemetryEntry {
            node_id: 10,
            patch_merge_fidelity_permille: 995,
            transversal_gate_fidelity_permille: 992,
            fault_tolerant_threshold_margin_permille: 140,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = SnasSurfaceSurgeryEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snas_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = SnasDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
