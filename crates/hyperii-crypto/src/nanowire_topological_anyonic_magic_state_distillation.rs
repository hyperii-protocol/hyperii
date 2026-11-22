#![forbid(unsafe_code)]
//! # Stage 261: Cryogenic Superconducting Nanowire Topological Anyonic Magic State Distillation & Fault-Tolerant Non-Clifford Synthesis Engine (`SNAT`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-492: Magic State Distillation & Fault-Tolerant Non-Clifford Synthesis Engine (Stage 261)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 261 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Magic bytes: 'S', 'N', 'A', 'T' (0x53, 0x4E, 0x41, 0x54)
pub const SNAT_MAGIC_DISTILLATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x54];

/// Canonical wire length: strictly 240 bytes.
pub const SNAT_MAGIC_DISTILLATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAT_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAT_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAT-MAGIC-STATE-DISTILLATION-V1";

// ============================================================================
// STAGE 261 PROFILES
// ============================================================================

/// Profile 1: 15-to-1 Anyonic Magic State Distillation Engine.
pub const PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION: u16 = 1;

/// Profile 2: Bravyi-Kitaev Triorthogonal Code Synthesis Fabric.
pub const PROFILE_BRAVIY_KITAEV_TRIORTHOGONAL_SYNTHESIS: u16 = 2;

/// Profile 3: Cryogenic T-Gate Factory Expansion Engine.
pub const PROFILE_CRYOGENIC_T_GATE_FACTORY_EXPANSION: u16 = 3;

/// Profile 4: Topological Non-Clifford State Injection Engine.
pub const PROFILE_TOPOLOGICAL_NON_CLIFFORD_INJECTION: u16 = 4;

// ============================================================================
// STAGE 261 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAT_FACTORY_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAT_DISTILLATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAT_STAGES: u8 = FLAG_SNAT_FACTORY_LATTICE_INITIALIZED
    | FLAG_SNAT_DISTILLATION_TELEMETRY_RESOLVED
    | FLAG_SNAT_STATE_LATCHED
    | FLAG_SNAT_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 261 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAT_FACTORY_NODES: u32 = 1;
pub const MAX_SNAT_FACTORY_NODES: u32 = 1024;
pub const MIN_SNAT_DISTILLED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAT_DISTILLED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAT_T_GATE_SYNTHESIS_ACCURACY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAT_T_GATE_SYNTHESIS_ACCURACY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAT_DISTILLATION_CYCLE_TIME_NS: u32 = 10;
pub const MAX_SNAT_DISTILLATION_CYCLE_TIME_NS: u32 = 5000;
pub const MIN_SNAT_RAW_INFIDELITY_PPM: u32 = 1;
pub const MAX_SNAT_RAW_INFIDELITY_PPM: u32 = 10000;
pub const MIN_SNAT_CODE_DISTANCE: u32 = 3;
pub const MAX_SNAT_CODE_DISTANCE: u32 = 127;
pub const MIN_SNAT_ERROR_SUPPRESSION_FACTOR: u32 = 10;
pub const MAX_SNAT_ERROR_SUPPRESSION_FACTOR: u32 = 10000;
pub const MAX_SNAT_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single magic state distillation factory node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnatFactoryCalibrationEntry {
    pub node_id: u32,
    pub raw_magic_state_infidelity_ppm: u32,
    pub distillation_cycle_time_ns: u32,
    pub code_distance: u32,
}

/// Telemetry entry for distilled state fidelity, T-gate synthesis accuracy, and error suppression factor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnatDistillationTelemetryEntry {
    pub node_id: u32,
    pub distilled_state_fidelity_permille: u32,
    pub t_gate_synthesis_accuracy_permille: u32,
    pub error_suppression_factor: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnatDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_distillation_factories_count: u32,
    pub mean_distilled_state_fidelity_permille: u32,
    pub mean_t_gate_synthesis_accuracy_permille: u32,
    pub mean_raw_magic_state_infidelity_ppm: u32,
    pub mean_distillation_cycle_time_ns: u32,
    pub mean_code_distance: u32,
    pub mean_error_suppression_factor: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub magic_distillation_merkle_root: [u8; 32],
    pub distillation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnatDescriptor>() == SNAT_MAGIC_DISTILLATION_WIRE_LEN);

impl SnatDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAT_MAGIC_DISTILLATION_WIRE_LEN] {
        let mut out = [0u8; SNAT_MAGIC_DISTILLATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_distillation_factories_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_distilled_state_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_t_gate_synthesis_accuracy_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_raw_magic_state_infidelity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_distillation_cycle_time_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_code_distance.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_error_suppression_factor.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.magic_distillation_merkle_root);
        out[144..176].copy_from_slice(&self.distillation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNAT_MAGIC_DISTILLATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnatMagicDistillationError> {
        if bytes[0..4] != SNAT_MAGIC_DISTILLATION_MAGIC {
            return Err(SnatMagicDistillationError::MagicMismatch {
                expected: SNAT_MAGIC_DISTILLATION_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != SNAT_WIRE_VERSION {
            return Err(SnatMagicDistillationError::VersionMismatch {
                expected: SNAT_WIRE_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_snat_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(SnatMagicDistillationError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_distillation_factories_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_distilled_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_t_gate_synthesis_accuracy_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_raw_magic_state_infidelity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_distillation_cycle_time_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_code_distance = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_error_suppression_factor =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut magic_distillation_merkle_root = [0u8; 32];
        magic_distillation_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut distillation_telemetry_digest = [0u8; 32];
        distillation_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_distillation_factories_count,
            mean_distilled_state_fidelity_permille,
            mean_t_gate_synthesis_accuracy_permille,
            mean_raw_magic_state_infidelity_ppm,
            mean_distillation_cycle_time_ns,
            mean_code_distance,
            mean_error_suppression_factor,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            magic_distillation_merkle_root,
            distillation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_snat_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(SNAT_DOMAIN_CONTEXT.len() + data.len());
    prefixed.extend_from_slice(SNAT_DOMAIN_CONTEXT.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snat_merkle_root(entries: &[SnatFactoryCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.raw_magic_state_infidelity_ppm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.distillation_cycle_time_ns.to_le_bytes());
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

pub fn make_test_snat_node(id: u32) -> SnatFactoryCalibrationEntry {
    SnatFactoryCalibrationEntry {
        node_id: id,
        raw_magic_state_infidelity_ppm: 250 + (id % 20) * 10,
        distillation_cycle_time_ns: 300 + (id % 15) * 10,
        code_distance: 7 + (id % 5),
    }
}

// ============================================================================
// STAGE 261 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnatMagicDistillationError {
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
    FactoryNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    RawInfidelityOutOfBounds {
        infidelity_ppm: u32,
    },
    DistillationCycleTimeOutOfBounds {
        cycle_time_ns: u32,
    },
    CodeDistanceOutOfBounds {
        distance: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    DistilledFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    TGateAccuracyOutOfBounds {
        accuracy_permille: u32,
    },
    ErrorSuppressionFactorOutOfBounds {
        factor: u32,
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

impl fmt::Display for SnatMagicDistillationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAT profile ID {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::FactoryNodesOutOfBounds { count } => {
                write!(f, "Factory nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => write!(f, "Invalid node ID {node_id}"),
            Self::RawInfidelityOutOfBounds { infidelity_ppm } => {
                write!(f, "Raw infidelity {infidelity_ppm} ppm out of bounds")
            }
            Self::DistillationCycleTimeOutOfBounds { cycle_time_ns } => write!(
                f,
                "Distillation cycle time {cycle_time_ns} ns out of bounds"
            ),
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
            Self::DistilledFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Distilled fidelity {fidelity_permille}‰ out of bounds")
            }
            Self::TGateAccuracyOutOfBounds { accuracy_permille } => {
                write!(f, "T-gate synthesis accuracy {accuracy_permille}‰ out of bounds")
            }
            Self::ErrorSuppressionFactorOutOfBounds { factor } => {
                write!(f, "Error suppression factor {factor} out of bounds")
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

impl std::error::Error for SnatMagicDistillationError {}

// ============================================================================
// STAGE 261 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Magic State Distillation & Fault-Tolerant Non-Clifford Synthesis Engine.
#[derive(Debug, Clone)]
pub struct SnatMagicDistillationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_factory_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub magic_distillation_merkle_root: [u8; 32],
    pub distillation_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_distilled_state_fidelity_permille: u32,
    pub mean_t_gate_synthesis_accuracy_permille: u32,
    pub mean_raw_magic_state_infidelity_ppm: u32,
    pub mean_distillation_cycle_time_ns: u32,
    pub mean_code_distance: u32,
    pub mean_error_suppression_factor: u32,
}

impl SnatMagicDistillationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
            evaluated_factory_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            magic_distillation_merkle_root: [0u8; 32],
            distillation_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_distilled_state_fidelity_permille: 0,
            mean_t_gate_synthesis_accuracy_permille: 0,
            mean_raw_magic_state_infidelity_ppm: 0,
            mean_distillation_cycle_time_ns: 0,
            mean_code_distance: 0,
            mean_error_suppression_factor: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize distillation factory lattice and calibration.
    pub fn initialize_distillation_factory_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnatFactoryCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnatMagicDistillationError> {
        if !(PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION..=PROFILE_TOPOLOGICAL_NON_CLIFFORD_INJECTION)
            .contains(&profile_id)
        {
            return Err(SnatMagicDistillationError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnatMagicDistillationError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAT_FACTORY_NODES..=MAX_SNAT_FACTORY_NODES).contains(&count) {
            return Err(SnatMagicDistillationError::FactoryNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnatMagicDistillationError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_factory_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_infidelity = 0u64;
        let mut sum_cycle_time = 0u64;
        let mut sum_distance = 0u64;

        for entry in entries {
            if entry.node_id == 0 {
                return Err(SnatMagicDistillationError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_SNAT_RAW_INFIDELITY_PPM..=MAX_SNAT_RAW_INFIDELITY_PPM)
                .contains(&entry.raw_magic_state_infidelity_ppm)
            {
                return Err(SnatMagicDistillationError::RawInfidelityOutOfBounds {
                    infidelity_ppm: entry.raw_magic_state_infidelity_ppm,
                });
            }
            if !(MIN_SNAT_DISTILLATION_CYCLE_TIME_NS..=MAX_SNAT_DISTILLATION_CYCLE_TIME_NS)
                .contains(&entry.distillation_cycle_time_ns)
            {
                return Err(
                    SnatMagicDistillationError::DistillationCycleTimeOutOfBounds {
                        cycle_time_ns: entry.distillation_cycle_time_ns,
                    },
                );
            }
            if !(MIN_SNAT_CODE_DISTANCE..=MAX_SNAT_CODE_DISTANCE).contains(&entry.code_distance) {
                return Err(SnatMagicDistillationError::CodeDistanceOutOfBounds {
                    distance: entry.code_distance,
                });
            }
            sum_infidelity += entry.raw_magic_state_infidelity_ppm as u64;
            sum_cycle_time += entry.distillation_cycle_time_ns as u64;
            sum_distance += entry.code_distance as u64;
        }

        let n = entries.len() as u64;
        self.mean_raw_magic_state_infidelity_ppm = (sum_infidelity / n) as u32;
        self.mean_distillation_cycle_time_ns = (sum_cycle_time / n) as u32;
        self.mean_code_distance = (sum_distance / n) as u32;

        self.magic_distillation_merkle_root = compute_snat_merkle_root(entries);
        self.lifecycle_flags |= FLAG_SNAT_FACTORY_LATTICE_INITIALIZED;

        Ok(self.magic_distillation_merkle_root)
    }

    /// Step 2: Resolve distillation telemetry.
    pub fn resolve_distillation_telemetry(
        &mut self,
        telemetry: &[SnatDistillationTelemetryEntry],
    ) -> Result<[u8; 32], SnatMagicDistillationError> {
        if self.lifecycle_flags & FLAG_SNAT_FACTORY_LATTICE_INITIALIZED == 0 {
            return Err(SnatMagicDistillationError::InvalidLifecycleOrder {
                required: FLAG_SNAT_FACTORY_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnatMagicDistillationError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_factory_nodes as usize {
            return Err(SnatMagicDistillationError::MismatchedEntryCount {
                calibration_count: self.evaluated_factory_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_accuracy = 0u64;
        let mut sum_suppression = 0u64;

        let mut tele_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.node_id == 0 {
                return Err(SnatMagicDistillationError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_SNAT_DISTILLED_STATE_FIDELITY_PERMILLE
                ..=MAX_SNAT_DISTILLED_STATE_FIDELITY_PERMILLE)
                .contains(&entry.distilled_state_fidelity_permille)
            {
                return Err(SnatMagicDistillationError::DistilledFidelityOutOfBounds {
                    fidelity_permille: entry.distilled_state_fidelity_permille,
                });
            }
            if !(MIN_SNAT_T_GATE_SYNTHESIS_ACCURACY_PERMILLE
                ..=MAX_SNAT_T_GATE_SYNTHESIS_ACCURACY_PERMILLE)
                .contains(&entry.t_gate_synthesis_accuracy_permille)
            {
                return Err(SnatMagicDistillationError::TGateAccuracyOutOfBounds {
                    accuracy_permille: entry.t_gate_synthesis_accuracy_permille,
                });
            }
            if !(MIN_SNAT_ERROR_SUPPRESSION_FACTOR..=MAX_SNAT_ERROR_SUPPRESSION_FACTOR)
                .contains(&entry.error_suppression_factor)
            {
                return Err(
                    SnatMagicDistillationError::ErrorSuppressionFactorOutOfBounds {
                        factor: entry.error_suppression_factor,
                    },
                );
            }

            sum_fidelity += entry.distilled_state_fidelity_permille as u64;
            sum_accuracy += entry.t_gate_synthesis_accuracy_permille as u64;
            sum_suppression += entry.error_suppression_factor as u64;

            tele_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.distilled_state_fidelity_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.t_gate_synthesis_accuracy_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.error_suppression_factor.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.mean_distilled_state_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_t_gate_synthesis_accuracy_permille = (sum_accuracy / n) as u32;
        self.mean_error_suppression_factor = (sum_suppression / n) as u32;

        self.distillation_telemetry_digest = blake3_hash(&tele_bytes);
        self.lifecycle_flags |= FLAG_SNAT_DISTILLATION_TELEMETRY_RESOLVED;

        Ok(self.distillation_telemetry_digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnatDescriptor, [u8; SNAT_MAGIC_DISTILLATION_WIRE_LEN]), SnatMagicDistillationError>
    {
        let required =
            FLAG_SNAT_FACTORY_LATTICE_INITIALIZED | FLAG_SNAT_DISTILLATION_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnatMagicDistillationError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnatMagicDistillationError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_SNAT_LATENCY_NS {
            return Err(SnatMagicDistillationError::ExecutionLatencyBudgetExceeded {
                latency_ns,
                max_budget_ns: MAX_SNAT_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAT_STATE_LATCHED | FLAG_SNAT_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.magic_distillation_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.distillation_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80]
            .copy_from_slice(&self.mean_distilled_state_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = SnatDescriptor {
            magic: SNAT_MAGIC_DISTILLATION_MAGIC,
            version: SNAT_WIRE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_distillation_factories_count: self.evaluated_factory_nodes,
            mean_distilled_state_fidelity_permille: self.mean_distilled_state_fidelity_permille,
            mean_t_gate_synthesis_accuracy_permille: self.mean_t_gate_synthesis_accuracy_permille,
            mean_raw_magic_state_infidelity_ppm: self.mean_raw_magic_state_infidelity_ppm,
            mean_distillation_cycle_time_ns: self.mean_distillation_cycle_time_ns,
            mean_code_distance: self.mean_code_distance,
            mean_error_suppression_factor: self.mean_error_suppression_factor,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            magic_distillation_merkle_root: self.magic_distillation_merkle_root,
            distillation_telemetry_digest: self.distillation_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_snat_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snat_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnatFactoryCalibrationEntry],
        telemetry: &[SnatDistillationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnatDescriptor, [u8; SNAT_MAGIC_DISTILLATION_WIRE_LEN]), SnatMagicDistillationError>
    {
        let t0 = Instant::now();
        self.initialize_distillation_factory_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_distillation_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    /// Verification of sealed descriptor.
    pub fn verify_descriptor_integrity(
        desc: &SnatDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<bool, SnatMagicDistillationError> {
        let raw = desc.to_wire_bytes();
        let parsed = SnatDescriptor::from_wire_bytes(&raw, auth_key)?;
        Ok(parsed == *desc)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage261_snat_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<SnatDescriptor>(),
            SNAT_MAGIC_DISTILLATION_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = SnatMagicDistillationEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_snat_node(1),
            make_test_snat_node(2),
            make_test_snat_node(3),
            make_test_snat_node(4),
        ];

        let telemetries = vec![
            SnatDistillationTelemetryEntry {
                node_id: 1,
                distilled_state_fidelity_permille: 994,
                t_gate_synthesis_accuracy_permille: 992,
                error_suppression_factor: 1500,
            },
            SnatDistillationTelemetryEntry {
                node_id: 2,
                distilled_state_fidelity_permille: 995,
                t_gate_synthesis_accuracy_permille: 993,
                error_suppression_factor: 1600,
            },
            SnatDistillationTelemetryEntry {
                node_id: 3,
                distilled_state_fidelity_permille: 996,
                t_gate_synthesis_accuracy_permille: 994,
                error_suppression_factor: 1700,
            },
            SnatDistillationTelemetryEntry {
                node_id: 4,
                distilled_state_fidelity_permille: 997,
                t_gate_synthesis_accuracy_permille: 995,
                error_suppression_factor: 1800,
            },
        ];

        let (desc, wire) = engine
            .execute_full_snat_lifecycle(
                PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), SNAT_MAGIC_DISTILLATION_WIRE_LEN);
        assert_eq!(desc.magic, SNAT_MAGIC_DISTILLATION_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_distillation_factories_count, 4);

        let decoded = SnatDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                SnatDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage261_snat_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = SnatMagicDistillationEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_snat_node(1)];
        let telemetries = vec![SnatDistillationTelemetryEntry {
            node_id: 1,
            distilled_state_fidelity_permille: 992,
            t_gate_synthesis_accuracy_permille: 990,
            error_suppression_factor: 1200,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_snat_lifecycle(
                    PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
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
                .execute_full_snat_lifecycle(
                    PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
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
    fn test_stage261_snat_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_15_TO_1_MAGIC_STATE_DISTILLATION,
            PROFILE_BRAVIY_KITAEV_TRIORTHOGONAL_SYNTHESIS,
            PROFILE_CRYOGENIC_T_GATE_FACTORY_EXPANSION,
            PROFILE_TOPOLOGICAL_NON_CLIFFORD_INJECTION,
        ];

        let calibrations = vec![make_test_snat_node(10)];
        let telemetries = vec![SnatDistillationTelemetryEntry {
            node_id: 10,
            distilled_state_fidelity_permille: 995,
            t_gate_synthesis_accuracy_permille: 992,
            error_suppression_factor: 1400,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = SnatMagicDistillationEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snat_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = SnatDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
