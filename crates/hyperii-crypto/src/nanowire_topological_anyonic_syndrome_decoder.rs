#![forbid(unsafe_code)]
//! # Stage 259: Cryogenic Superconducting Nanowire Topological Anyonic Fast Syndrome Decoding & Real-Time Minimum-Weight Matching Engine (`SNAM`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-490: Anyonic Fast Syndrome Decoding & Real-Time Minimum-Weight Matching Engine (Stage 259)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 259 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Magic bytes: 'S', 'N', 'A', 'M' (0x53, 0x4E, 0x41, 0x4D)
pub const SNAM_SYNDROME_DECODER_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x4D];

/// Canonical wire length: strictly 240 bytes.
pub const SNAM_SYNDROME_DECODER_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAM_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAM_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAM-SYNDROME-DECODER-V1";

// ============================================================================
// STAGE 259 PROFILES
// ============================================================================

/// Profile 1: Fast Minimum-Weight Perfect Matching (MWPM) Syndrome Decoding Engine.
pub const PROFILE_FAST_MWPM_SYNDROME_DECODING: u16 = 1;

/// Profile 2: Union-Find Linear-Time Clustering Decoder Engine.
pub const PROFILE_UNION_FIND_CLUSTERING_DECODER: u16 = 2;

/// Profile 3: Neural Correlation Weighted Topological Matching Engine.
pub const PROFILE_NEURAL_CORRELATION_WEIGHTED_MATCHING: u16 = 3;

/// Profile 4: Real-Time FPGA Pipelined Quantum Error Correction Engine.
pub const PROFILE_REALTIME_FPGA_PIPELINED_ERROR_CORRECTION: u16 = 4;

// ============================================================================
// STAGE 259 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAM_DECODING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAM_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAM_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAM_STAGES: u8 = FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED
    | FLAG_SNAM_DECODING_TELEMETRY_RESOLVED
    | FLAG_SNAM_STATE_LATCHED
    | FLAG_SNAM_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 259 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAM_SYNDROME_NODES: u32 = 1;
pub const MAX_SNAM_SYNDROME_NODES: u32 = 1024;
pub const MIN_SNAM_DECODING_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAM_DECODING_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAM_MATCHING_ACCURACY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAM_MATCHING_ACCURACY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAM_CORRECTION_CYCLE_TIME_NS: u32 = 10;
pub const MAX_SNAM_CORRECTION_CYCLE_TIME_NS: u32 = 5000;
pub const MIN_SNAM_SYNDROME_WEIGHT_METRIC: u32 = 1;
pub const MAX_SNAM_SYNDROME_WEIGHT_METRIC: u32 = 1000;
pub const MIN_SNAM_CODE_DISTANCE: u32 = 3;
pub const MAX_SNAM_CODE_DISTANCE: u32 = 127;
pub const MIN_SNAM_CORRECTION_SUCCESS_MARGIN_PERMILLE: u32 = 50; // 5.0%
pub const MAX_SNAM_CORRECTION_SUCCESS_MARGIN_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNAM_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single syndrome decoding lattice node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnamSyndromeCalibrationEntry {
    pub node_id: u32,
    pub correction_cycle_time_ns: u32,
    pub syndrome_weight_metric: u32,
    pub code_distance: u32,
}

/// Telemetry entry for syndrome decoding fidelity, matching accuracy, and correction success margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnamSyndromeTelemetryEntry {
    pub node_id: u32,
    pub decoding_fidelity_permille: u32,
    pub matching_accuracy_permille: u32,
    pub correction_success_margin_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnamDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_syndrome_nodes_count: u32,
    pub mean_decoding_fidelity_permille: u32,
    pub mean_matching_accuracy_permille: u32,
    pub mean_correction_cycle_time_ns: u32,
    pub mean_syndrome_weight_metric: u32,
    pub mean_code_distance: u32,
    pub mean_correction_success_margin_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub syndrome_decoder_merkle_root: [u8; 32],
    pub decoding_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnamDescriptor>() == SNAM_SYNDROME_DECODER_WIRE_LEN);

impl SnamDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAM_SYNDROME_DECODER_WIRE_LEN] {
        let mut out = [0u8; SNAM_SYNDROME_DECODER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_syndrome_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_decoding_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_matching_accuracy_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_correction_cycle_time_ns.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_syndrome_weight_metric.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_code_distance.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_correction_success_margin_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.syndrome_decoder_merkle_root);
        out[144..176].copy_from_slice(&self.decoding_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNAM_SYNDROME_DECODER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnamSyndromeDecoderError> {
        if bytes[0..4] != SNAM_SYNDROME_DECODER_MAGIC {
            return Err(SnamSyndromeDecoderError::MagicMismatch {
                expected: SNAM_SYNDROME_DECODER_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != SNAM_WIRE_VERSION {
            return Err(SnamSyndromeDecoderError::VersionMismatch {
                expected: SNAM_WIRE_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_snam_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(SnamSyndromeDecoderError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_syndrome_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_decoding_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_matching_accuracy_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_correction_cycle_time_ns =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_syndrome_weight_metric =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_code_distance = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_correction_success_margin_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut syndrome_decoder_merkle_root = [0u8; 32];
        syndrome_decoder_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut decoding_telemetry_digest = [0u8; 32];
        decoding_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_syndrome_nodes_count,
            mean_decoding_fidelity_permille,
            mean_matching_accuracy_permille,
            mean_correction_cycle_time_ns,
            mean_syndrome_weight_metric,
            mean_code_distance,
            mean_correction_success_margin_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            syndrome_decoder_merkle_root,
            decoding_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_snam_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(SNAM_DOMAIN_CONTEXT.len() + data.len());
    prefixed.extend_from_slice(SNAM_DOMAIN_CONTEXT.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snam_merkle_root(entries: &[SnamSyndromeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.correction_cycle_time_ns.to_le_bytes());
            buf[8..12].copy_from_slice(&e.syndrome_weight_metric.to_le_bytes());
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

pub fn make_test_snam_node(id: u32) -> SnamSyndromeCalibrationEntry {
    SnamSyndromeCalibrationEntry {
        node_id: id,
        correction_cycle_time_ns: 250 + (id % 20) * 10,
        syndrome_weight_metric: 15 + (id % 5),
        code_distance: 7 + (id % 5),
    }
}

// ============================================================================
// STAGE 259 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnamSyndromeDecoderError {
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
    SyndromeNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    CorrectionCycleTimeOutOfBounds {
        cycle_time_ns: u32,
    },
    SyndromeWeightOutOfBounds {
        weight: u32,
    },
    CodeDistanceOutOfBounds {
        distance: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    DecodingFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    MatchingAccuracyOutOfBounds {
        accuracy_permille: u32,
    },
    CorrectionSuccessMarginOutOfBounds {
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

impl fmt::Display for SnamSyndromeDecoderError {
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
                write!(f, "Invalid SNAM profile ID {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::SyndromeNodesOutOfBounds { count } => {
                write!(f, "Syndrome nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => write!(f, "Invalid node ID {node_id}"),
            Self::CorrectionCycleTimeOutOfBounds { cycle_time_ns } => write!(
                f,
                "Correction cycle time {cycle_time_ns} ns out of bounds"
            ),
            Self::SyndromeWeightOutOfBounds { weight } => {
                write!(f, "Syndrome weight {weight} out of bounds")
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
            Self::DecodingFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Decoding fidelity {fidelity_permille}‰ out of bounds")
            }
            Self::MatchingAccuracyOutOfBounds { accuracy_permille } => {
                write!(f, "Matching accuracy {accuracy_permille}‰ out of bounds")
            }
            Self::CorrectionSuccessMarginOutOfBounds { margin_permille } => {
                write!(
                    f,
                    "Correction success margin {margin_permille}‰ out of bounds"
                )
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

impl std::error::Error for SnamSyndromeDecoderError {}

// ============================================================================
// STAGE 259 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Fast Syndrome Decoding & Real-Time Minimum-Weight Matching Engine.
#[derive(Debug, Clone)]
pub struct SnamSyndromeDecoderEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_syndrome_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub syndrome_decoder_merkle_root: [u8; 32],
    pub decoding_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_decoding_fidelity_permille: u32,
    pub mean_matching_accuracy_permille: u32,
    pub mean_correction_cycle_time_ns: u32,
    pub mean_syndrome_weight_metric: u32,
    pub mean_code_distance: u32,
    pub mean_correction_success_margin_permille: u32,
}

impl SnamSyndromeDecoderEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_FAST_MWPM_SYNDROME_DECODING,
            evaluated_syndrome_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            syndrome_decoder_merkle_root: [0u8; 32],
            decoding_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_decoding_fidelity_permille: 0,
            mean_matching_accuracy_permille: 0,
            mean_correction_cycle_time_ns: 0,
            mean_syndrome_weight_metric: 0,
            mean_code_distance: 0,
            mean_correction_success_margin_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize syndrome decoding lattice and calibration.
    pub fn initialize_syndrome_lattice_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnamSyndromeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnamSyndromeDecoderError> {
        if !(PROFILE_FAST_MWPM_SYNDROME_DECODING..=PROFILE_REALTIME_FPGA_PIPELINED_ERROR_CORRECTION)
            .contains(&profile_id)
        {
            return Err(SnamSyndromeDecoderError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnamSyndromeDecoderError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAM_SYNDROME_NODES..=MAX_SNAM_SYNDROME_NODES).contains(&count) {
            return Err(SnamSyndromeDecoderError::SyndromeNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnamSyndromeDecoderError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_syndrome_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_cycle_time = 0u64;
        let mut sum_weight = 0u64;
        let mut sum_distance = 0u64;

        for entry in entries {
            if entry.node_id == 0 {
                return Err(SnamSyndromeDecoderError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_SNAM_CORRECTION_CYCLE_TIME_NS..=MAX_SNAM_CORRECTION_CYCLE_TIME_NS)
                .contains(&entry.correction_cycle_time_ns)
            {
                return Err(SnamSyndromeDecoderError::CorrectionCycleTimeOutOfBounds {
                    cycle_time_ns: entry.correction_cycle_time_ns,
                });
            }
            if !(MIN_SNAM_SYNDROME_WEIGHT_METRIC..=MAX_SNAM_SYNDROME_WEIGHT_METRIC)
                .contains(&entry.syndrome_weight_metric)
            {
                return Err(SnamSyndromeDecoderError::SyndromeWeightOutOfBounds {
                    weight: entry.syndrome_weight_metric,
                });
            }
            if !(MIN_SNAM_CODE_DISTANCE..=MAX_SNAM_CODE_DISTANCE).contains(&entry.code_distance) {
                return Err(SnamSyndromeDecoderError::CodeDistanceOutOfBounds {
                    distance: entry.code_distance,
                });
            }
            sum_cycle_time += entry.correction_cycle_time_ns as u64;
            sum_weight += entry.syndrome_weight_metric as u64;
            sum_distance += entry.code_distance as u64;
        }

        self.mean_correction_cycle_time_ns = (sum_cycle_time / entries.len() as u64) as u32;
        self.mean_syndrome_weight_metric = (sum_weight / entries.len() as u64) as u32;
        self.mean_code_distance = (sum_distance / entries.len() as u64) as u32;

        self.syndrome_decoder_merkle_root = compute_snam_merkle_root(entries);
        self.lifecycle_flags |= FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED;

        Ok(self.syndrome_decoder_merkle_root)
    }

    /// Step 2: Decode and resolve telemetry from syndrome measurements.
    pub fn decode_and_resolve_telemetry(
        &mut self,
        telemetry: &[SnamSyndromeTelemetryEntry],
    ) -> Result<[u8; 32], SnamSyndromeDecoderError> {
        if self.lifecycle_flags & FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED == 0 {
            return Err(SnamSyndromeDecoderError::InvalidLifecycleOrder {
                required: FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnamSyndromeDecoderError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_syndrome_nodes as usize {
            return Err(SnamSyndromeDecoderError::MismatchedEntryCount {
                calibration_count: self.evaluated_syndrome_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_accuracy = 0u64;
        let mut sum_margin = 0u64;

        let mut tele_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.node_id == 0 {
                return Err(SnamSyndromeDecoderError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_SNAM_DECODING_FIDELITY_PERMILLE..=MAX_SNAM_DECODING_FIDELITY_PERMILLE)
                .contains(&entry.decoding_fidelity_permille)
            {
                return Err(SnamSyndromeDecoderError::DecodingFidelityOutOfBounds {
                    fidelity_permille: entry.decoding_fidelity_permille,
                });
            }
            if !(MIN_SNAM_MATCHING_ACCURACY_PERMILLE..=MAX_SNAM_MATCHING_ACCURACY_PERMILLE)
                .contains(&entry.matching_accuracy_permille)
            {
                return Err(SnamSyndromeDecoderError::MatchingAccuracyOutOfBounds {
                    accuracy_permille: entry.matching_accuracy_permille,
                });
            }
            if !(MIN_SNAM_CORRECTION_SUCCESS_MARGIN_PERMILLE
                ..=MAX_SNAM_CORRECTION_SUCCESS_MARGIN_PERMILLE)
                .contains(&entry.correction_success_margin_permille)
            {
                return Err(
                    SnamSyndromeDecoderError::CorrectionSuccessMarginOutOfBounds {
                        margin_permille: entry.correction_success_margin_permille,
                    },
                );
            }

            sum_fidelity += entry.decoding_fidelity_permille as u64;
            sum_accuracy += entry.matching_accuracy_permille as u64;
            sum_margin += entry.correction_success_margin_permille as u64;

            tele_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.decoding_fidelity_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.matching_accuracy_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.correction_success_margin_permille.to_le_bytes());
        }

        self.mean_decoding_fidelity_permille = (sum_fidelity / telemetry.len() as u64) as u32;
        self.mean_matching_accuracy_permille = (sum_accuracy / telemetry.len() as u64) as u32;
        self.mean_correction_success_margin_permille = (sum_margin / telemetry.len() as u64) as u32;

        self.decoding_telemetry_digest = blake3_hash(&tele_bytes);
        self.lifecycle_flags |= FLAG_SNAM_DECODING_TELEMETRY_RESOLVED;

        Ok(self.decoding_telemetry_digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnamDescriptor, [u8; SNAM_SYNDROME_DECODER_WIRE_LEN]), SnamSyndromeDecoderError>
    {
        let required =
            FLAG_SNAM_SYNDROME_LATTICE_INITIALIZED | FLAG_SNAM_DECODING_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnamSyndromeDecoderError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnamSyndromeDecoderError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_SNAM_LATENCY_NS {
            return Err(SnamSyndromeDecoderError::ExecutionLatencyBudgetExceeded {
                latency_ns,
                max_budget_ns: MAX_SNAM_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAM_STATE_LATCHED | FLAG_SNAM_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.syndrome_decoder_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.decoding_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80].copy_from_slice(&self.mean_decoding_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = SnamDescriptor {
            magic: SNAM_SYNDROME_DECODER_MAGIC,
            version: SNAM_WIRE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_syndrome_nodes_count: self.evaluated_syndrome_nodes,
            mean_decoding_fidelity_permille: self.mean_decoding_fidelity_permille,
            mean_matching_accuracy_permille: self.mean_matching_accuracy_permille,
            mean_correction_cycle_time_ns: self.mean_correction_cycle_time_ns,
            mean_syndrome_weight_metric: self.mean_syndrome_weight_metric,
            mean_code_distance: self.mean_code_distance,
            mean_correction_success_margin_permille: self.mean_correction_success_margin_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            syndrome_decoder_merkle_root: self.syndrome_decoder_merkle_root,
            decoding_telemetry_digest: self.decoding_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_snam_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snam_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnamSyndromeCalibrationEntry],
        telemetry: &[SnamSyndromeTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnamDescriptor, [u8; SNAM_SYNDROME_DECODER_WIRE_LEN]), SnamSyndromeDecoderError>
    {
        let t0 = Instant::now();
        self.initialize_syndrome_lattice_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.decode_and_resolve_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    /// Verification of sealed descriptor.
    pub fn verify_descriptor_integrity(
        desc: &SnamDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<bool, SnamSyndromeDecoderError> {
        let raw = desc.to_wire_bytes();
        let parsed = SnamDescriptor::from_wire_bytes(&raw, auth_key)?;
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
    fn test_stage259_snam_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<SnamDescriptor>(),
            SNAM_SYNDROME_DECODER_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = SnamSyndromeDecoderEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_snam_node(1),
            make_test_snam_node(2),
            make_test_snam_node(3),
            make_test_snam_node(4),
        ];

        let telemetries = vec![
            SnamSyndromeTelemetryEntry {
                node_id: 1,
                decoding_fidelity_permille: 994,
                matching_accuracy_permille: 992,
                correction_success_margin_permille: 150,
            },
            SnamSyndromeTelemetryEntry {
                node_id: 2,
                decoding_fidelity_permille: 995,
                matching_accuracy_permille: 993,
                correction_success_margin_permille: 160,
            },
            SnamSyndromeTelemetryEntry {
                node_id: 3,
                decoding_fidelity_permille: 996,
                matching_accuracy_permille: 994,
                correction_success_margin_permille: 170,
            },
            SnamSyndromeTelemetryEntry {
                node_id: 4,
                decoding_fidelity_permille: 997,
                matching_accuracy_permille: 995,
                correction_success_margin_permille: 180,
            },
        ];

        let (desc, wire) = engine
            .execute_full_snam_lifecycle(
                PROFILE_FAST_MWPM_SYNDROME_DECODING,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), SNAM_SYNDROME_DECODER_WIRE_LEN);
        assert_eq!(desc.magic, SNAM_SYNDROME_DECODER_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_syndrome_nodes_count, 4);

        let decoded = SnamDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                SnamDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage259_snam_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = SnamSyndromeDecoderEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_snam_node(1)];
        let telemetries = vec![SnamSyndromeTelemetryEntry {
            node_id: 1,
            decoding_fidelity_permille: 992,
            matching_accuracy_permille: 990,
            correction_success_margin_permille: 120,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_snam_lifecycle(
                    PROFILE_FAST_MWPM_SYNDROME_DECODING,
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
                .execute_full_snam_lifecycle(
                    PROFILE_FAST_MWPM_SYNDROME_DECODING,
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
    fn test_stage259_snam_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_FAST_MWPM_SYNDROME_DECODING,
            PROFILE_UNION_FIND_CLUSTERING_DECODER,
            PROFILE_NEURAL_CORRELATION_WEIGHTED_MATCHING,
            PROFILE_REALTIME_FPGA_PIPELINED_ERROR_CORRECTION,
        ];

        let calibrations = vec![make_test_snam_node(10)];
        let telemetries = vec![SnamSyndromeTelemetryEntry {
            node_id: 10,
            decoding_fidelity_permille: 995,
            matching_accuracy_permille: 992,
            correction_success_margin_permille: 140,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = SnamSyndromeDecoderEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snam_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = SnamDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
