#![forbid(unsafe_code)]
//! # Stage 247: Cryogenic Superconducting Nanowire Multiplexed Topological Entanglement Distillation & Quantum Error Syndrome Purification Engine (`SNTP`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-478: Superconducting Nanowire Multiplexed Topological Entanglement Distillation & Quantum Error Syndrome Purification Engine (Stage 247)
//!
//! Conformance: CONF-229 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 247 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNTP" (0x53, 0x4E, 0x54, 0x50).
pub const SNTP_PURIFICATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x54, 0x50];

/// Current Protocol Version for Stage 247.
pub const SNTP_PURIFICATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 247: strictly 240 bytes.
pub const SNTP_PURIFICATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNTP_PURIFICATION_STR: &str = "HYPERII-V3-SNTP-PURIFICATION-V1";

// ============================================================================
// STAGE 247 PROFILES
// ============================================================================

/// Profile 1: Topological Surface Code Syndrome Purification.
pub const PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION: u16 = 1;

/// Profile 2: BBPSSW Entanglement Distillation Protocol.
pub const PROFILE_BBPSSW_ENTANGLEMENT_DISTILLATION_PROTOCOL: u16 = 2;

/// Profile 3: Cryogenic Nanowire Parity Check Matrix Engine.
pub const PROFILE_CRYOGENIC_NANOWIRE_PARITY_CHECK_MATRIX_ENGINE: u16 = 3;

/// Profile 4: Fault-Tolerant Steane Error Correction Transduction.
pub const PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION: u16 = 4;

// ============================================================================
// STAGE 247 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNTP_DISTILLATION_GRAPH_INITIALIZED: u8 = 0x01;
pub const FLAG_SNTP_PURIFICATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNTP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNTP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNTP_STAGES: u8 = FLAG_SNTP_DISTILLATION_GRAPH_INITIALIZED
    | FLAG_SNTP_PURIFICATION_TELEMETRY_RESOLVED
    | FLAG_SNTP_STATE_LATCHED
    | FLAG_SNTP_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 247 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNTP_DISTILLATION_PAIRS: u32 = 1;
pub const MAX_SNTP_DISTILLATION_PAIRS: u32 = 1024;
pub const MIN_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE: u32 = 200; // 20.0%
pub const MAX_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNTP_PARITY_SYNDROME_DETECTION_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNTP_PARITY_SYNDROME_DETECTION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNTP_YIELD_RATE_PERMILLE: u32 = 100; // 10.0%
pub const MAX_SNTP_YIELD_RATE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE: u32 = 1; // 0.1%
pub const MAX_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE: u32 = 150; // 15.0%
pub const MIN_SNTP_TOPOLOGICAL_DISTANCE_CODE_SCALE: u32 = 3;
pub const MAX_SNTP_TOPOLOGICAL_DISTANCE_CODE_SCALE: u32 = 31;
pub const MAX_SNTP_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single distillation pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpDistillationPairCalibrationEntry {
    pub pair_id: u32,
    pub initial_bell_state_fidelity_permille: u32,
    pub pump_repetition_rate_mhz: u32,
    pub bilateral_cnot_coupling_mrad: u32,
}

/// Telemetry entry for purified fidelity, distillation success, and residual error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpPurificationTelemetryEntry {
    pub pair_id: u32,
    pub purified_bell_fidelity_permille: u32,
    pub distillation_success_probability_permille: u32,
    pub residual_logical_error_rate_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 247 SNTP Purification Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_distillation_pairs_count: u32,
    pub mean_purified_bell_fidelity_permille: u32,
    pub mean_distillation_success_probability_permille: u32,
    pub mean_parity_syndrome_detection_efficiency_permille: u32,
    pub mean_yield_rate_permille: u32,
    pub mean_residual_logical_error_rate_permille: u32,
    pub mean_topological_distance_code_scale: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub distillation_graph_merkle_root: [u8; 32],
    pub purification_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SntpDescriptor>() == SNTP_PURIFICATION_WIRE_LEN);

impl SntpDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNTP_PURIFICATION_WIRE_LEN] {
        let mut bytes = [0u8; SNTP_PURIFICATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_distillation_pairs_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_purified_bell_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_distillation_success_probability_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_parity_syndrome_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_yield_rate_permille.to_le_bytes());
        bytes[32..36]
            .copy_from_slice(&self.mean_residual_logical_error_rate_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_topological_distance_code_scale.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.distillation_graph_merkle_root);
        bytes[144..176].copy_from_slice(&self.purification_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_sntp_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNTP_PURIFICATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SntpPurificationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNTP_PURIFICATION_MAGIC {
            return Err(SntpPurificationError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNTP_PURIFICATION_VERSION {
            return Err(SntpPurificationError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNTP_STAGES {
            return Err(SntpPurificationError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION
            ..=PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION)
            .contains(&profile_id)
        {
            return Err(SntpPurificationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_distillation_pairs_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNTP_DISTILLATION_PAIRS..=MAX_SNTP_DISTILLATION_PAIRS)
            .contains(&evaluated_distillation_pairs_count)
        {
            return Err(SntpPurificationError::DistillationPairsOutOfBounds {
                count: evaluated_distillation_pairs_count,
            });
        }

        let mean_purified_bell_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE..=MAX_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE)
            .contains(&mean_purified_bell_fidelity_permille)
        {
            return Err(SntpPurificationError::BellFidelityOutOfBounds {
                fidelity_permille: mean_purified_bell_fidelity_permille,
            });
        }

        let mean_distillation_success_probability_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE
            ..=MAX_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE)
            .contains(&mean_distillation_success_probability_permille)
        {
            return Err(SntpPurificationError::SuccessProbabilityOutOfBounds {
                prob_permille: mean_distillation_success_probability_permille,
            });
        }

        let mean_parity_syndrome_detection_efficiency_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNTP_PARITY_SYNDROME_DETECTION_EFFICIENCY_PERMILLE
            ..=MAX_SNTP_PARITY_SYNDROME_DETECTION_EFFICIENCY_PERMILLE)
            .contains(&mean_parity_syndrome_detection_efficiency_permille)
        {
            return Err(SntpPurificationError::DetectionEfficiencyOutOfBounds {
                efficiency_permille: mean_parity_syndrome_detection_efficiency_permille,
            });
        }

        let mean_yield_rate_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNTP_YIELD_RATE_PERMILLE..=MAX_SNTP_YIELD_RATE_PERMILLE)
            .contains(&mean_yield_rate_permille)
        {
            return Err(SntpPurificationError::YieldRateOutOfBounds {
                yield_permille: mean_yield_rate_permille,
            });
        }

        let mean_residual_logical_error_rate_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE
            ..=MAX_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE)
            .contains(&mean_residual_logical_error_rate_permille)
        {
            return Err(SntpPurificationError::ResidualErrorRateOutOfBounds {
                error_permille: mean_residual_logical_error_rate_permille,
            });
        }

        let mean_topological_distance_code_scale =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNTP_TOPOLOGICAL_DISTANCE_CODE_SCALE..=MAX_SNTP_TOPOLOGICAL_DISTANCE_CODE_SCALE)
            .contains(&mean_topological_distance_code_scale)
        {
            return Err(SntpPurificationError::DistanceScaleOutOfBounds {
                distance: mean_topological_distance_code_scale,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNTP_LATENCY_NS {
            return Err(SntpPurificationError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SntpPurificationError::EndpointIdentityCollision);
        }

        let mut distillation_graph_merkle_root = [0u8; 32];
        distillation_graph_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut purification_telemetry_digest = [0u8; 32];
        purification_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_distillation_pairs_count,
            mean_purified_bell_fidelity_permille,
            mean_distillation_success_probability_permille,
            mean_parity_syndrome_detection_efficiency_permille,
            mean_yield_rate_permille,
            mean_residual_logical_error_rate_permille,
            mean_topological_distance_code_scale,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            distillation_graph_merkle_root,
            purification_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SntpPurificationError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 247 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntpPurificationError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    DistillationPairsOutOfBounds {
        count: u32,
    },
    BellFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SuccessProbabilityOutOfBounds {
        prob_permille: u32,
    },
    DetectionEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    YieldRateOutOfBounds {
        yield_permille: u32,
    },
    ResidualErrorRateOutOfBounds {
        error_permille: u32,
    },
    DistanceScaleOutOfBounds {
        distance: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for SntpPurificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNTP magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNTP version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNTP flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNTP profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Distillation pair calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Purification telemetry entries cannot be empty")
            }
            Self::DistillationPairsOutOfBounds { count } => {
                write!(f, "Distillation pair count out of bounds: {}", count)
            }
            Self::BellFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Purified Bell fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::SuccessProbabilityOutOfBounds { prob_permille } => {
                write!(
                    f,
                    "Distillation success probability out of bounds: {} permille",
                    prob_permille
                )
            }
            Self::DetectionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Parity detection efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::YieldRateOutOfBounds { yield_permille } => {
                write!(f, "Yield rate out of bounds: {} permille", yield_permille)
            }
            Self::ResidualErrorRateOutOfBounds { error_permille } => {
                write!(
                    f,
                    "Residual error rate out of bounds: {} permille",
                    error_permille
                )
            }
            Self::DistanceScaleOutOfBounds { distance } => {
                write!(f, "Distance code scale out of bounds: {}", distance)
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibration={}, telemetry={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current={}, attempted={}",
                    current, next
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Endpoint identity collision: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {} ns exceeds budget {} ns",
                    latency_ns, MAX_SNTP_LATENCY_NS
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: requires flag 0x{:02x}, current=0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for SntpPurificationError {}

// ============================================================================
// STAGE 247 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_sntp_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNTP_PURIFICATION_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNTP_PURIFICATION_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_sntp_merkle_root(entries: &[SntpDistillationPairCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.pair_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.initial_bell_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.pump_repetition_rate_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.bilateral_cnot_coupling_mrad.to_le_bytes());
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

pub fn make_test_sntp_pair(id: u32) -> SntpDistillationPairCalibrationEntry {
    SntpDistillationPairCalibrationEntry {
        pair_id: id,
        initial_bell_state_fidelity_permille: 820 + (id % 15) * 5,
        pump_repetition_rate_mhz: 80 + (id % 8) * 10,
        bilateral_cnot_coupling_mrad: 1570 + (id % 10) * 10,
    }
}

// ============================================================================
// STAGE 247 PURIFICATION ENGINE STATE MACHINE
// ============================================================================

pub struct SntpPurificationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_distillation_pairs: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub distillation_graph_merkle_root: [u8; 32],
    pub purification_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_purified_bell_fidelity_permille: u32,
    pub mean_distillation_success_probability_permille: u32,
    pub mean_parity_syndrome_detection_efficiency_permille: u32,
    pub mean_yield_rate_permille: u32,
    pub mean_residual_logical_error_rate_permille: u32,
    pub mean_topological_distance_code_scale: u32,
}

impl SntpPurificationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_distillation_pairs: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            distillation_graph_merkle_root: [0u8; 32],
            purification_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_purified_bell_fidelity_permille: 0,
            mean_distillation_success_probability_permille: 0,
            mean_parity_syndrome_detection_efficiency_permille: 0,
            mean_yield_rate_permille: 0,
            mean_residual_logical_error_rate_permille: 0,
            mean_topological_distance_code_scale: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize distillation graph calibration, fidelity, and bilateral coupling.
    pub fn initialize_distillation_graph_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SntpDistillationPairCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SntpPurificationError> {
        if !(PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION
            ..=PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION)
            .contains(&profile_id)
        {
            return Err(SntpPurificationError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SntpPurificationError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNTP_DISTILLATION_PAIRS..=MAX_SNTP_DISTILLATION_PAIRS).contains(&count) {
            return Err(SntpPurificationError::DistillationPairsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SntpPurificationError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_distillation_pairs = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION => {
                self.mean_parity_syndrome_detection_efficiency_permille = 965; // 96.5%
                self.mean_yield_rate_permille = 550; // 55.0%
                self.mean_topological_distance_code_scale = 13; // d=13
            }
            PROFILE_BBPSSW_ENTANGLEMENT_DISTILLATION_PROTOCOL => {
                self.mean_parity_syndrome_detection_efficiency_permille = 920; // 92.0%
                self.mean_yield_rate_permille = 420; // 42.0%
                self.mean_topological_distance_code_scale = 7; // d=7
            }
            PROFILE_CRYOGENIC_NANOWIRE_PARITY_CHECK_MATRIX_ENGINE => {
                self.mean_parity_syndrome_detection_efficiency_permille = 985; // 98.5%
                self.mean_yield_rate_permille = 680; // 68.0%
                self.mean_topological_distance_code_scale = 17; // d=17
            }
            PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION => {
                self.mean_parity_syndrome_detection_efficiency_permille = 995; // 99.5%
                self.mean_yield_rate_permille = 750; // 75.0%
                self.mean_topological_distance_code_scale = 21; // d=21
            }
            _ => {
                self.mean_parity_syndrome_detection_efficiency_permille = 850;
                self.mean_yield_rate_permille = 300;
                self.mean_topological_distance_code_scale = 5;
            }
        }

        let root = compute_sntp_merkle_root(entries);
        self.distillation_graph_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNTP_DISTILLATION_GRAPH_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce purification telemetry, Bell fidelity, success probability, and residual error.
    pub fn resolve_purification_telemetry_and_syndrome(
        &mut self,
        telemetry: &[SntpPurificationTelemetryEntry],
    ) -> Result<[u8; 32], SntpPurificationError> {
        if (self.lifecycle_flags & FLAG_SNTP_DISTILLATION_GRAPH_INITIALIZED) == 0 {
            return Err(SntpPurificationError::InvalidLifecycleOrder {
                required: FLAG_SNTP_DISTILLATION_GRAPH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SntpPurificationError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_distillation_pairs {
            return Err(SntpPurificationError::MismatchedEntryCount {
                calibration_count: self.evaluated_distillation_pairs as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_prob = 0u64;
        let mut sum_err = 0u64;

        for t in telemetry {
            if !(MIN_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE
                ..=MAX_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE)
                .contains(&t.purified_bell_fidelity_permille)
            {
                return Err(SntpPurificationError::BellFidelityOutOfBounds {
                    fidelity_permille: t.purified_bell_fidelity_permille,
                });
            }
            if !(MIN_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE
                ..=MAX_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE)
                .contains(&t.distillation_success_probability_permille)
            {
                return Err(SntpPurificationError::SuccessProbabilityOutOfBounds {
                    prob_permille: t.distillation_success_probability_permille,
                });
            }
            if !(MIN_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE
                ..=MAX_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE)
                .contains(&t.residual_logical_error_rate_permille)
            {
                return Err(SntpPurificationError::ResidualErrorRateOutOfBounds {
                    error_permille: t.residual_logical_error_rate_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.pair_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.purified_bell_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.distillation_success_probability_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.residual_logical_error_rate_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.purified_bell_fidelity_permille as u64;
            sum_prob += t.distillation_success_probability_permille as u64;
            sum_err += t.residual_logical_error_rate_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_prob = (sum_prob / n) as u32;
        let avg_err = (sum_err / n) as u32;

        self.mean_purified_bell_fidelity_permille = avg_fid.clamp(
            MIN_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE,
            MAX_SNTP_PURIFIED_BELL_FIDELITY_PERMILLE,
        );
        self.mean_distillation_success_probability_permille = avg_prob.clamp(
            MIN_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE,
            MAX_SNTP_DISTILLATION_SUCCESS_PROBABILITY_PERMILLE,
        );
        self.mean_residual_logical_error_rate_permille = avg_err.clamp(
            MIN_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE,
            MAX_SNTP_RESIDUAL_LOGICAL_ERROR_RATE_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.purification_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNTP_PURIFICATION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SntpDescriptor, [u8; SNTP_PURIFICATION_WIRE_LEN]), SntpPurificationError> {
        if (self.lifecycle_flags & FLAG_SNTP_PURIFICATION_TELEMETRY_RESOLVED) == 0 {
            return Err(SntpPurificationError::InvalidLifecycleOrder {
                required: FLAG_SNTP_PURIFICATION_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SntpPurificationError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNTP_LATENCY_NS {
            return Err(SntpPurificationError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNTP_STATE_LATCHED | FLAG_SNTP_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and purified fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.distillation_graph_merkle_root);
        state_buf[36..68].copy_from_slice(&self.purification_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_purified_bell_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SntpDescriptor {
            magic: SNTP_PURIFICATION_MAGIC,
            version: SNTP_PURIFICATION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_distillation_pairs_count: self.evaluated_distillation_pairs,
            mean_purified_bell_fidelity_permille: self.mean_purified_bell_fidelity_permille,
            mean_distillation_success_probability_permille: self
                .mean_distillation_success_probability_permille,
            mean_parity_syndrome_detection_efficiency_permille: self
                .mean_parity_syndrome_detection_efficiency_permille,
            mean_yield_rate_permille: self.mean_yield_rate_permille,
            mean_residual_logical_error_rate_permille: self
                .mean_residual_logical_error_rate_permille,
            mean_topological_distance_code_scale: self.mean_topological_distance_code_scale,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            distillation_graph_merkle_root: self.distillation_graph_merkle_root,
            purification_telemetry_digest: self.purification_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_sntp_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SntpDistillationPairCalibrationEntry],
        telemetry: &[SntpPurificationTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SntpDescriptor, [u8; SNTP_PURIFICATION_WIRE_LEN]), SntpPurificationError> {
        let t0 = Instant::now();
        self.initialize_distillation_graph_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_purification_telemetry_and_syndrome(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    pub fn verify_descriptor(
        desc: &SntpDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<(), SntpPurificationError> {
        let wire_bytes = desc.to_wire_bytes();
        let parsed = SntpDescriptor::from_wire_bytes(&wire_bytes, auth_key)?;
        if parsed != *desc {
            return Err(SntpPurificationError::MacVerificationFailed);
        }
        Ok(())
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_auth_key() -> [u8; 32] {
        [0x5Au8; 32]
    }

    fn sample_tx_rx() -> ([u8; 32], [u8; 32]) {
        let mut tx = [0u8; 32];
        let mut rx = [0u8; 32];
        tx[0] = 0xAA;
        rx[0] = 0xBB;
        (tx, rx)
    }

    #[test]
    fn test_stage247_sntp_descriptor_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<SntpDescriptor>(),
            SNTP_PURIFICATION_WIRE_LEN
        );
        let (tx, rx) = sample_tx_rx();
        let mut engine = SntpPurificationEngine::new(0).with_auth_key(sample_auth_key());

        let pairs = (0..8).map(make_test_sntp_pair).collect::<Vec<_>>();
        let root = engine
            .initialize_distillation_graph_and_calibration(
                PROFILE_TOPOLOGICAL_SURFACE_CODE_SYNDROME_PURIFICATION,
                &pairs,
                &tx,
                &rx,
            )
            .expect("initialize calibration");
        assert_ne!(root, [0u8; 32]);

        let telemetry = (0..8)
            .map(|i| SntpPurificationTelemetryEntry {
                pair_id: i,
                purified_bell_fidelity_permille: 960,
                distillation_success_probability_permille: 580,
                residual_logical_error_rate_permille: 15,
            })
            .collect::<Vec<_>>();

        let tel_digest = engine
            .resolve_purification_telemetry_and_syndrome(&telemetry)
            .expect("resolve telemetry");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine.latch_state(1, 100_000).expect("latch state");
        assert_eq!(desc.magic, SNTP_PURIFICATION_MAGIC);
        assert_eq!(desc.version, SNTP_PURIFICATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNTP_STAGES);
        assert!(desc.verify_mac(&sample_auth_key()));

        let parsed =
            SntpDescriptor::from_wire_bytes(&wire, &sample_auth_key()).expect("parse wire");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage247_sntp_tamper_rejection() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = SntpPurificationEngine::new(0).with_auth_key(sample_auth_key());

        let pairs = (0..4).map(make_test_sntp_pair).collect::<Vec<_>>();
        engine
            .initialize_distillation_graph_and_calibration(
                PROFILE_BBPSSW_ENTANGLEMENT_DISTILLATION_PROTOCOL,
                &pairs,
                &tx,
                &rx,
            )
            .expect("init");

        let telemetry = (0..4)
            .map(|i| SntpPurificationTelemetryEntry {
                pair_id: i,
                purified_bell_fidelity_permille: 940,
                distillation_success_probability_permille: 450,
                residual_logical_error_rate_permille: 25,
            })
            .collect::<Vec<_>>();
        engine
            .resolve_purification_telemetry_and_syndrome(&telemetry)
            .expect("telemetry");

        let (desc, _) = engine.latch_state(1, 150_000).expect("latch");
        let mut wire = desc.to_wire_bytes();

        // Tamper magic
        wire[0] ^= 0xFF;
        assert!(SntpDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[0] ^= 0xFF;

        // Tamper version
        wire[4] ^= 0xFF;
        assert!(SntpDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[4] ^= 0xFF;

        // Tamper flags
        wire[5] ^= 0xFF;
        assert!(SntpDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[5] ^= 0xFF;

        // Tamper MAC
        wire[239] ^= 0xFF;
        assert!(SntpDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
    }

    #[test]
    fn test_stage247_sntp_lifecycle_order_and_bounds() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = SntpPurificationEngine::new(1).with_auth_key(sample_auth_key());

        // Step 2 before Step 1 must fail
        let telemetry = vec![SntpPurificationTelemetryEntry {
            pair_id: 0,
            purified_bell_fidelity_permille: 950,
            distillation_success_probability_permille: 500,
            residual_logical_error_rate_permille: 20,
        }];
        assert!(engine
            .resolve_purification_telemetry_and_syndrome(&telemetry)
            .is_err());

        // Step 3 before Step 2 must fail
        assert!(engine.latch_state(2, 50_000).is_err());

        // Endpoint collision must fail
        let pairs = (0..4).map(make_test_sntp_pair).collect::<Vec<_>>();
        assert!(engine
            .initialize_distillation_graph_and_calibration(
                PROFILE_FAULT_TOLERANT_STEANE_ERROR_CORRECTION_TRANSDUCTION,
                &pairs,
                &tx,
                &tx,
            )
            .is_err());

        // Non-monotonic epoch must fail
        let mut engine2 = SntpPurificationEngine::new(5).with_auth_key(sample_auth_key());
        engine2
            .initialize_distillation_graph_and_calibration(
                PROFILE_CRYOGENIC_NANOWIRE_PARITY_CHECK_MATRIX_ENGINE,
                &pairs,
                &tx,
                &rx,
            )
            .unwrap();
        let tel4 = (0..4)
            .map(|i| SntpPurificationTelemetryEntry {
                pair_id: i,
                purified_bell_fidelity_permille: 960,
                distillation_success_probability_permille: 600,
                residual_logical_error_rate_permille: 10,
            })
            .collect::<Vec<_>>();
        engine2
            .resolve_purification_telemetry_and_syndrome(&tel4)
            .unwrap();
        assert!(engine2.latch_state(4, 50_000).is_err()); // 4 <= 5
    }
}
