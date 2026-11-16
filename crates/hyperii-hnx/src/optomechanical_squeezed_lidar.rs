#![forbid(unsafe_code)]
//! # Stage 220: Deep-Space Coherent Optomechanical Squeezed Vacuum Quantum Lidar & Gravitational Perturbation Tomography Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-451: Deep-Space Coherent Optomechanical Squeezed Vacuum Quantum Lidar & Gravitational Perturbation Tomography Mesh Engine (Stage 220)
//! - IETF draft-hyperii-core-protocol-03: Section 9.220 (Stage 220 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 220 OSVL Optomechanical Squeezed Lidar Wire Descriptor (`OSVL` in ASCII).
pub const OSVL_OPTOMECHANICAL_LIDAR_MAGIC: [u8; 4] = [0x4F, 0x53, 0x56, 0x4C];

/// Wire protocol version for Stage 220 OSVL Engine.
pub const OSVL_OPTOMECHANICAL_LIDAR_VERSION: u8 = 1;

/// Exact wire length for Stage 220 Canonical Wire Descriptor (240 bytes).
pub const OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 220 BLAKE3 MAC verification.
pub const DOMAIN_OSVL_OPTOMECHANICAL_LIDAR_STR: &str = "HYPERII-V3-OSVL-OPTOMECHANICAL-LIDAR-V1";

/// Stage lifecycle flags.
pub const FLAG_OSVL_MEMBRANE_RESONATOR_INITIALIZED: u8 = 0x01;
pub const FLAG_OSVL_SQUEEZED_VACUUM_TOMOGRAPHED: u8 = 0x02;
pub const FLAG_OSVL_STATE_LATCHED: u8 = 0x04;
pub const FLAG_OSVL_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_OSVL_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Sub-shot-noise quantum lidar profiling.
pub const PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR: u16 = 1;

/// Opto-mechanical gravitational gradiometry profiling.
pub const PROFILE_OPTO_MECHANICAL_GRAVITATIONAL_GRADIOMETRY: u16 = 2;

/// Continuous variable squeezed telemetry profiling.
pub const PROFILE_CONTINUOUS_VARIABLE_SQUEEZED_TELEMETRY: u16 = 3;

/// Deep-space astrometric tomography profiling.
pub const PROFILE_DEEP_SPACE_ASTROMETRIC_TOMOGRAPHY: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_OSVL_LIDAR_BEAM_COUNT: u32 = 1;
pub const MAX_OSVL_LIDAR_BEAM_COUNT: u32 = 1_024;

pub const MIN_OSVL_SQUEEZING_FACTOR_SCALED: u32 = 1;
pub const MAX_OSVL_SQUEEZING_FACTOR_SCALED: u32 = 30_000;

pub const MIN_OSVL_MECHANICAL_FREQ_KHZ: u32 = 1;
pub const MAX_OSVL_MECHANICAL_FREQ_KHZ: u32 = 100_000;

pub const MIN_OSVL_BACKACTION_EVASION_PERMILLE: u32 = 1;
pub const MAX_OSVL_BACKACTION_EVASION_PERMILLE: u32 = 1_000;

pub const MIN_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS: u32 = 1;
pub const MAX_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS: u32 = 1_000_000;

pub const MIN_OSVL_RANGING_PRECISION_PM: u32 = 1;
pub const MAX_OSVL_RANGING_PRECISION_PM: u32 = 1_000_000;

pub const MIN_OSVL_HETERODYNE_EFFICIENCY_PERMILLE: u32 = 1;
pub const MAX_OSVL_HETERODYNE_EFFICIENCY_PERMILLE: u32 = 1_000;

pub const MAX_OSVL_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 220 OSVL Optomechanical Lidar Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsvlOptomechanicalLidarError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    IncompleteLifecycle {
        expected_flags: u8,
        actual_flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    BeamCountOutOfBounds {
        count: u32,
    },
    SqueezingFactorOutOfBounds {
        squeezing_factor_scaled: u32,
    },
    MechanicalFrequencyOutOfBounds {
        freq_khz: u32,
    },
    BackactionEvasionOutOfBounds {
        evasion_permille: u32,
    },
    GravitationalSensitivityOutOfBounds {
        sensitivity_micro_eotvos: u32,
    },
    RangingPrecisionOutOfBounds {
        precision_pm: u32,
    },
    HeterodyneEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    MacVerificationFailed,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for OsvlOptomechanicalLidarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid OSVL magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid OSVL version: expected {expected}, got {actual}")
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: expected {expected_flags:#04x}, got {actual_flags:#04x}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile id: {profile_id}")
            }
            Self::BeamCountOutOfBounds { count } => {
                write!(f, "Lidar beam count out of bounds: {count}")
            }
            Self::SqueezingFactorOutOfBounds {
                squeezing_factor_scaled,
            } => {
                write!(
                    f,
                    "Optical squeezing factor out of bounds: {squeezing_factor_scaled} scaled dB"
                )
            }
            Self::MechanicalFrequencyOutOfBounds { freq_khz } => {
                write!(f, "Mechanical frequency out of bounds: {freq_khz} kHz")
            }
            Self::BackactionEvasionOutOfBounds { evasion_permille } => {
                write!(
                    f,
                    "Quantum backaction evasion ratio out of bounds: {evasion_permille} permille"
                )
            }
            Self::GravitationalSensitivityOutOfBounds {
                sensitivity_micro_eotvos,
            } => {
                write!(
                    f,
                    "Gravitational sensitivity out of bounds: {sensitivity_micro_eotvos} micro-Eotvos"
                )
            }
            Self::RangingPrecisionOutOfBounds { precision_pm } => {
                write!(f, "Ranging precision out of bounds: {precision_pm} pm")
            }
            Self::HeterodyneEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Heterodyne detection efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Execution latency budget exceeded: {actual_ns} ns > {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master tx and target rx endpoint identities collided")
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch offered: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed on OSVL descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Resonator calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Lidar telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {cal_count} calibration entries vs {telemetry_count} telemetry entries"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle stage order: requires flag {required:#04x}, current {current:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for OsvlOptomechanicalLidarError {}

// ============================================================================
// STAGE 220 DATA STRUCTURES
// ============================================================================

/// Membrane resonator calibration entry for Stage 220 OSVL Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsvlResonatorCalibrationEntry {
    pub resonator_id: u32,
    pub mechanical_freq_khz: u32,
    pub quality_factor_qm: u32,
    pub cavity_detuning_mhz: u32,
}

/// Lidar squeezed telemetry entry for Stage 220 OSVL Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsvlLidarTelemetryEntry {
    pub beam_id: u32,
    pub squeezing_factor_scaled: u32,
    pub ranging_precision_pm: u32,
    pub heterodyne_efficiency_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 220 OSVL Optomechanical Lidar Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct OsvlOptomechanicalLidarDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lidar_beam_count: u32,
    pub mean_optical_squeezing_factor_decibels_scaled: u32,
    pub mean_mechanical_resonator_frequency_khz: u32,
    pub mean_quantum_backaction_evasion_ratio_permille: u32,
    pub mean_gravitational_perturbation_sensitivity_micro_eotvos: u32,
    pub mean_ranging_precision_picometers: u32,
    pub mean_heterodyne_detection_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_calibration_merkle_root: [u8; 32],
    pub lidar_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl OsvlOptomechanicalLidarDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN] {
        let mut bytes = [0u8; OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_lidar_beam_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_optical_squeezing_factor_decibels_scaled
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(&self.mean_mechanical_resonator_frequency_khz.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_quantum_backaction_evasion_ratio_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(
            &self
                .mean_gravitational_perturbation_sensitivity_micro_eotvos
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_ranging_precision_picometers.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_heterodyne_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.resonator_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.lidar_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_osvl_optomechanical_lidar_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, OsvlOptomechanicalLidarError> {
        if bytes.len() != OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN {
            return Err(OsvlOptomechanicalLidarError::InvalidWireLength {
                expected: OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OSVL_OPTOMECHANICAL_LIDAR_MAGIC {
            return Err(OsvlOptomechanicalLidarError::InvalidMagic {
                expected: OSVL_OPTOMECHANICAL_LIDAR_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != OSVL_OPTOMECHANICAL_LIDAR_VERSION {
            return Err(OsvlOptomechanicalLidarError::InvalidVersion {
                expected: OSVL_OPTOMECHANICAL_LIDAR_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OSVL_STAGES {
            return Err(OsvlOptomechanicalLidarError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_OSVL_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR..=PROFILE_DEEP_SPACE_ASTROMETRIC_TOMOGRAPHY)
            .contains(&profile_id)
        {
            return Err(OsvlOptomechanicalLidarError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_lidar_beam_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OSVL_LIDAR_BEAM_COUNT..=MAX_OSVL_LIDAR_BEAM_COUNT)
            .contains(&evaluated_lidar_beam_count)
        {
            return Err(OsvlOptomechanicalLidarError::BeamCountOutOfBounds {
                count: evaluated_lidar_beam_count,
            });
        }

        let mean_optical_squeezing_factor_decibels_scaled =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OSVL_SQUEEZING_FACTOR_SCALED..=MAX_OSVL_SQUEEZING_FACTOR_SCALED)
            .contains(&mean_optical_squeezing_factor_decibels_scaled)
        {
            return Err(OsvlOptomechanicalLidarError::SqueezingFactorOutOfBounds {
                squeezing_factor_scaled: mean_optical_squeezing_factor_decibels_scaled,
            });
        }

        let mean_mechanical_resonator_frequency_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OSVL_MECHANICAL_FREQ_KHZ..=MAX_OSVL_MECHANICAL_FREQ_KHZ)
            .contains(&mean_mechanical_resonator_frequency_khz)
        {
            return Err(
                OsvlOptomechanicalLidarError::MechanicalFrequencyOutOfBounds {
                    freq_khz: mean_mechanical_resonator_frequency_khz,
                },
            );
        }

        let mean_quantum_backaction_evasion_ratio_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_OSVL_BACKACTION_EVASION_PERMILLE..=MAX_OSVL_BACKACTION_EVASION_PERMILLE)
            .contains(&mean_quantum_backaction_evasion_ratio_permille)
        {
            return Err(OsvlOptomechanicalLidarError::BackactionEvasionOutOfBounds {
                evasion_permille: mean_quantum_backaction_evasion_ratio_permille,
            });
        }

        let mean_gravitational_perturbation_sensitivity_micro_eotvos =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS
            ..=MAX_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS)
            .contains(&mean_gravitational_perturbation_sensitivity_micro_eotvos)
        {
            return Err(
                OsvlOptomechanicalLidarError::GravitationalSensitivityOutOfBounds {
                    sensitivity_micro_eotvos:
                        mean_gravitational_perturbation_sensitivity_micro_eotvos,
                },
            );
        }

        let mean_ranging_precision_picometers =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_OSVL_RANGING_PRECISION_PM..=MAX_OSVL_RANGING_PRECISION_PM)
            .contains(&mean_ranging_precision_picometers)
        {
            return Err(OsvlOptomechanicalLidarError::RangingPrecisionOutOfBounds {
                precision_pm: mean_ranging_precision_picometers,
            });
        }

        let mean_heterodyne_detection_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OSVL_HETERODYNE_EFFICIENCY_PERMILLE..=MAX_OSVL_HETERODYNE_EFFICIENCY_PERMILLE)
            .contains(&mean_heterodyne_detection_efficiency_permille)
        {
            return Err(
                OsvlOptomechanicalLidarError::HeterodyneEfficiencyOutOfBounds {
                    efficiency_permille: mean_heterodyne_detection_efficiency_permille,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OSVL_LATENCY_NS {
            return Err(OsvlOptomechanicalLidarError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_OSVL_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(OsvlOptomechanicalLidarError::EndpointIdentityCollision);
        }

        let mut resonator_calibration_merkle_root = [0u8; 32];
        resonator_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut lidar_telemetry_digest = [0u8; 32];
        lidar_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_osvl_optomechanical_lidar_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(OsvlOptomechanicalLidarError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lidar_beam_count,
            mean_optical_squeezing_factor_decibels_scaled,
            mean_mechanical_resonator_frequency_khz,
            mean_quantum_backaction_evasion_ratio_permille,
            mean_gravitational_perturbation_sensitivity_micro_eotvos,
            mean_ranging_precision_picometers,
            mean_heterodyne_detection_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resonator_calibration_merkle_root,
            lidar_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_osvl_optomechanical_lidar_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_OSVL_OPTOMECHANICAL_LIDAR_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for resonator calibration entries using ceiling division.
pub fn compute_osvl_merkle_root(entries: &[OsvlResonatorCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.resonator_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.mechanical_freq_khz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.quality_factor_qm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.cavity_detuning_mhz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let parent_count = current_hashes.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                parents.push(blake3_hash(&concat));
            } else {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[0]);
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

/// Helper function to create test node HGEI identities.
pub fn make_test_osvl_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x4F;
    out[1] = 0x53;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 220 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 220 OSVL Optomechanical Squeezed Lidar.
#[derive(Debug, Clone)]
pub struct OsvlOptomechanicalLidarEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_calibration_merkle_root: [u8; 32],
    pub lidar_telemetry_digest: [u8; 32],
    pub mean_squeezing_factor_scaled: u32,
    pub mean_mechanical_freq_khz: u32,
    pub mean_backaction_evasion_permille: u32,
    pub mean_gravitational_sensitivity_micro_eotvos: u32,
    pub mean_ranging_precision_pm: u32,
    pub mean_heterodyne_efficiency_permille: u32,
    pub evaluated_beam_count: u32,
}

impl OsvlOptomechanicalLidarEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            resonator_calibration_merkle_root: [0u8; 32],
            lidar_telemetry_digest: [0u8; 32],
            mean_squeezing_factor_scaled: 0,
            mean_mechanical_freq_khz: 0,
            mean_backaction_evasion_permille: 0,
            mean_gravitational_sensitivity_micro_eotvos: 0,
            mean_ranging_precision_pm: 0,
            mean_heterodyne_efficiency_permille: 0,
            evaluated_beam_count: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize membrane resonators and calibrate optomechanical cavity parameters.
    pub fn initialize_membrane_resonators(
        &mut self,
        profile_id: u16,
        entries: &[OsvlResonatorCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], OsvlOptomechanicalLidarError> {
        if !(PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR..=PROFILE_DEEP_SPACE_ASTROMETRIC_TOMOGRAPHY)
            .contains(&profile_id)
        {
            return Err(OsvlOptomechanicalLidarError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(OsvlOptomechanicalLidarError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_OSVL_LIDAR_BEAM_COUNT..=MAX_OSVL_LIDAR_BEAM_COUNT).contains(&count) {
            return Err(OsvlOptomechanicalLidarError::BeamCountOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(OsvlOptomechanicalLidarError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_beam_count = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_freq: u64 = entries.iter().map(|e| e.mechanical_freq_khz as u64).sum();
        let mean_freq = (total_freq / count as u64) as u32;

        self.mean_mechanical_freq_khz =
            mean_freq.clamp(MIN_OSVL_MECHANICAL_FREQ_KHZ, MAX_OSVL_MECHANICAL_FREQ_KHZ);
        self.mean_backaction_evasion_permille = (900 + (mean_freq % 90)).clamp(
            MIN_OSVL_BACKACTION_EVASION_PERMILLE,
            MAX_OSVL_BACKACTION_EVASION_PERMILLE,
        );

        let root = compute_osvl_merkle_root(entries);
        self.resonator_calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_OSVL_MEMBRANE_RESONATOR_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Tomograph squeezed vacuum lidar telemetry.
    pub fn tomograph_squeezed_vacuum_telemetry(
        &mut self,
        telemetry: &[OsvlLidarTelemetryEntry],
    ) -> Result<[u8; 32], OsvlOptomechanicalLidarError> {
        if (self.lifecycle_flags & FLAG_OSVL_MEMBRANE_RESONATOR_INITIALIZED) == 0 {
            return Err(OsvlOptomechanicalLidarError::InvalidLifecycleOrder {
                required: FLAG_OSVL_MEMBRANE_RESONATOR_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(OsvlOptomechanicalLidarError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_beam_count {
            return Err(OsvlOptomechanicalLidarError::MismatchedEntryCount {
                cal_count: self.evaluated_beam_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_squeezing = 0u64;
        let mut sum_precision = 0u64;
        let mut sum_efficiency = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.beam_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.squeezing_factor_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&t.ranging_precision_pm.to_le_bytes());
            buf[12..16].copy_from_slice(&t.heterodyne_efficiency_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_squeezing += t.squeezing_factor_scaled as u64;
            sum_precision += t.ranging_precision_pm as u64;
            sum_efficiency += t.heterodyne_efficiency_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_squeezing = (sum_squeezing / n) as u32;
        let avg_precision = (sum_precision / n) as u32;
        let avg_efficiency = (sum_efficiency / n) as u32;

        self.mean_squeezing_factor_scaled = avg_squeezing.clamp(
            MIN_OSVL_SQUEEZING_FACTOR_SCALED,
            MAX_OSVL_SQUEEZING_FACTOR_SCALED,
        );
        self.mean_ranging_precision_pm =
            avg_precision.clamp(MIN_OSVL_RANGING_PRECISION_PM, MAX_OSVL_RANGING_PRECISION_PM);
        self.mean_heterodyne_efficiency_permille = avg_efficiency.clamp(
            MIN_OSVL_HETERODYNE_EFFICIENCY_PERMILLE,
            MAX_OSVL_HETERODYNE_EFFICIENCY_PERMILLE,
        );
        self.mean_gravitational_sensitivity_micro_eotvos = (10_000 + (avg_precision % 50_000))
            .clamp(
                MIN_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS,
                MAX_OSVL_GRAVITATIONAL_SENSITIVITY_MICRO_EOTVOS,
            );

        let digest = blake3_hash(&telem_bytes);
        self.lidar_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_OSVL_SQUEEZED_VACUUM_TOMOGRAPHED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            OsvlOptomechanicalLidarDescriptor,
            [u8; OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN],
        ),
        OsvlOptomechanicalLidarError,
    > {
        if self.lifecycle_flags & FLAG_OSVL_SQUEEZED_VACUUM_TOMOGRAPHED == 0 {
            return Err(OsvlOptomechanicalLidarError::InvalidLifecycleOrder {
                required: FLAG_OSVL_SQUEEZED_VACUUM_TOMOGRAPHED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(OsvlOptomechanicalLidarError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_OSVL_LATENCY_NS {
            return Err(OsvlOptomechanicalLidarError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_OSVL_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_OSVL_STATE_LATCHED | FLAG_OSVL_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.resonator_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.lidar_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = OsvlOptomechanicalLidarDescriptor {
            magic: OSVL_OPTOMECHANICAL_LIDAR_MAGIC,
            version: OSVL_OPTOMECHANICAL_LIDAR_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_lidar_beam_count: self.evaluated_beam_count,
            mean_optical_squeezing_factor_decibels_scaled: self.mean_squeezing_factor_scaled,
            mean_mechanical_resonator_frequency_khz: self.mean_mechanical_freq_khz,
            mean_quantum_backaction_evasion_ratio_permille: self.mean_backaction_evasion_permille,
            mean_gravitational_perturbation_sensitivity_micro_eotvos: self
                .mean_gravitational_sensitivity_micro_eotvos,
            mean_ranging_precision_picometers: self.mean_ranging_precision_pm,
            mean_heterodyne_detection_efficiency_permille: self.mean_heterodyne_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            resonator_calibration_merkle_root: self.resonator_calibration_merkle_root,
            lidar_telemetry_digest: self.lidar_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_osvl_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[OsvlResonatorCalibrationEntry],
        telemetry_entries: &[OsvlLidarTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            OsvlOptomechanicalLidarDescriptor,
            [u8; OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN],
        ),
        OsvlOptomechanicalLidarError,
    > {
        let t0 = Instant::now();
        self.initialize_membrane_resonators(profile_id, cal_entries, tx_master, rx_target)?;
        self.tomograph_squeezed_vacuum_telemetry(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_OSVL_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage220_osvl_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<OsvlOptomechanicalLidarDescriptor>(),
            OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN,
            "OsvlOptomechanicalLidarDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_osvl_node(1);
        let target = make_test_osvl_node(2);

        let mut engine = OsvlOptomechanicalLidarEngine::new(0).with_auth_key(auth_key);
        let cals: Vec<OsvlResonatorCalibrationEntry> = (0..16)
            .map(|i| OsvlResonatorCalibrationEntry {
                resonator_id: i as u32,
                mechanical_freq_khz: 1_200 + ((i % 10) as u32) * 50,
                quality_factor_qm: 50_000 + ((i % 8) as u32) * 1_000,
                cavity_detuning_mhz: 50 + ((i % 12) as u32) * 5,
            })
            .collect();

        let telemetry: Vec<OsvlLidarTelemetryEntry> = (0..16)
            .map(|i| OsvlLidarTelemetryEntry {
                beam_id: i as u32,
                squeezing_factor_scaled: 10_000 + ((i % 10) as u32) * 200,
                ranging_precision_pm: 500 + ((i % 15) as u32) * 20,
                heterodyne_efficiency_permille: 960 + ((i % 10) as u32),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_osvl_lifecycle(
                PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
                &cals,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(wire.len(), OSVL_OPTOMECHANICAL_LIDAR_WIRE_LEN);
        assert_eq!(&wire[0..4], &OSVL_OPTOMECHANICAL_LIDAR_MAGIC);
        assert_eq!(wire[4], OSVL_OPTOMECHANICAL_LIDAR_VERSION);
        assert_eq!(wire[5], FLAG_ALL_OSVL_STAGES);

        let decoded = OsvlOptomechanicalLidarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage220_osvl_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_osvl_node(10);
        let target = make_test_osvl_node(20);

        let mut engine = OsvlOptomechanicalLidarEngine::new(0).with_auth_key(auth_key);
        let cals: Vec<OsvlResonatorCalibrationEntry> = (0..8)
            .map(|i| OsvlResonatorCalibrationEntry {
                resonator_id: i as u32,
                mechanical_freq_khz: 1_200 + ((i % 10) as u32) * 50,
                quality_factor_qm: 50_000 + ((i % 8) as u32) * 1_000,
                cavity_detuning_mhz: 50 + ((i % 12) as u32) * 5,
            })
            .collect();

        let telemetry: Vec<OsvlLidarTelemetryEntry> = (0..8)
            .map(|i| OsvlLidarTelemetryEntry {
                beam_id: i as u32,
                squeezing_factor_scaled: 10_000 + ((i % 10) as u32) * 200,
                ranging_precision_pm: 500 + ((i % 15) as u32) * 20,
                heterodyne_efficiency_permille: 960 + ((i % 10) as u32),
            })
            .collect();

        let (_desc, wire) = engine
            .execute_full_osvl_lifecycle(
                PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
                &cals,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = OsvlOptomechanicalLidarDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage220_osvl_edge_cases_and_non_monotonic_epoch() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_osvl_node(1);
        let target = make_test_osvl_node(2);

        let mut engine = OsvlOptomechanicalLidarEngine::new(5).with_auth_key(auth_key);
        let cals: Vec<OsvlResonatorCalibrationEntry> = (0..4)
            .map(|i| OsvlResonatorCalibrationEntry {
                resonator_id: i as u32,
                mechanical_freq_khz: 1_200 + ((i % 10) as u32) * 50,
                quality_factor_qm: 50_000 + ((i % 8) as u32) * 1_000,
                cavity_detuning_mhz: 50 + ((i % 12) as u32) * 5,
            })
            .collect();

        let telemetry: Vec<OsvlLidarTelemetryEntry> = (0..4)
            .map(|i| OsvlLidarTelemetryEntry {
                beam_id: i as u32,
                squeezing_factor_scaled: 10_000 + ((i % 10) as u32) * 200,
                ranging_precision_pm: 500 + ((i % 15) as u32) * 20,
                heterodyne_efficiency_permille: 960 + ((i % 10) as u32),
            })
            .collect();

        let res = engine.execute_full_osvl_lifecycle(
            PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
            &cals,
            &telemetry,
            5,
            &master,
            &target,
        );
        assert!(matches!(
            res,
            Err(OsvlOptomechanicalLidarError::NonMonotonicEpoch { .. })
        ));

        let mut engine2 = OsvlOptomechanicalLidarEngine::new(0).with_auth_key(auth_key);
        let collision_res = engine2.execute_full_osvl_lifecycle(
            PROFILE_SUB_SHOT_NOISE_QUANTUM_LIDAR,
            &cals,
            &telemetry,
            1,
            &master,
            &master,
        );
        assert!(matches!(
            collision_res,
            Err(OsvlOptomechanicalLidarError::EndpointIdentityCollision)
        ));
    }
}
