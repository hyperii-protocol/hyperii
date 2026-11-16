#![forbid(unsafe_code)]
//! # Stage 225: Cavity Optomechanical Squeezed Vacuum Gravitational Wave Interferometer Engine (`OSGW`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Squeezed Quantum Metrology & Sub-Shot-Noise Radiation Pressure Evasion
//! - ADR-456: Cavity Optomechanical Squeezed Vacuum Gravitational Wave Interferometer Engine (Stage 225)
//!
//! Conformance: CONF-207 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 225 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "OSGW" (0x4F, 0x53, 0x47, 0x57).
pub const OSGW_SQUEEZED_GRAVITATIONAL_MAGIC: [u8; 4] = [0x4F, 0x53, 0x47, 0x57];

/// Current Protocol Version for Stage 225.
pub const OSGW_SQUEEZED_GRAVITATIONAL_VERSION: u8 = 1;

/// Canonical wire length for Stage 225: strictly 240 bytes.
pub const OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_OSGW_SQUEEZED_GRAVITATIONAL_STR: &str =
    "HYPERII-V3-OSGW-SQUEEZED-GRAVITATIONAL-V1";

// ============================================================================
// STAGE 225 PROFILES
// ============================================================================

/// Profile 1: Cryogenic Optomechanical Filter Cavity (frequency-dependent squeezing rotation).
pub const PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY: u16 = 1;

/// Profile 2: Frequency-Dependent Squeezed Vacuum Source (quantum backaction evasion).
pub const PROFILE_FREQUENCY_DEPENDENT_SQUEEZED_VACUUM_SOURCE: u16 = 2;

/// Profile 3: Space-Based Optical Bench Interferometer (trans-planetary mHz arm).
pub const PROFILE_SPACE_BASED_OPTICAL_BENCH_INTERFEROMETER: u16 = 3;

/// Profile 4: High-Frequency Phonon Optomechanical Transducer (MHz burst gravitational waves).
pub const PROFILE_HIGH_FREQUENCY_PHONON_OPTOMECHANICAL_TRANSDUCER: u16 = 4;

// ============================================================================
// STAGE 225 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_OSGW_SQUEEZER_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_OSGW_QUADRATURE_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_OSGW_STATE_LATCHED: u8 = 0x04;
pub const FLAG_OSGW_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_OSGW_STAGES: u8 = FLAG_OSGW_SQUEEZER_ARRAY_INITIALIZED
    | FLAG_OSGW_QUADRATURE_TELEMETRY_RESOLVED
    | FLAG_OSGW_STATE_LATCHED
    | FLAG_OSGW_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 225 BOUNDS & THRESHOLDS
// ============================================================================

pub const MIN_OSGW_FILTER_MODES: u32 = 1;
pub const MAX_OSGW_FILTER_MODES: u32 = 256;

pub const MIN_OSGW_SQUEEZING_FACTOR_DB_SCALED: u32 = 10; // 1.0 dB
pub const MAX_OSGW_SQUEEZING_FACTOR_DB_SCALED: u32 = 250; // 25.0 dB

pub const MIN_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED: u32 = 50; // 5.0 dB
pub const MAX_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED: u32 = 400; // 40.0 dB

pub const MIN_OSGW_QUANTUM_EFFICIENCY_PERMILLE: u32 = 500; // 50.0%
pub const MAX_OSGW_QUANTUM_EFFICIENCY_PERMILLE: u32 = 1_000; // 100.0%

pub const MIN_OSGW_PHASE_NOISE_MICRORAD: u32 = 100;
pub const MAX_OSGW_PHASE_NOISE_MICRORAD: u32 = 100_000;

pub const MIN_OSGW_STRAIN_SENSITIVITY_SCALED_1E23: u32 = 1;
pub const MAX_OSGW_STRAIN_SENSITIVITY_SCALED_1E23: u32 = 100_000;

pub const MIN_OSGW_HOMODYNE_VISIBILITY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_OSGW_HOMODYNE_VISIBILITY_PERMILLE: u32 = 1_000; // 100.0%

pub const MAX_OSGW_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// STAGE 225 ERROR TYPES
// ============================================================================

/// Error type for Stage 225 OSGW operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsgwSqueezedGravitationalError {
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
    FilterModesOutOfBounds {
        count: u32,
    },
    SqueezingFactorOutOfBounds {
        factor_db_scaled: u32,
    },
    AntiSqueezingFactorOutOfBounds {
        factor_db_scaled: u32,
    },
    QuantumEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    PhaseNoiseOutOfBounds {
        noise_microrad: u32,
    },
    StrainSensitivityOutOfBounds {
        sensitivity_scaled: u32,
    },
    HomodyneVisibilityOutOfBounds {
        visibility_permille: u32,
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
        calibration_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for OsgwSqueezedGravitationalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid OSGW magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid OSGW version: expected {expected}, got {actual}")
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
            Self::FilterModesOutOfBounds { count } => {
                write!(f, "Filter cavity modes count out of bounds: {count}")
            }
            Self::SqueezingFactorOutOfBounds { factor_db_scaled } => {
                write!(
                    f,
                    "Squeezing factor out of bounds: {factor_db_scaled} dB*10"
                )
            }
            Self::AntiSqueezingFactorOutOfBounds { factor_db_scaled } => {
                write!(
                    f,
                    "Anti-squeezing factor out of bounds: {factor_db_scaled} dB*10"
                )
            }
            Self::QuantumEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Photodetection quantum efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::PhaseNoiseOutOfBounds { noise_microrad } => {
                write!(f, "Phase noise out of bounds: {noise_microrad} microrad")
            }
            Self::StrainSensitivityOutOfBounds { sensitivity_scaled } => {
                write!(
                    f,
                    "Gravitational wave strain sensitivity out of bounds: {sensitivity_scaled} * 1e-23"
                )
            }
            Self::HomodyneVisibilityOutOfBounds {
                visibility_permille,
            } => {
                write!(
                    f,
                    "Homodyne fringe visibility out of bounds: {visibility_permille} permille"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Endpoint collision: tx_master and rx_target must differ")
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
                write!(f, "Keyed BLAKE3 MAC verification failed on OSGW descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Filter cavity calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Quadrature telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {calibration_count} calibrations vs {telemetry_count} telemetry entries"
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

impl std::error::Error for OsgwSqueezedGravitationalError {}

// ============================================================================
// STAGE 225 DATA STRUCTURES
// ============================================================================

/// Squeezer filter cavity calibration entry for Stage 225 OSGW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsgwSqueezerCalibrationEntry {
    pub cavity_id: u32,
    pub finesse_scaled: u32,
    pub detuning_hz: u32,
    pub filter_bandwidth_hz: u32,
}

/// Squeezed quadrature telemetry entry for Stage 225 OSGW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsgwQuadratureTelemetryEntry {
    pub mode_id: u32,
    pub squeezing_factor_db_scaled: u32,
    pub anti_squeezing_factor_db_scaled: u32,
    pub homodyne_fringe_visibility_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 225 OSGW Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct OsgwDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_filter_modes_count: u32,
    pub mean_squeezing_factor_db_scaled: u32,
    pub mean_anti_squeezing_factor_db_scaled: u32,
    pub mean_photodetection_efficiency_permille: u32,
    pub mean_quadrature_phase_noise_microrad: u32,
    pub mean_strain_sensitivity_scaled_1e23: u32,
    pub mean_homodyne_visibility_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub filter_cavity_merkle_root: [u8; 32],
    pub quadrature_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl OsgwDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN] {
        let mut bytes = [0u8; OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_filter_modes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_squeezing_factor_db_scaled.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_anti_squeezing_factor_db_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_photodetection_efficiency_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_quadrature_phase_noise_microrad.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_strain_sensitivity_scaled_1e23.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_homodyne_visibility_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.filter_cavity_merkle_root);
        bytes[144..176].copy_from_slice(&self.quadrature_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_osgw_squeezed_gravitational_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, OsgwSqueezedGravitationalError> {
        if bytes.len() != OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN {
            return Err(OsgwSqueezedGravitationalError::InvalidWireLength {
                expected: OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OSGW_SQUEEZED_GRAVITATIONAL_MAGIC {
            return Err(OsgwSqueezedGravitationalError::InvalidMagic {
                expected: OSGW_SQUEEZED_GRAVITATIONAL_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != OSGW_SQUEEZED_GRAVITATIONAL_VERSION {
            return Err(OsgwSqueezedGravitationalError::InvalidVersion {
                expected: OSGW_SQUEEZED_GRAVITATIONAL_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(OsgwSqueezedGravitationalError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_filter_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OSGW_FILTER_MODES..=MAX_OSGW_FILTER_MODES).contains(&evaluated_filter_modes_count)
        {
            return Err(OsgwSqueezedGravitationalError::FilterModesOutOfBounds {
                count: evaluated_filter_modes_count,
            });
        }

        let mean_squeezing_factor_db_scaled =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OSGW_SQUEEZING_FACTOR_DB_SCALED..=MAX_OSGW_SQUEEZING_FACTOR_DB_SCALED)
            .contains(&mean_squeezing_factor_db_scaled)
        {
            return Err(OsgwSqueezedGravitationalError::SqueezingFactorOutOfBounds {
                factor_db_scaled: mean_squeezing_factor_db_scaled,
            });
        }

        let mean_anti_squeezing_factor_db_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED..=MAX_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED)
            .contains(&mean_anti_squeezing_factor_db_scaled)
        {
            return Err(
                OsgwSqueezedGravitationalError::AntiSqueezingFactorOutOfBounds {
                    factor_db_scaled: mean_anti_squeezing_factor_db_scaled,
                },
            );
        }

        let mean_photodetection_efficiency_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_OSGW_QUANTUM_EFFICIENCY_PERMILLE..=MAX_OSGW_QUANTUM_EFFICIENCY_PERMILLE)
            .contains(&mean_photodetection_efficiency_permille)
        {
            return Err(
                OsgwSqueezedGravitationalError::QuantumEfficiencyOutOfBounds {
                    efficiency_permille: mean_photodetection_efficiency_permille,
                },
            );
        }

        let mean_quadrature_phase_noise_microrad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OSGW_PHASE_NOISE_MICRORAD..=MAX_OSGW_PHASE_NOISE_MICRORAD)
            .contains(&mean_quadrature_phase_noise_microrad)
        {
            return Err(OsgwSqueezedGravitationalError::PhaseNoiseOutOfBounds {
                noise_microrad: mean_quadrature_phase_noise_microrad,
            });
        }

        let mean_strain_sensitivity_scaled_1e23 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_OSGW_STRAIN_SENSITIVITY_SCALED_1E23..=MAX_OSGW_STRAIN_SENSITIVITY_SCALED_1E23)
            .contains(&mean_strain_sensitivity_scaled_1e23)
        {
            return Err(
                OsgwSqueezedGravitationalError::StrainSensitivityOutOfBounds {
                    sensitivity_scaled: mean_strain_sensitivity_scaled_1e23,
                },
            );
        }

        let mean_homodyne_visibility_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OSGW_HOMODYNE_VISIBILITY_PERMILLE..=MAX_OSGW_HOMODYNE_VISIBILITY_PERMILLE)
            .contains(&mean_homodyne_visibility_permille)
        {
            return Err(
                OsgwSqueezedGravitationalError::HomodyneVisibilityOutOfBounds {
                    visibility_permille: mean_homodyne_visibility_permille,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OSGW_LATENCY_NS {
            return Err(OsgwSqueezedGravitationalError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_OSGW_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(OsgwSqueezedGravitationalError::EndpointIdentityCollision);
        }

        let mut filter_cavity_merkle_root = [0u8; 32];
        filter_cavity_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut quadrature_telemetry_digest = [0u8; 32];
        quadrature_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_osgw_squeezed_gravitational_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(OsgwSqueezedGravitationalError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_filter_modes_count,
            mean_squeezing_factor_db_scaled,
            mean_anti_squeezing_factor_db_scaled,
            mean_photodetection_efficiency_permille,
            mean_quadrature_phase_noise_microrad,
            mean_strain_sensitivity_scaled_1e23,
            mean_homodyne_visibility_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            filter_cavity_merkle_root,
            quadrature_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 225 CRYPTOGRAPHIC HELPERS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_osgw_squeezed_gravitational_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_OSGW_SQUEEZED_GRAVITATIONAL_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes binary Merkle tree root over filter cavity calibration entries using `div_ceil(2)`.
pub fn compute_osgw_filter_merkle_root(entries: &[OsgwSqueezerCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.cavity_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.finesse_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&e.detuning_hz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.filter_bandwidth_hz.to_le_bytes());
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
                concat[32..64].copy_from_slice(&chunk[0]); // duplication of odd node
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

/// Helper function to create test node HGEI identities.
pub fn make_test_osgw_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x4F;
    out[1] = 0x53;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 225 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 225 OSGW Engine.
#[derive(Debug, Clone)]
pub struct OsgwSqueezedGravitationalEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub filter_cavity_merkle_root: [u8; 32],
    pub quadrature_telemetry_digest: [u8; 32],
    pub mean_squeezing_factor_db_scaled: u32,
    pub mean_anti_squeezing_factor_db_scaled: u32,
    pub mean_photodetection_efficiency_permille: u32,
    pub mean_quadrature_phase_noise_microrad: u32,
    pub mean_strain_sensitivity_scaled_1e23: u32,
    pub mean_homodyne_visibility_permille: u32,
    pub evaluated_filter_modes: u32,
}

impl OsgwSqueezedGravitationalEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            filter_cavity_merkle_root: [0u8; 32],
            quadrature_telemetry_digest: [0u8; 32],
            mean_squeezing_factor_db_scaled: 0,
            mean_anti_squeezing_factor_db_scaled: 0,
            mean_photodetection_efficiency_permille: 0,
            mean_quadrature_phase_noise_microrad: 0,
            mean_strain_sensitivity_scaled_1e23: 0,
            mean_homodyne_visibility_permille: 0,
            evaluated_filter_modes: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize filter cavity array and calculate calibration Merkle root.
    pub fn initialize_squeezer_array_and_optics(
        &mut self,
        profile_id: u16,
        entries: &[OsgwSqueezerCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], OsgwSqueezedGravitationalError> {
        if !(PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY
            ..=PROFILE_HIGH_FREQUENCY_PHONON_OPTOMECHANICAL_TRANSDUCER)
            .contains(&profile_id)
        {
            return Err(OsgwSqueezedGravitationalError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(OsgwSqueezedGravitationalError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_OSGW_FILTER_MODES..=MAX_OSGW_FILTER_MODES).contains(&count) {
            return Err(OsgwSqueezedGravitationalError::FilterModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(OsgwSqueezedGravitationalError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_filter_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_finesse: u64 = entries.iter().map(|e| e.finesse_scaled as u64).sum();
        let avg_finesse = (total_finesse / count as u64) as u32;

        // Phase noise inversely correlates with cavity finesse
        let noise = (50_000_000 / (avg_finesse.max(1) + 1_000))
            .clamp(MIN_OSGW_PHASE_NOISE_MICRORAD, MAX_OSGW_PHASE_NOISE_MICRORAD);
        self.mean_quadrature_phase_noise_microrad = noise;

        let root = compute_osgw_filter_merkle_root(entries);
        self.filter_cavity_merkle_root = root;
        self.lifecycle_flags |= FLAG_OSGW_SQUEEZER_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce gravitational wave quadratures and homodyne fringe telemetry.
    pub fn transduce_gravitational_wave_quadratures(
        &mut self,
        telemetry: &[OsgwQuadratureTelemetryEntry],
    ) -> Result<[u8; 32], OsgwSqueezedGravitationalError> {
        if (self.lifecycle_flags & FLAG_OSGW_SQUEEZER_ARRAY_INITIALIZED) == 0 {
            return Err(OsgwSqueezedGravitationalError::InvalidLifecycleOrder {
                required: FLAG_OSGW_SQUEEZER_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(OsgwSqueezedGravitationalError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_filter_modes {
            return Err(OsgwSqueezedGravitationalError::MismatchedEntryCount {
                calibration_count: self.evaluated_filter_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_sq = 0u64;
        let mut sum_anti_sq = 0u64;
        let mut sum_vis = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.squeezing_factor_db_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&t.anti_squeezing_factor_db_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.homodyne_fringe_visibility_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_sq += t.squeezing_factor_db_scaled as u64;
            sum_anti_sq += t.anti_squeezing_factor_db_scaled as u64;
            sum_vis += t.homodyne_fringe_visibility_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_sq = (sum_sq / n) as u32;
        let avg_anti_sq = (sum_anti_sq / n) as u32;
        let avg_vis = (sum_vis / n) as u32;

        self.mean_squeezing_factor_db_scaled = avg_sq.clamp(
            MIN_OSGW_SQUEEZING_FACTOR_DB_SCALED,
            MAX_OSGW_SQUEEZING_FACTOR_DB_SCALED,
        );
        self.mean_anti_squeezing_factor_db_scaled = avg_anti_sq.clamp(
            MIN_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED,
            MAX_OSGW_ANTI_SQUEEZING_FACTOR_DB_SCALED,
        );
        self.mean_homodyne_visibility_permille = avg_vis.clamp(
            MIN_OSGW_HOMODYNE_VISIBILITY_PERMILLE,
            MAX_OSGW_HOMODYNE_VISIBILITY_PERMILLE,
        );

        // Photodetection efficiency scales with homodyne visibility
        let efficiency = (avg_vis.saturating_sub(10)).clamp(
            MIN_OSGW_QUANTUM_EFFICIENCY_PERMILLE,
            MAX_OSGW_QUANTUM_EFFICIENCY_PERMILLE,
        );
        self.mean_photodetection_efficiency_permille = efficiency;

        // Strain sensitivity improves (lowered value) with higher squeezing factor
        let strain = (10_000 / (avg_sq / 10 + 1)).clamp(
            MIN_OSGW_STRAIN_SENSITIVITY_SCALED_1E23,
            MAX_OSGW_STRAIN_SENSITIVITY_SCALED_1E23,
        );
        self.mean_strain_sensitivity_scaled_1e23 = strain;

        let digest = blake3_hash(&telem_bytes);
        self.quadrature_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_OSGW_QUADRATURE_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (OsgwDescriptor, [u8; OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN]),
        OsgwSqueezedGravitationalError,
    > {
        if self.lifecycle_flags & FLAG_OSGW_QUADRATURE_TELEMETRY_RESOLVED == 0 {
            return Err(OsgwSqueezedGravitationalError::InvalidLifecycleOrder {
                required: FLAG_OSGW_QUADRATURE_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(OsgwSqueezedGravitationalError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_OSGW_LATENCY_NS {
            return Err(OsgwSqueezedGravitationalError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_OSGW_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_OSGW_STATE_LATCHED | FLAG_OSGW_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.filter_cavity_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.quadrature_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = OsgwDescriptor {
            magic: OSGW_SQUEEZED_GRAVITATIONAL_MAGIC,
            version: OSGW_SQUEEZED_GRAVITATIONAL_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_filter_modes_count: self.evaluated_filter_modes,
            mean_squeezing_factor_db_scaled: self.mean_squeezing_factor_db_scaled,
            mean_anti_squeezing_factor_db_scaled: self.mean_anti_squeezing_factor_db_scaled,
            mean_photodetection_efficiency_permille: self.mean_photodetection_efficiency_permille,
            mean_quadrature_phase_noise_microrad: self.mean_quadrature_phase_noise_microrad,
            mean_strain_sensitivity_scaled_1e23: self.mean_strain_sensitivity_scaled_1e23,
            mean_homodyne_visibility_permille: self.mean_homodyne_visibility_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            filter_cavity_merkle_root: self.filter_cavity_merkle_root,
            quadrature_telemetry_digest: self.quadrature_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        self.current_epoch = next_epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Executes full end-to-end 3-step lifecycle.
    pub fn execute_full_osgw_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[OsgwSqueezerCalibrationEntry],
        telemetry: &[OsgwQuadratureTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (OsgwDescriptor, [u8; OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN]),
        OsgwSqueezedGravitationalError,
    > {
        let t0 = Instant::now();
        self.initialize_squeezer_array_and_optics(profile_id, calibration, tx_master, rx_target)?;
        self.transduce_gravitational_wave_quadratures(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 225 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage225_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<OsgwDescriptor>(),
            OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN,
            "OSGW wire descriptor must be strictly 240 bytes"
        );
    }

    #[test]
    fn test_stage225_merkle_root_single_and_odd() {
        let c1 = OsgwSqueezerCalibrationEntry {
            cavity_id: 1,
            finesse_scaled: 50_000,
            detuning_hz: 1_000,
            filter_bandwidth_hz: 300,
        };
        let r1 = compute_osgw_filter_merkle_root(&[c1]);
        assert_ne!(r1, [0u8; 32]);

        let c2 = OsgwSqueezerCalibrationEntry {
            cavity_id: 2,
            finesse_scaled: 55_000,
            detuning_hz: 1_200,
            filter_bandwidth_hz: 320,
        };
        let c3 = OsgwSqueezerCalibrationEntry {
            cavity_id: 3,
            finesse_scaled: 60_000,
            detuning_hz: 1_400,
            filter_bandwidth_hz: 340,
        };
        let r3 = compute_osgw_filter_merkle_root(&[c1, c2, c3]);
        assert_ne!(r3, [0u8; 32]);
        assert_ne!(r1, r3);
    }

    #[test]
    fn test_stage225_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = OsgwSqueezedGravitationalEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            OsgwSqueezerCalibrationEntry {
                cavity_id: 1,
                finesse_scaled: 45_000,
                detuning_hz: 800,
                filter_bandwidth_hz: 250,
            },
            OsgwSqueezerCalibrationEntry {
                cavity_id: 2,
                finesse_scaled: 52_000,
                detuning_hz: 950,
                filter_bandwidth_hz: 280,
            },
        ];

        let telemetry = vec![
            OsgwQuadratureTelemetryEntry {
                mode_id: 1,
                squeezing_factor_db_scaled: 120,      // 12.0 dB
                anti_squeezing_factor_db_scaled: 240, // 24.0 dB
                homodyne_fringe_visibility_permille: 980,
            },
            OsgwQuadratureTelemetryEntry {
                mode_id: 2,
                squeezing_factor_db_scaled: 140,      // 14.0 dB
                anti_squeezing_factor_db_scaled: 260, // 26.0 dB
                homodyne_fringe_visibility_permille: 985,
            },
        ];

        let tx_master = make_test_osgw_node(0x10);
        let rx_target = make_test_osgw_node(0x20);

        let (desc, wire) = engine
            .execute_full_osgw_lifecycle(
                PROFILE_CRYOGENIC_OPTOMECHANICAL_FILTER_CAVITY,
                &calibration,
                &telemetry,
                1,
                &tx_master,
                &rx_target,
            )
            .expect("Stage 225 full lifecycle must succeed");

        assert_eq!(wire.len(), OSGW_SQUEEZED_GRAVITATIONAL_WIRE_LEN);
        assert_eq!(&wire[0..4], &OSGW_SQUEEZED_GRAVITATIONAL_MAGIC);
        assert_eq!(wire[4], OSGW_SQUEEZED_GRAVITATIONAL_VERSION);
        assert_eq!(wire[5], FLAG_ALL_OSGW_STAGES);

        let decoded =
            OsgwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}
