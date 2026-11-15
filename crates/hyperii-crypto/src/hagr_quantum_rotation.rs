#![forbid(unsafe_code)]
//! # Stage 191: Cold Atomic Vapor Cell Magneto-Optical Rotation & Sagnac Quantum Rotation Sensor Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-391: Cold Atomic Vapor Cell Sagnac Quantum Rotation Sensor Interfaces
//! - ADR-422: Cold Atomic Vapor Cell Magneto-Optical Rotation & Sagnac Quantum Rotation Sensor Engine (Stage 191)
//! - IETF draft-hyperii-core-protocol-03: Section 9.191 (Stage 191 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 191 HAGR Quantum Rotation Sensor Wire Descriptor (`HAGR` in ASCII).
pub const HAGR_QUANTUM_ROTATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x47, 0x52];

/// Wire protocol version for Stage 191 HAGR Quantum Rotation Engine.
pub const HAGR_QUANTUM_ROTATION_VERSION: u8 = 1;

/// Exact wire length for Stage 191 Canonical Wire Descriptor (240 bytes).
pub const HAGR_QUANTUM_ROTATION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 191 BLAKE3 MAC verification.
pub const DOMAIN_HAGR_QUANTUM_ROTATION_STR: &str = "HYPERII-V3-COLD-ATOM-SAGNAC-ROTATION-V1";

/// Stage lifecycle flags.
pub const FLAG_HAGR_PUMPING_CALIBRATED: u8 = 0x01;
pub const FLAG_HAGR_ROTATION_MEASURED: u8 = 0x02;
pub const FLAG_HAGR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAGR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAGR_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Rubidium-87 vapor cell magneto-optical rotation sensor profile.
pub const PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION: u16 = 1;

/// Cesium-133 Sagnac quantum gyroscope profile.
pub const PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE: u16 = 2;

/// Cold atom interferometric inertial measurement profile.
pub const PROFILE_COLD_ATOM_INTERFEROMETRIC_INERTIAL_MEASUREMENT: u16 = 3;

/// Co-magnetometer nuclear spin precession rotation sensor profile.
pub const PROFILE_CO_MAGNETOMETER_NUCLEAR_SPIN_PRECESSION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated rotation sensor channels (1 channel).
pub const MIN_HAGR_CHANNEL_COUNT: u32 = 1;
/// Maximum allowable evaluated rotation sensor channels (1,000 channels).
pub const MAX_HAGR_CHANNEL_COUNT: u32 = 1_000;

/// Minimum optical depth scaled by 10 (10 = 1.0 OD).
pub const MIN_HAGR_OPTICAL_DEPTH_SCALED: u32 = 10;
/// Maximum optical depth scaled by 10 (10,000 = 1,000.0 OD).
pub const MAX_HAGR_OPTICAL_DEPTH_SCALED: u32 = 10_000;

/// Minimum polarization pumping efficiency in permille (500 ‰ = 50.0%).
pub const MIN_HAGR_POLARIZATION_PUMPING_PERMILLE: u32 = 500;
/// Maximum polarization pumping efficiency in permille (999 ‰ = 99.9%).
pub const MAX_HAGR_POLARIZATION_PUMPING_PERMILLE: u32 = 999;

/// Minimum residual magnetic field sensitivity in fT/√Hz (1 fT/√Hz).
pub const MIN_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ: u32 = 1;
/// Maximum residual magnetic field sensitivity in fT/√Hz (10,000 fT/√Hz).
pub const MAX_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ: u32 = 10_000;

/// Minimum Sagnac rotation rate in n°/s (10 n°/s).
pub const MIN_HAGR_ROTATION_RATE_NDEG_S: u32 = 10;
/// Maximum Sagnac rotation rate in n°/s (10,000,000 n°/s = 0.01 °/s).
pub const MAX_HAGR_ROTATION_RATE_NDEG_S: u32 = 10_000_000;

/// Minimum bias instability in n°/√hr (1 n°/√hr).
pub const MIN_HAGR_BIAS_INSTABILITY_NDEG_RT_HR: u32 = 1;
/// Maximum bias instability in n°/√hr (5,000 n°/√hr).
pub const MAX_HAGR_BIAS_INSTABILITY_NDEG_RT_HR: u32 = 5_000;

/// Minimum scale factor stability in parts-per-million (1 ppm).
pub const MIN_HAGR_SCALE_FACTOR_STABILITY_PPM: u32 = 1;
/// Maximum scale factor stability in parts-per-million (5,000 ppm).
pub const MAX_HAGR_SCALE_FACTOR_STABILITY_PPM: u32 = 5_000;

/// Maximum allowable execution latency for Stage 191 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HAGR_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 191 HAGR Quantum Rotation Sensor Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HagrQuantumRotationError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion {
        version: u8,
    },
    IncompleteLifecycleFlags {
        flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    NonMonotonicEpoch {
        last_epoch: u32,
        proposed: u32,
    },
    ChannelCountOutOfBounds {
        count: u32,
    },
    OpticalDepthOutOfBounds {
        depth_scaled: u32,
    },
    PolarizationPumpingOutOfBounds {
        pumping_permille: u32,
    },
    MagneticSensitivityOutOfBounds {
        sensitivity_ft_rt_hz: u32,
    },
    RotationRateOutOfBounds {
        rate_ndeg_s: u32,
    },
    BiasInstabilityOutOfBounds {
        instability_ndeg_rt_hr: u32,
    },
    ScaleFactorStabilityOutOfBounds {
        stability_ppm: u32,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        tele_count: usize,
    },
    EndpointIdentityCollision,
    LatencyBudgetExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        expected_flag: u8,
        current_flags: u8,
    },
}

impl fmt::Display for HagrQuantumRotationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HAGR wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HAGR magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HAGR wire version: {version} (expected {HAGR_QUANTUM_ROTATION_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HAGR lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HAGR_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAGR profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: last={last_epoch}, proposed={proposed}"
                )
            }
            Self::ChannelCountOutOfBounds { count } => {
                write!(
                    f,
                    "HAGR evaluated channel count {count} out of bounds ({MIN_HAGR_CHANNEL_COUNT}..={MAX_HAGR_CHANNEL_COUNT})"
                )
            }
            Self::OpticalDepthOutOfBounds { depth_scaled } => {
                write!(
                    f,
                    "Optical depth {depth_scaled} (scaled by 10) out of bounds ({MIN_HAGR_OPTICAL_DEPTH_SCALED}..={MAX_HAGR_OPTICAL_DEPTH_SCALED})"
                )
            }
            Self::PolarizationPumpingOutOfBounds { pumping_permille } => {
                write!(
                    f,
                    "Polarization pumping efficiency {pumping_permille} ‰ out of bounds ({MIN_HAGR_POLARIZATION_PUMPING_PERMILLE}..={MAX_HAGR_POLARIZATION_PUMPING_PERMILLE})"
                )
            }
            Self::MagneticSensitivityOutOfBounds {
                sensitivity_ft_rt_hz,
            } => {
                write!(
                    f,
                    "Magnetic sensitivity {sensitivity_ft_rt_hz} fT/√Hz out of bounds ({MIN_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ}..={MAX_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ})"
                )
            }
            Self::RotationRateOutOfBounds { rate_ndeg_s } => {
                write!(
                    f,
                    "Sagnac rotation rate {rate_ndeg_s} n°/s out of bounds ({MIN_HAGR_ROTATION_RATE_NDEG_S}..={MAX_HAGR_ROTATION_RATE_NDEG_S})"
                )
            }
            Self::BiasInstabilityOutOfBounds {
                instability_ndeg_rt_hr,
            } => {
                write!(
                    f,
                    "Bias instability {instability_ndeg_rt_hr} n°/√hr out of bounds ({MIN_HAGR_BIAS_INSTABILITY_NDEG_RT_HR}..={MAX_HAGR_BIAS_INSTABILITY_NDEG_RT_HR})"
                )
            }
            Self::ScaleFactorStabilityOutOfBounds { stability_ppm } => {
                write!(
                    f,
                    "Scale factor stability {stability_ppm} ppm out of bounds ({MIN_HAGR_SCALE_FACTOR_STABILITY_PPM}..={MAX_HAGR_SCALE_FACTOR_STABILITY_PPM})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HAGR pumping calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HAGR rotation telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Cryptographic endpoint collision: tx_master and rx_target must be distinct"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "HAGR execution latency {latency_ns} ns exceeded budget of {MAX_HAGR_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HAGR descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HAGR lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HagrQuantumRotationError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual atomic vapor cell channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HagrPumpingCalibrationEntry {
    pub channel_index: u32,
    pub optical_depth_scaled: u32,
    pub polarization_pumping_permille: u32,
    pub magnetic_field_sensitivity_ft_rt_hz: u32,
}

/// Sagnac rotation and inertial telemetry entry for cold atom rotation sensors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HagrRotationTelemetryEntry {
    pub channel_index: u32,
    pub sagnac_rotation_rate_ndeg_s: u32,
    pub bias_instability_ndeg_rt_hr: u32,
    pub scale_factor_stability_ppm: u32,
}

/// Canonical 240-byte wire descriptor for Stage 191 HAGR Quantum Rotation Sensor Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HagrQuantumRotationDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channel_count: u32,
    pub mean_optical_depth_scaled: u32,
    pub mean_polarization_pumping_permille: u32,
    pub mean_magnetic_field_sensitivity_ft_rt_hz: u32,
    pub mean_sagnac_rotation_rate_ndeg_s: u32,
    pub mean_bias_instability_ndeg_rt_hr: u32,
    pub mean_scale_factor_stability_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub pumping_calibration_merkle_root: [u8; 32],
    pub rotation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HagrQuantumRotationDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HAGR_QUANTUM_ROTATION_WIRE_LEN] {
        let mut bytes = [0u8; HAGR_QUANTUM_ROTATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_channel_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_optical_depth_scaled.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_polarization_pumping_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_magnetic_field_sensitivity_ft_rt_hz.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_sagnac_rotation_rate_ndeg_s.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_bias_instability_ndeg_rt_hr.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_scale_factor_stability_ppm.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.pumping_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.rotation_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HAGR_QUANTUM_ROTATION_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HagrQuantumRotationError> {
        if bytes.len() != HAGR_QUANTUM_ROTATION_WIRE_LEN {
            return Err(HagrQuantumRotationError::InvalidWireLength {
                expected: HAGR_QUANTUM_ROTATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAGR_QUANTUM_ROTATION_MAGIC {
            return Err(HagrQuantumRotationError::InvalidMagic {
                expected: HAGR_QUANTUM_ROTATION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HAGR_QUANTUM_ROTATION_VERSION {
            return Err(HagrQuantumRotationError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HAGR_STAGES != FLAG_ALL_HAGR_STAGES {
            return Err(HagrQuantumRotationError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HagrQuantumRotationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_channel_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAGR_CHANNEL_COUNT..=MAX_HAGR_CHANNEL_COUNT).contains(&evaluated_channel_count) {
            return Err(HagrQuantumRotationError::ChannelCountOutOfBounds {
                count: evaluated_channel_count,
            });
        }

        let mean_optical_depth_scaled =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAGR_OPTICAL_DEPTH_SCALED..=MAX_HAGR_OPTICAL_DEPTH_SCALED)
            .contains(&mean_optical_depth_scaled)
        {
            return Err(HagrQuantumRotationError::OpticalDepthOutOfBounds {
                depth_scaled: mean_optical_depth_scaled,
            });
        }

        let mean_polarization_pumping_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAGR_POLARIZATION_PUMPING_PERMILLE..=MAX_HAGR_POLARIZATION_PUMPING_PERMILLE)
            .contains(&mean_polarization_pumping_permille)
        {
            return Err(HagrQuantumRotationError::PolarizationPumpingOutOfBounds {
                pumping_permille: mean_polarization_pumping_permille,
            });
        }

        let mean_magnetic_field_sensitivity_ft_rt_hz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ..=MAX_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ)
            .contains(&mean_magnetic_field_sensitivity_ft_rt_hz)
        {
            return Err(HagrQuantumRotationError::MagneticSensitivityOutOfBounds {
                sensitivity_ft_rt_hz: mean_magnetic_field_sensitivity_ft_rt_hz,
            });
        }

        let mean_sagnac_rotation_rate_ndeg_s =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAGR_ROTATION_RATE_NDEG_S..=MAX_HAGR_ROTATION_RATE_NDEG_S)
            .contains(&mean_sagnac_rotation_rate_ndeg_s)
        {
            return Err(HagrQuantumRotationError::RotationRateOutOfBounds {
                rate_ndeg_s: mean_sagnac_rotation_rate_ndeg_s,
            });
        }

        let mean_bias_instability_ndeg_rt_hr =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HAGR_BIAS_INSTABILITY_NDEG_RT_HR..=MAX_HAGR_BIAS_INSTABILITY_NDEG_RT_HR)
            .contains(&mean_bias_instability_ndeg_rt_hr)
        {
            return Err(HagrQuantumRotationError::BiasInstabilityOutOfBounds {
                instability_ndeg_rt_hr: mean_bias_instability_ndeg_rt_hr,
            });
        }

        let mean_scale_factor_stability_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HAGR_SCALE_FACTOR_STABILITY_PPM..=MAX_HAGR_SCALE_FACTOR_STABILITY_PPM)
            .contains(&mean_scale_factor_stability_ppm)
        {
            return Err(HagrQuantumRotationError::ScaleFactorStabilityOutOfBounds {
                stability_ppm: mean_scale_factor_stability_ppm,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAGR_LATENCY_NS {
            return Err(HagrQuantumRotationError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HagrQuantumRotationError::EndpointIdentityCollision);
        }

        let mut pumping_calibration_merkle_root = [0u8; 32];
        pumping_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut rotation_telemetry_digest = [0u8; 32];
        rotation_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_channel_count,
            mean_optical_depth_scaled,
            mean_polarization_pumping_permille,
            mean_magnetic_field_sensitivity_ft_rt_hz,
            mean_sagnac_rotation_rate_ndeg_s,
            mean_bias_instability_ndeg_rt_hr,
            mean_scale_factor_stability_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            pumping_calibration_merkle_root,
            rotation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HagrQuantumRotationError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hagr_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HAGR-EMPTY-LEAF");
    }
    if leaves.len() == 1 {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&leaves[0]);
        buf[32..64].copy_from_slice(&leaves[0]);
        return blake3_hash(&buf);
    }

    let mut current_level = leaves.to_vec();
    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
        for chunk in current_level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() > 1 { chunk[1] } else { left };
            let mut pair = [0u8; 64];
            pair[0..32].copy_from_slice(&left);
            pair[32..64].copy_from_slice(&right);
            next_level.push(blake3_hash(&pair));
        }
        current_level = next_level;
    }
    current_level[0]
}

/// Computes keyed BLAKE3 MAC over bytes 0..208 under provided authentication key.
pub fn compute_hagr_quantum_rotation_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HAGR_QUANTUM_ROTATION_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 191 Cold Atomic Vapor Cell Magneto-Optical Rotation & Sagnac Quantum Rotation Sensor Engine.
#[derive(Debug)]
pub struct HagrQuantumRotationEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HagrPumpingCalibrationEntry>,
    telemetry: Vec<HagrRotationTelemetryEntry>,
    pumping_merkle_root: [u8; 32],
    rotation_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HagrQuantumRotationEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            pumping_merkle_root: [0u8; 32],
            rotation_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests atomic vapor cell optical pumping calibrations and constructs Merkle root.
    pub fn step1_calibrate_optical_pumping(
        &mut self,
        profile_id: u16,
        calibrations: &[HagrPumpingCalibrationEntry],
    ) -> Result<[u8; 32], HagrQuantumRotationError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HagrQuantumRotationError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HagrQuantumRotationError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HAGR_CHANNEL_COUNT as usize {
            return Err(HagrQuantumRotationError::ChannelCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HAGR_OPTICAL_DEPTH_SCALED..=MAX_HAGR_OPTICAL_DEPTH_SCALED)
                .contains(&cal.optical_depth_scaled)
            {
                return Err(HagrQuantumRotationError::OpticalDepthOutOfBounds {
                    depth_scaled: cal.optical_depth_scaled,
                });
            }
            if !(MIN_HAGR_POLARIZATION_PUMPING_PERMILLE..=MAX_HAGR_POLARIZATION_PUMPING_PERMILLE)
                .contains(&cal.polarization_pumping_permille)
            {
                return Err(HagrQuantumRotationError::PolarizationPumpingOutOfBounds {
                    pumping_permille: cal.polarization_pumping_permille,
                });
            }
            if !(MIN_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ..=MAX_HAGR_MAGNETIC_SENSITIVITY_FT_RT_HZ)
                .contains(&cal.magnetic_field_sensitivity_ft_rt_hz)
            {
                return Err(HagrQuantumRotationError::MagneticSensitivityOutOfBounds {
                    sensitivity_ft_rt_hz: cal.magnetic_field_sensitivity_ft_rt_hz,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.channel_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.optical_depth_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.polarization_pumping_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.magnetic_field_sensitivity_ft_rt_hz.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hagr_merkle_root(&leaf_hashes);
        self.pumping_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HAGR_PUMPING_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests Sagnac rotation and inertial measurements and constructs telemetry digest.
    pub fn step2_measure_sagnac_rotation(
        &mut self,
        telemetry: &[HagrRotationTelemetryEntry],
    ) -> Result<[u8; 32], HagrQuantumRotationError> {
        if self.current_flags & FLAG_HAGR_PUMPING_CALIBRATED == 0 {
            return Err(HagrQuantumRotationError::InvalidLifecycleOrder {
                expected_flag: FLAG_HAGR_PUMPING_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HagrQuantumRotationError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HagrQuantumRotationError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HAGR_ROTATION_RATE_NDEG_S..=MAX_HAGR_ROTATION_RATE_NDEG_S)
                .contains(&tel.sagnac_rotation_rate_ndeg_s)
            {
                return Err(HagrQuantumRotationError::RotationRateOutOfBounds {
                    rate_ndeg_s: tel.sagnac_rotation_rate_ndeg_s,
                });
            }
            if !(MIN_HAGR_BIAS_INSTABILITY_NDEG_RT_HR..=MAX_HAGR_BIAS_INSTABILITY_NDEG_RT_HR)
                .contains(&tel.bias_instability_ndeg_rt_hr)
            {
                return Err(HagrQuantumRotationError::BiasInstabilityOutOfBounds {
                    instability_ndeg_rt_hr: tel.bias_instability_ndeg_rt_hr,
                });
            }
            if !(MIN_HAGR_SCALE_FACTOR_STABILITY_PPM..=MAX_HAGR_SCALE_FACTOR_STABILITY_PPM)
                .contains(&tel.scale_factor_stability_ppm)
            {
                return Err(HagrQuantumRotationError::ScaleFactorStabilityOutOfBounds {
                    stability_ppm: tel.scale_factor_stability_ppm,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.channel_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.sagnac_rotation_rate_ndeg_s.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.bias_instability_ndeg_rt_hr.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.scale_factor_stability_ppm.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.rotation_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HAGR_ROTATION_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hagr_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HagrQuantumRotationDescriptor, [u8; 240]), HagrQuantumRotationError> {
        if self.current_flags & (FLAG_HAGR_PUMPING_CALIBRATED | FLAG_HAGR_ROTATION_MEASURED)
            != (FLAG_HAGR_PUMPING_CALIBRATED | FLAG_HAGR_ROTATION_MEASURED)
        {
            return Err(HagrQuantumRotationError::InvalidLifecycleOrder {
                expected_flag: FLAG_HAGR_ROTATION_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HagrQuantumRotationError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HagrQuantumRotationError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HAGR_LATENCY_NS {
            return Err(HagrQuantumRotationError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_optical_depth_scaled = (self
            .calibrations
            .iter()
            .map(|c| c.optical_depth_scaled as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_polarization_pumping_permille = (self
            .calibrations
            .iter()
            .map(|c| c.polarization_pumping_permille as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_magnetic_field_sensitivity_ft_rt_hz = (self
            .calibrations
            .iter()
            .map(|c| c.magnetic_field_sensitivity_ft_rt_hz as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_sagnac_rotation_rate_ndeg_s = (self
            .telemetry
            .iter()
            .map(|t| t.sagnac_rotation_rate_ndeg_s as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_bias_instability_ndeg_rt_hr = (self
            .telemetry
            .iter()
            .map(|t| t.bias_instability_ndeg_rt_hr as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_scale_factor_stability_ppm = (self
            .telemetry
            .iter()
            .map(|t| t.scale_factor_stability_ppm as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HAGR_STATE_LATCHED | FLAG_HAGR_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.pumping_merkle_root);
        post_state_buf.extend_from_slice(&self.rotation_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HagrQuantumRotationDescriptor {
            magic: HAGR_QUANTUM_ROTATION_MAGIC,
            version: HAGR_QUANTUM_ROTATION_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_channel_count: self.calibrations.len() as u32,
            mean_optical_depth_scaled,
            mean_polarization_pumping_permille,
            mean_magnetic_field_sensitivity_ft_rt_hz,
            mean_sagnac_rotation_rate_ndeg_s,
            mean_bias_instability_ndeg_rt_hr,
            mean_scale_factor_stability_ppm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            pumping_calibration_merkle_root: self.pumping_merkle_root,
            rotation_telemetry_digest: self.rotation_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_hagr_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HagrPumpingCalibrationEntry],
        telemetry: &[HagrRotationTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HagrQuantumRotationDescriptor, [u8; 240]), HagrQuantumRotationError> {
        self.step1_calibrate_optical_pumping(profile_id, calibrations)?;
        self.step2_measure_sagnac_rotation(telemetry)?;
        self.step3_latch_hagr_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_hagr_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS (3 IN-FILE TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hagr_quantum_rotation_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HagrQuantumRotationEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hagr_node(0x11);
        let rx = make_test_hagr_node(0x22);

        let calibrations = vec![
            HagrPumpingCalibrationEntry {
                channel_index: 0,
                optical_depth_scaled: 500,
                polarization_pumping_permille: 960,
                magnetic_field_sensitivity_ft_rt_hz: 15,
            },
            HagrPumpingCalibrationEntry {
                channel_index: 1,
                optical_depth_scaled: 600,
                polarization_pumping_permille: 980,
                magnetic_field_sensitivity_ft_rt_hz: 12,
            },
        ];

        let telemetry = vec![
            HagrRotationTelemetryEntry {
                channel_index: 0,
                sagnac_rotation_rate_ndeg_s: 1_500,
                bias_instability_ndeg_rt_hr: 25,
                scale_factor_stability_ppm: 30,
            },
            HagrRotationTelemetryEntry {
                channel_index: 1,
                sagnac_rotation_rate_ndeg_s: 2_500,
                bias_instability_ndeg_rt_hr: 35,
                scale_factor_stability_ppm: 50,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hagr_lifecycle(
                PROFILE_RUBIDIUM_87_VAPOR_CELL_MAGNETO_OPTICAL_ROTATION,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("HAGR lifecycle must succeed");

        assert_eq!(wire.len(), HAGR_QUANTUM_ROTATION_WIRE_LEN);
        assert_eq!(std::mem::size_of::<HagrQuantumRotationDescriptor>(), 240);
        assert_eq!(desc.magic, HAGR_QUANTUM_ROTATION_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_HAGR_STAGES);
        assert_eq!(desc.evaluated_channel_count, 2);
        assert_eq!(desc.mean_optical_depth_scaled, 550);
        assert_eq!(desc.mean_polarization_pumping_permille, 970);
        assert_eq!(desc.mean_magnetic_field_sensitivity_ft_rt_hz, 13);
        assert_eq!(desc.mean_sagnac_rotation_rate_ndeg_s, 2_000);
        assert_eq!(desc.mean_bias_instability_ndeg_rt_hr, 30);
        assert_eq!(desc.mean_scale_factor_stability_ppm, 40);

        let decoded = HagrQuantumRotationDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hagr_quantum_rotation_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HagrQuantumRotationEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_hagr_node(0x33);
        let rx = make_test_hagr_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_optical_pumping(5, &[]);
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine
            .step1_calibrate_optical_pumping(PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE, &[]);
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::EmptyCalibrationEntries)
        ));

        // Optical depth out of bounds
        let bad_cals = vec![HagrPumpingCalibrationEntry {
            channel_index: 0,
            optical_depth_scaled: 5, // Below MIN 10
            polarization_pumping_permille: 900,
            magnetic_field_sensitivity_ft_rt_hz: 50,
        }];
        let err = engine.step1_calibrate_optical_pumping(
            PROFILE_CESIUM_133_SAGNAC_QUANTUM_GYROSCOPE,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::OpticalDepthOutOfBounds { depth_scaled: 5 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = HagrQuantumRotationEngine::new(0);
        let err = fresh_engine.step2_measure_sagnac_rotation(&[]);
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![HagrPumpingCalibrationEntry {
            channel_index: 0,
            optical_depth_scaled: 100,
            polarization_pumping_permille: 900,
            magnetic_field_sensitivity_ft_rt_hz: 50,
        }];
        let good_tel = vec![HagrRotationTelemetryEntry {
            channel_index: 0,
            sagnac_rotation_rate_ndeg_s: 1_000,
            bias_instability_ndeg_rt_hr: 50,
            scale_factor_stability_ppm: 50,
        }];
        let mut ep_engine = HagrQuantumRotationEngine::new(10);
        ep_engine
            .step1_calibrate_optical_pumping(1, &good_cals)
            .unwrap();
        ep_engine.step2_measure_sagnac_rotation(&good_tel).unwrap();
        let err = ep_engine.step3_latch_hagr_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_hagr_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(HagrQuantumRotationError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_hagr_quantum_rotation_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HagrQuantumRotationEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hagr_node(0xAA);
        let rx = make_test_hagr_node(0xBB);

        let calibrations = vec![HagrPumpingCalibrationEntry {
            channel_index: 0,
            optical_depth_scaled: 400,
            polarization_pumping_permille: 950,
            magnetic_field_sensitivity_ft_rt_hz: 20,
        }];

        let telemetry = vec![HagrRotationTelemetryEntry {
            channel_index: 0,
            sagnac_rotation_rate_ndeg_s: 5_000,
            bias_instability_ndeg_rt_hr: 100,
            scale_factor_stability_ppm: 200,
        }];

        let (_desc, wire) = engine
            .execute_full_hagr_lifecycle(
                PROFILE_COLD_ATOM_INTERFEROMETRIC_INERTIAL_MEASUREMENT,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Evaluated channels
            16,  // Mean optical depth
            28,  // Mean rotation rate
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Pumping Merkle root
            144, // Rotation digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = HagrQuantumRotationDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
