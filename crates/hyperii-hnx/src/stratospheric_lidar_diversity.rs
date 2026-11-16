#![forbid(unsafe_code)]
//! # Stage 206: Trans-Atmospheric Stratospheric Lidar & Space-Ground Turbulent Diversity Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-395: Free-Space Optical Trans-Atmospheric Quantum Communications and Turbulence Mitigation
//! - ADR-437: Trans-Atmospheric Stratospheric Lidar & Space-Ground Turbulent Diversity Mesh Engine (Stage 206)
//! - IETF draft-hyperii-core-protocol-03: Section 9.206 (Stage 206 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 206 HSLD Stratospheric Lidar Wire Descriptor (`HSLD` in ASCII).
pub const HSLD_STRATOSPHERIC_LIDAR_MAGIC: [u8; 4] = [0x48, 0x53, 0x4C, 0x44];

/// Wire protocol version for Stage 206 HSLD Engine.
pub const HSLD_STRATOSPHERIC_LIDAR_VERSION: u8 = 1;

/// Exact wire length for Stage 206 Canonical Wire Descriptor (240 bytes).
pub const HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 206 BLAKE3 MAC verification.
pub const DOMAIN_HSLD_STRATOSPHERIC_LIDAR_STR: &str = "HYPERII-V3-STRATOSPHERIC-LIDAR-DIVERSITY-V1";

/// Stage lifecycle flags.
pub const FLAG_HSLD_TRANSMITTER_CALIBRATED: u8 = 0x01;
pub const FLAG_HSLD_LIDAR_MEASURED: u8 = 0x02;
pub const FLAG_HSLD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HSLD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HSLD_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Ground-to-LEO optical feeder link turbulent diversity mesh profile.
pub const PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH: u16 = 1;

/// Stratospheric high-altitude platform (HAPS) optical relay aerosol sounding profile.
pub const PROFILE_STRATOSPHERIC_HAPS_RELAY_AEROSOL_SOUNDING: u16 = 2;

/// Quantum downlink optical scintillation pre-compensation profile.
pub const PROFILE_QUANTUM_DOWNLINK_SCINTILLATION_PRE_COMPENSATION: u16 = 3;

/// Cognitive cloud-avoidance optical ground station handover chain profile.
pub const PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HSLD_LIDAR_PROFILE_COUNT: u32 = 1;
pub const MAX_HSLD_LIDAR_PROFILE_COUNT: u32 = 2_000;

pub const MIN_HSLD_SOUNDING_ALTITUDE_METERS: u32 = 1_000;
pub const MAX_HSLD_SOUNDING_ALTITUDE_METERS: u32 = 80_000;

pub const MIN_HSLD_FRIED_PARAMETER_R0_MM: u32 = 1;
pub const MAX_HSLD_FRIED_PARAMETER_R0_MM: u32 = 500;

pub const MIN_HSLD_RYTOV_VARIANCE_MICRO: u32 = 1;
pub const MAX_HSLD_RYTOV_VARIANCE_MICRO: u32 = 10_000_000;

pub const MIN_HSLD_GREENWOOD_FREQ_HZ: u32 = 1;
pub const MAX_HSLD_GREENWOOD_FREQ_HZ: u32 = 5_000;

pub const MIN_HSLD_CLOUD_EXTINCTION_MDB_KM: u32 = 1;
pub const MAX_HSLD_CLOUD_EXTINCTION_MDB_KM: u32 = 100_000;

pub const MIN_HSLD_DIVERSITY_GAIN_CB: u32 = 1;
pub const MAX_HSLD_DIVERSITY_GAIN_CB: u32 = 5_000;

pub const MAX_HSLD_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 206 HSLD Stratospheric Lidar Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HsldStratosphericLidarError {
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
    LidarProfileCountOutOfBounds {
        count: u32,
    },
    SoundingAltitudeOutOfBounds {
        altitude_meters: u32,
    },
    FriedParameterOutOfBounds {
        r0_mm: u32,
    },
    RytovVarianceOutOfBounds {
        variance_micro: u32,
    },
    GreenwoodFrequencyOutOfBounds {
        freq_hz: u32,
    },
    CloudExtinctionOutOfBounds {
        extinction_mdb_km: u32,
    },
    DiversityGainOutOfBounds {
        gain_cb: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    EndpointIdentityCollision,
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for HsldStratosphericLidarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HSLD magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HSLD version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HSLD wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HSLD lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HSLD invalid profile id: {profile_id}")
            }
            Self::LidarProfileCountOutOfBounds { count } => {
                write!(f, "HSLD lidar profile count out of bounds: {count}")
            }
            Self::SoundingAltitudeOutOfBounds { altitude_meters } => {
                write!(
                    f,
                    "HSLD sounding altitude out of bounds: {altitude_meters} meters"
                )
            }
            Self::FriedParameterOutOfBounds { r0_mm } => {
                write!(f, "HSLD Fried parameter r0 out of bounds: {r0_mm} mm")
            }
            Self::RytovVarianceOutOfBounds { variance_micro } => {
                write!(
                    f,
                    "HSLD Rytov variance out of bounds: {variance_micro} micro"
                )
            }
            Self::GreenwoodFrequencyOutOfBounds { freq_hz } => {
                write!(f, "HSLD Greenwood frequency out of bounds: {freq_hz} Hz")
            }
            Self::CloudExtinctionOutOfBounds { extinction_mdb_km } => {
                write!(
                    f,
                    "HSLD cloud extinction out of bounds: {extinction_mdb_km} mdB/km"
                )
            }
            Self::DiversityGainOutOfBounds { gain_cb } => {
                write!(f, "HSLD diversity gain out of bounds: {gain_cb} cB")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HSLD latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HSLD non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HSLD endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HSLD keyed BLAKE3 MAC verification failed under {DOMAIN_HSLD_STRATOSPHERIC_LIDAR_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HSLD lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HSLD transmitter calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HSLD lidar telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HSLD entry count mismatch: calibration count {cal_count} != telemetry count {telemetry_count}"
                )
            }
        }
    }
}

impl std::error::Error for HsldStratosphericLidarError {}

// ============================================================================
// STAGE 206 DATA STRUCTURES
// ============================================================================

/// Transmitter calibration entry for Stage 206 HSLD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsldTransmitterCalibrationEntry {
    pub channel_index: u32,
    pub laser_wavelength_nm: u32,
    pub pulse_repetition_rate_khz: u32,
    pub beam_divergence_microrad: u32,
}

/// Lidar telemetry entry for Stage 206 HSLD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HsldLidarTelemetryEntry {
    pub channel_index: u32,
    pub altitude_bin_meters: u32,
    pub measured_fried_r0_mm: u32,
    pub measured_rytov_variance_micro: u32,
}

/// Canonical 240-byte wire descriptor for Stage 206 HSLD Stratospheric Lidar Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HsldStratosphericLidarDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lidar_profile_count: u32,
    pub mean_sounding_altitude_reach_meters: u32,
    pub mean_fried_parameter_r0_millimeters: u32,
    pub mean_rytov_variance_micro_scaled: u32,
    pub mean_greenwood_frequency_hz: u32,
    pub mean_cloud_extinction_coefficient_millidb_per_km: u32,
    pub mean_diversity_gain_centibels: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub transmitter_calibration_merkle_root: [u8; 32],
    pub lidar_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HsldStratosphericLidarDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN] {
        let mut bytes = [0u8; HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_lidar_profile_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_sounding_altitude_reach_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_fried_parameter_r0_millimeters.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_rytov_variance_micro_scaled.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_greenwood_frequency_hz.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_cloud_extinction_coefficient_millidb_per_km
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_diversity_gain_centibels.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.transmitter_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.lidar_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hsld_stratospheric_lidar_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HsldStratosphericLidarError> {
        if bytes.len() != HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN {
            return Err(HsldStratosphericLidarError::InvalidWireLength {
                expected: HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HSLD_STRATOSPHERIC_LIDAR_MAGIC {
            return Err(HsldStratosphericLidarError::InvalidMagic {
                expected: HSLD_STRATOSPHERIC_LIDAR_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HSLD_STRATOSPHERIC_LIDAR_VERSION {
            return Err(HsldStratosphericLidarError::InvalidVersion {
                expected: HSLD_STRATOSPHERIC_LIDAR_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HSLD_STAGES {
            return Err(HsldStratosphericLidarError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HSLD_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH
            ..=PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN)
            .contains(&profile_id)
        {
            return Err(HsldStratosphericLidarError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_lidar_profile_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HSLD_LIDAR_PROFILE_COUNT..=MAX_HSLD_LIDAR_PROFILE_COUNT)
            .contains(&evaluated_lidar_profile_count)
        {
            return Err(HsldStratosphericLidarError::LidarProfileCountOutOfBounds {
                count: evaluated_lidar_profile_count,
            });
        }

        let mean_sounding_altitude_reach_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HSLD_SOUNDING_ALTITUDE_METERS..=MAX_HSLD_SOUNDING_ALTITUDE_METERS)
            .contains(&mean_sounding_altitude_reach_meters)
        {
            return Err(HsldStratosphericLidarError::SoundingAltitudeOutOfBounds {
                altitude_meters: mean_sounding_altitude_reach_meters,
            });
        }

        let mean_fried_parameter_r0_millimeters =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HSLD_FRIED_PARAMETER_R0_MM..=MAX_HSLD_FRIED_PARAMETER_R0_MM)
            .contains(&mean_fried_parameter_r0_millimeters)
        {
            return Err(HsldStratosphericLidarError::FriedParameterOutOfBounds {
                r0_mm: mean_fried_parameter_r0_millimeters,
            });
        }

        let mean_rytov_variance_micro_scaled =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HSLD_RYTOV_VARIANCE_MICRO..=MAX_HSLD_RYTOV_VARIANCE_MICRO)
            .contains(&mean_rytov_variance_micro_scaled)
        {
            return Err(HsldStratosphericLidarError::RytovVarianceOutOfBounds {
                variance_micro: mean_rytov_variance_micro_scaled,
            });
        }

        let mean_greenwood_frequency_hz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HSLD_GREENWOOD_FREQ_HZ..=MAX_HSLD_GREENWOOD_FREQ_HZ)
            .contains(&mean_greenwood_frequency_hz)
        {
            return Err(HsldStratosphericLidarError::GreenwoodFrequencyOutOfBounds {
                freq_hz: mean_greenwood_frequency_hz,
            });
        }

        let mean_cloud_extinction_coefficient_millidb_per_km =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HSLD_CLOUD_EXTINCTION_MDB_KM..=MAX_HSLD_CLOUD_EXTINCTION_MDB_KM)
            .contains(&mean_cloud_extinction_coefficient_millidb_per_km)
        {
            return Err(HsldStratosphericLidarError::CloudExtinctionOutOfBounds {
                extinction_mdb_km: mean_cloud_extinction_coefficient_millidb_per_km,
            });
        }

        let mean_diversity_gain_centibels =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HSLD_DIVERSITY_GAIN_CB..=MAX_HSLD_DIVERSITY_GAIN_CB)
            .contains(&mean_diversity_gain_centibels)
        {
            return Err(HsldStratosphericLidarError::DiversityGainOutOfBounds {
                gain_cb: mean_diversity_gain_centibels,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HSLD_LATENCY_NS {
            return Err(HsldStratosphericLidarError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HSLD_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HsldStratosphericLidarError::EndpointIdentityCollision);
        }

        let mut transmitter_calibration_merkle_root = [0u8; 32];
        transmitter_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut lidar_telemetry_digest = [0u8; 32];
        lidar_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hsld_stratospheric_lidar_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HsldStratosphericLidarError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lidar_profile_count,
            mean_sounding_altitude_reach_meters,
            mean_fried_parameter_r0_millimeters,
            mean_rytov_variance_micro_scaled,
            mean_greenwood_frequency_hz,
            mean_cloud_extinction_coefficient_millidb_per_km,
            mean_diversity_gain_centibels,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            transmitter_calibration_merkle_root,
            lidar_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hsld_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let next_cap = current.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_cap);
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&concat));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current = next_level;
    }
    current[0]
}

/// Computes keyed BLAKE3 MAC for Stage 206 wire descriptor slice 0..208.
pub fn compute_hsld_stratospheric_lidar_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_hsld_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x53; // 'S'
    node[2] = 0x4C; // 'L'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 206 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 206 HSLD Stratospheric Lidar.
pub struct HsldStratosphericLidarEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_lidar_profile_count: u32,
    mean_sounding_altitude_reach_meters: u32,
    mean_fried_parameter_r0_millimeters: u32,
    mean_rytov_variance_micro_scaled: u32,
    mean_greenwood_frequency_hz: u32,
    mean_cloud_extinction_coefficient_millidb_per_km: u32,
    mean_diversity_gain_centibels: u32,
    transmitter_calibration_merkle_root: [u8; 32],
    lidar_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HsldStratosphericLidarEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
            evaluated_lidar_profile_count: 0,
            mean_sounding_altitude_reach_meters: 0,
            mean_fried_parameter_r0_millimeters: 0,
            mean_rytov_variance_micro_scaled: 0,
            mean_greenwood_frequency_hz: 0,
            mean_cloud_extinction_coefficient_millidb_per_km: 0,
            mean_diversity_gain_centibels: 0,
            transmitter_calibration_merkle_root: [0u8; 32],
            lidar_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate multi-channel stratospheric lidar transmitters.
    pub fn step1_calibrate_transmitters(
        &mut self,
        profile_id: u16,
        entries: &[HsldTransmitterCalibrationEntry],
    ) -> Result<[u8; 32], HsldStratosphericLidarError> {
        if entries.is_empty() {
            return Err(HsldStratosphericLidarError::EmptyCalibrationEntries);
        }
        if !(MIN_HSLD_LIDAR_PROFILE_COUNT..=MAX_HSLD_LIDAR_PROFILE_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HsldStratosphericLidarError::LidarProfileCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH
            ..=PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN)
            .contains(&profile_id)
        {
            return Err(HsldStratosphericLidarError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.channel_index.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.laser_wavelength_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.pulse_repetition_rate_khz.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.beam_divergence_microrad.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.transmitter_calibration_merkle_root = compute_hsld_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_lidar_profile_count = entries.len() as u32;

        match profile_id {
            PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH => {
                self.mean_greenwood_frequency_hz = 120;
                self.mean_cloud_extinction_coefficient_millidb_per_km = 120;
                self.mean_diversity_gain_centibels = 160; // 16.0 dB
            }
            PROFILE_STRATOSPHERIC_HAPS_RELAY_AEROSOL_SOUNDING => {
                self.mean_greenwood_frequency_hz = 350;
                self.mean_cloud_extinction_coefficient_millidb_per_km = 450;
                self.mean_diversity_gain_centibels = 110; // 11.0 dB
            }
            PROFILE_QUANTUM_DOWNLINK_SCINTILLATION_PRE_COMPENSATION => {
                self.mean_greenwood_frequency_hz = 220;
                self.mean_cloud_extinction_coefficient_millidb_per_km = 80;
                self.mean_diversity_gain_centibels = 190; // 19.0 dB
            }
            PROFILE_COGNITIVE_CLOUD_AVOIDANCE_SITE_HANDOVER_CHAIN => {
                self.mean_greenwood_frequency_hz = 95;
                self.mean_cloud_extinction_coefficient_millidb_per_km = 300;
                self.mean_diversity_gain_centibels = 240; // 24.0 dB
            }
            _ => {
                self.mean_greenwood_frequency_hz = 150;
                self.mean_cloud_extinction_coefficient_millidb_per_km = 200;
                self.mean_diversity_gain_centibels = 150;
            }
        }

        self.current_flags |= FLAG_HSLD_TRANSMITTER_CALIBRATED;
        Ok(self.transmitter_calibration_merkle_root)
    }

    /// Step 2: Measure sounding altitude, Fried parameter r0, and Rytov variance.
    pub fn step2_measure_lidar_telemetry(
        &mut self,
        entries: &[HsldLidarTelemetryEntry],
    ) -> Result<[u8; 32], HsldStratosphericLidarError> {
        if (self.current_flags & FLAG_HSLD_TRANSMITTER_CALIBRATED) == 0 {
            return Err(HsldStratosphericLidarError::InvalidLifecycleOrder {
                required: FLAG_HSLD_TRANSMITTER_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HsldStratosphericLidarError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_lidar_profile_count as usize {
            return Err(HsldStratosphericLidarError::MismatchedEntryCount {
                cal_count: self.evaluated_lidar_profile_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_alt = 0u64;
        let mut sum_r0 = 0u64;
        let mut sum_rytov = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HSLD_SOUNDING_ALTITUDE_METERS..=MAX_HSLD_SOUNDING_ALTITUDE_METERS)
                .contains(&entry.altitude_bin_meters)
            {
                return Err(HsldStratosphericLidarError::SoundingAltitudeOutOfBounds {
                    altitude_meters: entry.altitude_bin_meters,
                });
            }
            if !(MIN_HSLD_FRIED_PARAMETER_R0_MM..=MAX_HSLD_FRIED_PARAMETER_R0_MM)
                .contains(&entry.measured_fried_r0_mm)
            {
                return Err(HsldStratosphericLidarError::FriedParameterOutOfBounds {
                    r0_mm: entry.measured_fried_r0_mm,
                });
            }
            if !(MIN_HSLD_RYTOV_VARIANCE_MICRO..=MAX_HSLD_RYTOV_VARIANCE_MICRO)
                .contains(&entry.measured_rytov_variance_micro)
            {
                return Err(HsldStratosphericLidarError::RytovVarianceOutOfBounds {
                    variance_micro: entry.measured_rytov_variance_micro,
                });
            }

            sum_alt += entry.altitude_bin_meters as u64;
            sum_r0 += entry.measured_fried_r0_mm as u64;
            sum_rytov += entry.measured_rytov_variance_micro as u64;

            serialized_bytes.extend_from_slice(&entry.channel_index.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.altitude_bin_meters.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.measured_fried_r0_mm.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.measured_rytov_variance_micro.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_sounding_altitude_reach_meters = (sum_alt / count) as u32;
        self.mean_fried_parameter_r0_millimeters = (sum_r0 / count) as u32;
        self.mean_rytov_variance_micro_scaled = (sum_rytov / count) as u32;

        self.lidar_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HSLD_LIDAR_MEASURED;

        Ok(self.lidar_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hsld_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HsldStratosphericLidarDescriptor,
            [u8; HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN],
        ),
        HsldStratosphericLidarError,
    > {
        if self.current_flags & (FLAG_HSLD_TRANSMITTER_CALIBRATED | FLAG_HSLD_LIDAR_MEASURED)
            != (FLAG_HSLD_TRANSMITTER_CALIBRATED | FLAG_HSLD_LIDAR_MEASURED)
        {
            return Err(HsldStratosphericLidarError::InvalidLifecycleOrder {
                required: FLAG_HSLD_TRANSMITTER_CALIBRATED | FLAG_HSLD_LIDAR_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HsldStratosphericLidarError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HsldStratosphericLidarError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.transmitter_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.lidar_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HSLD_STATE_LATCHED | FLAG_HSLD_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HsldStratosphericLidarDescriptor {
            magic: HSLD_STRATOSPHERIC_LIDAR_MAGIC,
            version: HSLD_STRATOSPHERIC_LIDAR_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_lidar_profile_count: self.evaluated_lidar_profile_count,
            mean_sounding_altitude_reach_meters: self.mean_sounding_altitude_reach_meters,
            mean_fried_parameter_r0_millimeters: self.mean_fried_parameter_r0_millimeters,
            mean_rytov_variance_micro_scaled: self.mean_rytov_variance_micro_scaled,
            mean_greenwood_frequency_hz: self.mean_greenwood_frequency_hz,
            mean_cloud_extinction_coefficient_millidb_per_km: self
                .mean_cloud_extinction_coefficient_millidb_per_km,
            mean_diversity_gain_centibels: self.mean_diversity_gain_centibels,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            transmitter_calibration_merkle_root: self.transmitter_calibration_merkle_root,
            lidar_telemetry_digest: self.lidar_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_hsld_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HsldTransmitterCalibrationEntry],
        telemetry_entries: &[HsldLidarTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HsldStratosphericLidarDescriptor,
            [u8; HSLD_STRATOSPHERIC_LIDAR_WIRE_LEN],
        ),
        HsldStratosphericLidarError,
    > {
        self.step1_calibrate_transmitters(profile_id, cal_entries)?;
        self.step2_measure_lidar_telemetry(telemetry_entries)?;
        self.step3_latch_hsld_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cal_entries() -> Vec<HsldTransmitterCalibrationEntry> {
        vec![
            HsldTransmitterCalibrationEntry {
                channel_index: 0,
                laser_wavelength_nm: 1550,
                pulse_repetition_rate_khz: 100,
                beam_divergence_microrad: 25,
            },
            HsldTransmitterCalibrationEntry {
                channel_index: 1,
                laser_wavelength_nm: 1064,
                pulse_repetition_rate_khz: 150,
                beam_divergence_microrad: 30,
            },
            HsldTransmitterCalibrationEntry {
                channel_index: 2,
                laser_wavelength_nm: 532,
                pulse_repetition_rate_khz: 200,
                beam_divergence_microrad: 35,
            },
        ]
    }

    fn sample_telemetry_entries() -> Vec<HsldLidarTelemetryEntry> {
        vec![
            HsldLidarTelemetryEntry {
                channel_index: 0,
                altitude_bin_meters: 15_000,
                measured_fried_r0_mm: 180,
                measured_rytov_variance_micro: 1_200,
            },
            HsldLidarTelemetryEntry {
                channel_index: 1,
                altitude_bin_meters: 25_000,
                measured_fried_r0_mm: 220,
                measured_rytov_variance_micro: 900,
            },
            HsldLidarTelemetryEntry {
                channel_index: 2,
                altitude_bin_meters: 35_000,
                measured_fried_r0_mm: 260,
                measured_rytov_variance_micro: 600,
            },
        ]
    }

    #[test]
    fn test_hsld_stratospheric_lidar_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x7Au8; 32];
        let mut engine = HsldStratosphericLidarEngine::new(100).with_auth_key(auth_key);

        let cal = sample_cal_entries();
        let telemetry = sample_telemetry_entries();

        let tx_master = make_test_hsld_node(0x01);
        let rx_target = make_test_hsld_node(0x02);

        let (desc, wire) = engine
            .execute_full_hsld_lifecycle(
                PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH,
                &cal,
                &telemetry,
                101,
                &tx_master,
                &rx_target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, HSLD_STRATOSPHERIC_LIDAR_MAGIC);
        assert_eq!(desc.version, HSLD_STRATOSPHERIC_LIDAR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HSLD_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_GROUND_TO_LEO_OPTICAL_FEEDER_DIVERSITY_MESH
        );
        assert_eq!(desc.epoch, 101);
        assert_eq!(desc.evaluated_lidar_profile_count, 3);
        assert_eq!(desc.mean_sounding_altitude_reach_meters, 25_000);
        assert_eq!(desc.mean_fried_parameter_r0_millimeters, 220);
        assert_eq!(desc.mean_rytov_variance_micro_scaled, 900);
        assert_eq!(desc.mean_greenwood_frequency_hz, 120);
        assert_eq!(desc.mean_cloud_extinction_coefficient_millidb_per_km, 120);
        assert_eq!(desc.mean_diversity_gain_centibels, 160);
        assert!(desc.execution_latency_ns <= MAX_HSLD_LATENCY_NS);

        let decoded = HsldStratosphericLidarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decoding must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hsld_stratospheric_lidar_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HsldStratosphericLidarEngine::new(200).with_auth_key(auth_key);

        let cal = sample_cal_entries();
        let telemetry = sample_telemetry_entries();

        let tx = make_test_hsld_node(0x10);
        let rx = make_test_hsld_node(0x20);

        let (_, wire) = engine
            .execute_full_hsld_lifecycle(
                PROFILE_STRATOSPHERIC_HAPS_RELAY_AEROSOL_SOUNDING,
                &cal,
                &telemetry,
                201,
                &tx,
                &rx,
            )
            .unwrap();

        // 16 distinct byte offsets across the 240-byte wire descriptor
        let offsets = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // evaluated_lidar_profile_count
            16,  // mean_sounding_altitude_reach_meters
            20,  // mean_fried_parameter_r0_millimeters
            24,  // mean_rytov_variance_micro_scaled
            28,  // mean_greenwood_frequency_hz
            36,  // mean_diversity_gain_centibels
            40,  // execution_latency_ns
            50,  // tx_master
            82,  // rx_target
            115, // cal merkle root
            210, // keyed MAC
        ];

        for &offset in &offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let result = HsldStratosphericLidarDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tampering at offset {offset} must be rejected"
            );
        }
    }

    #[test]
    fn test_hsld_stratospheric_lidar_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HsldStratosphericLidarEngine::new(500).with_auth_key(auth_key);

        // 1. Invalid profile ID
        let cal = sample_cal_entries();
        let err = engine.step1_calibrate_transmitters(99, &cal);
        assert_eq!(
            err.unwrap_err(),
            HsldStratosphericLidarError::InvalidProfileId { profile_id: 99 }
        );

        // 2. Out of order step 2
        let telemetry = sample_telemetry_entries();
        let mut uncalibrated = HsldStratosphericLidarEngine::new(500);
        let err = uncalibrated.step2_measure_lidar_telemetry(&telemetry);
        assert_eq!(
            err.unwrap_err(),
            HsldStratosphericLidarError::InvalidLifecycleOrder {
                required: FLAG_HSLD_TRANSMITTER_CALIBRATED,
                current: 0,
            }
        );

        // 3. Monotonic epoch violation
        let _ = engine.step1_calibrate_transmitters(
            PROFILE_QUANTUM_DOWNLINK_SCINTILLATION_PRE_COMPENSATION,
            &cal,
        );
        let _ = engine.step2_measure_lidar_telemetry(&telemetry);
        let tx = make_test_hsld_node(0x01);
        let rx = make_test_hsld_node(0x02);
        let err = engine.step3_latch_hsld_state(500, &tx, &rx);
        assert_eq!(
            err.unwrap_err(),
            HsldStratosphericLidarError::NonMonotonicEpoch {
                current_epoch: 500,
                offered_epoch: 500,
            }
        );

        // 4. Endpoint collision
        let err = engine.step3_latch_hsld_state(501, &tx, &tx);
        assert_eq!(
            err.unwrap_err(),
            HsldStratosphericLidarError::EndpointIdentityCollision
        );
    }
}
