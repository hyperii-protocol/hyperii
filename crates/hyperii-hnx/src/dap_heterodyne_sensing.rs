#![forbid(unsafe_code)]
//! # Stage 196: Distributed Acoustic-Polarization Dual-Parameter Heterodyne Fiber Interferometric Sensing Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-396: Distributed Acoustic-Polarization Dual-Parameter Heterodyne Sensing Interfaces
//! - ADR-427: Distributed Acoustic-Polarization Dual-Parameter Heterodyne Fiber Interferometric Sensing Mesh Engine (Stage 196)
//! - IETF draft-hyperii-core-protocol-03: Section 9.196 (Stage 196 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 196 HDAP Heterodyne Sensing Wire Descriptor (`HDAP` in ASCII).
pub const HDAP_HETERODYNE_SENSING_MAGIC: [u8; 4] = [0x48, 0x44, 0x41, 0x50];

/// Wire protocol version for Stage 196 HDAP Heterodyne Sensing Engine.
pub const HDAP_HETERODYNE_SENSING_VERSION: u8 = 1;

/// Exact wire length for Stage 196 Canonical Wire Descriptor (240 bytes).
pub const HDAP_HETERODYNE_SENSING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 196 BLAKE3 MAC verification.
pub const DOMAIN_HDAP_HETERODYNE_SENSING_STR: &str = "HYPERII-V3-DAP-HETERODYNE-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_HDAP_HETERODYNE_CALIBRATED: u8 = 0x01;
pub const FLAG_HDAP_DUAL_PARAMETER_MEASURED: u8 = 0x02;
pub const FLAG_HDAP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HDAP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HDAP_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Acoustic-polarization simultaneous heterodyne fiber acoustic sensing profile.
pub const PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS: u16 = 1;

/// Coherent orthogonal polarization diversity distributed acoustic sensing profile.
pub const PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS: u16 = 2;

/// Ultra-long-range bidirectional polarimetric sensing mesh profile.
pub const PROFILE_ULTRA_LONG_RANGE_BIDIRECTIONAL_POLARIMETRIC_MESH: u16 = 3;

/// Distributed vibration dynamic birefringence profiler profile.
pub const PROFILE_DISTRIBUTED_VIBRATION_DYNAMIC_BIREFRINGENCE_PROFILER: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber sensing zones (1 zone).
pub const MIN_HDAP_ZONE_COUNT: u32 = 1;
/// Maximum allowable evaluated fiber sensing zones (1,000 zones).
pub const MAX_HDAP_ZONE_COUNT: u32 = 1_000;

/// Minimum sensing range in meters (100 m).
pub const MIN_HDAP_RANGE_METERS: u32 = 100;
/// Maximum sensing range in meters (250,000 m = 250 km).
pub const MAX_HDAP_RANGE_METERS: u32 = 250_000;

/// Minimum heterodyne beat frequency in MHz (10 MHz).
pub const MIN_HDAP_BEAT_FREQ_MHZ: u32 = 10;
/// Maximum heterodyne beat frequency in MHz (1,000 MHz = 1 GHz).
pub const MAX_HDAP_BEAT_FREQ_MHZ: u32 = 1_000;

/// Minimum polarization extinction ratio in permille (500 ‰ = 50.0%).
pub const MIN_HDAP_EXTINCTION_PERMILLE: u32 = 500;
/// Maximum polarization extinction ratio in permille (999 ‰ = 99.9%).
pub const MAX_HDAP_EXTINCTION_PERMILLE: u32 = 999;

/// Minimum acoustic strain sensitivity in pε/√Hz (1 pε/√Hz).
pub const MIN_HDAP_STRAIN_SENSITIVITY_PN_STRAIN: u32 = 1;
/// Maximum acoustic strain sensitivity in pε/√Hz (10,000 pε/√Hz).
pub const MAX_HDAP_STRAIN_SENSITIVITY_PN_STRAIN: u32 = 10_000;

/// Minimum state-of-polarization rotation rate in mrad/s (1 mrad/s).
pub const MIN_HDAP_SOP_ROTATION_MRAD_S: u32 = 1;
/// Maximum state-of-polarization rotation rate in mrad/s (100,000 mrad/s = 100 rad/s).
pub const MAX_HDAP_SOP_ROTATION_MRAD_S: u32 = 100_000;

/// Minimum crosstalk isolation between acoustic and polarization channels in centibels (1,000 cb = 10.0 dB).
pub const MIN_HDAP_ISOLATION_CB: u32 = 1_000;
/// Maximum crosstalk isolation between acoustic and polarization channels in centibels (6,000 cb = 60.0 dB).
pub const MAX_HDAP_ISOLATION_CB: u32 = 6_000;

/// Maximum allowable execution latency for Stage 196 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HDAP_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 196 HDAP Heterodyne Sensing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HdapHeterodyneSensingError {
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
    ZoneCountOutOfBounds {
        count: u32,
    },
    RangeOutOfBounds {
        range_meters: u32,
    },
    BeatFrequencyOutOfBounds {
        beat_freq_mhz: u32,
    },
    ExtinctionOutOfBounds {
        extinction_permille: u32,
    },
    StrainSensitivityOutOfBounds {
        strain_pn_strain: u32,
    },
    SopRotationOutOfBounds {
        sop_mrad_s: u32,
    },
    IsolationOutOfBounds {
        isolation_cb: u32,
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

impl fmt::Display for HdapHeterodyneSensingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HDAP wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HDAP magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HDAP wire version: {version} (expected {HDAP_HETERODYNE_SENSING_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HDAP lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HDAP_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HDAP profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::ZoneCountOutOfBounds { count } => {
                write!(
                    f,
                    "HDAP evaluated zone count {count} out of bounds ({MIN_HDAP_ZONE_COUNT}..={MAX_HDAP_ZONE_COUNT})"
                )
            }
            Self::RangeOutOfBounds { range_meters } => {
                write!(
                    f,
                    "Sensing range {range_meters} m out of bounds ({MIN_HDAP_RANGE_METERS}..={MAX_HDAP_RANGE_METERS})"
                )
            }
            Self::BeatFrequencyOutOfBounds { beat_freq_mhz } => {
                write!(
                    f,
                    "Heterodyne beat frequency {beat_freq_mhz} MHz out of bounds ({MIN_HDAP_BEAT_FREQ_MHZ}..={MAX_HDAP_BEAT_FREQ_MHZ})"
                )
            }
            Self::ExtinctionOutOfBounds {
                extinction_permille,
            } => {
                write!(
                    f,
                    "Polarization extinction {extinction_permille} ‰ out of bounds ({MIN_HDAP_EXTINCTION_PERMILLE}..={MAX_HDAP_EXTINCTION_PERMILLE})"
                )
            }
            Self::StrainSensitivityOutOfBounds { strain_pn_strain } => {
                write!(
                    f,
                    "Acoustic strain sensitivity {strain_pn_strain} pε/√Hz out of bounds ({MIN_HDAP_STRAIN_SENSITIVITY_PN_STRAIN}..={MAX_HDAP_STRAIN_SENSITIVITY_PN_STRAIN})"
                )
            }
            Self::SopRotationOutOfBounds { sop_mrad_s } => {
                write!(
                    f,
                    "SOP rotation rate {sop_mrad_s} mrad/s out of bounds ({MIN_HDAP_SOP_ROTATION_MRAD_S}..={MAX_HDAP_SOP_ROTATION_MRAD_S})"
                )
            }
            Self::IsolationOutOfBounds { isolation_cb } => {
                write!(
                    f,
                    "Crosstalk isolation {isolation_cb} cb out of bounds ({MIN_HDAP_ISOLATION_CB}..={MAX_HDAP_ISOLATION_CB})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HDAP heterodyne calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HDAP dual-parameter telemetry entries set cannot be empty"
                )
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
                    "HDAP execution latency {latency_ns} ns exceeded budget of {MAX_HDAP_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HDAP descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HDAP lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HdapHeterodyneSensingError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual fiber heterodyne sensing zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdapHeterodyneCalibrationEntry {
    pub zone_index: u32,
    pub sensing_range_meters: u32,
    pub heterodyne_beat_frequency_mhz: u32,
    pub polarization_extinction_permille: u32,
}

/// Telemetry measurement for acoustic strain and polarization dynamic parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdapDualParameterTelemetryEntry {
    pub zone_index: u32,
    pub acoustic_strain_sensitivity_pn_strain: u32,
    pub sop_rotation_rate_mrad_s: u32,
    pub crosstalk_isolation_cb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 196 HDAP Heterodyne Sensing Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HdapHeterodyneSensingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fiber_zone_count: u32,
    pub mean_sensing_range_meters: u32,
    pub mean_heterodyne_beat_frequency_mhz: u32,
    pub mean_polarization_extinction_permille: u32,
    pub mean_acoustic_strain_sensitivity_pn_strain: u32,
    pub mean_sop_rotation_rate_mrad_s: u32,
    pub mean_crosstalk_isolation_cb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub heterodyne_calibration_merkle_root: [u8; 32],
    pub dual_parameter_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HdapHeterodyneSensingDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HDAP_HETERODYNE_SENSING_WIRE_LEN] {
        let mut bytes = [0u8; HDAP_HETERODYNE_SENSING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fiber_zone_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_sensing_range_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_heterodyne_beat_frequency_mhz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_polarization_extinction_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_acoustic_strain_sensitivity_pn_strain
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_sop_rotation_rate_mrad_s.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_crosstalk_isolation_cb.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.heterodyne_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.dual_parameter_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HDAP_HETERODYNE_SENSING_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HdapHeterodyneSensingError> {
        if bytes.len() != HDAP_HETERODYNE_SENSING_WIRE_LEN {
            return Err(HdapHeterodyneSensingError::InvalidWireLength {
                expected: HDAP_HETERODYNE_SENSING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HDAP_HETERODYNE_SENSING_MAGIC {
            return Err(HdapHeterodyneSensingError::InvalidMagic {
                expected: HDAP_HETERODYNE_SENSING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HDAP_HETERODYNE_SENSING_VERSION {
            return Err(HdapHeterodyneSensingError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HDAP_STAGES != FLAG_ALL_HDAP_STAGES {
            return Err(HdapHeterodyneSensingError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HdapHeterodyneSensingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fiber_zone_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HDAP_ZONE_COUNT..=MAX_HDAP_ZONE_COUNT).contains(&evaluated_fiber_zone_count) {
            return Err(HdapHeterodyneSensingError::ZoneCountOutOfBounds {
                count: evaluated_fiber_zone_count,
            });
        }

        let mean_sensing_range_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HDAP_RANGE_METERS..=MAX_HDAP_RANGE_METERS).contains(&mean_sensing_range_meters) {
            return Err(HdapHeterodyneSensingError::RangeOutOfBounds {
                range_meters: mean_sensing_range_meters,
            });
        }

        let mean_heterodyne_beat_frequency_mhz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HDAP_BEAT_FREQ_MHZ..=MAX_HDAP_BEAT_FREQ_MHZ)
            .contains(&mean_heterodyne_beat_frequency_mhz)
        {
            return Err(HdapHeterodyneSensingError::BeatFrequencyOutOfBounds {
                beat_freq_mhz: mean_heterodyne_beat_frequency_mhz,
            });
        }

        let mean_polarization_extinction_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HDAP_EXTINCTION_PERMILLE..=MAX_HDAP_EXTINCTION_PERMILLE)
            .contains(&mean_polarization_extinction_permille)
        {
            return Err(HdapHeterodyneSensingError::ExtinctionOutOfBounds {
                extinction_permille: mean_polarization_extinction_permille,
            });
        }

        let mean_acoustic_strain_sensitivity_pn_strain =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HDAP_STRAIN_SENSITIVITY_PN_STRAIN..=MAX_HDAP_STRAIN_SENSITIVITY_PN_STRAIN)
            .contains(&mean_acoustic_strain_sensitivity_pn_strain)
        {
            return Err(HdapHeterodyneSensingError::StrainSensitivityOutOfBounds {
                strain_pn_strain: mean_acoustic_strain_sensitivity_pn_strain,
            });
        }

        let mean_sop_rotation_rate_mrad_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HDAP_SOP_ROTATION_MRAD_S..=MAX_HDAP_SOP_ROTATION_MRAD_S)
            .contains(&mean_sop_rotation_rate_mrad_s)
        {
            return Err(HdapHeterodyneSensingError::SopRotationOutOfBounds {
                sop_mrad_s: mean_sop_rotation_rate_mrad_s,
            });
        }

        let mean_crosstalk_isolation_cb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HDAP_ISOLATION_CB..=MAX_HDAP_ISOLATION_CB).contains(&mean_crosstalk_isolation_cb) {
            return Err(HdapHeterodyneSensingError::IsolationOutOfBounds {
                isolation_cb: mean_crosstalk_isolation_cb,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HDAP_LATENCY_NS {
            return Err(HdapHeterodyneSensingError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HdapHeterodyneSensingError::EndpointIdentityCollision);
        }

        let mut heterodyne_calibration_merkle_root = [0u8; 32];
        heterodyne_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut dual_parameter_telemetry_digest = [0u8; 32];
        dual_parameter_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_fiber_zone_count,
            mean_sensing_range_meters,
            mean_heterodyne_beat_frequency_mhz,
            mean_polarization_extinction_permille,
            mean_acoustic_strain_sensitivity_pn_strain,
            mean_sop_rotation_rate_mrad_s,
            mean_crosstalk_isolation_cb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            heterodyne_calibration_merkle_root,
            dual_parameter_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HdapHeterodyneSensingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hdap_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HDAP-EMPTY-LEAF");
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
pub fn compute_hdap_heterodyne_sensing_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HDAP_HETERODYNE_SENSING_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 196 Distributed Acoustic-Polarization Dual-Parameter Heterodyne Fiber Interferometric Sensing Mesh Engine.
#[derive(Debug)]
pub struct HdapHeterodyneSensingEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HdapHeterodyneCalibrationEntry>,
    telemetry: Vec<HdapDualParameterTelemetryEntry>,
    heterodyne_merkle_root: [u8; 32],
    dual_parameter_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HdapHeterodyneSensingEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            heterodyne_merkle_root: [0u8; 32],
            dual_parameter_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests heterodyne calibration parameters and constructs Merkle root.
    pub fn step1_calibrate_heterodyne(
        &mut self,
        profile_id: u16,
        calibrations: &[HdapHeterodyneCalibrationEntry],
    ) -> Result<[u8; 32], HdapHeterodyneSensingError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HdapHeterodyneSensingError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HdapHeterodyneSensingError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HDAP_ZONE_COUNT as usize {
            return Err(HdapHeterodyneSensingError::ZoneCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HDAP_RANGE_METERS..=MAX_HDAP_RANGE_METERS).contains(&cal.sensing_range_meters)
            {
                return Err(HdapHeterodyneSensingError::RangeOutOfBounds {
                    range_meters: cal.sensing_range_meters,
                });
            }
            if !(MIN_HDAP_BEAT_FREQ_MHZ..=MAX_HDAP_BEAT_FREQ_MHZ)
                .contains(&cal.heterodyne_beat_frequency_mhz)
            {
                return Err(HdapHeterodyneSensingError::BeatFrequencyOutOfBounds {
                    beat_freq_mhz: cal.heterodyne_beat_frequency_mhz,
                });
            }
            if !(MIN_HDAP_EXTINCTION_PERMILLE..=MAX_HDAP_EXTINCTION_PERMILLE)
                .contains(&cal.polarization_extinction_permille)
            {
                return Err(HdapHeterodyneSensingError::ExtinctionOutOfBounds {
                    extinction_permille: cal.polarization_extinction_permille,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.zone_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.sensing_range_meters.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.heterodyne_beat_frequency_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.polarization_extinction_permille.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hdap_merkle_root(&leaf_hashes);
        self.heterodyne_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HDAP_HETERODYNE_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests dual-parameter acoustic strain and polarization telemetry and constructs digest.
    pub fn step2_measure_dual_parameters(
        &mut self,
        telemetry: &[HdapDualParameterTelemetryEntry],
    ) -> Result<[u8; 32], HdapHeterodyneSensingError> {
        if self.current_flags & FLAG_HDAP_HETERODYNE_CALIBRATED == 0 {
            return Err(HdapHeterodyneSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_HDAP_HETERODYNE_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HdapHeterodyneSensingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HdapHeterodyneSensingError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HDAP_STRAIN_SENSITIVITY_PN_STRAIN..=MAX_HDAP_STRAIN_SENSITIVITY_PN_STRAIN)
                .contains(&tel.acoustic_strain_sensitivity_pn_strain)
            {
                return Err(HdapHeterodyneSensingError::StrainSensitivityOutOfBounds {
                    strain_pn_strain: tel.acoustic_strain_sensitivity_pn_strain,
                });
            }
            if !(MIN_HDAP_SOP_ROTATION_MRAD_S..=MAX_HDAP_SOP_ROTATION_MRAD_S)
                .contains(&tel.sop_rotation_rate_mrad_s)
            {
                return Err(HdapHeterodyneSensingError::SopRotationOutOfBounds {
                    sop_mrad_s: tel.sop_rotation_rate_mrad_s,
                });
            }
            if !(MIN_HDAP_ISOLATION_CB..=MAX_HDAP_ISOLATION_CB)
                .contains(&tel.crosstalk_isolation_cb)
            {
                return Err(HdapHeterodyneSensingError::IsolationOutOfBounds {
                    isolation_cb: tel.crosstalk_isolation_cb,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.zone_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.acoustic_strain_sensitivity_pn_strain.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.sop_rotation_rate_mrad_s.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.crosstalk_isolation_cb.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.dual_parameter_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HDAP_DUAL_PARAMETER_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hdap_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HdapHeterodyneSensingDescriptor, [u8; 240]), HdapHeterodyneSensingError> {
        if self.current_flags
            & (FLAG_HDAP_HETERODYNE_CALIBRATED | FLAG_HDAP_DUAL_PARAMETER_MEASURED)
            != (FLAG_HDAP_HETERODYNE_CALIBRATED | FLAG_HDAP_DUAL_PARAMETER_MEASURED)
        {
            return Err(HdapHeterodyneSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_HDAP_DUAL_PARAMETER_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HdapHeterodyneSensingError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HdapHeterodyneSensingError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HDAP_LATENCY_NS {
            return Err(HdapHeterodyneSensingError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_sensing_range_meters = (self
            .calibrations
            .iter()
            .map(|c| c.sensing_range_meters as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_heterodyne_beat_frequency_mhz = (self
            .calibrations
            .iter()
            .map(|c| c.heterodyne_beat_frequency_mhz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_polarization_extinction_permille = (self
            .calibrations
            .iter()
            .map(|c| c.polarization_extinction_permille as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_acoustic_strain_sensitivity_pn_strain = (self
            .telemetry
            .iter()
            .map(|t| t.acoustic_strain_sensitivity_pn_strain as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_sop_rotation_rate_mrad_s = (self
            .telemetry
            .iter()
            .map(|t| t.sop_rotation_rate_mrad_s as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_crosstalk_isolation_cb = (self
            .telemetry
            .iter()
            .map(|t| t.crosstalk_isolation_cb as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HDAP_STATE_LATCHED | FLAG_HDAP_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.heterodyne_merkle_root);
        post_state_buf.extend_from_slice(&self.dual_parameter_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HdapHeterodyneSensingDescriptor {
            magic: HDAP_HETERODYNE_SENSING_MAGIC,
            version: HDAP_HETERODYNE_SENSING_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_fiber_zone_count: self.calibrations.len() as u32,
            mean_sensing_range_meters,
            mean_heterodyne_beat_frequency_mhz,
            mean_polarization_extinction_permille,
            mean_acoustic_strain_sensitivity_pn_strain,
            mean_sop_rotation_rate_mrad_s,
            mean_crosstalk_isolation_cb,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            heterodyne_calibration_merkle_root: self.heterodyne_merkle_root,
            dual_parameter_telemetry_digest: self.dual_parameter_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_hdap_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HdapHeterodyneCalibrationEntry],
        telemetry: &[HdapDualParameterTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HdapHeterodyneSensingDescriptor, [u8; 240]), HdapHeterodyneSensingError> {
        self.step1_calibrate_heterodyne(profile_id, calibrations)?;
        self.step2_measure_dual_parameters(telemetry)?;
        self.step3_latch_hdap_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_hdap_node(id_byte: u8) -> [u8; 32] {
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
    fn test_hdap_heterodyne_sensing_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HdapHeterodyneSensingEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hdap_node(0x11);
        let rx = make_test_hdap_node(0x22);

        let calibrations = vec![
            HdapHeterodyneCalibrationEntry {
                zone_index: 0,
                sensing_range_meters: 10_000,
                heterodyne_beat_frequency_mhz: 80,
                polarization_extinction_permille: 960,
            },
            HdapHeterodyneCalibrationEntry {
                zone_index: 1,
                sensing_range_meters: 30_000,
                heterodyne_beat_frequency_mhz: 120,
                polarization_extinction_permille: 980,
            },
        ];

        let telemetry = vec![
            HdapDualParameterTelemetryEntry {
                zone_index: 0,
                acoustic_strain_sensitivity_pn_strain: 15,
                sop_rotation_rate_mrad_s: 250,
                crosstalk_isolation_cb: 3_500,
            },
            HdapDualParameterTelemetryEntry {
                zone_index: 1,
                acoustic_strain_sensitivity_pn_strain: 25,
                sop_rotation_rate_mrad_s: 350,
                crosstalk_isolation_cb: 4_500,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hdap_lifecycle(
                PROFILE_ACOUSTIC_POLARIZATION_SIMULTANEOUS_HETERODYNE_FAS,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("HDAP lifecycle must succeed");

        assert_eq!(wire.len(), HDAP_HETERODYNE_SENSING_WIRE_LEN);
        assert_eq!(std::mem::size_of::<HdapHeterodyneSensingDescriptor>(), 240);
        assert_eq!(desc.magic, HDAP_HETERODYNE_SENSING_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_HDAP_STAGES);
        assert_eq!(desc.evaluated_fiber_zone_count, 2);
        assert_eq!(desc.mean_sensing_range_meters, 20_000);
        assert_eq!(desc.mean_heterodyne_beat_frequency_mhz, 100);
        assert_eq!(desc.mean_polarization_extinction_permille, 970);
        assert_eq!(desc.mean_acoustic_strain_sensitivity_pn_strain, 20);
        assert_eq!(desc.mean_sop_rotation_rate_mrad_s, 300);
        assert_eq!(desc.mean_crosstalk_isolation_cb, 4_000);

        let decoded = HdapHeterodyneSensingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hdap_heterodyne_sensing_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HdapHeterodyneSensingEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_hdap_node(0x33);
        let rx = make_test_hdap_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_heterodyne(5, &[]);
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine.step1_calibrate_heterodyne(
            PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS,
            &[],
        );
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::EmptyCalibrationEntries)
        ));

        // Range out of bounds
        let bad_cals = vec![HdapHeterodyneCalibrationEntry {
            zone_index: 0,
            sensing_range_meters: 50, // Below MIN 100
            heterodyne_beat_frequency_mhz: 50,
            polarization_extinction_permille: 900,
        }];
        let err = engine.step1_calibrate_heterodyne(
            PROFILE_COHERENT_ORTHOGONAL_POLARIZATION_DIVERSITY_DAS,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::RangeOutOfBounds { range_meters: 50 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = HdapHeterodyneSensingEngine::new(0);
        let err = fresh_engine.step2_measure_dual_parameters(&[]);
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![HdapHeterodyneCalibrationEntry {
            zone_index: 0,
            sensing_range_meters: 5_000,
            heterodyne_beat_frequency_mhz: 50,
            polarization_extinction_permille: 900,
        }];
        let good_tel = vec![HdapDualParameterTelemetryEntry {
            zone_index: 0,
            acoustic_strain_sensitivity_pn_strain: 10,
            sop_rotation_rate_mrad_s: 100,
            crosstalk_isolation_cb: 3_000,
        }];
        let mut ep_engine = HdapHeterodyneSensingEngine::new(10);
        ep_engine.step1_calibrate_heterodyne(1, &good_cals).unwrap();
        ep_engine.step2_measure_dual_parameters(&good_tel).unwrap();
        let err = ep_engine.step3_latch_hdap_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_hdap_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(HdapHeterodyneSensingError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_hdap_heterodyne_sensing_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HdapHeterodyneSensingEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hdap_node(0xAA);
        let rx = make_test_hdap_node(0xBB);

        let calibrations = vec![HdapHeterodyneCalibrationEntry {
            zone_index: 0,
            sensing_range_meters: 15_000,
            heterodyne_beat_frequency_mhz: 75,
            polarization_extinction_permille: 950,
        }];

        let telemetry = vec![HdapDualParameterTelemetryEntry {
            zone_index: 0,
            acoustic_strain_sensitivity_pn_strain: 30,
            sop_rotation_rate_mrad_s: 500,
            crosstalk_isolation_cb: 4_200,
        }];

        let (_desc, wire) = engine
            .execute_full_hdap_lifecycle(
                PROFILE_ULTRA_LONG_RANGE_BIDIRECTIONAL_POLARIMETRIC_MESH,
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
            12,  // Evaluated zones
            16,  // Mean sensing range
            28,  // Mean strain sensitivity
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Heterodyne Merkle root
            144, // Dual parameter digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = HdapHeterodyneSensingDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
