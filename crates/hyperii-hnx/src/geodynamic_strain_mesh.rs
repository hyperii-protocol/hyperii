#![forbid(unsafe_code)]
//! # Stage 200: Planetary Terrestrial/Subsea Hybrid Fiber-Wireless Coherent Interferometric Geodynamic Strain Sensing Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Distributed Fiber-Optic Acoustic, Dynamic Strain, and Frequency-Domain Brillouin Sensor Networks
//! - ADR-431: Planetary Terrestrial/Subsea Hybrid Fiber-Wireless Coherent Interferometric Geodynamic Strain Sensing Mesh Engine (Stage 200 Century Milestone)
//! - IETF draft-hyperii-core-protocol-03: Section 9.200 (Stage 200 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 200 HGEO Geodynamic Wire Descriptor (`HGEO` in ASCII).
pub const HGEO_GEODYNAMIC_MAGIC: [u8; 4] = [0x48, 0x47, 0x45, 0x4F];

/// Wire protocol version for Stage 200 HGEO Geodynamic Engine.
pub const HGEO_GEODYNAMIC_VERSION: u8 = 1;

/// Exact wire length for Stage 200 Canonical Wire Descriptor (240 bytes).
pub const HGEO_GEODYNAMIC_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 200 BLAKE3 MAC verification.
pub const DOMAIN_HGEO_GEODYNAMIC_STR: &str = "HYPERII-V3-GEODYNAMIC-STRAIN-MESH-V1";

/// Stage lifecycle flags.
pub const FLAG_HGEO_SECTOR_CALIBRATED: u8 = 0x01;
pub const FLAG_HGEO_STRAIN_MEASURED: u8 = 0x02;
pub const FLAG_HGEO_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HGEO_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HGEO_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Subsea trans-occidental fiber-optic acoustic array profile.
pub const PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY: u16 = 1;

/// Continental fault zone coherent optical interferometer profile.
pub const PROFILE_CONTINENTAL_FAULT_ZONE_COHERENT_INTERFEROMETER: u16 = 2;

/// Hybrid optical-wireless volcanic earthquake early warning mesh profile.
pub const PROFILE_HYBRID_OPTICAL_WIRELESS_VOLCANIC_EARTHQUAKE_MESH: u16 = 3;

/// Planetary tsunami early warning ocean-bottom cable array profile.
pub const PROFILE_PLANETARY_TSUNAMI_EARLY_WARNING_OCEAN_BOTTOM_CABLE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated geodynamic sectors (1 sector).
pub const MIN_HGEO_SECTOR_COUNT: u32 = 1;
/// Maximum allowable evaluated geodynamic sectors (1,000 sectors).
pub const MAX_HGEO_SECTOR_COUNT: u32 = 1_000;

/// Minimum cable segment length in kilometers (1 km).
pub const MIN_HGEO_CABLE_LENGTH_KM: u32 = 1;
/// Maximum cable segment length in kilometers (20,000 km trans-oceanic).
pub const MAX_HGEO_CABLE_LENGTH_KM: u32 = 20_000;

/// Minimum interferometric signal-to-noise ratio in centibels (1,000 cB = 10.0 dB).
pub const MIN_HGEO_INTERFEROMETRIC_SNR_CB: u32 = 1_000;
/// Maximum interferometric signal-to-noise ratio in centibels (8,000 cB = 80.0 dB).
pub const MAX_HGEO_INTERFEROMETRIC_SNR_CB: u32 = 8_000;

/// Minimum optical phase drift rate in microradians/second (1 μrad/s).
pub const MIN_HGEO_OPTICAL_PHASE_DRIFT_URAD_S: u32 = 1;
/// Maximum optical phase drift rate in microradians/second (50,000 μrad/s = 50 mrad/s).
pub const MAX_HGEO_OPTICAL_PHASE_DRIFT_URAD_S: u32 = 50_000;

/// Minimum seismic strain resolution in picostrain (1 pε).
pub const MIN_HGEO_SEISMIC_STRAIN_PICOSTRAIN: u32 = 1;
/// Maximum seismic strain resolution in picostrain (500,000 pε = 0.5 με).
pub const MAX_HGEO_SEISMIC_STRAIN_PICOSTRAIN: u32 = 500_000;

/// Minimum geo-acoustic velocity in meters/second (1,000 m/s).
pub const MIN_HGEO_GEO_ACOUSTIC_VELOCITY_M_S: u32 = 1_000;
/// Maximum geo-acoustic velocity in meters/second (12,000 m/s deep crustal P-waves).
pub const MAX_HGEO_GEO_ACOUSTIC_VELOCITY_M_S: u32 = 12_000;

/// Minimum common-mode noise rejection in centibels (2,000 cB = 20.0 dB).
pub const MIN_HGEO_COMMON_MODE_REJECTION_CB: u32 = 2_000;
/// Maximum common-mode noise rejection in centibels (9,000 cB = 90.0 dB).
pub const MAX_HGEO_COMMON_MODE_REJECTION_CB: u32 = 9_000;

/// Maximum allowable execution latency for Stage 200 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HGEO_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 200 HGEO Geodynamic Sensing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HgeoGeodynamicError {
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
    SectorCountOutOfBounds {
        count: u32,
    },
    CableLengthOutOfBounds {
        length_km: u32,
    },
    InterferometricSnrOutOfBounds {
        snr_cb: u32,
    },
    PhaseDriftOutOfBounds {
        drift_urad_s: u32,
    },
    SeismicStrainOutOfBounds {
        strain_picostrain: u32,
    },
    GeoAcousticVelocityOutOfBounds {
        velocity_m_s: u32,
    },
    CommonModeRejectionOutOfBounds {
        rejection_cb: u32,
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

impl fmt::Display for HgeoGeodynamicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HGEO wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HGEO magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HGEO wire version: {version} (expected {HGEO_GEODYNAMIC_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HGEO lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HGEO_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HGEO profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic HGEO epoch rejection: proposed {proposed} <= last {last_epoch}"
                )
            }
            Self::SectorCountOutOfBounds { count } => {
                write!(
                    f,
                    "HGEO sector count {count} outside [{MIN_HGEO_SECTOR_COUNT}, {MAX_HGEO_SECTOR_COUNT}]"
                )
            }
            Self::CableLengthOutOfBounds { length_km } => {
                write!(
                    f,
                    "HGEO cable length {length_km} km outside [{MIN_HGEO_CABLE_LENGTH_KM}, {MAX_HGEO_CABLE_LENGTH_KM}]"
                )
            }
            Self::InterferometricSnrOutOfBounds { snr_cb } => {
                write!(
                    f,
                    "HGEO interferometric SNR {snr_cb} cB outside [{MIN_HGEO_INTERFEROMETRIC_SNR_CB}, {MAX_HGEO_INTERFEROMETRIC_SNR_CB}]"
                )
            }
            Self::PhaseDriftOutOfBounds { drift_urad_s } => {
                write!(
                    f,
                    "HGEO optical phase drift {drift_urad_s} μrad/s outside [{MIN_HGEO_OPTICAL_PHASE_DRIFT_URAD_S}, {MAX_HGEO_OPTICAL_PHASE_DRIFT_URAD_S}]"
                )
            }
            Self::SeismicStrainOutOfBounds { strain_picostrain } => {
                write!(
                    f,
                    "HGEO seismic strain resolution {strain_picostrain} pε outside [{MIN_HGEO_SEISMIC_STRAIN_PICOSTRAIN}, {MAX_HGEO_SEISMIC_STRAIN_PICOSTRAIN}]"
                )
            }
            Self::GeoAcousticVelocityOutOfBounds { velocity_m_s } => {
                write!(
                    f,
                    "HGEO geo-acoustic velocity {velocity_m_s} m/s outside [{MIN_HGEO_GEO_ACOUSTIC_VELOCITY_M_S}, {MAX_HGEO_GEO_ACOUSTIC_VELOCITY_M_S}]"
                )
            }
            Self::CommonModeRejectionOutOfBounds { rejection_cb } => {
                write!(
                    f,
                    "HGEO common-mode rejection {rejection_cb} cB outside [{MIN_HGEO_COMMON_MODE_REJECTION_CB}, {MAX_HGEO_COMMON_MODE_REJECTION_CB}]"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HGEO sector calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HGEO geodynamic telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "HGEO entry count mismatch: calibrations {cal_count} vs telemetry {tele_count}"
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
                    "HGEO execution latency {latency_ns} ns exceeded budget of {MAX_HGEO_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HGEO descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HGEO lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HgeoGeodynamicError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual geodynamic sensor sector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgeoSectorCalibrationEntry {
    pub sector_index: u32,
    pub cable_length_km: u32,
    pub interferometric_snr_cb: u32,
    pub optical_phase_drift_urad_s: u32,
}

/// Telemetry measurement for seismic strain and crustal acoustic wavefront dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgeoGeodynamicTelemetryEntry {
    pub sector_index: u32,
    pub seismic_strain_picostrain: u32,
    pub geo_acoustic_velocity_m_s: u32,
    pub common_mode_rejection_cb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 200 HGEO Geodynamic Sensing Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HgeoGeodynamicDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sector_count: u32,
    pub mean_cable_length_km: u32,
    pub mean_interferometric_snr_cb: u32,
    pub mean_optical_phase_drift_urad_s: u32,
    pub mean_seismic_strain_picostrain: u32,
    pub mean_geo_acoustic_velocity_m_s: u32,
    pub mean_common_mode_rejection_cb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub sector_calibration_merkle_root: [u8; 32],
    pub geodynamic_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HgeoGeodynamicDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HGEO_GEODYNAMIC_WIRE_LEN] {
        let mut bytes = [0u8; HGEO_GEODYNAMIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_sector_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_cable_length_km.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_interferometric_snr_cb.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_optical_phase_drift_urad_s.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_seismic_strain_picostrain.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_geo_acoustic_velocity_m_s.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_common_mode_rejection_cb.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.sector_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.geodynamic_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HGEO_GEODYNAMIC_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HgeoGeodynamicError> {
        if bytes.len() != HGEO_GEODYNAMIC_WIRE_LEN {
            return Err(HgeoGeodynamicError::InvalidWireLength {
                expected: HGEO_GEODYNAMIC_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HGEO_GEODYNAMIC_MAGIC {
            return Err(HgeoGeodynamicError::InvalidMagic {
                expected: HGEO_GEODYNAMIC_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HGEO_GEODYNAMIC_VERSION {
            return Err(HgeoGeodynamicError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HGEO_STAGES != FLAG_ALL_HGEO_STAGES {
            return Err(HgeoGeodynamicError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HgeoGeodynamicError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_sector_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HGEO_SECTOR_COUNT..=MAX_HGEO_SECTOR_COUNT).contains(&evaluated_sector_count) {
            return Err(HgeoGeodynamicError::SectorCountOutOfBounds {
                count: evaluated_sector_count,
            });
        }

        let mean_cable_length_km = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HGEO_CABLE_LENGTH_KM..=MAX_HGEO_CABLE_LENGTH_KM).contains(&mean_cable_length_km) {
            return Err(HgeoGeodynamicError::CableLengthOutOfBounds {
                length_km: mean_cable_length_km,
            });
        }

        let mean_interferometric_snr_cb =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HGEO_INTERFEROMETRIC_SNR_CB..=MAX_HGEO_INTERFEROMETRIC_SNR_CB)
            .contains(&mean_interferometric_snr_cb)
        {
            return Err(HgeoGeodynamicError::InterferometricSnrOutOfBounds {
                snr_cb: mean_interferometric_snr_cb,
            });
        }

        let mean_optical_phase_drift_urad_s =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HGEO_OPTICAL_PHASE_DRIFT_URAD_S..=MAX_HGEO_OPTICAL_PHASE_DRIFT_URAD_S)
            .contains(&mean_optical_phase_drift_urad_s)
        {
            return Err(HgeoGeodynamicError::PhaseDriftOutOfBounds {
                drift_urad_s: mean_optical_phase_drift_urad_s,
            });
        }

        let mean_seismic_strain_picostrain =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HGEO_SEISMIC_STRAIN_PICOSTRAIN..=MAX_HGEO_SEISMIC_STRAIN_PICOSTRAIN)
            .contains(&mean_seismic_strain_picostrain)
        {
            return Err(HgeoGeodynamicError::SeismicStrainOutOfBounds {
                strain_picostrain: mean_seismic_strain_picostrain,
            });
        }

        let mean_geo_acoustic_velocity_m_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HGEO_GEO_ACOUSTIC_VELOCITY_M_S..=MAX_HGEO_GEO_ACOUSTIC_VELOCITY_M_S)
            .contains(&mean_geo_acoustic_velocity_m_s)
        {
            return Err(HgeoGeodynamicError::GeoAcousticVelocityOutOfBounds {
                velocity_m_s: mean_geo_acoustic_velocity_m_s,
            });
        }

        let mean_common_mode_rejection_cb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HGEO_COMMON_MODE_REJECTION_CB..=MAX_HGEO_COMMON_MODE_REJECTION_CB)
            .contains(&mean_common_mode_rejection_cb)
        {
            return Err(HgeoGeodynamicError::CommonModeRejectionOutOfBounds {
                rejection_cb: mean_common_mode_rejection_cb,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HGEO_LATENCY_NS {
            return Err(HgeoGeodynamicError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HgeoGeodynamicError::EndpointIdentityCollision);
        }

        let mut sector_calibration_merkle_root = [0u8; 32];
        sector_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut geodynamic_telemetry_digest = [0u8; 32];
        geodynamic_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_sector_count,
            mean_cable_length_km,
            mean_interferometric_snr_cb,
            mean_optical_phase_drift_urad_s,
            mean_seismic_strain_picostrain,
            mean_geo_acoustic_velocity_m_s,
            mean_common_mode_rejection_cb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            sector_calibration_merkle_root,
            geodynamic_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HgeoGeodynamicError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hgeo_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HGEO-EMPTY-LEAF");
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
pub fn compute_hgeo_geodynamic_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HGEO_GEODYNAMIC_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 200 Planetary Terrestrial/Subsea Hybrid Fiber-Wireless Coherent Interferometric Geodynamic Strain Sensing Mesh Engine.
#[derive(Debug)]
pub struct HgeoGeodynamicEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HgeoSectorCalibrationEntry>,
    telemetry: Vec<HgeoGeodynamicTelemetryEntry>,
    sector_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HgeoGeodynamicEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            sector_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests geodynamic sensor sector calibrations and constructs Merkle root.
    pub fn step1_calibrate_sector(
        &mut self,
        profile_id: u16,
        calibrations: &[HgeoSectorCalibrationEntry],
    ) -> Result<[u8; 32], HgeoGeodynamicError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HgeoGeodynamicError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HgeoGeodynamicError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HGEO_SECTOR_COUNT as usize {
            return Err(HgeoGeodynamicError::SectorCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HGEO_CABLE_LENGTH_KM..=MAX_HGEO_CABLE_LENGTH_KM).contains(&cal.cable_length_km)
            {
                return Err(HgeoGeodynamicError::CableLengthOutOfBounds {
                    length_km: cal.cable_length_km,
                });
            }
            if !(MIN_HGEO_INTERFEROMETRIC_SNR_CB..=MAX_HGEO_INTERFEROMETRIC_SNR_CB)
                .contains(&cal.interferometric_snr_cb)
            {
                return Err(HgeoGeodynamicError::InterferometricSnrOutOfBounds {
                    snr_cb: cal.interferometric_snr_cb,
                });
            }
            if !(MIN_HGEO_OPTICAL_PHASE_DRIFT_URAD_S..=MAX_HGEO_OPTICAL_PHASE_DRIFT_URAD_S)
                .contains(&cal.optical_phase_drift_urad_s)
            {
                return Err(HgeoGeodynamicError::PhaseDriftOutOfBounds {
                    drift_urad_s: cal.optical_phase_drift_urad_s,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.sector_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.cable_length_km.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.interferometric_snr_cb.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.optical_phase_drift_urad_s.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hgeo_merkle_root(&leaf_hashes);
        self.sector_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HGEO_SECTOR_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests seismic strain and geo-acoustic wavefront telemetry and constructs digest.
    pub fn step2_measure_strain(
        &mut self,
        telemetry: &[HgeoGeodynamicTelemetryEntry],
    ) -> Result<[u8; 32], HgeoGeodynamicError> {
        if self.current_flags & FLAG_HGEO_SECTOR_CALIBRATED == 0 {
            return Err(HgeoGeodynamicError::InvalidLifecycleOrder {
                expected_flag: FLAG_HGEO_SECTOR_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HgeoGeodynamicError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HgeoGeodynamicError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HGEO_SEISMIC_STRAIN_PICOSTRAIN..=MAX_HGEO_SEISMIC_STRAIN_PICOSTRAIN)
                .contains(&tel.seismic_strain_picostrain)
            {
                return Err(HgeoGeodynamicError::SeismicStrainOutOfBounds {
                    strain_picostrain: tel.seismic_strain_picostrain,
                });
            }
            if !(MIN_HGEO_GEO_ACOUSTIC_VELOCITY_M_S..=MAX_HGEO_GEO_ACOUSTIC_VELOCITY_M_S)
                .contains(&tel.geo_acoustic_velocity_m_s)
            {
                return Err(HgeoGeodynamicError::GeoAcousticVelocityOutOfBounds {
                    velocity_m_s: tel.geo_acoustic_velocity_m_s,
                });
            }
            if !(MIN_HGEO_COMMON_MODE_REJECTION_CB..=MAX_HGEO_COMMON_MODE_REJECTION_CB)
                .contains(&tel.common_mode_rejection_cb)
            {
                return Err(HgeoGeodynamicError::CommonModeRejectionOutOfBounds {
                    rejection_cb: tel.common_mode_rejection_cb,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.sector_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.seismic_strain_picostrain.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.geo_acoustic_velocity_m_s.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.common_mode_rejection_cb.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.telemetry_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HGEO_STRAIN_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hgeo_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HgeoGeodynamicDescriptor, [u8; 240]), HgeoGeodynamicError> {
        if self.current_flags & (FLAG_HGEO_SECTOR_CALIBRATED | FLAG_HGEO_STRAIN_MEASURED)
            != (FLAG_HGEO_SECTOR_CALIBRATED | FLAG_HGEO_STRAIN_MEASURED)
        {
            return Err(HgeoGeodynamicError::InvalidLifecycleOrder {
                expected_flag: FLAG_HGEO_STRAIN_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HgeoGeodynamicError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HgeoGeodynamicError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HGEO_LATENCY_NS {
            return Err(HgeoGeodynamicError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_cable_length_km = (self
            .calibrations
            .iter()
            .map(|c| c.cable_length_km as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_interferometric_snr_cb = (self
            .calibrations
            .iter()
            .map(|c| c.interferometric_snr_cb as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_optical_phase_drift_urad_s = (self
            .calibrations
            .iter()
            .map(|c| c.optical_phase_drift_urad_s as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_seismic_strain_picostrain = (self
            .telemetry
            .iter()
            .map(|t| t.seismic_strain_picostrain as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_geo_acoustic_velocity_m_s = (self
            .telemetry
            .iter()
            .map(|t| t.geo_acoustic_velocity_m_s as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_common_mode_rejection_cb = (self
            .telemetry
            .iter()
            .map(|t| t.common_mode_rejection_cb as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HGEO_STATE_LATCHED | FLAG_HGEO_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.sector_merkle_root);
        post_state_buf.extend_from_slice(&self.telemetry_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HgeoGeodynamicDescriptor {
            magic: HGEO_GEODYNAMIC_MAGIC,
            version: HGEO_GEODYNAMIC_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_sector_count: self.calibrations.len() as u32,
            mean_cable_length_km,
            mean_interferometric_snr_cb,
            mean_optical_phase_drift_urad_s,
            mean_seismic_strain_picostrain,
            mean_geo_acoustic_velocity_m_s,
            mean_common_mode_rejection_cb,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            sector_calibration_merkle_root: self.sector_merkle_root,
            geodynamic_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience end-to-end full lifecycle execution method.
    pub fn execute_full_hgeo_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HgeoSectorCalibrationEntry],
        telemetry: &[HgeoGeodynamicTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HgeoGeodynamicDescriptor, [u8; 240]), HgeoGeodynamicError> {
        self.step1_calibrate_sector(profile_id, calibrations)?;
        self.step2_measure_strain(telemetry)?;
        self.step3_latch_hgeo_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to generate distinct deterministic 32-byte test identities.
pub fn make_test_hgeo_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS (3 in-file tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_valid_calibrations(count: usize) -> Vec<HgeoSectorCalibrationEntry> {
        (0..count)
            .map(|i| HgeoSectorCalibrationEntry {
                sector_index: i as u32,
                cable_length_km: 100 + (i as u32 % 20) * 50,
                interferometric_snr_cb: 3_000 + (i as u32 % 15) * 100,
                optical_phase_drift_urad_s: 200 + (i as u32 % 25) * 10,
            })
            .collect()
    }

    fn generate_valid_telemetry(count: usize) -> Vec<HgeoGeodynamicTelemetryEntry> {
        (0..count)
            .map(|i| HgeoGeodynamicTelemetryEntry {
                sector_index: i as u32,
                seismic_strain_picostrain: 50 + (i as u32 % 30) * 10,
                geo_acoustic_velocity_m_s: 3_500 + (i as u32 % 20) * 100,
                common_mode_rejection_cb: 4_000 + (i as u32 % 15) * 100,
            })
            .collect()
    }

    #[test]
    fn test_hgeo_geodynamic_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgeoGeodynamicEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hgeo_node(0x01);
        let rx = make_test_hgeo_node(0x02);

        let (desc, wire) = engine
            .execute_full_hgeo_lifecycle(
                PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("HGEO full lifecycle should succeed");

        assert_eq!(wire.len(), HGEO_GEODYNAMIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HGEO_GEODYNAMIC_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_sector_count, 16);
        assert_eq!(desc.flags, FLAG_ALL_HGEO_STAGES);

        let decoded = HgeoGeodynamicDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding valid wire bytes must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hgeo_geodynamic_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgeoGeodynamicEngine::new(5).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(8);
        let tele = generate_valid_telemetry(8);
        let tx = make_test_hgeo_node(0x10);
        let rx = make_test_hgeo_node(0x20);

        // Epoch monotonicity
        assert!(matches!(
            engine.execute_full_hgeo_lifecycle(
                PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
                &cals,
                &tele,
                5,
                &tx,
                &rx,
            ),
            Err(HgeoGeodynamicError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision
        assert!(matches!(
            engine.execute_full_hgeo_lifecycle(
                PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
                &cals,
                &tele,
                6,
                &tx,
                &tx,
            ),
            Err(HgeoGeodynamicError::EndpointIdentityCollision)
        ));

        // Invalid profile
        assert!(matches!(
            engine.execute_full_hgeo_lifecycle(99, &cals, &tele, 6, &tx, &rx),
            Err(HgeoGeodynamicError::InvalidProfileId { .. })
        ));
    }

    #[test]
    fn test_hgeo_geodynamic_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgeoGeodynamicEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hgeo_node(0xAA);
        let rx = make_test_hgeo_node(0xBB);

        let (_desc, wire) = engine
            .execute_full_hgeo_lifecycle(
                PROFILE_SUBSEA_TRANSOCCIDENTAL_FIBER_ACOUSTIC_ARRAY,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 24, 28, 40, 48, 80, 112, 176, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;
            assert!(
                HgeoGeodynamicDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampering at offset {offset} must be detected and rejected"
            );
        }
    }
}
