#![forbid(unsafe_code)]
//! # Stage 198: High-Dynamic-Range Fiber-Optic Brillouin Optical Frequency-Domain Analysis (BOFDA) Distributed Sub-Centimeter Sensing Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Distributed Fiber-Optic Acoustic, Dynamic Strain, and Frequency-Domain Brillouin Sensor Networks
//! - ADR-429: High-Dynamic-Range Fiber-Optic Brillouin Optical Frequency-Domain Analysis (BOFDA) Distributed Sub-Centimeter Sensing Mesh Engine (Stage 198)
//! - IETF draft-hyperii-core-protocol-03: Section 9.198 (Stage 198 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 198 HBOF BOFDA Sensing Wire Descriptor (`HBOF` in ASCII).
pub const HBOF_BOFDA_MAGIC: [u8; 4] = [0x48, 0x42, 0x4F, 0x46];

/// Wire protocol version for Stage 198 HBOF BOFDA Sensing Engine.
pub const HBOF_BOFDA_VERSION: u8 = 1;

/// Exact wire length for Stage 198 Canonical Wire Descriptor (240 bytes).
pub const HBOF_BOFDA_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 198 BLAKE3 MAC verification.
pub const DOMAIN_HBOF_BOFDA_STR: &str = "HYPERII-V3-BOFDA-DISTRIBUTED-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_HBOF_BOFDA_CALIBRATED: u8 = 0x01;
pub const FLAG_HBOF_TRANSFER_FUNCTION_MEASURED: u8 = 0x02;
pub const FLAG_HBOF_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HBOF_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HBOF_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Sub-centimeter high-resolution BOFDA structural health monitoring profile.
pub const PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH: u16 = 1;

/// Long-range complex transfer function BOFDA perimeter mesh profile.
pub const PROFILE_LONG_RANGE_COMPLEX_TRANSFER_FUNCTION_BOFDA_MESH: u16 = 2;

/// High-dynamic-range temperature and strain simultaneous discriminator profile.
pub const PROFILE_HIGH_DYNAMIC_RANGE_TEMPERATURE_STRAIN_DISCRIMINATOR: u16 = 3;

/// Ultrafast vector network analyzer Brillouin profiler profile.
pub const PROFILE_ULTRAFAST_VECTOR_NETWORK_ANALYZER_BRILLOUIN_PROFILER: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber sections (1 section).
pub const MIN_HBOF_SECTION_COUNT: u32 = 1;
/// Maximum allowable evaluated fiber sections (1,000 sections).
pub const MAX_HBOF_SECTION_COUNT: u32 = 1_000;

/// Minimum baseband modulation bandwidth in MHz (10 MHz).
pub const MIN_HBOF_MODULATION_BW_MHZ: u32 = 10;
/// Maximum baseband modulation bandwidth in MHz (5,000 MHz = 5 GHz).
pub const MAX_HBOF_MODULATION_BW_MHZ: u32 = 5_000;

/// Minimum spatial resolution in millimeters (1 mm = 0.1 cm).
pub const MIN_HBOF_SPATIAL_RES_MM: u32 = 1;
/// Maximum spatial resolution in millimeters (1,000 mm = 1.0 m).
pub const MAX_HBOF_SPATIAL_RES_MM: u32 = 1_000;

/// Minimum sensing distance in meters (100 m).
pub const MIN_HBOF_SENSING_RANGE_METERS: u32 = 100;
/// Maximum sensing distance in meters (100,000 m = 100 km).
pub const MAX_HBOF_SENSING_RANGE_METERS: u32 = 100_000;

/// Minimum Brillouin frequency shift in MHz (9,000 MHz = 9 GHz).
pub const MIN_HBOF_BRILLOUIN_SHIFT_MHZ: u32 = 9_000;
/// Maximum Brillouin frequency shift in MHz (13,000 MHz = 13 GHz).
pub const MAX_HBOF_BRILLOUIN_SHIFT_MHZ: u32 = 13_000;

/// Minimum temperature resolution scaled in millikelvins (10 mK = 0.01 K).
pub const MIN_HBOF_TEMP_RES_SCALED_M_K: u32 = 10;
/// Maximum temperature resolution scaled in millikelvins (5,000 mK = 5.0 K).
pub const MAX_HBOF_TEMP_RES_SCALED_M_K: u32 = 5_000;

/// Minimum dynamic range in centibels (1,000 cB = 10.0 dB).
pub const MIN_HBOF_DYNAMIC_RANGE_CB: u32 = 1_000;
/// Maximum dynamic range in centibels (8,000 cB = 80.0 dB).
pub const MAX_HBOF_DYNAMIC_RANGE_CB: u32 = 8_000;

/// Maximum allowable execution latency for Stage 198 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HBOF_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 198 HBOF BOFDA Sensing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HbofBofdaError {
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
    SectionCountOutOfBounds {
        count: u32,
    },
    ModulationBwOutOfBounds {
        bw_mhz: u32,
    },
    SpatialResOutOfBounds {
        res_mm: u32,
    },
    SensingRangeOutOfBounds {
        range_meters: u32,
    },
    BrillouinShiftOutOfBounds {
        shift_mhz: u32,
    },
    TemperatureResOutOfBounds {
        res_m_k: u32,
    },
    DynamicRangeOutOfBounds {
        dynamic_range_cb: u32,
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

impl fmt::Display for HbofBofdaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HBOF wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HBOF magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HBOF wire version: {version} (expected {HBOF_BOFDA_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HBOF lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HBOF_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HBOF profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic HBOF epoch rejection: proposed {proposed} <= last {last_epoch}"
                )
            }
            Self::SectionCountOutOfBounds { count } => {
                write!(
                    f,
                    "HBOF section count {count} outside [{MIN_HBOF_SECTION_COUNT}, {MAX_HBOF_SECTION_COUNT}]"
                )
            }
            Self::ModulationBwOutOfBounds { bw_mhz } => {
                write!(
                    f,
                    "HBOF modulation bandwidth {bw_mhz} MHz outside [{MIN_HBOF_MODULATION_BW_MHZ}, {MAX_HBOF_MODULATION_BW_MHZ}]"
                )
            }
            Self::SpatialResOutOfBounds { res_mm } => {
                write!(
                    f,
                    "HBOF spatial resolution {res_mm} mm outside [{MIN_HBOF_SPATIAL_RES_MM}, {MAX_HBOF_SPATIAL_RES_MM}]"
                )
            }
            Self::SensingRangeOutOfBounds { range_meters } => {
                write!(
                    f,
                    "HBOF sensing distance {range_meters} m outside [{MIN_HBOF_SENSING_RANGE_METERS}, {MAX_HBOF_SENSING_RANGE_METERS}]"
                )
            }
            Self::BrillouinShiftOutOfBounds { shift_mhz } => {
                write!(
                    f,
                    "HBOF Brillouin frequency shift {shift_mhz} MHz outside [{MIN_HBOF_BRILLOUIN_SHIFT_MHZ}, {MAX_HBOF_BRILLOUIN_SHIFT_MHZ}]"
                )
            }
            Self::TemperatureResOutOfBounds { res_m_k } => {
                write!(
                    f,
                    "HBOF temperature resolution {res_m_k} mK outside [{MIN_HBOF_TEMP_RES_SCALED_M_K}, {MAX_HBOF_TEMP_RES_SCALED_M_K}]"
                )
            }
            Self::DynamicRangeOutOfBounds { dynamic_range_cb } => {
                write!(
                    f,
                    "HBOF dynamic range {dynamic_range_cb} cB outside [{MIN_HBOF_DYNAMIC_RANGE_CB}, {MAX_HBOF_DYNAMIC_RANGE_CB}]"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HBOF BOFDA calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HBOF transfer function telemetry entries set cannot be empty"
                )
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "HBOF entry count mismatch: calibrations {cal_count} vs telemetry {tele_count}"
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
                    "HBOF execution latency {latency_ns} ns exceeded budget of {MAX_HBOF_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HBOF descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HBOF lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HbofBofdaError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual BOFDA fiber section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HbofBofdaCalibrationEntry {
    pub section_index: u32,
    pub baseband_modulation_bandwidth_mhz: u32,
    pub sub_centimeter_spatial_resolution_mm: u32,
    pub sensing_distance_meters: u32,
}

/// Telemetry measurement for complex transfer function and Brillouin shift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HbofTransferFunctionTelemetryEntry {
    pub section_index: u32,
    pub brillouin_frequency_shift_mhz: u32,
    pub temperature_resolution_scaled_m_k: u32,
    pub dynamic_range_cb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 198 HBOF BOFDA Sensing Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HbofBofdaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fiber_section_count: u32,
    pub mean_baseband_modulation_bandwidth_mhz: u32,
    pub mean_sub_centimeter_spatial_resolution_mm: u32,
    pub mean_sensing_distance_meters: u32,
    pub mean_brillouin_frequency_shift_mhz: u32,
    pub mean_temperature_resolution_scaled_m_k: u32,
    pub mean_dynamic_range_cb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub bofda_calibration_merkle_root: [u8; 32],
    pub transfer_function_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HbofBofdaDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HBOF_BOFDA_WIRE_LEN] {
        let mut bytes = [0u8; HBOF_BOFDA_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fiber_section_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_baseband_modulation_bandwidth_mhz.to_le_bytes());
        bytes[20..24]
            .copy_from_slice(&self.mean_sub_centimeter_spatial_resolution_mm.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_sensing_distance_meters.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_brillouin_frequency_shift_mhz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_temperature_resolution_scaled_m_k.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_dynamic_range_cb.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.bofda_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.transfer_function_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HBOF_BOFDA_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HbofBofdaError> {
        if bytes.len() != HBOF_BOFDA_WIRE_LEN {
            return Err(HbofBofdaError::InvalidWireLength {
                expected: HBOF_BOFDA_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HBOF_BOFDA_MAGIC {
            return Err(HbofBofdaError::InvalidMagic {
                expected: HBOF_BOFDA_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HBOF_BOFDA_VERSION {
            return Err(HbofBofdaError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HBOF_STAGES != FLAG_ALL_HBOF_STAGES {
            return Err(HbofBofdaError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HbofBofdaError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fiber_section_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HBOF_SECTION_COUNT..=MAX_HBOF_SECTION_COUNT)
            .contains(&evaluated_fiber_section_count)
        {
            return Err(HbofBofdaError::SectionCountOutOfBounds {
                count: evaluated_fiber_section_count,
            });
        }

        let mean_baseband_modulation_bandwidth_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HBOF_MODULATION_BW_MHZ..=MAX_HBOF_MODULATION_BW_MHZ)
            .contains(&mean_baseband_modulation_bandwidth_mhz)
        {
            return Err(HbofBofdaError::ModulationBwOutOfBounds {
                bw_mhz: mean_baseband_modulation_bandwidth_mhz,
            });
        }

        let mean_sub_centimeter_spatial_resolution_mm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HBOF_SPATIAL_RES_MM..=MAX_HBOF_SPATIAL_RES_MM)
            .contains(&mean_sub_centimeter_spatial_resolution_mm)
        {
            return Err(HbofBofdaError::SpatialResOutOfBounds {
                res_mm: mean_sub_centimeter_spatial_resolution_mm,
            });
        }

        let mean_sensing_distance_meters =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HBOF_SENSING_RANGE_METERS..=MAX_HBOF_SENSING_RANGE_METERS)
            .contains(&mean_sensing_distance_meters)
        {
            return Err(HbofBofdaError::SensingRangeOutOfBounds {
                range_meters: mean_sensing_distance_meters,
            });
        }

        let mean_brillouin_frequency_shift_mhz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HBOF_BRILLOUIN_SHIFT_MHZ..=MAX_HBOF_BRILLOUIN_SHIFT_MHZ)
            .contains(&mean_brillouin_frequency_shift_mhz)
        {
            return Err(HbofBofdaError::BrillouinShiftOutOfBounds {
                shift_mhz: mean_brillouin_frequency_shift_mhz,
            });
        }

        let mean_temperature_resolution_scaled_m_k =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HBOF_TEMP_RES_SCALED_M_K..=MAX_HBOF_TEMP_RES_SCALED_M_K)
            .contains(&mean_temperature_resolution_scaled_m_k)
        {
            return Err(HbofBofdaError::TemperatureResOutOfBounds {
                res_m_k: mean_temperature_resolution_scaled_m_k,
            });
        }

        let mean_dynamic_range_cb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HBOF_DYNAMIC_RANGE_CB..=MAX_HBOF_DYNAMIC_RANGE_CB).contains(&mean_dynamic_range_cb)
        {
            return Err(HbofBofdaError::DynamicRangeOutOfBounds {
                dynamic_range_cb: mean_dynamic_range_cb,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HBOF_LATENCY_NS {
            return Err(HbofBofdaError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HbofBofdaError::EndpointIdentityCollision);
        }

        let mut bofda_calibration_merkle_root = [0u8; 32];
        bofda_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut transfer_function_telemetry_digest = [0u8; 32];
        transfer_function_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_fiber_section_count,
            mean_baseband_modulation_bandwidth_mhz,
            mean_sub_centimeter_spatial_resolution_mm,
            mean_sensing_distance_meters,
            mean_brillouin_frequency_shift_mhz,
            mean_temperature_resolution_scaled_m_k,
            mean_dynamic_range_cb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            bofda_calibration_merkle_root,
            transfer_function_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HbofBofdaError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hbof_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HBOF-EMPTY-LEAF");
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
pub fn compute_hbof_bofda_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HBOF_BOFDA_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 198 High-Dynamic-Range Fiber-Optic Brillouin Optical Frequency-Domain Analysis (BOFDA) Distributed Sub-Centimeter Sensing Mesh Engine.
#[derive(Debug)]
pub struct HbofBofdaEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HbofBofdaCalibrationEntry>,
    telemetry: Vec<HbofTransferFunctionTelemetryEntry>,
    bofda_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HbofBofdaEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            bofda_merkle_root: [0u8; 32],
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

    /// Step 1: Ingests BOFDA fiber section calibrations and constructs Merkle root.
    pub fn step1_calibrate_bofda(
        &mut self,
        profile_id: u16,
        calibrations: &[HbofBofdaCalibrationEntry],
    ) -> Result<[u8; 32], HbofBofdaError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HbofBofdaError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HbofBofdaError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HBOF_SECTION_COUNT as usize {
            return Err(HbofBofdaError::SectionCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HBOF_MODULATION_BW_MHZ..=MAX_HBOF_MODULATION_BW_MHZ)
                .contains(&cal.baseband_modulation_bandwidth_mhz)
            {
                return Err(HbofBofdaError::ModulationBwOutOfBounds {
                    bw_mhz: cal.baseband_modulation_bandwidth_mhz,
                });
            }
            if !(MIN_HBOF_SPATIAL_RES_MM..=MAX_HBOF_SPATIAL_RES_MM)
                .contains(&cal.sub_centimeter_spatial_resolution_mm)
            {
                return Err(HbofBofdaError::SpatialResOutOfBounds {
                    res_mm: cal.sub_centimeter_spatial_resolution_mm,
                });
            }
            if !(MIN_HBOF_SENSING_RANGE_METERS..=MAX_HBOF_SENSING_RANGE_METERS)
                .contains(&cal.sensing_distance_meters)
            {
                return Err(HbofBofdaError::SensingRangeOutOfBounds {
                    range_meters: cal.sensing_distance_meters,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.section_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.baseband_modulation_bandwidth_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.sub_centimeter_spatial_resolution_mm.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.sensing_distance_meters.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hbof_merkle_root(&leaf_hashes);
        self.bofda_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HBOF_BOFDA_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests complex transfer function telemetry and constructs digest.
    pub fn step2_measure_transfer_function(
        &mut self,
        telemetry: &[HbofTransferFunctionTelemetryEntry],
    ) -> Result<[u8; 32], HbofBofdaError> {
        if self.current_flags & FLAG_HBOF_BOFDA_CALIBRATED == 0 {
            return Err(HbofBofdaError::InvalidLifecycleOrder {
                expected_flag: FLAG_HBOF_BOFDA_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HbofBofdaError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HbofBofdaError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HBOF_BRILLOUIN_SHIFT_MHZ..=MAX_HBOF_BRILLOUIN_SHIFT_MHZ)
                .contains(&tel.brillouin_frequency_shift_mhz)
            {
                return Err(HbofBofdaError::BrillouinShiftOutOfBounds {
                    shift_mhz: tel.brillouin_frequency_shift_mhz,
                });
            }
            if !(MIN_HBOF_TEMP_RES_SCALED_M_K..=MAX_HBOF_TEMP_RES_SCALED_M_K)
                .contains(&tel.temperature_resolution_scaled_m_k)
            {
                return Err(HbofBofdaError::TemperatureResOutOfBounds {
                    res_m_k: tel.temperature_resolution_scaled_m_k,
                });
            }
            if !(MIN_HBOF_DYNAMIC_RANGE_CB..=MAX_HBOF_DYNAMIC_RANGE_CB)
                .contains(&tel.dynamic_range_cb)
            {
                return Err(HbofBofdaError::DynamicRangeOutOfBounds {
                    dynamic_range_cb: tel.dynamic_range_cb,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.section_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.brillouin_frequency_shift_mhz.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.temperature_resolution_scaled_m_k.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.dynamic_range_cb.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.telemetry_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HBOF_TRANSFER_FUNCTION_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hbof_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HbofBofdaDescriptor, [u8; 240]), HbofBofdaError> {
        if self.current_flags & (FLAG_HBOF_BOFDA_CALIBRATED | FLAG_HBOF_TRANSFER_FUNCTION_MEASURED)
            != (FLAG_HBOF_BOFDA_CALIBRATED | FLAG_HBOF_TRANSFER_FUNCTION_MEASURED)
        {
            return Err(HbofBofdaError::InvalidLifecycleOrder {
                expected_flag: FLAG_HBOF_TRANSFER_FUNCTION_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HbofBofdaError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HbofBofdaError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HBOF_LATENCY_NS {
            return Err(HbofBofdaError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_baseband_modulation_bandwidth_mhz = (self
            .calibrations
            .iter()
            .map(|c| c.baseband_modulation_bandwidth_mhz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_sub_centimeter_spatial_resolution_mm = (self
            .calibrations
            .iter()
            .map(|c| c.sub_centimeter_spatial_resolution_mm as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_sensing_distance_meters = (self
            .calibrations
            .iter()
            .map(|c| c.sensing_distance_meters as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_brillouin_frequency_shift_mhz = (self
            .telemetry
            .iter()
            .map(|t| t.brillouin_frequency_shift_mhz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_temperature_resolution_scaled_m_k = (self
            .telemetry
            .iter()
            .map(|t| t.temperature_resolution_scaled_m_k as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_dynamic_range_cb = (self
            .telemetry
            .iter()
            .map(|t| t.dynamic_range_cb as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HBOF_STATE_LATCHED | FLAG_HBOF_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.bofda_merkle_root);
        post_state_buf.extend_from_slice(&self.telemetry_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HbofBofdaDescriptor {
            magic: HBOF_BOFDA_MAGIC,
            version: HBOF_BOFDA_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_fiber_section_count: self.calibrations.len() as u32,
            mean_baseband_modulation_bandwidth_mhz,
            mean_sub_centimeter_spatial_resolution_mm,
            mean_sensing_distance_meters,
            mean_brillouin_frequency_shift_mhz,
            mean_temperature_resolution_scaled_m_k,
            mean_dynamic_range_cb,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            bofda_calibration_merkle_root: self.bofda_merkle_root,
            transfer_function_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience end-to-end full lifecycle execution method.
    pub fn execute_full_hbof_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HbofBofdaCalibrationEntry],
        telemetry: &[HbofTransferFunctionTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HbofBofdaDescriptor, [u8; 240]), HbofBofdaError> {
        self.step1_calibrate_bofda(profile_id, calibrations)?;
        self.step2_measure_transfer_function(telemetry)?;
        self.step3_latch_hbof_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to generate distinct deterministic 32-byte test identities.
pub fn make_test_hbof_node(id_byte: u8) -> [u8; 32] {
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

    fn generate_valid_calibrations(count: usize) -> Vec<HbofBofdaCalibrationEntry> {
        (0..count)
            .map(|i| HbofBofdaCalibrationEntry {
                section_index: i as u32,
                baseband_modulation_bandwidth_mhz: 500 + (i as u32 % 20) * 50,
                sub_centimeter_spatial_resolution_mm: 5 + (i as u32 % 15) * 3,
                sensing_distance_meters: 2_000 + (i as u32 % 10) * 500,
            })
            .collect()
    }

    fn generate_valid_telemetry(count: usize) -> Vec<HbofTransferFunctionTelemetryEntry> {
        (0..count)
            .map(|i| HbofTransferFunctionTelemetryEntry {
                section_index: i as u32,
                brillouin_frequency_shift_mhz: 10_800 + (i as u32 % 15) * 20,
                temperature_resolution_scaled_m_k: 100 + (i as u32 % 10) * 20,
                dynamic_range_cb: 3_500 + (i as u32 % 12) * 50,
            })
            .collect()
    }

    #[test]
    fn test_hbof_bofda_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HbofBofdaEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hbof_node(0x01);
        let rx = make_test_hbof_node(0x02);

        let (desc, wire) = engine
            .execute_full_hbof_lifecycle(
                PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("HBOF full lifecycle should succeed");

        assert_eq!(wire.len(), HBOF_BOFDA_WIRE_LEN);
        assert_eq!(&wire[0..4], &HBOF_BOFDA_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_fiber_section_count, 16);
        assert_eq!(desc.flags, FLAG_ALL_HBOF_STAGES);

        let decoded = HbofBofdaDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding valid wire bytes must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hbof_bofda_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HbofBofdaEngine::new(5).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(8);
        let tele = generate_valid_telemetry(8);
        let tx = make_test_hbof_node(0x10);
        let rx = make_test_hbof_node(0x20);

        // Epoch monotonicity
        assert!(matches!(
            engine.execute_full_hbof_lifecycle(
                PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
                &cals,
                &tele,
                5,
                &tx,
                &rx,
            ),
            Err(HbofBofdaError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision
        assert!(matches!(
            engine.execute_full_hbof_lifecycle(
                PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
                &cals,
                &tele,
                6,
                &tx,
                &tx,
            ),
            Err(HbofBofdaError::EndpointIdentityCollision)
        ));

        // Invalid profile
        assert!(matches!(
            engine.execute_full_hbof_lifecycle(99, &cals, &tele, 6, &tx, &rx),
            Err(HbofBofdaError::InvalidProfileId { .. })
        ));
    }

    #[test]
    fn test_hbof_bofda_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HbofBofdaEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hbof_node(0xAA);
        let rx = make_test_hbof_node(0xBB);

        let (_desc, wire) = engine
            .execute_full_hbof_lifecycle(
                PROFILE_SUB_CENTIMETER_HIGH_RESOLUTION_BOFDA_STRUCTURAL_HEALTH,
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
                HbofBofdaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampering at offset {offset} must be detected and rejected"
            );
        }
    }
}
