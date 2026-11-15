#![forbid(unsafe_code)]
//! # Stage 192: Distributed Polarization Crosstalk Analysis (DPXA) High-Birefringence Quantum Fiber Inspection Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-392: Distributed Polarization Crosstalk Analysis Fiber Inspection Interfaces
//! - ADR-423: Distributed Polarization Crosstalk Analysis (DPXA) High-Birefringence Quantum Fiber Inspection Mesh Engine (Stage 192)
//! - IETF draft-hyperii-core-protocol-03: Section 9.192 (Stage 192 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 192 DPXA Fiber Inspection Wire Descriptor (`HDPX` in ASCII).
pub const DPXA_FIBER_INSPECTION_MAGIC: [u8; 4] = [0x48, 0x44, 0x50, 0x58];

/// Wire protocol version for Stage 192 DPXA Fiber Inspection Engine.
pub const DPXA_FIBER_INSPECTION_VERSION: u8 = 1;

/// Exact wire length for Stage 192 Canonical Wire Descriptor (240 bytes).
pub const DPXA_FIBER_INSPECTION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 192 BLAKE3 MAC verification.
pub const DOMAIN_DPXA_FIBER_INSPECTION_STR: &str = "HYPERII-V3-DPXA-POLARIZATION-CROSSTALK-V1";

/// Stage lifecycle flags.
pub const FLAG_DPXA_INTERFEROMETER_CALIBRATED: u8 = 0x01;
pub const FLAG_DPXA_CROSSTALK_MEASURED: u8 = 0x02;
pub const FLAG_DPXA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_DPXA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_DPXA_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Polarization-maintaining fiber coupling and splice point DPXA inspection profile.
pub const PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA: u16 = 1;

/// Long-haul quantum key distribution birefringence and crosstalk monitoring profile.
pub const PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA: u16 = 2;

/// High-resolution white-light interferometric spatial defect DPXA profiling.
pub const PROFILE_HIGH_RESOLUTION_WHITE_LIGHT_INTERFEROMETRIC_DPXA: u16 = 3;

/// Multi-core fiber spatial polarization extinction ratio inspection mesh profile.
pub const PROFILE_MULTI_CORE_POLARIZATION_EXTINCTION_RATIO_ANALYSIS: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber inspection points (1 point).
pub const MIN_DPXA_POINT_COUNT: u32 = 1;
/// Maximum allowable evaluated fiber inspection points (1,000 points).
pub const MAX_DPXA_POINT_COUNT: u32 = 1_000;

/// Minimum fiber length in meters (1 meter).
pub const MIN_DPXA_FIBER_LENGTH_METERS: u32 = 1;
/// Maximum fiber length in meters (500,000 meters = 500 km).
pub const MAX_DPXA_FIBER_LENGTH_METERS: u32 = 500_000;

/// Minimum polarization crosstalk in centibels (100 cb = 10.0 dB).
pub const MIN_DPXA_CROSSTALK_CB: u32 = 100;
/// Maximum polarization crosstalk in centibels (9,000 cb = 90.0 dB).
pub const MAX_DPXA_CROSSTALK_CB: u32 = 9_000;

/// Minimum polarization extinction ratio in permille (500 ‰ = 50.0%).
pub const MIN_DPXA_PER_PERMILLE: u32 = 500;
/// Maximum polarization extinction ratio in permille (999 ‰ = 99.9%).
pub const MAX_DPXA_PER_PERMILLE: u32 = 999;

/// Minimum modal birefringence beat length in millimeters (1 mm).
pub const MIN_DPXA_BEAT_LENGTH_MM: u32 = 1;
/// Maximum modal birefringence beat length in millimeters (10,000 mm = 10 m).
pub const MAX_DPXA_BEAT_LENGTH_MM: u32 = 10_000;

/// Minimum spatial resolution in millimeters (1 mm).
pub const MIN_DPXA_SPATIAL_RESOLUTION_MM: u32 = 1;
/// Maximum spatial resolution in millimeters (10,000 mm = 10 m).
pub const MAX_DPXA_SPATIAL_RESOLUTION_MM: u32 = 10_000;

/// Minimum differential group delay in femtoseconds (10 fs).
pub const MIN_DPXA_GROUP_DELAY_DIFF_FS: u32 = 10;
/// Maximum differential group delay in femtoseconds (5,000,000 fs = 5 ns).
pub const MAX_DPXA_GROUP_DELAY_DIFF_FS: u32 = 5_000_000;

/// Maximum allowable execution latency for Stage 192 operations (10.0 ms = 10,000,000 ns).
pub const MAX_DPXA_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 192 DPXA Fiber Inspection Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DpxaFiberInspectionError {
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
    PointCountOutOfBounds {
        count: u32,
    },
    FiberLengthOutOfBounds {
        length_meters: u32,
    },
    CrosstalkOutOfBounds {
        crosstalk_cb: u32,
    },
    ExtinctionRatioOutOfBounds {
        per_permille: u32,
    },
    BeatLengthOutOfBounds {
        beat_length_mm: u32,
    },
    SpatialResolutionOutOfBounds {
        resolution_mm: u32,
    },
    GroupDelayOutOfBounds {
        delay_fs: u32,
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

impl fmt::Display for DpxaFiberInspectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "DPXA wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid DPXA magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported DPXA wire version: {version} (expected {DPXA_FIBER_INSPECTION_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete DPXA lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_DPXA_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid DPXA profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::PointCountOutOfBounds { count } => {
                write!(
                    f,
                    "DPXA evaluated point count {count} out of bounds ({MIN_DPXA_POINT_COUNT}..={MAX_DPXA_POINT_COUNT})"
                )
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(
                    f,
                    "Fiber length {length_meters} m out of bounds ({MIN_DPXA_FIBER_LENGTH_METERS}..={MAX_DPXA_FIBER_LENGTH_METERS})"
                )
            }
            Self::CrosstalkOutOfBounds { crosstalk_cb } => {
                write!(
                    f,
                    "Polarization crosstalk {crosstalk_cb} cb out of bounds ({MIN_DPXA_CROSSTALK_CB}..={MAX_DPXA_CROSSTALK_CB})"
                )
            }
            Self::ExtinctionRatioOutOfBounds { per_permille } => {
                write!(
                    f,
                    "Polarization extinction ratio {per_permille} ‰ out of bounds ({MIN_DPXA_PER_PERMILLE}..={MAX_DPXA_PER_PERMILLE})"
                )
            }
            Self::BeatLengthOutOfBounds { beat_length_mm } => {
                write!(
                    f,
                    "Modal birefringence beat length {beat_length_mm} mm out of bounds ({MIN_DPXA_BEAT_LENGTH_MM}..={MAX_DPXA_BEAT_LENGTH_MM})"
                )
            }
            Self::SpatialResolutionOutOfBounds { resolution_mm } => {
                write!(
                    f,
                    "Spatial resolution {resolution_mm} mm out of bounds ({MIN_DPXA_SPATIAL_RESOLUTION_MM}..={MAX_DPXA_SPATIAL_RESOLUTION_MM})"
                )
            }
            Self::GroupDelayOutOfBounds { delay_fs } => {
                write!(
                    f,
                    "Differential group delay {delay_fs} fs out of bounds ({MIN_DPXA_GROUP_DELAY_DIFF_FS}..={MAX_DPXA_GROUP_DELAY_DIFF_FS})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "DPXA interferometer calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "DPXA crosstalk telemetry entries set cannot be empty")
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
                    "DPXA execution latency {latency_ns} ns exceeded budget of {MAX_DPXA_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for DPXA descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid DPXA lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for DpxaFiberInspectionError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual fiber segment interferometer baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpxaInterferometerCalibrationEntry {
    pub point_index: u32,
    pub fiber_length_meters: u32,
    pub spatial_resolution_mm: u32,
    pub group_delay_difference_fs: u32,
}

/// Distributed polarization crosstalk and modal birefringence telemetry entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DpxaCrosstalkTelemetryEntry {
    pub point_index: u32,
    pub polarization_crosstalk_cb: u32,
    pub polarization_extinction_ratio_permille: u32,
    pub birefringence_beat_length_mm: u32,
}

/// Canonical 240-byte wire descriptor for Stage 192 DPXA Fiber Inspection Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DpxaFiberInspectionDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_point_count: u32,
    pub mean_fiber_length_meters: u32,
    pub mean_polarization_crosstalk_cb: u32,
    pub mean_polarization_extinction_ratio_permille: u32,
    pub mean_birefringence_beat_length_mm: u32,
    pub mean_spatial_resolution_mm: u32,
    pub mean_group_delay_difference_fs: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub interferometer_calibration_merkle_root: [u8; 32],
    pub crosstalk_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl DpxaFiberInspectionDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; DPXA_FIBER_INSPECTION_WIRE_LEN] {
        let mut bytes = [0u8; DPXA_FIBER_INSPECTION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_point_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_fiber_length_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_polarization_crosstalk_cb.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_polarization_extinction_ratio_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_birefringence_beat_length_mm.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_spatial_resolution_mm.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_group_delay_difference_fs.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.interferometer_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.crosstalk_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_DPXA_FIBER_INSPECTION_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, DpxaFiberInspectionError> {
        if bytes.len() != DPXA_FIBER_INSPECTION_WIRE_LEN {
            return Err(DpxaFiberInspectionError::InvalidWireLength {
                expected: DPXA_FIBER_INSPECTION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DPXA_FIBER_INSPECTION_MAGIC {
            return Err(DpxaFiberInspectionError::InvalidMagic {
                expected: DPXA_FIBER_INSPECTION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DPXA_FIBER_INSPECTION_VERSION {
            return Err(DpxaFiberInspectionError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_DPXA_STAGES != FLAG_ALL_DPXA_STAGES {
            return Err(DpxaFiberInspectionError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(DpxaFiberInspectionError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_point_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DPXA_POINT_COUNT..=MAX_DPXA_POINT_COUNT).contains(&evaluated_point_count) {
            return Err(DpxaFiberInspectionError::PointCountOutOfBounds {
                count: evaluated_point_count,
            });
        }

        let mean_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_DPXA_FIBER_LENGTH_METERS..=MAX_DPXA_FIBER_LENGTH_METERS)
            .contains(&mean_fiber_length_meters)
        {
            return Err(DpxaFiberInspectionError::FiberLengthOutOfBounds {
                length_meters: mean_fiber_length_meters,
            });
        }

        let mean_polarization_crosstalk_cb =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_DPXA_CROSSTALK_CB..=MAX_DPXA_CROSSTALK_CB)
            .contains(&mean_polarization_crosstalk_cb)
        {
            return Err(DpxaFiberInspectionError::CrosstalkOutOfBounds {
                crosstalk_cb: mean_polarization_crosstalk_cb,
            });
        }

        let mean_polarization_extinction_ratio_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_DPXA_PER_PERMILLE..=MAX_DPXA_PER_PERMILLE)
            .contains(&mean_polarization_extinction_ratio_permille)
        {
            return Err(DpxaFiberInspectionError::ExtinctionRatioOutOfBounds {
                per_permille: mean_polarization_extinction_ratio_permille,
            });
        }

        let mean_birefringence_beat_length_mm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_DPXA_BEAT_LENGTH_MM..=MAX_DPXA_BEAT_LENGTH_MM)
            .contains(&mean_birefringence_beat_length_mm)
        {
            return Err(DpxaFiberInspectionError::BeatLengthOutOfBounds {
                beat_length_mm: mean_birefringence_beat_length_mm,
            });
        }

        let mean_spatial_resolution_mm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_DPXA_SPATIAL_RESOLUTION_MM..=MAX_DPXA_SPATIAL_RESOLUTION_MM)
            .contains(&mean_spatial_resolution_mm)
        {
            return Err(DpxaFiberInspectionError::SpatialResolutionOutOfBounds {
                resolution_mm: mean_spatial_resolution_mm,
            });
        }

        let mean_group_delay_difference_fs =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_DPXA_GROUP_DELAY_DIFF_FS..=MAX_DPXA_GROUP_DELAY_DIFF_FS)
            .contains(&mean_group_delay_difference_fs)
        {
            return Err(DpxaFiberInspectionError::GroupDelayOutOfBounds {
                delay_fs: mean_group_delay_difference_fs,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_DPXA_LATENCY_NS {
            return Err(DpxaFiberInspectionError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DpxaFiberInspectionError::EndpointIdentityCollision);
        }

        let mut interferometer_calibration_merkle_root = [0u8; 32];
        interferometer_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut crosstalk_telemetry_digest = [0u8; 32];
        crosstalk_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_point_count,
            mean_fiber_length_meters,
            mean_polarization_crosstalk_cb,
            mean_polarization_extinction_ratio_permille,
            mean_birefringence_beat_length_mm,
            mean_spatial_resolution_mm,
            mean_group_delay_difference_fs,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            interferometer_calibration_merkle_root,
            crosstalk_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(DpxaFiberInspectionError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_dpxa_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-DPXA-EMPTY-LEAF");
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
pub fn compute_dpxa_fiber_inspection_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_DPXA_FIBER_INSPECTION_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 192 Distributed Polarization Crosstalk Analysis (DPXA) High-Birefringence Quantum Fiber Inspection Mesh Engine.
#[derive(Debug)]
pub struct DpxaFiberInspectionEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<DpxaInterferometerCalibrationEntry>,
    telemetry: Vec<DpxaCrosstalkTelemetryEntry>,
    interferometer_merkle_root: [u8; 32],
    crosstalk_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl DpxaFiberInspectionEngine {
    /// Creates a new engine instance initialized at initial_epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            interferometer_merkle_root: [0u8; 32],
            crosstalk_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests fiber interferometer calibrations and constructs Merkle root.
    pub fn step1_calibrate_interferometer(
        &mut self,
        profile_id: u16,
        calibrations: &[DpxaInterferometerCalibrationEntry],
    ) -> Result<[u8; 32], DpxaFiberInspectionError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(DpxaFiberInspectionError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(DpxaFiberInspectionError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_DPXA_POINT_COUNT as usize {
            return Err(DpxaFiberInspectionError::PointCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_DPXA_FIBER_LENGTH_METERS..=MAX_DPXA_FIBER_LENGTH_METERS)
                .contains(&cal.fiber_length_meters)
            {
                return Err(DpxaFiberInspectionError::FiberLengthOutOfBounds {
                    length_meters: cal.fiber_length_meters,
                });
            }
            if !(MIN_DPXA_SPATIAL_RESOLUTION_MM..=MAX_DPXA_SPATIAL_RESOLUTION_MM)
                .contains(&cal.spatial_resolution_mm)
            {
                return Err(DpxaFiberInspectionError::SpatialResolutionOutOfBounds {
                    resolution_mm: cal.spatial_resolution_mm,
                });
            }
            if !(MIN_DPXA_GROUP_DELAY_DIFF_FS..=MAX_DPXA_GROUP_DELAY_DIFF_FS)
                .contains(&cal.group_delay_difference_fs)
            {
                return Err(DpxaFiberInspectionError::GroupDelayOutOfBounds {
                    delay_fs: cal.group_delay_difference_fs,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.point_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.fiber_length_meters.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.spatial_resolution_mm.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.group_delay_difference_fs.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_dpxa_merkle_root(&leaf_hashes);
        self.interferometer_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_DPXA_INTERFEROMETER_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests polarization crosstalk and birefringence measurements and constructs telemetry digest.
    pub fn step2_measure_crosstalk_and_birefringence(
        &mut self,
        telemetry: &[DpxaCrosstalkTelemetryEntry],
    ) -> Result<[u8; 32], DpxaFiberInspectionError> {
        if self.current_flags & FLAG_DPXA_INTERFEROMETER_CALIBRATED == 0 {
            return Err(DpxaFiberInspectionError::InvalidLifecycleOrder {
                expected_flag: FLAG_DPXA_INTERFEROMETER_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(DpxaFiberInspectionError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(DpxaFiberInspectionError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_DPXA_CROSSTALK_CB..=MAX_DPXA_CROSSTALK_CB)
                .contains(&tel.polarization_crosstalk_cb)
            {
                return Err(DpxaFiberInspectionError::CrosstalkOutOfBounds {
                    crosstalk_cb: tel.polarization_crosstalk_cb,
                });
            }
            if !(MIN_DPXA_PER_PERMILLE..=MAX_DPXA_PER_PERMILLE)
                .contains(&tel.polarization_extinction_ratio_permille)
            {
                return Err(DpxaFiberInspectionError::ExtinctionRatioOutOfBounds {
                    per_permille: tel.polarization_extinction_ratio_permille,
                });
            }
            if !(MIN_DPXA_BEAT_LENGTH_MM..=MAX_DPXA_BEAT_LENGTH_MM)
                .contains(&tel.birefringence_beat_length_mm)
            {
                return Err(DpxaFiberInspectionError::BeatLengthOutOfBounds {
                    beat_length_mm: tel.birefringence_beat_length_mm,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.point_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.polarization_crosstalk_cb.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.polarization_extinction_ratio_permille.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.birefringence_beat_length_mm.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.crosstalk_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_DPXA_CROSSTALK_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_dpxa_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(DpxaFiberInspectionDescriptor, [u8; 240]), DpxaFiberInspectionError> {
        if self.current_flags & (FLAG_DPXA_INTERFEROMETER_CALIBRATED | FLAG_DPXA_CROSSTALK_MEASURED)
            != (FLAG_DPXA_INTERFEROMETER_CALIBRATED | FLAG_DPXA_CROSSTALK_MEASURED)
        {
            return Err(DpxaFiberInspectionError::InvalidLifecycleOrder {
                expected_flag: FLAG_DPXA_CROSSTALK_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(DpxaFiberInspectionError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(DpxaFiberInspectionError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_DPXA_LATENCY_NS {
            return Err(DpxaFiberInspectionError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_fiber_length_meters = (self
            .calibrations
            .iter()
            .map(|c| c.fiber_length_meters as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_spatial_resolution_mm = (self
            .calibrations
            .iter()
            .map(|c| c.spatial_resolution_mm as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_group_delay_difference_fs = (self
            .calibrations
            .iter()
            .map(|c| c.group_delay_difference_fs as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_polarization_crosstalk_cb = (self
            .telemetry
            .iter()
            .map(|t| t.polarization_crosstalk_cb as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_polarization_extinction_ratio_permille = (self
            .telemetry
            .iter()
            .map(|t| t.polarization_extinction_ratio_permille as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_birefringence_beat_length_mm = (self
            .telemetry
            .iter()
            .map(|t| t.birefringence_beat_length_mm as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_DPXA_STATE_LATCHED | FLAG_DPXA_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.interferometer_merkle_root);
        post_state_buf.extend_from_slice(&self.crosstalk_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = DpxaFiberInspectionDescriptor {
            magic: DPXA_FIBER_INSPECTION_MAGIC,
            version: DPXA_FIBER_INSPECTION_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_point_count: self.calibrations.len() as u32,
            mean_fiber_length_meters,
            mean_polarization_crosstalk_cb,
            mean_polarization_extinction_ratio_permille,
            mean_birefringence_beat_length_mm,
            mean_spatial_resolution_mm,
            mean_group_delay_difference_fs,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            interferometer_calibration_merkle_root: self.interferometer_merkle_root,
            crosstalk_telemetry_digest: self.crosstalk_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_dpxa_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[DpxaInterferometerCalibrationEntry],
        telemetry: &[DpxaCrosstalkTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(DpxaFiberInspectionDescriptor, [u8; 240]), DpxaFiberInspectionError> {
        self.step1_calibrate_interferometer(profile_id, calibrations)?;
        self.step2_measure_crosstalk_and_birefringence(telemetry)?;
        self.step3_latch_dpxa_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_dpxa_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(11);
    node[31] = id_byte.wrapping_add(19);
    node
}

// ============================================================================
// UNIT TESTS (3 IN-FILE TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpxa_fiber_inspection_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = DpxaFiberInspectionEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_dpxa_node(0x11);
        let rx = make_test_dpxa_node(0x22);

        let calibrations = vec![
            DpxaInterferometerCalibrationEntry {
                point_index: 0,
                fiber_length_meters: 100,
                spatial_resolution_mm: 50,
                group_delay_difference_fs: 500,
            },
            DpxaInterferometerCalibrationEntry {
                point_index: 1,
                fiber_length_meters: 200,
                spatial_resolution_mm: 70,
                group_delay_difference_fs: 700,
            },
        ];

        let telemetry = vec![
            DpxaCrosstalkTelemetryEntry {
                point_index: 0,
                polarization_crosstalk_cb: 2_500,
                polarization_extinction_ratio_permille: 960,
                birefringence_beat_length_mm: 20,
            },
            DpxaCrosstalkTelemetryEntry {
                point_index: 1,
                polarization_crosstalk_cb: 3_500,
                polarization_extinction_ratio_permille: 980,
                birefringence_beat_length_mm: 40,
            },
        ];

        let (desc, wire) = engine
            .execute_full_dpxa_lifecycle(
                PROFILE_POLARIZATION_MAINTAINING_FIBER_COUPLING_DPXA,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("DPXA lifecycle must succeed");

        assert_eq!(wire.len(), DPXA_FIBER_INSPECTION_WIRE_LEN);
        assert_eq!(std::mem::size_of::<DpxaFiberInspectionDescriptor>(), 240);
        assert_eq!(desc.magic, DPXA_FIBER_INSPECTION_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_DPXA_STAGES);
        assert_eq!(desc.evaluated_point_count, 2);
        assert_eq!(desc.mean_fiber_length_meters, 150);
        assert_eq!(desc.mean_spatial_resolution_mm, 60);
        assert_eq!(desc.mean_group_delay_difference_fs, 600);
        assert_eq!(desc.mean_polarization_crosstalk_cb, 3_000);
        assert_eq!(desc.mean_polarization_extinction_ratio_permille, 970);
        assert_eq!(desc.mean_birefringence_beat_length_mm, 30);

        let decoded = DpxaFiberInspectionDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_dpxa_fiber_inspection_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = DpxaFiberInspectionEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_dpxa_node(0x33);
        let rx = make_test_dpxa_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_interferometer(5, &[]);
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine.step1_calibrate_interferometer(
            PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
            &[],
        );
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::EmptyCalibrationEntries)
        ));

        // Fiber length out of bounds (0 m)
        let bad_cals = vec![DpxaInterferometerCalibrationEntry {
            point_index: 0,
            fiber_length_meters: 0,
            spatial_resolution_mm: 50,
            group_delay_difference_fs: 500,
        }];
        let err = engine.step1_calibrate_interferometer(
            PROFILE_LONG_HAUL_QUANTUM_KEY_DISTRIBUTION_BIREFRINGENCE_DPXA,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::FiberLengthOutOfBounds { length_meters: 0 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = DpxaFiberInspectionEngine::new(0);
        let err = fresh_engine.step2_measure_crosstalk_and_birefringence(&[]);
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![DpxaInterferometerCalibrationEntry {
            point_index: 0,
            fiber_length_meters: 100,
            spatial_resolution_mm: 50,
            group_delay_difference_fs: 500,
        }];
        let good_tel = vec![DpxaCrosstalkTelemetryEntry {
            point_index: 0,
            polarization_crosstalk_cb: 2_000,
            polarization_extinction_ratio_permille: 950,
            birefringence_beat_length_mm: 20,
        }];
        let mut ep_engine = DpxaFiberInspectionEngine::new(10);
        ep_engine
            .step1_calibrate_interferometer(1, &good_cals)
            .unwrap();
        ep_engine
            .step2_measure_crosstalk_and_birefringence(&good_tel)
            .unwrap();
        let err = ep_engine.step3_latch_dpxa_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_dpxa_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(DpxaFiberInspectionError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_dpxa_fiber_inspection_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = DpxaFiberInspectionEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_dpxa_node(0xAA);
        let rx = make_test_dpxa_node(0xBB);

        let calibrations = vec![DpxaInterferometerCalibrationEntry {
            point_index: 0,
            fiber_length_meters: 500,
            spatial_resolution_mm: 100,
            group_delay_difference_fs: 1_000,
        }];

        let telemetry = vec![DpxaCrosstalkTelemetryEntry {
            point_index: 0,
            polarization_crosstalk_cb: 3_000,
            polarization_extinction_ratio_permille: 980,
            birefringence_beat_length_mm: 50,
        }];

        let (_desc, wire) = engine
            .execute_full_dpxa_lifecycle(
                PROFILE_HIGH_RESOLUTION_WHITE_LIGHT_INTERFEROMETRIC_DPXA,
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
            12,  // Evaluated points
            16,  // Mean fiber length
            20,  // Mean crosstalk cb
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Calibration Merkle root
            144, // Crosstalk digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = DpxaFiberInspectionDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
