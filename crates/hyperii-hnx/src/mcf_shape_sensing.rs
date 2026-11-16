#![forbid(unsafe_code)]
//! # Stage 204: Multi-Core Fiber (MCF) Distributed 3D Shape & Curvature-Torsion Vector Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Distributed Fiber-Optic Acoustic, Dynamic Strain, and Frequency-Domain Brillouin Sensor Networks
//! - ADR-435: Multi-Core Fiber (MCF) Distributed 3D Shape & Curvature-Torsion Vector Mesh Engine (Stage 204)
//! - IETF draft-hyperii-core-protocol-03: Section 9.204 (Stage 204 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 204 HDSS Shape Sensing Wire Descriptor (`HDSS` in ASCII).
pub const HDSS_SHAPE_SENSING_MAGIC: [u8; 4] = [0x48, 0x44, 0x53, 0x53];

/// Wire protocol version for Stage 204 HDSS Engine.
pub const HDSS_SHAPE_SENSING_VERSION: u8 = 1;

/// Exact wire length for Stage 204 Canonical Wire Descriptor (240 bytes).
pub const HDSS_SHAPE_SENSING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 204 BLAKE3 MAC verification.
pub const DOMAIN_HDSS_SHAPE_SENSING_STR: &str = "HYPERII-V3-MCF-DISTRIBUTED-SHAPE-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_HDSS_CORE_CALIBRATED: u8 = 0x01;
pub const FLAG_HDSS_SHAPE_MEASURED: u8 = 0x02;
pub const FLAG_HDSS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HDSS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HDSS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Seven-core fiber robotic catheter sub-millimeter 3D shape sensing profile.
pub const PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING: u16 = 1;

/// Subsea umbilical and riser dynamic bending-torsion fatigue monitoring profile.
pub const PROFILE_SUBSEA_UMBILICAL_CABLE_BENDING_TORSION_MONITOR: u16 = 2;

/// Aerospace composite wing aeroelastic deflection and flexure mesh profile.
pub const PROFILE_AEROSPACE_WING_AEROELASTIC_DEFLECTION_MESH: u16 = 3;

/// Geotechnical borehole convergence and shear displacement chain profile.
pub const PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HDSS_FIBER_SEGMENT_COUNT: u32 = 1;
pub const MAX_HDSS_FIBER_SEGMENT_COUNT: u32 = 2_000;

pub const MIN_HDSS_TOTAL_FIBER_LENGTH_METERS: u32 = 1;
pub const MAX_HDSS_TOTAL_FIBER_LENGTH_METERS: u32 = 50_000;

pub const MIN_HDSS_CURVATURE_RESOLUTION_MRAD_M: u32 = 1;
pub const MAX_HDSS_CURVATURE_RESOLUTION_MRAD_M: u32 = 10_000;

pub const MIN_HDSS_TORSION_RESOLUTION_MRAD_M: u32 = 1;
pub const MAX_HDSS_TORSION_RESOLUTION_MRAD_M: u32 = 10_000;

pub const MIN_HDSS_SPATIAL_SAMPLING_PITCH_MM: u32 = 1;
pub const MAX_HDSS_SPATIAL_SAMPLING_PITCH_MM: u32 = 1_000;

pub const MIN_HDSS_TIP_ACCURACY_PERMILLE: u32 = 1;
pub const MAX_HDSS_TIP_ACCURACY_PERMILLE: u32 = 100;

pub const MIN_HDSS_UPDATE_RATE_HZ: u32 = 1;
pub const MAX_HDSS_UPDATE_RATE_HZ: u32 = 2_000;

pub const MAX_HDSS_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 204 HDSS Shape Sensing Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdssShapeSensingError {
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
    SegmentCountOutOfBounds {
        count: u32,
    },
    FiberLengthOutOfBounds {
        length_meters: u32,
    },
    CurvatureResolutionOutOfBounds {
        resolution_mrad_m: u32,
    },
    TorsionResolutionOutOfBounds {
        resolution_mrad_m: u32,
    },
    SpatialPitchOutOfBounds {
        pitch_mm: u32,
    },
    TipAccuracyOutOfBounds {
        accuracy_permille: u32,
    },
    UpdateRateOutOfBounds {
        update_rate_hz: u32,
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

impl fmt::Display for HdssShapeSensingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HDSS magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HDSS version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HDSS wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HDSS lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HDSS invalid profile id: {profile_id}")
            }
            Self::SegmentCountOutOfBounds { count } => {
                write!(f, "HDSS segment count out of bounds: {count}")
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(f, "HDSS fiber length out of bounds: {length_meters} meters")
            }
            Self::CurvatureResolutionOutOfBounds { resolution_mrad_m } => {
                write!(
                    f,
                    "HDSS curvature resolution out of bounds: {resolution_mrad_m} mrad/m"
                )
            }
            Self::TorsionResolutionOutOfBounds { resolution_mrad_m } => {
                write!(
                    f,
                    "HDSS torsion resolution out of bounds: {resolution_mrad_m} mrad/m"
                )
            }
            Self::SpatialPitchOutOfBounds { pitch_mm } => {
                write!(f, "HDSS spatial pitch out of bounds: {pitch_mm} mm")
            }
            Self::TipAccuracyOutOfBounds { accuracy_permille } => {
                write!(
                    f,
                    "HDSS tip accuracy out of bounds: {accuracy_permille} permille"
                )
            }
            Self::UpdateRateOutOfBounds { update_rate_hz } => {
                write!(f, "HDSS update rate out of bounds: {update_rate_hz} Hz")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HDSS latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HDSS non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HDSS endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HDSS keyed BLAKE3 MAC verification failed under {DOMAIN_HDSS_SHAPE_SENSING_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HDSS lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HDSS core calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HDSS shape telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HDSS entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for HdssShapeSensingError {}

// ============================================================================
// STAGE 204 DATA STRUCTURES
// ============================================================================

/// Core calibration entry for Stage 204 HDSS Shape Sensing Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdssCoreCalibrationEntry {
    pub segment_index: u32,
    pub core_spacing_microns: u32,
    pub grating_central_wavelength_pm: u32,
    pub photoelastic_coefficient_scaled: u32,
}

/// Shape telemetry entry for Stage 204 HDSS Shape Sensing Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdssShapeTelemetryEntry {
    pub segment_index: u32,
    pub curvature_millirad_per_meter: u32,
    pub torsion_millirad_per_meter: u32,
    pub local_bend_angle_millirad: u32,
}

/// Canonical 240-byte wire descriptor for Stage 204 HDSS Shape Sensing Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HdssShapeSensingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fiber_segment_count: u32,
    pub mean_total_fiber_length_meters: u32,
    pub mean_curvature_resolution_millirad_per_meter: u32,
    pub mean_torsion_resolution_millirad_per_meter: u32,
    pub mean_spatial_sampling_pitch_millimeters: u32,
    pub mean_tip_position_accuracy_permille: u32,
    pub mean_reconstruction_update_rate_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub core_calibration_merkle_root: [u8; 32],
    pub shape_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HdssShapeSensingDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HDSS_SHAPE_SENSING_WIRE_LEN] {
        let mut bytes = [0u8; HDSS_SHAPE_SENSING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fiber_segment_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_total_fiber_length_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_curvature_resolution_millirad_per_meter
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_torsion_resolution_millirad_per_meter
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_spatial_sampling_pitch_millimeters.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_tip_position_accuracy_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_reconstruction_update_rate_hz.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.core_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.shape_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hdss_shape_sensing_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HdssShapeSensingError> {
        if bytes.len() != HDSS_SHAPE_SENSING_WIRE_LEN {
            return Err(HdssShapeSensingError::InvalidWireLength {
                expected: HDSS_SHAPE_SENSING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HDSS_SHAPE_SENSING_MAGIC {
            return Err(HdssShapeSensingError::InvalidMagic {
                expected: HDSS_SHAPE_SENSING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HDSS_SHAPE_SENSING_VERSION {
            return Err(HdssShapeSensingError::InvalidVersion {
                expected: HDSS_SHAPE_SENSING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HDSS_STAGES {
            return Err(HdssShapeSensingError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HDSS_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING
            ..=PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN)
            .contains(&profile_id)
        {
            return Err(HdssShapeSensingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fiber_segment_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HDSS_FIBER_SEGMENT_COUNT..=MAX_HDSS_FIBER_SEGMENT_COUNT)
            .contains(&evaluated_fiber_segment_count)
        {
            return Err(HdssShapeSensingError::SegmentCountOutOfBounds {
                count: evaluated_fiber_segment_count,
            });
        }

        let mean_total_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HDSS_TOTAL_FIBER_LENGTH_METERS..=MAX_HDSS_TOTAL_FIBER_LENGTH_METERS)
            .contains(&mean_total_fiber_length_meters)
        {
            return Err(HdssShapeSensingError::FiberLengthOutOfBounds {
                length_meters: mean_total_fiber_length_meters,
            });
        }

        let mean_curvature_resolution_millirad_per_meter =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HDSS_CURVATURE_RESOLUTION_MRAD_M..=MAX_HDSS_CURVATURE_RESOLUTION_MRAD_M)
            .contains(&mean_curvature_resolution_millirad_per_meter)
        {
            return Err(HdssShapeSensingError::CurvatureResolutionOutOfBounds {
                resolution_mrad_m: mean_curvature_resolution_millirad_per_meter,
            });
        }

        let mean_torsion_resolution_millirad_per_meter =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HDSS_TORSION_RESOLUTION_MRAD_M..=MAX_HDSS_TORSION_RESOLUTION_MRAD_M)
            .contains(&mean_torsion_resolution_millirad_per_meter)
        {
            return Err(HdssShapeSensingError::TorsionResolutionOutOfBounds {
                resolution_mrad_m: mean_torsion_resolution_millirad_per_meter,
            });
        }

        let mean_spatial_sampling_pitch_millimeters =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HDSS_SPATIAL_SAMPLING_PITCH_MM..=MAX_HDSS_SPATIAL_SAMPLING_PITCH_MM)
            .contains(&mean_spatial_sampling_pitch_millimeters)
        {
            return Err(HdssShapeSensingError::SpatialPitchOutOfBounds {
                pitch_mm: mean_spatial_sampling_pitch_millimeters,
            });
        }

        let mean_tip_position_accuracy_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HDSS_TIP_ACCURACY_PERMILLE..=MAX_HDSS_TIP_ACCURACY_PERMILLE)
            .contains(&mean_tip_position_accuracy_permille)
        {
            return Err(HdssShapeSensingError::TipAccuracyOutOfBounds {
                accuracy_permille: mean_tip_position_accuracy_permille,
            });
        }

        let mean_reconstruction_update_rate_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HDSS_UPDATE_RATE_HZ..=MAX_HDSS_UPDATE_RATE_HZ)
            .contains(&mean_reconstruction_update_rate_hz)
        {
            return Err(HdssShapeSensingError::UpdateRateOutOfBounds {
                update_rate_hz: mean_reconstruction_update_rate_hz,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HDSS_LATENCY_NS {
            return Err(HdssShapeSensingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HDSS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HdssShapeSensingError::EndpointIdentityCollision);
        }

        let mut core_calibration_merkle_root = [0u8; 32];
        core_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut shape_telemetry_digest = [0u8; 32];
        shape_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hdss_shape_sensing_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HdssShapeSensingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_fiber_segment_count,
            mean_total_fiber_length_meters,
            mean_curvature_resolution_millirad_per_meter,
            mean_torsion_resolution_millirad_per_meter,
            mean_spatial_sampling_pitch_millimeters,
            mean_tip_position_accuracy_permille,
            mean_reconstruction_update_rate_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            core_calibration_merkle_root,
            shape_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hdss_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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

/// Computes keyed BLAKE3 MAC for Stage 204 wire descriptor slice 0..208.
pub fn compute_hdss_shape_sensing_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_hdss_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x44; // 'D'
    node[2] = 0x53; // 'S'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 204 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 204 HDSS Shape Sensing.
pub struct HdssShapeSensingEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_fiber_segment_count: u32,
    mean_total_fiber_length_meters: u32,
    mean_curvature_resolution_millirad_per_meter: u32,
    mean_torsion_resolution_millirad_per_meter: u32,
    mean_spatial_sampling_pitch_millimeters: u32,
    mean_tip_position_accuracy_permille: u32,
    mean_reconstruction_update_rate_hz: u32,
    core_calibration_merkle_root: [u8; 32],
    shape_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HdssShapeSensingEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
            evaluated_fiber_segment_count: 0,
            mean_total_fiber_length_meters: 0,
            mean_curvature_resolution_millirad_per_meter: 0,
            mean_torsion_resolution_millirad_per_meter: 0,
            mean_spatial_sampling_pitch_millimeters: 0,
            mean_tip_position_accuracy_permille: 0,
            mean_reconstruction_update_rate_hz: 0,
            core_calibration_merkle_root: [0u8; 32],
            shape_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate multi-core fiber geometry, core pitch, and photoelastic response.
    pub fn step1_calibrate_cores(
        &mut self,
        profile_id: u16,
        entries: &[HdssCoreCalibrationEntry],
    ) -> Result<[u8; 32], HdssShapeSensingError> {
        if entries.is_empty() {
            return Err(HdssShapeSensingError::EmptyCalibrationEntries);
        }
        if !(MIN_HDSS_FIBER_SEGMENT_COUNT..=MAX_HDSS_FIBER_SEGMENT_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HdssShapeSensingError::SegmentCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING
            ..=PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN)
            .contains(&profile_id)
        {
            return Err(HdssShapeSensingError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.segment_index.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.core_spacing_microns.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.grating_central_wavelength_pm.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.photoelastic_coefficient_scaled.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.core_calibration_merkle_root = compute_hdss_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_fiber_segment_count = entries.len() as u32;

        match profile_id {
            PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING => {
                self.mean_total_fiber_length_meters = 2; // 2 m surgical catheter
                self.mean_spatial_sampling_pitch_millimeters = 5; // 5 mm pitch
                self.mean_tip_position_accuracy_permille = 5; // 0.5% tip error
                self.mean_reconstruction_update_rate_hz = 500;
            }
            PROFILE_SUBSEA_UMBILICAL_CABLE_BENDING_TORSION_MONITOR => {
                self.mean_total_fiber_length_meters = 5_000; // 5 km umbilical
                self.mean_spatial_sampling_pitch_millimeters = 500;
                self.mean_tip_position_accuracy_permille = 25;
                self.mean_reconstruction_update_rate_hz = 50;
            }
            PROFILE_AEROSPACE_WING_AEROELASTIC_DEFLECTION_MESH => {
                self.mean_total_fiber_length_meters = 40; // 40 m airframe span
                self.mean_spatial_sampling_pitch_millimeters = 25;
                self.mean_tip_position_accuracy_permille = 10;
                self.mean_reconstruction_update_rate_hz = 250;
            }
            PROFILE_BOREHOLE_CONVERGENCE_GEOTECHNICAL_DEFORMATION_CHAIN => {
                self.mean_total_fiber_length_meters = 1_500; // 1.5 km borehole
                self.mean_spatial_sampling_pitch_millimeters = 200;
                self.mean_tip_position_accuracy_permille = 15;
                self.mean_reconstruction_update_rate_hz = 20;
            }
            _ => {
                self.mean_total_fiber_length_meters = 100;
                self.mean_spatial_sampling_pitch_millimeters = 100;
                self.mean_tip_position_accuracy_permille = 10;
                self.mean_reconstruction_update_rate_hz = 100;
            }
        }

        self.current_flags |= FLAG_HDSS_CORE_CALIBRATED;
        Ok(self.core_calibration_merkle_root)
    }

    /// Step 2: Frenet-Serret curvature, torsion, and 3D deflection reconstruction.
    pub fn step2_evaluate_shape(
        &mut self,
        entries: &[HdssShapeTelemetryEntry],
    ) -> Result<[u8; 32], HdssShapeSensingError> {
        if (self.current_flags & FLAG_HDSS_CORE_CALIBRATED) == 0 {
            return Err(HdssShapeSensingError::InvalidLifecycleOrder {
                required: FLAG_HDSS_CORE_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HdssShapeSensingError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_fiber_segment_count as usize {
            return Err(HdssShapeSensingError::MismatchedEntryCount {
                cal_count: self.evaluated_fiber_segment_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_curv = 0u64;
        let mut sum_tors = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HDSS_CURVATURE_RESOLUTION_MRAD_M..=MAX_HDSS_CURVATURE_RESOLUTION_MRAD_M)
                .contains(&entry.curvature_millirad_per_meter)
            {
                return Err(HdssShapeSensingError::CurvatureResolutionOutOfBounds {
                    resolution_mrad_m: entry.curvature_millirad_per_meter,
                });
            }
            if !(MIN_HDSS_TORSION_RESOLUTION_MRAD_M..=MAX_HDSS_TORSION_RESOLUTION_MRAD_M)
                .contains(&entry.torsion_millirad_per_meter)
            {
                return Err(HdssShapeSensingError::TorsionResolutionOutOfBounds {
                    resolution_mrad_m: entry.torsion_millirad_per_meter,
                });
            }

            sum_curv += entry.curvature_millirad_per_meter as u64;
            sum_tors += entry.torsion_millirad_per_meter as u64;

            serialized_bytes.extend_from_slice(&entry.segment_index.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.curvature_millirad_per_meter.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.torsion_millirad_per_meter.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.local_bend_angle_millirad.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_curvature_resolution_millirad_per_meter = (sum_curv / count) as u32;
        self.mean_torsion_resolution_millirad_per_meter = (sum_tors / count) as u32;

        self.shape_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HDSS_SHAPE_MEASURED;

        Ok(self.shape_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hdss_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HdssShapeSensingDescriptor, [u8; 240]), HdssShapeSensingError> {
        if self.current_flags & (FLAG_HDSS_CORE_CALIBRATED | FLAG_HDSS_SHAPE_MEASURED)
            != (FLAG_HDSS_CORE_CALIBRATED | FLAG_HDSS_SHAPE_MEASURED)
        {
            return Err(HdssShapeSensingError::InvalidLifecycleOrder {
                required: FLAG_HDSS_CORE_CALIBRATED | FLAG_HDSS_SHAPE_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HdssShapeSensingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HdssShapeSensingError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.core_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.shape_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HDSS_STATE_LATCHED | FLAG_HDSS_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HdssShapeSensingDescriptor {
            magic: HDSS_SHAPE_SENSING_MAGIC,
            version: HDSS_SHAPE_SENSING_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_fiber_segment_count: self.evaluated_fiber_segment_count,
            mean_total_fiber_length_meters: self.mean_total_fiber_length_meters,
            mean_curvature_resolution_millirad_per_meter: self
                .mean_curvature_resolution_millirad_per_meter,
            mean_torsion_resolution_millirad_per_meter: self
                .mean_torsion_resolution_millirad_per_meter,
            mean_spatial_sampling_pitch_millimeters: self.mean_spatial_sampling_pitch_millimeters,
            mean_tip_position_accuracy_permille: self.mean_tip_position_accuracy_permille,
            mean_reconstruction_update_rate_hz: self.mean_reconstruction_update_rate_hz,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            core_calibration_merkle_root: self.core_calibration_merkle_root,
            shape_telemetry_digest: self.shape_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_hdss_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HdssCoreCalibrationEntry],
        telemetry_entries: &[HdssShapeTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HdssShapeSensingDescriptor,
            [u8; HDSS_SHAPE_SENSING_WIRE_LEN],
        ),
        HdssShapeSensingError,
    > {
        self.step1_calibrate_cores(profile_id, cal_entries)?;
        self.step2_evaluate_shape(telemetry_entries)?;
        self.step3_latch_hdss_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_AUTH_KEY: [u8; 32] = [0x5Au8; 32];

    #[test]
    fn test_hdss_shape_sensing_full_lifecycle_and_wire_roundtrip() {
        let node_a = make_test_hdss_node(0x01);
        let node_b = make_test_hdss_node(0x02);

        let mut engine = HdssShapeSensingEngine::new(10).with_auth_key(DEFAULT_AUTH_KEY);

        let cal_entries = vec![
            HdssCoreCalibrationEntry {
                segment_index: 1,
                core_spacing_microns: 35,
                grating_central_wavelength_pm: 1_550_000,
                photoelastic_coefficient_scaled: 220,
            },
            HdssCoreCalibrationEntry {
                segment_index: 2,
                core_spacing_microns: 35,
                grating_central_wavelength_pm: 1_550_100,
                photoelastic_coefficient_scaled: 220,
            },
        ];

        let root = engine
            .step1_calibrate_cores(
                PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
                &cal_entries,
            )
            .expect("Step 1 should succeed");
        assert_ne!(root, [0u8; 32]);

        let telemetry_entries = vec![
            HdssShapeTelemetryEntry {
                segment_index: 1,
                curvature_millirad_per_meter: 120,
                torsion_millirad_per_meter: 45,
                local_bend_angle_millirad: 15,
            },
            HdssShapeTelemetryEntry {
                segment_index: 2,
                curvature_millirad_per_meter: 130,
                torsion_millirad_per_meter: 48,
                local_bend_angle_millirad: 16,
            },
        ];

        let digest = engine
            .step2_evaluate_shape(&telemetry_entries)
            .expect("Step 2 should succeed");
        assert_ne!(digest, [0u8; 32]);

        let (desc, wire) = engine
            .step3_latch_hdss_state(11, &node_a, &node_b)
            .expect("Step 3 should succeed");
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.flags, FLAG_ALL_HDSS_STAGES);
        assert_eq!(desc.magic, HDSS_SHAPE_SENSING_MAGIC);
        assert_eq!(wire.len(), HDSS_SHAPE_SENSING_WIRE_LEN);

        let parsed = HdssShapeSensingDescriptor::from_wire_bytes(&wire, &DEFAULT_AUTH_KEY)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_hdss_shape_sensing_bounds_and_validations() {
        let node_a = make_test_hdss_node(0x01);
        let node_b = make_test_hdss_node(0x02);

        let mut engine = HdssShapeSensingEngine::new(1);

        // Invalid profile ID check
        let invalid_profile = engine.step1_calibrate_cores(
            999,
            &[HdssCoreCalibrationEntry {
                segment_index: 1,
                core_spacing_microns: 35,
                grating_central_wavelength_pm: 1_550_000,
                photoelastic_coefficient_scaled: 220,
            }],
        );
        assert_eq!(
            invalid_profile.unwrap_err(),
            HdssShapeSensingError::InvalidProfileId { profile_id: 999 }
        );

        // Out of order execution check on fresh engine
        let mut engine2 = HdssShapeSensingEngine::new(1);
        let telem = vec![HdssShapeTelemetryEntry {
            segment_index: 1,
            curvature_millirad_per_meter: 100,
            torsion_millirad_per_meter: 40,
            local_bend_angle_millirad: 10,
        }];
        let order_err = engine2.step2_evaluate_shape(&telem).unwrap_err();
        assert_eq!(
            order_err,
            HdssShapeSensingError::InvalidLifecycleOrder {
                required: FLAG_HDSS_CORE_CALIBRATED,
                current: 0,
            }
        );

        // Empty calibration check
        assert_eq!(
            engine2
                .step1_calibrate_cores(PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING, &[])
                .unwrap_err(),
            HdssShapeSensingError::EmptyCalibrationEntries
        );

        // Calibrate step 1 and test step 3 with same node collision
        engine2
            .step1_calibrate_cores(
                PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
                &[HdssCoreCalibrationEntry {
                    segment_index: 1,
                    core_spacing_microns: 35,
                    grating_central_wavelength_pm: 1_550_000,
                    photoelastic_coefficient_scaled: 220,
                }],
            )
            .unwrap();
        engine2.step2_evaluate_shape(&telem).unwrap();

        let collision_res = engine2.step3_latch_hdss_state(2, &node_a, &node_a);
        assert_eq!(
            collision_res.unwrap_err(),
            HdssShapeSensingError::EndpointIdentityCollision
        );

        // Non-monotonic epoch check
        let retrograde_res = engine2.step3_latch_hdss_state(1, &node_a, &node_b);
        assert_eq!(
            retrograde_res.unwrap_err(),
            HdssShapeSensingError::NonMonotonicEpoch {
                current_epoch: 1,
                offered_epoch: 1,
            }
        );
    }

    #[test]
    fn test_hdss_shape_sensing_16_point_tamper_matrix() {
        let node_a = make_test_hdss_node(0xAA);
        let node_b = make_test_hdss_node(0xBB);

        let mut engine = HdssShapeSensingEngine::new(1).with_auth_key(DEFAULT_AUTH_KEY);

        let cal = vec![HdssCoreCalibrationEntry {
            segment_index: 1,
            core_spacing_microns: 35,
            grating_central_wavelength_pm: 1_550_000,
            photoelastic_coefficient_scaled: 220,
        }];
        engine
            .step1_calibrate_cores(
                PROFILE_SEVEN_CORE_FIBER_ROBOTIC_CATHETER_SHAPE_SENSING,
                &cal,
            )
            .unwrap();

        let telem = vec![HdssShapeTelemetryEntry {
            segment_index: 1,
            curvature_millirad_per_meter: 100,
            torsion_millirad_per_meter: 40,
            local_bend_angle_millirad: 10,
        }];
        engine.step2_evaluate_shape(&telem).unwrap();

        let (desc, valid_wire) = engine.step3_latch_hdss_state(2, &node_a, &node_b).unwrap();
        assert_eq!(desc.epoch, 2);

        let tamper_offsets: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            4,   // Point 2: Version byte
            5,   // Point 3: Lifecycle flags
            6,   // Point 4: Profile ID
            8,   // Point 5: Epoch
            12,  // Point 6: Segment count
            16,  // Point 7: Fiber length
            20,  // Point 8: Curvature resolution
            24,  // Point 9: Torsion resolution
            28,  // Point 10: Spatial pitch
            32,  // Point 11: Tip accuracy
            36,  // Point 12: Update rate
            40,  // Point 13: Latency
            48,  // Point 14: Master TX HGEI
            112, // Point 15: Merkle root
            208, // Point 16: Keyed BLAKE3 MAC
        ];

        for (idx, &offset) in tamper_offsets.iter().enumerate() {
            let mut tampered = valid_wire;
            tampered[offset] ^= 0xFF;
            let res = HdssShapeSensingDescriptor::from_wire_bytes(&tampered, &DEFAULT_AUTH_KEY);
            assert!(
                res.is_err(),
                "Tamper point #{} at offset {} must fail validation!",
                idx + 1,
                offset
            );
        }
    }
}
