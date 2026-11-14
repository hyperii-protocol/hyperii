#![forbid(unsafe_code)]
//! # Stage 188: Fiber-Optic Distributed Temperature Sensing (DTS) & Raman Spontaneous Anti-Stokes Thermometry Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-388: Fiber-Optic Distributed Temperature Sensing and Raman Thermometry Interfaces
//! - ADR-419: Fiber-Optic Distributed Temperature Sensing (DTS) & Raman Spontaneous Anti-Stokes Thermometry Mesh Engine (Stage 188)
//! - IETF draft-hyperii-core-protocol-03: Section 9.188 (Stage 188 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 188 Distributed Temperature Sensing Wire Descriptor (`HDTS` in ASCII).
pub const DISTRIBUTED_TEMPERATURE_SENSING_MAGIC: [u8; 4] = [0x48, 0x44, 0x54, 0x53];

/// Wire protocol version for Stage 188 Distributed Temperature Sensing Engine.
pub const DISTRIBUTED_TEMPERATURE_SENSING_VERSION: u8 = 1;

/// Exact wire length for Stage 188 Canonical Wire Descriptor (240 bytes).
pub const DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 188 BLAKE3 MAC verification.
pub const DOMAIN_DISTRIBUTED_TEMPERATURE_SENSING_STR: &str =
    "HYPERII-V3-DISTRIBUTED-TEMPERATURE-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_DTS_FIBER_LOOP_CALIBRATED: u8 = 0x01;
pub const FLAG_DTS_RAMAN_THERMOMETRY_MEASURED: u8 = 0x02;
pub const FLAG_DTS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_DTS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_DTS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Metropolitan long-haul dark fiber Raman anti-Stokes distributed thermometry mesh.
pub const PROFILE_METROPOLITAN_LONG_HAUL_RAMAN_ANTI_STOKES_DTS: u16 = 1;

/// Subsea armored quantum communications cable multichannel thermal profiling mesh.
pub const PROFILE_SUBSEA_QUANTUM_CABLE_THERMAL_PROFILING_MESH: u16 = 2;

/// Cryogenic dilution refrigerator multi-stage microwave line distributed thermometry.
pub const PROFILE_CRYOGENIC_DILUTION_REFRIGERATOR_MULTICHANNEL_DTS: u16 = 3;

/// Ultra-deep geothermal and downhole harsh-environment high-temperature DTS mesh.
pub const PROFILE_HIGH_TEMPERATURE_DOWNHOLE_HARSH_ENVIRONMENT_DTS: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber segments (1 segment).
pub const MIN_DTS_FIBER_SEGMENTS: u32 = 1;
/// Maximum allowable evaluated fiber segments (4,096 segments).
pub const MAX_DTS_FIBER_SEGMENTS: u32 = 4_096;

/// Minimum fiber length in meters (10 m).
pub const MIN_DTS_FIBER_LENGTH_METERS: u32 = 10;
/// Maximum fiber length in meters (200,000 m = 200 km).
pub const MAX_DTS_FIBER_LENGTH_METERS: u32 = 200_000;

/// Minimum spatial resolution in millimeters (100 mm = 0.1 m).
pub const MIN_SPATIAL_RESOLUTION_MM: u32 = 100;
/// Maximum spatial resolution in millimeters (10,000 mm = 10 m).
pub const MAX_SPATIAL_RESOLUTION_MM: u32 = 10_000;

/// Minimum Raman optical pump wavelength in nanometers (800 nm).
pub const MIN_RAMAN_PUMP_WAVELENGTH_NM: u32 = 800;
/// Maximum Raman optical pump wavelength in nanometers (1,650 nm).
pub const MAX_RAMAN_PUMP_WAVELENGTH_NM: u32 = 1_650;

/// Minimum Raman anti-Stokes to Stokes intensity ratio in permille (10 ‰ = 0.010).
pub const MIN_ANTI_STOKES_RATIO_PERMILLE: u32 = 10;
/// Maximum Raman anti-Stokes to Stokes intensity ratio in permille (2,000 ‰ = 2.000).
pub const MAX_ANTI_STOKES_RATIO_PERMILLE: u32 = 2_000;

/// Minimum temperature reading in millikelvin (100 mK = 0.1 K).
pub const MIN_TEMPERATURE_READING_MILLIKELVIN: u32 = 100;
/// Maximum temperature reading in millikelvin (1,000,000 mK = 1,000 K).
pub const MAX_TEMPERATURE_READING_MILLIKELVIN: u32 = 1_000_000;

/// Minimum temperature measurement uncertainty in millikelvin (1 mK = 0.001 K).
pub const MIN_TEMPERATURE_UNCERTAINTY_MILLIKELVIN: u32 = 1;
/// Maximum temperature measurement uncertainty in millikelvin (50,000 mK = 50 K).
pub const MAX_TEMPERATURE_UNCERTAINTY_MILLIKELVIN: u32 = 50_000;

/// Maximum allowable execution latency for Stage 188 operations (10.0 ms = 10,000,000 ns).
pub const MAX_DTS_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 188 Distributed Temperature Sensing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistributedTemperatureSensingError {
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
    SegmentCountOutOfBounds {
        count: u32,
    },
    FiberLengthOutOfBounds {
        length_meters: u32,
    },
    SpatialResolutionOutOfBounds {
        resolution_mm: u32,
    },
    RamanPumpWavelengthOutOfBounds {
        wavelength_nm: u32,
    },
    AntiStokesRatioOutOfBounds {
        ratio_permille: u32,
    },
    TemperatureReadingOutOfBounds {
        temp_mk: u32,
    },
    TemperatureUncertaintyOutOfBounds {
        uncertainty_mk: u32,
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

impl fmt::Display for DistributedTemperatureSensingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "DTS wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid DTS magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported DTS wire version: {version} (expected {DISTRIBUTED_TEMPERATURE_SENSING_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete DTS lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_DTS_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid DTS profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::SegmentCountOutOfBounds { count } => {
                write!(
                    f,
                    "DTS evaluated segment count {count} out of bounds ({MIN_DTS_FIBER_SEGMENTS}..={MAX_DTS_FIBER_SEGMENTS})"
                )
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(
                    f,
                    "Fiber length {length_meters} m out of bounds ({MIN_DTS_FIBER_LENGTH_METERS}..={MAX_DTS_FIBER_LENGTH_METERS})"
                )
            }
            Self::SpatialResolutionOutOfBounds { resolution_mm } => {
                write!(
                    f,
                    "Spatial resolution {resolution_mm} mm out of bounds ({MIN_SPATIAL_RESOLUTION_MM}..={MAX_SPATIAL_RESOLUTION_MM})"
                )
            }
            Self::RamanPumpWavelengthOutOfBounds { wavelength_nm } => {
                write!(
                    f,
                    "Raman pump wavelength {wavelength_nm} nm out of bounds ({MIN_RAMAN_PUMP_WAVELENGTH_NM}..={MAX_RAMAN_PUMP_WAVELENGTH_NM})"
                )
            }
            Self::AntiStokesRatioOutOfBounds { ratio_permille } => {
                write!(
                    f,
                    "Anti-Stokes ratio {ratio_permille} ‰ out of bounds ({MIN_ANTI_STOKES_RATIO_PERMILLE}..={MAX_ANTI_STOKES_RATIO_PERMILLE})"
                )
            }
            Self::TemperatureReadingOutOfBounds { temp_mk } => {
                write!(
                    f,
                    "Temperature reading {temp_mk} mK out of bounds ({MIN_TEMPERATURE_READING_MILLIKELVIN}..={MAX_TEMPERATURE_READING_MILLIKELVIN})"
                )
            }
            Self::TemperatureUncertaintyOutOfBounds { uncertainty_mk } => {
                write!(
                    f,
                    "Temperature uncertainty {uncertainty_mk} mK out of bounds ({MIN_TEMPERATURE_UNCERTAINTY_MILLIKELVIN}..={MAX_TEMPERATURE_UNCERTAINTY_MILLIKELVIN})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "DTS fiber loop calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "DTS Raman thermometry telemetry entries set cannot be empty"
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
                    "DTS execution latency {latency_ns} ns exceeded budget of {MAX_DTS_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for DTS descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid DTS lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for DistributedTemperatureSensingError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual fiber sensing segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtsFiberLoopCalibrationEntry {
    pub segment_index: u32,
    pub fiber_length_meters: u32,
    pub spatial_resolution_mm: u32,
    pub raman_pump_wavelength_nm: u32,
}

/// Raman thermometry telemetry entry for distributed anti-Stokes reading and uncertainty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtsRamanThermometryTelemetryEntry {
    pub segment_index: u32,
    pub anti_stokes_ratio_permille: u32,
    pub temperature_reading_millikelvin: u32,
    pub temperature_uncertainty_millikelvin: u32,
}

/// Canonical 240-byte wire descriptor for Stage 188 Distributed Temperature Sensing Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DistributedTemperatureSensingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_segment_count: u32,
    pub mean_fiber_length_meters: u32,
    pub mean_spatial_resolution_mm: u32,
    pub mean_raman_pump_wavelength_nm: u32,
    pub mean_anti_stokes_ratio_permille: u32,
    pub mean_temperature_reading_millikelvin: u32,
    pub mean_temperature_uncertainty_millikelvin: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fiber_calibration_merkle_root: [u8; 32],
    pub thermometry_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl DistributedTemperatureSensingDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN] {
        let mut bytes = [0u8; DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_segment_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_fiber_length_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_spatial_resolution_mm.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_raman_pump_wavelength_nm.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_anti_stokes_ratio_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_temperature_reading_millikelvin.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_temperature_uncertainty_millikelvin.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.fiber_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.thermometry_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_DISTRIBUTED_TEMPERATURE_SENSING_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DistributedTemperatureSensingError> {
        if bytes.len() != DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN {
            return Err(DistributedTemperatureSensingError::InvalidWireLength {
                expected: DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DISTRIBUTED_TEMPERATURE_SENSING_MAGIC {
            return Err(DistributedTemperatureSensingError::InvalidMagic {
                expected: DISTRIBUTED_TEMPERATURE_SENSING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DISTRIBUTED_TEMPERATURE_SENSING_VERSION {
            return Err(DistributedTemperatureSensingError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_DTS_STAGES {
            return Err(DistributedTemperatureSensingError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(DistributedTemperatureSensingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_segment_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DTS_FIBER_SEGMENTS..=MAX_DTS_FIBER_SEGMENTS).contains(&evaluated_segment_count) {
            return Err(
                DistributedTemperatureSensingError::SegmentCountOutOfBounds {
                    count: evaluated_segment_count,
                },
            );
        }

        let mean_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_DTS_FIBER_LENGTH_METERS..=MAX_DTS_FIBER_LENGTH_METERS)
            .contains(&mean_fiber_length_meters)
        {
            return Err(DistributedTemperatureSensingError::FiberLengthOutOfBounds {
                length_meters: mean_fiber_length_meters,
            });
        }

        let mean_spatial_resolution_mm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SPATIAL_RESOLUTION_MM..=MAX_SPATIAL_RESOLUTION_MM)
            .contains(&mean_spatial_resolution_mm)
        {
            return Err(
                DistributedTemperatureSensingError::SpatialResolutionOutOfBounds {
                    resolution_mm: mean_spatial_resolution_mm,
                },
            );
        }

        let mean_raman_pump_wavelength_nm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RAMAN_PUMP_WAVELENGTH_NM..=MAX_RAMAN_PUMP_WAVELENGTH_NM)
            .contains(&mean_raman_pump_wavelength_nm)
        {
            return Err(
                DistributedTemperatureSensingError::RamanPumpWavelengthOutOfBounds {
                    wavelength_nm: mean_raman_pump_wavelength_nm,
                },
            );
        }

        let mean_anti_stokes_ratio_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_ANTI_STOKES_RATIO_PERMILLE..=MAX_ANTI_STOKES_RATIO_PERMILLE)
            .contains(&mean_anti_stokes_ratio_permille)
        {
            return Err(
                DistributedTemperatureSensingError::AntiStokesRatioOutOfBounds {
                    ratio_permille: mean_anti_stokes_ratio_permille,
                },
            );
        }

        let mean_temperature_reading_millikelvin =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_TEMPERATURE_READING_MILLIKELVIN..=MAX_TEMPERATURE_READING_MILLIKELVIN)
            .contains(&mean_temperature_reading_millikelvin)
        {
            return Err(
                DistributedTemperatureSensingError::TemperatureReadingOutOfBounds {
                    temp_mk: mean_temperature_reading_millikelvin,
                },
            );
        }

        let mean_temperature_uncertainty_millikelvin =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_TEMPERATURE_UNCERTAINTY_MILLIKELVIN..=MAX_TEMPERATURE_UNCERTAINTY_MILLIKELVIN)
            .contains(&mean_temperature_uncertainty_millikelvin)
        {
            return Err(
                DistributedTemperatureSensingError::TemperatureUncertaintyOutOfBounds {
                    uncertainty_mk: mean_temperature_uncertainty_millikelvin,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_DTS_LATENCY_NS {
            return Err(DistributedTemperatureSensingError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DistributedTemperatureSensingError::EndpointIdentityCollision);
        }

        let mut fiber_calibration_merkle_root = [0u8; 32];
        fiber_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut thermometry_telemetry_digest = [0u8; 32];
        thermometry_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_segment_count,
            mean_fiber_length_meters,
            mean_spatial_resolution_mm,
            mean_raman_pump_wavelength_nm,
            mean_anti_stokes_ratio_permille,
            mean_temperature_reading_millikelvin,
            mean_temperature_uncertainty_millikelvin,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            fiber_calibration_merkle_root,
            thermometry_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(DistributedTemperatureSensingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 188 Distributed Temperature Sensing Engine.
#[derive(Debug, Clone)]
pub struct DistributedTemperatureSensingEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    evaluated_segment_count: u32,
    mean_fiber_length_meters: u32,
    mean_spatial_resolution_mm: u32,
    mean_raman_pump_wavelength_nm: u32,
    mean_anti_stokes_ratio_permille: u32,
    mean_temperature_reading_millikelvin: u32,
    mean_temperature_uncertainty_millikelvin: u32,
}

impl DistributedTemperatureSensingEngine {
    /// Instantiates a new Distributed Temperature Sensing engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            evaluated_segment_count: 0,
            mean_fiber_length_meters: 0,
            mean_spatial_resolution_mm: 0,
            mean_raman_pump_wavelength_nm: 0,
            mean_anti_stokes_ratio_permille: 0,
            mean_temperature_reading_millikelvin: 0,
            mean_temperature_uncertainty_millikelvin: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate optical fiber loop segments, lengths, spatial resolution, and pump wavelength.
    pub fn step1_calibrate_fiber_loop(
        &mut self,
        profile_id: u16,
        calibrations: &[DtsFiberLoopCalibrationEntry],
    ) -> Result<[u8; 32], DistributedTemperatureSensingError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(DistributedTemperatureSensingError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(DistributedTemperatureSensingError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_DTS_FIBER_SEGMENTS as usize {
            return Err(
                DistributedTemperatureSensingError::SegmentCountOutOfBounds {
                    count: calibrations.len() as u32,
                },
            );
        }

        let mut sum_len: u64 = 0;
        let mut sum_res: u64 = 0;
        let mut sum_pump: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.segment_index != idx as u32 {
                return Err(
                    DistributedTemperatureSensingError::SegmentCountOutOfBounds {
                        count: c.segment_index,
                    },
                );
            }
            if !(MIN_DTS_FIBER_LENGTH_METERS..=MAX_DTS_FIBER_LENGTH_METERS)
                .contains(&c.fiber_length_meters)
            {
                return Err(DistributedTemperatureSensingError::FiberLengthOutOfBounds {
                    length_meters: c.fiber_length_meters,
                });
            }
            if !(MIN_SPATIAL_RESOLUTION_MM..=MAX_SPATIAL_RESOLUTION_MM)
                .contains(&c.spatial_resolution_mm)
            {
                return Err(
                    DistributedTemperatureSensingError::SpatialResolutionOutOfBounds {
                        resolution_mm: c.spatial_resolution_mm,
                    },
                );
            }
            if !(MIN_RAMAN_PUMP_WAVELENGTH_NM..=MAX_RAMAN_PUMP_WAVELENGTH_NM)
                .contains(&c.raman_pump_wavelength_nm)
            {
                return Err(
                    DistributedTemperatureSensingError::RamanPumpWavelengthOutOfBounds {
                        wavelength_nm: c.raman_pump_wavelength_nm,
                    },
                );
            }

            sum_len += c.fiber_length_meters as u64;
            sum_res += c.spatial_resolution_mm as u64;
            sum_pump += c.raman_pump_wavelength_nm as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-DTS-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.segment_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.fiber_length_meters.to_le_bytes());
            leaf_data.extend_from_slice(&c.spatial_resolution_mm.to_le_bytes());
            leaf_data.extend_from_slice(&c.raman_pump_wavelength_nm.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.evaluated_segment_count = n as u32;
        self.mean_fiber_length_meters = (sum_len / n as u64) as u32;
        self.mean_spatial_resolution_mm = (sum_res / n as u64) as u32;
        self.mean_raman_pump_wavelength_nm = (sum_pump / n as u64) as u32;

        let root = compute_dts_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_DTS_FIBER_LOOP_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure Raman spontaneous anti-Stokes thermometry across fiber segments.
    pub fn step2_measure_raman_thermometry(
        &mut self,
        telemetry: &[DtsRamanThermometryTelemetryEntry],
    ) -> Result<[u8; 32], DistributedTemperatureSensingError> {
        if self.lifecycle_flags & FLAG_DTS_FIBER_LOOP_CALIBRATED == 0 {
            return Err(DistributedTemperatureSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_DTS_FIBER_LOOP_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(DistributedTemperatureSensingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_segment_count as usize {
            return Err(DistributedTemperatureSensingError::MismatchedEntryCount {
                cal_count: self.evaluated_segment_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_ratio: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_unc: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-DTS-RAMAN-THERMOMETRY-TELEMETRY-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.segment_index != idx as u32 {
                return Err(
                    DistributedTemperatureSensingError::SegmentCountOutOfBounds {
                        count: t.segment_index,
                    },
                );
            }
            if !(MIN_ANTI_STOKES_RATIO_PERMILLE..=MAX_ANTI_STOKES_RATIO_PERMILLE)
                .contains(&t.anti_stokes_ratio_permille)
            {
                return Err(
                    DistributedTemperatureSensingError::AntiStokesRatioOutOfBounds {
                        ratio_permille: t.anti_stokes_ratio_permille,
                    },
                );
            }
            if !(MIN_TEMPERATURE_READING_MILLIKELVIN..=MAX_TEMPERATURE_READING_MILLIKELVIN)
                .contains(&t.temperature_reading_millikelvin)
            {
                return Err(
                    DistributedTemperatureSensingError::TemperatureReadingOutOfBounds {
                        temp_mk: t.temperature_reading_millikelvin,
                    },
                );
            }
            if !(MIN_TEMPERATURE_UNCERTAINTY_MILLIKELVIN..=MAX_TEMPERATURE_UNCERTAINTY_MILLIKELVIN)
                .contains(&t.temperature_uncertainty_millikelvin)
            {
                return Err(
                    DistributedTemperatureSensingError::TemperatureUncertaintyOutOfBounds {
                        uncertainty_mk: t.temperature_uncertainty_millikelvin,
                    },
                );
            }

            sum_ratio += t.anti_stokes_ratio_permille as u64;
            sum_temp += t.temperature_reading_millikelvin as u64;
            sum_unc += t.temperature_uncertainty_millikelvin as u64;

            msg.extend_from_slice(&t.segment_index.to_le_bytes());
            msg.extend_from_slice(&t.anti_stokes_ratio_permille.to_le_bytes());
            msg.extend_from_slice(&t.temperature_reading_millikelvin.to_le_bytes());
            msg.extend_from_slice(&t.temperature_uncertainty_millikelvin.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_anti_stokes_ratio_permille = (sum_ratio / n as u64) as u32;
        self.mean_temperature_reading_millikelvin = (sum_temp / n as u64) as u32;
        self.mean_temperature_uncertainty_millikelvin = (sum_unc / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_DTS_RAMAN_THERMOMETRY_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_dts_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DistributedTemperatureSensingDescriptor,
            [u8; DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN],
        ),
        DistributedTemperatureSensingError,
    > {
        if self.lifecycle_flags & FLAG_DTS_RAMAN_THERMOMETRY_MEASURED == 0 {
            return Err(DistributedTemperatureSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_DTS_RAMAN_THERMOMETRY_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(DistributedTemperatureSensingError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(DistributedTemperatureSensingError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_DTS_LATENCY_NS {
            return Err(DistributedTemperatureSensingError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-DTS-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_DTS_STATE_LATCHED | FLAG_DTS_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = DistributedTemperatureSensingDescriptor {
            magic: DISTRIBUTED_TEMPERATURE_SENSING_MAGIC,
            version: DISTRIBUTED_TEMPERATURE_SENSING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_segment_count: self.evaluated_segment_count,
            mean_fiber_length_meters: self.mean_fiber_length_meters,
            mean_spatial_resolution_mm: self.mean_spatial_resolution_mm,
            mean_raman_pump_wavelength_nm: self.mean_raman_pump_wavelength_nm,
            mean_anti_stokes_ratio_permille: self.mean_anti_stokes_ratio_permille,
            mean_temperature_reading_millikelvin: self.mean_temperature_reading_millikelvin,
            mean_temperature_uncertainty_millikelvin: self.mean_temperature_uncertainty_millikelvin,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            fiber_calibration_merkle_root: self.calibration_merkle_root,
            thermometry_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_dts_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[DtsFiberLoopCalibrationEntry],
        telemetry: &[DtsRamanThermometryTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DistributedTemperatureSensingDescriptor,
            [u8; DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN],
        ),
        DistributedTemperatureSensingError,
    > {
        self.step1_calibrate_fiber_loop(profile_id, calibrations)?;
        self.step2_measure_raman_thermometry(telemetry)?;
        self.step3_latch_dts_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_dts_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next_level = Vec::with_capacity(current.len().div_ceil(2));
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

/// Helper for constructing deterministic mock nodes in tests and verification suites.
pub fn make_test_dts_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x44; // 'D'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_distributed_temperature_sensing_mac(
    desc: &DistributedTemperatureSensingDescriptor,
    auth_key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(auth_key)
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_calibrations(count: usize) -> Vec<DtsFiberLoopCalibrationEntry> {
        (0..count)
            .map(|i| DtsFiberLoopCalibrationEntry {
                segment_index: i as u32,
                fiber_length_meters: 100 + ((i % 50) as u32) * 10,
                spatial_resolution_mm: 500 + ((i % 20) as u32) * 50,
                raman_pump_wavelength_nm: 1064 + ((i % 10) as u32),
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<DtsRamanThermometryTelemetryEntry> {
        (0..count)
            .map(|i| DtsRamanThermometryTelemetryEntry {
                segment_index: i as u32,
                anti_stokes_ratio_permille: 500 + ((i % 30) as u32) * 5,
                temperature_reading_millikelvin: 295_000 + ((i % 100) as u32) * 100,
                temperature_uncertainty_millikelvin: 50 + ((i % 20) as u32) * 5,
            })
            .collect()
    }

    #[test]
    fn test_distributed_temperature_sensing_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(
            std::mem::size_of::<DistributedTemperatureSensingDescriptor>(),
            DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN
        );

        let tx = make_test_dts_node(0xAA);
        let rx = make_test_dts_node(0xBB);

        for profile in 1..=4 {
            let mut engine = DistributedTemperatureSensingEngine::new(100);
            let cal = generate_calibrations(16);
            let tele = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_dts_lifecycle(profile, &cal, &tele, 101, &tx, &rx)
                .expect("full lifecycle should succeed");

            assert_eq!(wire.len(), DISTRIBUTED_TEMPERATURE_SENSING_WIRE_LEN);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.epoch, 101);
            assert_eq!(desc.evaluated_segment_count, 16);
            assert_eq!(desc.flags, FLAG_ALL_DTS_STAGES);

            let decoded = DistributedTemperatureSensingDescriptor::from_wire_bytes(&wire)
                .expect("wire roundtrip decoding should succeed");
            assert_eq!(decoded, desc);
        }
    }

    #[test]
    fn test_distributed_temperature_sensing_bounds_and_validations() {
        let tx = make_test_dts_node(0x11);
        let rx = make_test_dts_node(0x22);

        // 1. Invalid profile ID
        let mut engine = DistributedTemperatureSensingEngine::new(10);
        let cal = generate_calibrations(5);
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(5, &cal),
            Err(DistributedTemperatureSensingError::InvalidProfileId { profile_id: 5 })
        ));

        // 2. Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(1, &[]),
            Err(DistributedTemperatureSensingError::EmptyCalibrationEntries)
        ));

        // 3. Calibration bounds: segment out of order
        let mut bad_cal = generate_calibrations(3);
        bad_cal[1].segment_index = 99;
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(1, &bad_cal),
            Err(DistributedTemperatureSensingError::SegmentCountOutOfBounds { count: 99 })
        ));

        // 4. Fiber length out of bounds
        let mut bad_cal_len = generate_calibrations(2);
        bad_cal_len[0].fiber_length_meters = 5; // below min 10
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(1, &bad_cal_len),
            Err(DistributedTemperatureSensingError::FiberLengthOutOfBounds { length_meters: 5 })
        ));

        // 5. Spatial resolution out of bounds
        let mut bad_cal_res = generate_calibrations(2);
        bad_cal_res[0].spatial_resolution_mm = 50; // below min 100
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(1, &bad_cal_res),
            Err(
                DistributedTemperatureSensingError::SpatialResolutionOutOfBounds {
                    resolution_mm: 50
                }
            )
        ));

        // 6. Raman pump wavelength out of bounds
        let mut bad_cal_pump = generate_calibrations(2);
        bad_cal_pump[0].raman_pump_wavelength_nm = 700; // below min 800
        assert!(matches!(
            engine.step1_calibrate_fiber_loop(1, &bad_cal_pump),
            Err(
                DistributedTemperatureSensingError::RamanPumpWavelengthOutOfBounds {
                    wavelength_nm: 700
                }
            )
        ));

        // Valid Step 1
        let mut engine = DistributedTemperatureSensingEngine::new(50);
        let good_cal = generate_calibrations(4);
        assert!(engine.step1_calibrate_fiber_loop(1, &good_cal).is_ok());

        // 7. Step 2 before Step 1 check on a fresh engine
        let mut fresh = DistributedTemperatureSensingEngine::new(10);
        let tele = generate_telemetry(4);
        assert!(matches!(
            fresh.step2_measure_raman_thermometry(&tele),
            Err(DistributedTemperatureSensingError::InvalidLifecycleOrder { .. })
        ));

        // 8. Empty telemetry
        assert!(matches!(
            engine.step2_measure_raman_thermometry(&[]),
            Err(DistributedTemperatureSensingError::EmptyTelemetryEntries)
        ));

        // 9. Mismatched entry count
        let mismatch_tele = generate_telemetry(3);
        assert!(matches!(
            engine.step2_measure_raman_thermometry(&mismatch_tele),
            Err(DistributedTemperatureSensingError::MismatchedEntryCount {
                cal_count: 4,
                tele_count: 3
            })
        ));

        // 10. Anti-Stokes ratio out of bounds
        let mut bad_tele_ratio = generate_telemetry(4);
        bad_tele_ratio[0].anti_stokes_ratio_permille = 5; // below min 10
        assert!(matches!(
            engine.step2_measure_raman_thermometry(&bad_tele_ratio),
            Err(
                DistributedTemperatureSensingError::AntiStokesRatioOutOfBounds {
                    ratio_permille: 5
                }
            )
        ));

        // 11. Temperature reading out of bounds
        let mut bad_tele_temp = generate_telemetry(4);
        bad_tele_temp[0].temperature_reading_millikelvin = 50; // below min 100
        assert!(matches!(
            engine.step2_measure_raman_thermometry(&bad_tele_temp),
            Err(DistributedTemperatureSensingError::TemperatureReadingOutOfBounds { temp_mk: 50 })
        ));

        // 12. Temperature uncertainty out of bounds
        let mut bad_tele_unc = generate_telemetry(4);
        bad_tele_unc[0].temperature_uncertainty_millikelvin = 60_000; // above max 50_000
        assert!(matches!(
            engine.step2_measure_raman_thermometry(&bad_tele_unc),
            Err(
                DistributedTemperatureSensingError::TemperatureUncertaintyOutOfBounds {
                    uncertainty_mk: 60_000
                }
            )
        ));

        // Valid Step 2
        let good_tele = generate_telemetry(4);
        assert!(engine.step2_measure_raman_thermometry(&good_tele).is_ok());

        // 13. Non-monotonic epoch in Step 3
        assert!(matches!(
            engine.step3_latch_dts_state(50, &tx, &rx),
            Err(DistributedTemperatureSensingError::NonMonotonicEpoch {
                last_epoch: 50,
                proposed: 50
            })
        ));

        // 14. Endpoint collision in Step 3
        assert!(matches!(
            engine.step3_latch_dts_state(51, &tx, &tx),
            Err(DistributedTemperatureSensingError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_distributed_temperature_sensing_16_point_tamper_matrix() {
        let tx = make_test_dts_node(0x33);
        let rx = make_test_dts_node(0x44);
        let mut engine = DistributedTemperatureSensingEngine::new(200);
        let cal = generate_calibrations(8);
        let tele = generate_telemetry(8);

        let (_desc, wire) = engine
            .execute_full_dts_lifecycle(1, &cal, &tele, 201, &tx, &rx)
            .expect("should produce valid wire descriptor");

        let tamper_offsets: [usize; 16] = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // evaluated_segment_count
            16,  // mean_fiber_length_meters
            20,  // mean_spatial_resolution_mm
            24,  // mean_raman_pump_wavelength_nm
            28,  // mean_anti_stokes_ratio_permille
            32,  // mean_temperature_reading_millikelvin
            36,  // mean_temperature_uncertainty_millikelvin
            48,  // tx_master
            80,  // rx_target
            112, // fiber_calibration_merkle_root
            208, // keyed_blake3_mac
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                DistributedTemperatureSensingDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at byte offset {offset} must be rejected by parser or MAC verification"
            );
        }
    }
}
