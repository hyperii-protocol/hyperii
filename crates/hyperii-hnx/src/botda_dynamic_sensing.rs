#![forbid(unsafe_code)]
//! # Stage 190: Brillouin Optical Time-Domain Analysis (BOTDA) Distributed Dynamic Acoustic/Strain Sensing Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-390: Distributed Brillouin Optical Time-Domain Sensing Interfaces
//! - ADR-421: Brillouin Optical Time-Domain Analysis (BOTDA) Distributed Dynamic Acoustic/Strain Sensing Mesh Engine (Stage 190)
//! - IETF draft-hyperii-core-protocol-03: Section 9.190 (Stage 190 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 190 BOTDA Dynamic Sensing Wire Descriptor (`HBDA` in ASCII).
pub const BOTDA_DYNAMIC_SENSING_MAGIC: [u8; 4] = [0x48, 0x42, 0x44, 0x41];

/// Wire protocol version for Stage 190 BOTDA Dynamic Sensing Engine.
pub const BOTDA_DYNAMIC_SENSING_VERSION: u8 = 1;

/// Exact wire length for Stage 190 Canonical Wire Descriptor (240 bytes).
pub const BOTDA_DYNAMIC_SENSING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 190 BLAKE3 MAC verification.
pub const DOMAIN_BOTDA_DYNAMIC_SENSING_STR: &str = "HYPERII-V3-BOTDA-DYNAMIC-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_BOTDA_OPTICAL_LOOP_CALIBRATED: u8 = 0x01;
pub const FLAG_BOTDA_BRILLOUIN_GAIN_MEASURED: u8 = 0x02;
pub const FLAG_BOTDA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_BOTDA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_BOTDA_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// High-sampling-rate dynamic acoustic and high-frequency strain BOTDA mesh.
pub const PROFILE_HIGH_SAMPLING_RATE_DYNAMIC_STRAIN_BOTDA: u16 = 1;

/// Subsea intercontinental optical fiber cable seismic acoustic BOTDA mesh.
pub const PROFILE_SUBSEA_INTERCONTINENTAL_CABLE_SEISMIC_BOTDA: u16 = 2;

/// Differential pulse-width pair (DPP) sub-meter ultra-high spatial resolution BOTDA.
pub const PROFILE_DIFFERENTIAL_PUMP_PULSE_SUB_METER_RESOLUTION_BOTDA: u16 = 3;

/// Phase-coded long-range distributed Brillouin amplification and pump replenishment BOTDA.
pub const PROFILE_PHASE_CODED_LONG_RANGE_BRILLOUIN_AMPLIFICATION_BOTDA: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber sections (1 section).
pub const MIN_BOTDA_SECTION_COUNT: u32 = 1;
/// Maximum allowable evaluated fiber sections (4,096 sections).
pub const MAX_BOTDA_SECTION_COUNT: u32 = 4_096;

/// Minimum sensing fiber length in meters (50 m).
pub const MIN_BOTDA_FIBER_LENGTH_METERS: u32 = 50;
/// Maximum sensing fiber length in meters (250,000 m = 250 km).
pub const MAX_BOTDA_FIBER_LENGTH_METERS: u32 = 250_000;

/// Minimum Brillouin frequency shift in MHz (9,000 MHz = 9 GHz).
pub const MIN_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ: u32 = 9_000;
/// Maximum Brillouin frequency shift in MHz (13,000 MHz = 13 GHz).
pub const MAX_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ: u32 = 13_000;

/// Minimum pump-probe optical frequency offset in MHz (9,000 MHz = 9 GHz).
pub const MIN_BOTDA_PUMP_PROBE_OFFSET_MHZ: u32 = 9_000;
/// Maximum pump-probe optical frequency offset in MHz (13,000 MHz = 13 GHz).
pub const MAX_BOTDA_PUMP_PROBE_OFFSET_MHZ: u32 = 13_000;

/// Minimum Brillouin gain spectrum full-width at half-maximum (FWHM) in MHz (10 MHz).
pub const MIN_BOTDA_GAIN_SPECTRUM_FWHM_MHZ: u32 = 10;
/// Maximum Brillouin gain spectrum full-width at half-maximum (FWHM) in MHz (150 MHz).
pub const MAX_BOTDA_GAIN_SPECTRUM_FWHM_MHZ: u32 = 150;

/// Minimum measured strain in microstrain (1 με).
pub const MIN_BOTDA_MEASURED_STRAIN_MICROSTRAIN: u32 = 1;
/// Maximum measured strain in microstrain (50,000 με = 5% elongation).
pub const MAX_BOTDA_MEASURED_STRAIN_MICROSTRAIN: u32 = 50_000;

/// Minimum strain measurement uncertainty in microstrain (1 με).
pub const MIN_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN: u32 = 1;
/// Maximum strain measurement uncertainty in microstrain (1,000 με).
pub const MAX_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN: u32 = 1_000;

/// Maximum allowable execution latency for Stage 190 operations (10.0 ms = 10,000,000 ns).
pub const MAX_BOTDA_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 190 BOTDA Dynamic Sensing Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotdaDynamicSensingError {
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
    FiberLengthOutOfBounds {
        length_meters: u32,
    },
    BrillouinFrequencyShiftOutOfBounds {
        bfs_mhz: u32,
    },
    PumpProbeOffsetOutOfBounds {
        offset_mhz: u32,
    },
    GainSpectrumFwhmOutOfBounds {
        fwhm_mhz: u32,
    },
    MeasuredStrainOutOfBounds {
        strain_ue: u32,
    },
    StrainUncertaintyOutOfBounds {
        uncertainty_ue: u32,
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

impl fmt::Display for BotdaDynamicSensingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "BOTDA wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid BOTDA magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported BOTDA wire version: {version} (expected {BOTDA_DYNAMIC_SENSING_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete BOTDA lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_BOTDA_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid BOTDA profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::SectionCountOutOfBounds { count } => {
                write!(
                    f,
                    "BOTDA evaluated section count {count} out of bounds ({MIN_BOTDA_SECTION_COUNT}..={MAX_BOTDA_SECTION_COUNT})"
                )
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(
                    f,
                    "Fiber length {length_meters} m out of bounds ({MIN_BOTDA_FIBER_LENGTH_METERS}..={MAX_BOTDA_FIBER_LENGTH_METERS})"
                )
            }
            Self::BrillouinFrequencyShiftOutOfBounds { bfs_mhz } => {
                write!(
                    f,
                    "Brillouin frequency shift {bfs_mhz} MHz out of bounds ({MIN_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ}..={MAX_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ})"
                )
            }
            Self::PumpProbeOffsetOutOfBounds { offset_mhz } => {
                write!(
                    f,
                    "Pump-probe offset {offset_mhz} MHz out of bounds ({MIN_BOTDA_PUMP_PROBE_OFFSET_MHZ}..={MAX_BOTDA_PUMP_PROBE_OFFSET_MHZ})"
                )
            }
            Self::GainSpectrumFwhmOutOfBounds { fwhm_mhz } => {
                write!(
                    f,
                    "Gain spectrum FWHM {fwhm_mhz} MHz out of bounds ({MIN_BOTDA_GAIN_SPECTRUM_FWHM_MHZ}..={MAX_BOTDA_GAIN_SPECTRUM_FWHM_MHZ})"
                )
            }
            Self::MeasuredStrainOutOfBounds { strain_ue } => {
                write!(
                    f,
                    "Measured strain {strain_ue} με out of bounds ({MIN_BOTDA_MEASURED_STRAIN_MICROSTRAIN}..={MAX_BOTDA_MEASURED_STRAIN_MICROSTRAIN})"
                )
            }
            Self::StrainUncertaintyOutOfBounds { uncertainty_ue } => {
                write!(
                    f,
                    "Strain uncertainty {uncertainty_ue} με out of bounds ({MIN_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN}..={MAX_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "BOTDA optical loop calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "BOTDA Brillouin gain telemetry entries set cannot be empty"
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
                    "BOTDA execution latency {latency_ns} ns exceeded budget of {MAX_BOTDA_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for BOTDA descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid BOTDA lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for BotdaDynamicSensingError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual sensing fiber section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BotdaOpticalLoopCalibrationEntry {
    pub section_index: u32,
    pub fiber_length_meters: u32,
    pub brillouin_frequency_shift_mhz: u32,
    pub pump_probe_offset_mhz: u32,
}

/// Brillouin gain telemetry entry for distributed acoustic/strain sensing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BotdaBrillouinGainTelemetryEntry {
    pub section_index: u32,
    pub gain_spectrum_fwhm_mhz: u32,
    pub measured_strain_microstrain: u32,
    pub strain_uncertainty_microstrain: u32,
}

/// Canonical 240-byte wire descriptor for Stage 190 BOTDA Dynamic Sensing Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BotdaDynamicSensingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_section_count: u32,
    pub mean_fiber_length_meters: u32,
    pub mean_brillouin_frequency_shift_mhz: u32,
    pub mean_pump_probe_offset_mhz: u32,
    pub mean_gain_spectrum_fwhm_mhz: u32,
    pub mean_measured_strain_microstrain: u32,
    pub mean_strain_uncertainty_microstrain: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub loop_calibration_merkle_root: [u8; 32],
    pub brillouin_gain_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl BotdaDynamicSensingDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; BOTDA_DYNAMIC_SENSING_WIRE_LEN] {
        let mut bytes = [0u8; BOTDA_DYNAMIC_SENSING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_section_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_fiber_length_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_brillouin_frequency_shift_mhz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_pump_probe_offset_mhz.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_gain_spectrum_fwhm_mhz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_measured_strain_microstrain.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_strain_uncertainty_microstrain.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.loop_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.brillouin_gain_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_BOTDA_DYNAMIC_SENSING_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BotdaDynamicSensingError> {
        if bytes.len() != BOTDA_DYNAMIC_SENSING_WIRE_LEN {
            return Err(BotdaDynamicSensingError::InvalidWireLength {
                expected: BOTDA_DYNAMIC_SENSING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != BOTDA_DYNAMIC_SENSING_MAGIC {
            return Err(BotdaDynamicSensingError::InvalidMagic {
                expected: BOTDA_DYNAMIC_SENSING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != BOTDA_DYNAMIC_SENSING_VERSION {
            return Err(BotdaDynamicSensingError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_BOTDA_STAGES {
            return Err(BotdaDynamicSensingError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(BotdaDynamicSensingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_section_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_BOTDA_SECTION_COUNT..=MAX_BOTDA_SECTION_COUNT).contains(&evaluated_section_count) {
            return Err(BotdaDynamicSensingError::SectionCountOutOfBounds {
                count: evaluated_section_count,
            });
        }

        let mean_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_BOTDA_FIBER_LENGTH_METERS..=MAX_BOTDA_FIBER_LENGTH_METERS)
            .contains(&mean_fiber_length_meters)
        {
            return Err(BotdaDynamicSensingError::FiberLengthOutOfBounds {
                length_meters: mean_fiber_length_meters,
            });
        }

        let mean_brillouin_frequency_shift_mhz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ..=MAX_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ)
            .contains(&mean_brillouin_frequency_shift_mhz)
        {
            return Err(
                BotdaDynamicSensingError::BrillouinFrequencyShiftOutOfBounds {
                    bfs_mhz: mean_brillouin_frequency_shift_mhz,
                },
            );
        }

        let mean_pump_probe_offset_mhz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_BOTDA_PUMP_PROBE_OFFSET_MHZ..=MAX_BOTDA_PUMP_PROBE_OFFSET_MHZ)
            .contains(&mean_pump_probe_offset_mhz)
        {
            return Err(BotdaDynamicSensingError::PumpProbeOffsetOutOfBounds {
                offset_mhz: mean_pump_probe_offset_mhz,
            });
        }

        let mean_gain_spectrum_fwhm_mhz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_BOTDA_GAIN_SPECTRUM_FWHM_MHZ..=MAX_BOTDA_GAIN_SPECTRUM_FWHM_MHZ)
            .contains(&mean_gain_spectrum_fwhm_mhz)
        {
            return Err(BotdaDynamicSensingError::GainSpectrumFwhmOutOfBounds {
                fwhm_mhz: mean_gain_spectrum_fwhm_mhz,
            });
        }

        let mean_measured_strain_microstrain =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_BOTDA_MEASURED_STRAIN_MICROSTRAIN..=MAX_BOTDA_MEASURED_STRAIN_MICROSTRAIN)
            .contains(&mean_measured_strain_microstrain)
        {
            return Err(BotdaDynamicSensingError::MeasuredStrainOutOfBounds {
                strain_ue: mean_measured_strain_microstrain,
            });
        }

        let mean_strain_uncertainty_microstrain =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN..=MAX_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN)
            .contains(&mean_strain_uncertainty_microstrain)
        {
            return Err(BotdaDynamicSensingError::StrainUncertaintyOutOfBounds {
                uncertainty_ue: mean_strain_uncertainty_microstrain,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_BOTDA_LATENCY_NS {
            return Err(BotdaDynamicSensingError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(BotdaDynamicSensingError::EndpointIdentityCollision);
        }

        let mut loop_calibration_merkle_root = [0u8; 32];
        loop_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut brillouin_gain_telemetry_digest = [0u8; 32];
        brillouin_gain_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_section_count,
            mean_fiber_length_meters,
            mean_brillouin_frequency_shift_mhz,
            mean_pump_probe_offset_mhz,
            mean_gain_spectrum_fwhm_mhz,
            mean_measured_strain_microstrain,
            mean_strain_uncertainty_microstrain,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            loop_calibration_merkle_root,
            brillouin_gain_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(BotdaDynamicSensingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 190 BOTDA Dynamic Sensing Engine.
#[derive(Debug, Clone)]
pub struct BotdaDynamicSensingEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    evaluated_section_count: u32,
    mean_fiber_length_meters: u32,
    mean_brillouin_frequency_shift_mhz: u32,
    mean_pump_probe_offset_mhz: u32,
    mean_gain_spectrum_fwhm_mhz: u32,
    mean_measured_strain_microstrain: u32,
    mean_strain_uncertainty_microstrain: u32,
}

impl BotdaDynamicSensingEngine {
    /// Instantiates a new BOTDA Dynamic Sensing engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            evaluated_section_count: 0,
            mean_fiber_length_meters: 0,
            mean_brillouin_frequency_shift_mhz: 0,
            mean_pump_probe_offset_mhz: 0,
            mean_gain_spectrum_fwhm_mhz: 0,
            mean_measured_strain_microstrain: 0,
            mean_strain_uncertainty_microstrain: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate optical loop fiber sections, lengths, baseline BFS, and pump-probe offsets.
    pub fn step1_calibrate_optical_loop(
        &mut self,
        profile_id: u16,
        calibrations: &[BotdaOpticalLoopCalibrationEntry],
    ) -> Result<[u8; 32], BotdaDynamicSensingError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(BotdaDynamicSensingError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(BotdaDynamicSensingError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_BOTDA_SECTION_COUNT as usize {
            return Err(BotdaDynamicSensingError::SectionCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_len: u64 = 0;
        let mut sum_bfs: u64 = 0;
        let mut sum_offset: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.section_index != idx as u32 {
                return Err(BotdaDynamicSensingError::SectionCountOutOfBounds {
                    count: c.section_index,
                });
            }
            if !(MIN_BOTDA_FIBER_LENGTH_METERS..=MAX_BOTDA_FIBER_LENGTH_METERS)
                .contains(&c.fiber_length_meters)
            {
                return Err(BotdaDynamicSensingError::FiberLengthOutOfBounds {
                    length_meters: c.fiber_length_meters,
                });
            }
            if !(MIN_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ..=MAX_BOTDA_BRILLOUIN_FREQUENCY_SHIFT_MHZ)
                .contains(&c.brillouin_frequency_shift_mhz)
            {
                return Err(
                    BotdaDynamicSensingError::BrillouinFrequencyShiftOutOfBounds {
                        bfs_mhz: c.brillouin_frequency_shift_mhz,
                    },
                );
            }
            if !(MIN_BOTDA_PUMP_PROBE_OFFSET_MHZ..=MAX_BOTDA_PUMP_PROBE_OFFSET_MHZ)
                .contains(&c.pump_probe_offset_mhz)
            {
                return Err(BotdaDynamicSensingError::PumpProbeOffsetOutOfBounds {
                    offset_mhz: c.pump_probe_offset_mhz,
                });
            }

            sum_len += c.fiber_length_meters as u64;
            sum_bfs += c.brillouin_frequency_shift_mhz as u64;
            sum_offset += c.pump_probe_offset_mhz as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-BOTDA-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.section_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.fiber_length_meters.to_le_bytes());
            leaf_data.extend_from_slice(&c.brillouin_frequency_shift_mhz.to_le_bytes());
            leaf_data.extend_from_slice(&c.pump_probe_offset_mhz.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.evaluated_section_count = n as u32;
        self.mean_fiber_length_meters = (sum_len / n as u64) as u32;
        self.mean_brillouin_frequency_shift_mhz = (sum_bfs / n as u64) as u32;
        self.mean_pump_probe_offset_mhz = (sum_offset / n as u64) as u32;

        let root = compute_botda_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_BOTDA_OPTICAL_LOOP_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure Brillouin gain spectrum FWHM, dynamic strain, and strain uncertainty.
    pub fn step2_measure_brillouin_gain(
        &mut self,
        telemetry: &[BotdaBrillouinGainTelemetryEntry],
    ) -> Result<[u8; 32], BotdaDynamicSensingError> {
        if self.lifecycle_flags & FLAG_BOTDA_OPTICAL_LOOP_CALIBRATED == 0 {
            return Err(BotdaDynamicSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_BOTDA_OPTICAL_LOOP_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(BotdaDynamicSensingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_section_count as usize {
            return Err(BotdaDynamicSensingError::MismatchedEntryCount {
                cal_count: self.evaluated_section_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_fwhm: u64 = 0;
        let mut sum_strain: u64 = 0;
        let mut sum_unc: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-BOTDA-BRILLOUIN-GAIN-TELEMETRY-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.section_index != idx as u32 {
                return Err(BotdaDynamicSensingError::SectionCountOutOfBounds {
                    count: t.section_index,
                });
            }
            if !(MIN_BOTDA_GAIN_SPECTRUM_FWHM_MHZ..=MAX_BOTDA_GAIN_SPECTRUM_FWHM_MHZ)
                .contains(&t.gain_spectrum_fwhm_mhz)
            {
                return Err(BotdaDynamicSensingError::GainSpectrumFwhmOutOfBounds {
                    fwhm_mhz: t.gain_spectrum_fwhm_mhz,
                });
            }
            if !(MIN_BOTDA_MEASURED_STRAIN_MICROSTRAIN..=MAX_BOTDA_MEASURED_STRAIN_MICROSTRAIN)
                .contains(&t.measured_strain_microstrain)
            {
                return Err(BotdaDynamicSensingError::MeasuredStrainOutOfBounds {
                    strain_ue: t.measured_strain_microstrain,
                });
            }
            if !(MIN_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN
                ..=MAX_BOTDA_STRAIN_UNCERTAINTY_MICROSTRAIN)
                .contains(&t.strain_uncertainty_microstrain)
            {
                return Err(BotdaDynamicSensingError::StrainUncertaintyOutOfBounds {
                    uncertainty_ue: t.strain_uncertainty_microstrain,
                });
            }

            sum_fwhm += t.gain_spectrum_fwhm_mhz as u64;
            sum_strain += t.measured_strain_microstrain as u64;
            sum_unc += t.strain_uncertainty_microstrain as u64;

            msg.extend_from_slice(&t.section_index.to_le_bytes());
            msg.extend_from_slice(&t.gain_spectrum_fwhm_mhz.to_le_bytes());
            msg.extend_from_slice(&t.measured_strain_microstrain.to_le_bytes());
            msg.extend_from_slice(&t.strain_uncertainty_microstrain.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_gain_spectrum_fwhm_mhz = (sum_fwhm / n as u64) as u32;
        self.mean_measured_strain_microstrain = (sum_strain / n as u64) as u32;
        self.mean_strain_uncertainty_microstrain = (sum_unc / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_BOTDA_BRILLOUIN_GAIN_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_botda_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            BotdaDynamicSensingDescriptor,
            [u8; BOTDA_DYNAMIC_SENSING_WIRE_LEN],
        ),
        BotdaDynamicSensingError,
    > {
        if self.lifecycle_flags & FLAG_BOTDA_BRILLOUIN_GAIN_MEASURED == 0 {
            return Err(BotdaDynamicSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_BOTDA_BRILLOUIN_GAIN_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(BotdaDynamicSensingError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(BotdaDynamicSensingError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_BOTDA_LATENCY_NS {
            return Err(BotdaDynamicSensingError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-BOTDA-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_BOTDA_STATE_LATCHED | FLAG_BOTDA_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = BotdaDynamicSensingDescriptor {
            magic: BOTDA_DYNAMIC_SENSING_MAGIC,
            version: BOTDA_DYNAMIC_SENSING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_section_count: self.evaluated_section_count,
            mean_fiber_length_meters: self.mean_fiber_length_meters,
            mean_brillouin_frequency_shift_mhz: self.mean_brillouin_frequency_shift_mhz,
            mean_pump_probe_offset_mhz: self.mean_pump_probe_offset_mhz,
            mean_gain_spectrum_fwhm_mhz: self.mean_gain_spectrum_fwhm_mhz,
            mean_measured_strain_microstrain: self.mean_measured_strain_microstrain,
            mean_strain_uncertainty_microstrain: self.mean_strain_uncertainty_microstrain,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            loop_calibration_merkle_root: self.calibration_merkle_root,
            brillouin_gain_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_botda_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[BotdaOpticalLoopCalibrationEntry],
        telemetry: &[BotdaBrillouinGainTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            BotdaDynamicSensingDescriptor,
            [u8; BOTDA_DYNAMIC_SENSING_WIRE_LEN],
        ),
        BotdaDynamicSensingError,
    > {
        self.step1_calibrate_optical_loop(profile_id, calibrations)?;
        self.step2_measure_brillouin_gain(telemetry)?;
        self.step3_latch_botda_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_botda_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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
pub fn make_test_botda_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x42; // 'B'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_botda_dynamic_sensing_mac(
    desc: &BotdaDynamicSensingDescriptor,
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

    fn generate_calibrations(count: usize) -> Vec<BotdaOpticalLoopCalibrationEntry> {
        (0..count)
            .map(|i| BotdaOpticalLoopCalibrationEntry {
                section_index: i as u32,
                fiber_length_meters: 500 + ((i % 50) as u32) * 20,
                brillouin_frequency_shift_mhz: 10_800 + ((i % 20) as u32) * 5,
                pump_probe_offset_mhz: 10_800 + ((i % 15) as u32) * 5,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<BotdaBrillouinGainTelemetryEntry> {
        (0..count)
            .map(|i| BotdaBrillouinGainTelemetryEntry {
                section_index: i as u32,
                gain_spectrum_fwhm_mhz: 30 + ((i % 20) as u32),
                measured_strain_microstrain: 1_200 + ((i % 50) as u32) * 10,
                strain_uncertainty_microstrain: 5 + ((i % 10) as u32),
            })
            .collect()
    }

    #[test]
    fn test_botda_dynamic_sensing_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(
            std::mem::size_of::<BotdaDynamicSensingDescriptor>(),
            BOTDA_DYNAMIC_SENSING_WIRE_LEN
        );

        let tx = make_test_botda_node(0xAA);
        let rx = make_test_botda_node(0xBB);

        for profile in 1..=4 {
            let mut engine = BotdaDynamicSensingEngine::new(100);
            let cal = generate_calibrations(16);
            let tele = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_botda_lifecycle(profile, &cal, &tele, 101, &tx, &rx)
                .expect("full lifecycle should succeed");

            assert_eq!(wire.len(), BOTDA_DYNAMIC_SENSING_WIRE_LEN);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.epoch, 101);
            assert_eq!(desc.evaluated_section_count, 16);
            assert_eq!(desc.flags, FLAG_ALL_BOTDA_STAGES);

            let decoded = BotdaDynamicSensingDescriptor::from_wire_bytes(&wire)
                .expect("wire roundtrip decoding should succeed");
            assert_eq!(decoded, desc);
        }
    }

    #[test]
    fn test_botda_dynamic_sensing_bounds_and_validations() {
        let tx = make_test_botda_node(0x11);
        let rx = make_test_botda_node(0x22);

        // 1. Invalid profile ID
        let mut engine = BotdaDynamicSensingEngine::new(10);
        let cal = generate_calibrations(5);
        assert!(matches!(
            engine.step1_calibrate_optical_loop(5, &cal),
            Err(BotdaDynamicSensingError::InvalidProfileId { profile_id: 5 })
        ));

        // 2. Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_optical_loop(1, &[]),
            Err(BotdaDynamicSensingError::EmptyCalibrationEntries)
        ));

        // 3. Calibration bounds: section out of order
        let mut bad_cal = generate_calibrations(3);
        bad_cal[1].section_index = 99;
        assert!(matches!(
            engine.step1_calibrate_optical_loop(1, &bad_cal),
            Err(BotdaDynamicSensingError::SectionCountOutOfBounds { count: 99 })
        ));

        // 4. Fiber length out of bounds
        let mut bad_cal_len = generate_calibrations(2);
        bad_cal_len[0].fiber_length_meters = 20; // below min 50
        assert!(matches!(
            engine.step1_calibrate_optical_loop(1, &bad_cal_len),
            Err(BotdaDynamicSensingError::FiberLengthOutOfBounds { length_meters: 20 })
        ));

        // 5. Brillouin frequency shift out of bounds
        let mut bad_cal_bfs = generate_calibrations(2);
        bad_cal_bfs[0].brillouin_frequency_shift_mhz = 8_000; // below min 9,000
        assert!(matches!(
            engine.step1_calibrate_optical_loop(1, &bad_cal_bfs),
            Err(BotdaDynamicSensingError::BrillouinFrequencyShiftOutOfBounds { bfs_mhz: 8_000 })
        ));

        // 6. Pump-probe offset out of bounds
        let mut bad_cal_offset = generate_calibrations(2);
        bad_cal_offset[0].pump_probe_offset_mhz = 14_000; // above max 13,000
        assert!(matches!(
            engine.step1_calibrate_optical_loop(1, &bad_cal_offset),
            Err(BotdaDynamicSensingError::PumpProbeOffsetOutOfBounds { offset_mhz: 14_000 })
        ));

        // Valid Step 1
        let mut engine = BotdaDynamicSensingEngine::new(50);
        let good_cal = generate_calibrations(4);
        assert!(engine.step1_calibrate_optical_loop(1, &good_cal).is_ok());

        // 7. Step 2 before Step 1 check on a fresh engine
        let mut fresh = BotdaDynamicSensingEngine::new(10);
        let tele = generate_telemetry(4);
        assert!(matches!(
            fresh.step2_measure_brillouin_gain(&tele),
            Err(BotdaDynamicSensingError::InvalidLifecycleOrder { .. })
        ));

        // 8. Empty telemetry
        assert!(matches!(
            engine.step2_measure_brillouin_gain(&[]),
            Err(BotdaDynamicSensingError::EmptyTelemetryEntries)
        ));

        // 9. Mismatched entry count
        let mismatch_tele = generate_telemetry(3);
        assert!(matches!(
            engine.step2_measure_brillouin_gain(&mismatch_tele),
            Err(BotdaDynamicSensingError::MismatchedEntryCount {
                cal_count: 4,
                tele_count: 3
            })
        ));

        // 10. Gain spectrum FWHM out of bounds
        let mut bad_tele_fwhm = generate_telemetry(4);
        bad_tele_fwhm[0].gain_spectrum_fwhm_mhz = 5; // below min 10
        assert!(matches!(
            engine.step2_measure_brillouin_gain(&bad_tele_fwhm),
            Err(BotdaDynamicSensingError::GainSpectrumFwhmOutOfBounds { fwhm_mhz: 5 })
        ));

        // 11. Measured strain out of bounds
        let mut bad_tele_strain = generate_telemetry(4);
        bad_tele_strain[0].measured_strain_microstrain = 60_000; // above max 50_000
        assert!(matches!(
            engine.step2_measure_brillouin_gain(&bad_tele_strain),
            Err(BotdaDynamicSensingError::MeasuredStrainOutOfBounds { strain_ue: 60_000 })
        ));

        // 12. Strain uncertainty out of bounds
        let mut bad_tele_unc = generate_telemetry(4);
        bad_tele_unc[0].strain_uncertainty_microstrain = 2_000; // above max 1,000
        assert!(matches!(
            engine.step2_measure_brillouin_gain(&bad_tele_unc),
            Err(BotdaDynamicSensingError::StrainUncertaintyOutOfBounds {
                uncertainty_ue: 2_000
            })
        ));

        // Valid Step 2
        let good_tele = generate_telemetry(4);
        assert!(engine.step2_measure_brillouin_gain(&good_tele).is_ok());

        // 13. Non-monotonic epoch in Step 3
        assert!(matches!(
            engine.step3_latch_botda_state(50, &tx, &rx),
            Err(BotdaDynamicSensingError::NonMonotonicEpoch {
                last_epoch: 50,
                proposed: 50
            })
        ));

        // 14. Endpoint collision in Step 3
        assert!(matches!(
            engine.step3_latch_botda_state(51, &tx, &tx),
            Err(BotdaDynamicSensingError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_botda_dynamic_sensing_16_point_tamper_matrix() {
        let tx = make_test_botda_node(0x33);
        let rx = make_test_botda_node(0x44);
        let mut engine = BotdaDynamicSensingEngine::new(200);
        let cal = generate_calibrations(8);
        let tele = generate_telemetry(8);

        let (_desc, wire) = engine
            .execute_full_botda_lifecycle(1, &cal, &tele, 201, &tx, &rx)
            .expect("should produce valid wire descriptor");

        let tamper_offsets: [usize; 16] = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // evaluated_section_count
            16,  // mean_fiber_length_meters
            20,  // mean_brillouin_frequency_shift_mhz
            24,  // mean_pump_probe_offset_mhz
            28,  // mean_gain_spectrum_fwhm_mhz
            32,  // mean_measured_strain_microstrain
            36,  // mean_strain_uncertainty_microstrain
            48,  // tx_master
            80,  // rx_target
            112, // loop_calibration_merkle_root
            208, // keyed_blake3_mac
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                BotdaDynamicSensingDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at byte offset {offset} must be rejected by parser or MAC verification"
            );
        }
    }
}
