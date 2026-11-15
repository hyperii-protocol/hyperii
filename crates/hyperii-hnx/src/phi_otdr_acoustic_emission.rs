#![forbid(unsafe_code)]
//! # Stage 194: Phase-Sensitive Optical Time-Domain Reflectometry (Φ-OTDR) High-Frequency Acoustic Emission & Transient Localization Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Phase-Sensitive Optical Time-Domain Reflectometry Acoustic Emission Interfaces
//! - ADR-425: Phase-Sensitive Optical Time-Domain Reflectometry (Φ-OTDR) High-Frequency Acoustic Emission & Transient Localization Mesh Engine (Stage 194)
//! - IETF draft-hyperii-core-protocol-03: Section 9.194 (Stage 194 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 194 HPOA Acoustic Emission Wire Descriptor (`HPOA` in ASCII).
pub const HPOA_ACOUSTIC_EMISSION_MAGIC: [u8; 4] = [0x48, 0x50, 0x4F, 0x41];

/// Wire protocol version for Stage 194 HPOA Acoustic Emission Engine.
pub const HPOA_ACOUSTIC_EMISSION_VERSION: u8 = 1;

/// Exact wire length for Stage 194 Canonical Wire Descriptor (240 bytes).
pub const HPOA_ACOUSTIC_EMISSION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 194 BLAKE3 MAC verification.
pub const DOMAIN_HPOA_ACOUSTIC_EMISSION_STR: &str = "HYPERII-V3-PHI-OTDR-ACOUSTIC-EMISSION-V1";

/// Stage lifecycle flags.
pub const FLAG_HPOA_INTERFEROMETER_CALIBRATED: u8 = 0x01;
pub const FLAG_HPOA_ACOUSTIC_TRANSIENT_MEASURED: u8 = 0x02;
pub const FLAG_HPOA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HPOA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HPOA_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// High-frequency ultrasonic acoustic emission Φ-OTDR profile.
pub const PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR: u16 = 1;

/// Pipeline transient rupture wavefront localization profile.
pub const PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION: u16 = 2;

/// Surface acoustic wave intrusion interferometric mesh profile.
pub const PROFILE_SURFACE_ACOUSTIC_WAVE_INTRUSION_INTERFEROMETRIC_MESH: u16 = 3;

/// Rail transit wheel flat dynamic impact Φ-OTDR profile.
pub const PROFILE_RAIL_TRANSIT_WHEEL_FLAT_DYNAMIC_IMPACT_OTDR: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber sensing segments (1 segment).
pub const MIN_HPOA_SEGMENT_COUNT: u32 = 1;
/// Maximum allowable evaluated fiber sensing segments (1,000 segments).
pub const MAX_HPOA_SEGMENT_COUNT: u32 = 1_000;

/// Minimum sensing fiber length in meters (100 m).
pub const MIN_HPOA_FIBER_LENGTH_METERS: u32 = 100;
/// Maximum sensing fiber length in meters (200,000 m = 200 km).
pub const MAX_HPOA_FIBER_LENGTH_METERS: u32 = 200_000;

/// Minimum acoustic sampling rate in kHz (1 kHz).
pub const MIN_HPOA_ACOUSTIC_SAMPLING_KHZ: u32 = 1;
/// Maximum acoustic sampling rate in kHz (5,000 kHz = 5 MHz).
pub const MAX_HPOA_ACOUSTIC_SAMPLING_KHZ: u32 = 5_000;

/// Minimum spatial resolution in centimeters (5 cm).
pub const MIN_HPOA_SPATIAL_RESOLUTION_CM: u32 = 5;
/// Maximum spatial resolution in centimeters (2,000 cm = 20 m).
pub const MAX_HPOA_SPATIAL_RESOLUTION_CM: u32 = 2_000;

/// Minimum dynamic strain resolution in picostrain (10 pε).
pub const MIN_HPOA_STRAIN_RESOLUTION_PICOSTRAIN: u32 = 10;
/// Maximum dynamic strain resolution in picostrain (50,000 pε).
pub const MAX_HPOA_STRAIN_RESOLUTION_PICOSTRAIN: u32 = 50_000;

/// Minimum acoustic event peak frequency in Hz (20 Hz).
pub const MIN_HPOA_ACOUSTIC_FREQ_PEAK_HZ: u32 = 20;
/// Maximum acoustic event peak frequency in Hz (2,000,000 Hz = 2 MHz).
pub const MAX_HPOA_ACOUSTIC_FREQ_PEAK_HZ: u32 = 2_000_000;

/// Minimum signal-to-noise ratio scaled by 10 (50 = 5.0 dB).
pub const MIN_HPOA_SNR_SCALED: u32 = 50;
/// Maximum signal-to-noise ratio scaled by 10 (800 = 80.0 dB).
pub const MAX_HPOA_SNR_SCALED: u32 = 800;

/// Maximum allowable execution latency for Stage 194 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HPOA_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 194 HPOA Acoustic Emission Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HpoaAcousticEmissionError {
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
    SamplingRateOutOfBounds {
        rate_khz: u32,
    },
    SpatialResolutionOutOfBounds {
        resolution_cm: u32,
    },
    StrainResolutionOutOfBounds {
        strain_picostrain: u32,
    },
    AcousticFrequencyOutOfBounds {
        frequency_hz: u32,
    },
    SignalToNoiseRatioOutOfBounds {
        snr_scaled: u32,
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

impl fmt::Display for HpoaAcousticEmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HPOA wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HPOA magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HPOA wire version: {version} (expected {HPOA_ACOUSTIC_EMISSION_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HPOA lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HPOA_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HPOA profile ID: {profile_id} (allowed: 1..=4)")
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
                    "HPOA evaluated segment count {count} out of bounds ({MIN_HPOA_SEGMENT_COUNT}..={MAX_HPOA_SEGMENT_COUNT})"
                )
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(
                    f,
                    "Sensing fiber length {length_meters} m out of bounds ({MIN_HPOA_FIBER_LENGTH_METERS}..={MAX_HPOA_FIBER_LENGTH_METERS})"
                )
            }
            Self::SamplingRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "Acoustic sampling rate {rate_khz} kHz out of bounds ({MIN_HPOA_ACOUSTIC_SAMPLING_KHZ}..={MAX_HPOA_ACOUSTIC_SAMPLING_KHZ})"
                )
            }
            Self::SpatialResolutionOutOfBounds { resolution_cm } => {
                write!(
                    f,
                    "Spatial resolution {resolution_cm} cm out of bounds ({MIN_HPOA_SPATIAL_RESOLUTION_CM}..={MAX_HPOA_SPATIAL_RESOLUTION_CM})"
                )
            }
            Self::StrainResolutionOutOfBounds { strain_picostrain } => {
                write!(
                    f,
                    "Strain resolution {strain_picostrain} pε out of bounds ({MIN_HPOA_STRAIN_RESOLUTION_PICOSTRAIN}..={MAX_HPOA_STRAIN_RESOLUTION_PICOSTRAIN})"
                )
            }
            Self::AcousticFrequencyOutOfBounds { frequency_hz } => {
                write!(
                    f,
                    "Acoustic frequency {frequency_hz} Hz out of bounds ({MIN_HPOA_ACOUSTIC_FREQ_PEAK_HZ}..={MAX_HPOA_ACOUSTIC_FREQ_PEAK_HZ})"
                )
            }
            Self::SignalToNoiseRatioOutOfBounds { snr_scaled } => {
                write!(
                    f,
                    "Signal-to-noise ratio {snr_scaled} (scaled by 10) out of bounds ({MIN_HPOA_SNR_SCALED}..={MAX_HPOA_SNR_SCALED})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HPOA interferometer calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HPOA acoustic transient telemetry entries set cannot be empty"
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
                    "HPOA execution latency {latency_ns} ns exceeded budget of {MAX_HPOA_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HPOA descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HPOA lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HpoaAcousticEmissionError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual fiber segment interferometer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpoaInterferometerCalibrationEntry {
    pub segment_index: u32,
    pub sensing_fiber_length_meters: u32,
    pub acoustic_sampling_rate_khz: u32,
    pub spatial_resolution_cm: u32,
}

/// Telemetry measurement for acoustic transients and high-frequency emissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HpoaAcousticTransientTelemetryEntry {
    pub segment_index: u32,
    pub strain_resolution_picostrain: u32,
    pub acoustic_frequency_peak_hz: u32,
    pub signal_to_noise_ratio_scaled: u32,
}

/// Canonical 240-byte wire descriptor for Stage 194 HPOA Acoustic Emission Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HpoaAcousticEmissionDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_segment_count: u32,
    pub mean_sensing_fiber_length_meters: u32,
    pub mean_acoustic_sampling_rate_khz: u32,
    pub mean_spatial_resolution_cm: u32,
    pub mean_strain_resolution_picostrain: u32,
    pub mean_acoustic_frequency_peak_hz: u32,
    pub mean_signal_to_noise_ratio_scaled: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub interferometer_calibration_merkle_root: [u8; 32],
    pub acoustic_transient_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HpoaAcousticEmissionDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HPOA_ACOUSTIC_EMISSION_WIRE_LEN] {
        let mut bytes = [0u8; HPOA_ACOUSTIC_EMISSION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_segment_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_sensing_fiber_length_meters.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_acoustic_sampling_rate_khz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_spatial_resolution_cm.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_strain_resolution_picostrain.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_acoustic_frequency_peak_hz.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_signal_to_noise_ratio_scaled.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.interferometer_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.acoustic_transient_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HPOA_ACOUSTIC_EMISSION_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HpoaAcousticEmissionError> {
        if bytes.len() != HPOA_ACOUSTIC_EMISSION_WIRE_LEN {
            return Err(HpoaAcousticEmissionError::InvalidWireLength {
                expected: HPOA_ACOUSTIC_EMISSION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HPOA_ACOUSTIC_EMISSION_MAGIC {
            return Err(HpoaAcousticEmissionError::InvalidMagic {
                expected: HPOA_ACOUSTIC_EMISSION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HPOA_ACOUSTIC_EMISSION_VERSION {
            return Err(HpoaAcousticEmissionError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HPOA_STAGES != FLAG_ALL_HPOA_STAGES {
            return Err(HpoaAcousticEmissionError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HpoaAcousticEmissionError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_segment_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HPOA_SEGMENT_COUNT..=MAX_HPOA_SEGMENT_COUNT).contains(&evaluated_segment_count) {
            return Err(HpoaAcousticEmissionError::SegmentCountOutOfBounds {
                count: evaluated_segment_count,
            });
        }

        let mean_sensing_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HPOA_FIBER_LENGTH_METERS..=MAX_HPOA_FIBER_LENGTH_METERS)
            .contains(&mean_sensing_fiber_length_meters)
        {
            return Err(HpoaAcousticEmissionError::FiberLengthOutOfBounds {
                length_meters: mean_sensing_fiber_length_meters,
            });
        }

        let mean_acoustic_sampling_rate_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HPOA_ACOUSTIC_SAMPLING_KHZ..=MAX_HPOA_ACOUSTIC_SAMPLING_KHZ)
            .contains(&mean_acoustic_sampling_rate_khz)
        {
            return Err(HpoaAcousticEmissionError::SamplingRateOutOfBounds {
                rate_khz: mean_acoustic_sampling_rate_khz,
            });
        }

        let mean_spatial_resolution_cm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HPOA_SPATIAL_RESOLUTION_CM..=MAX_HPOA_SPATIAL_RESOLUTION_CM)
            .contains(&mean_spatial_resolution_cm)
        {
            return Err(HpoaAcousticEmissionError::SpatialResolutionOutOfBounds {
                resolution_cm: mean_spatial_resolution_cm,
            });
        }

        let mean_strain_resolution_picostrain =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HPOA_STRAIN_RESOLUTION_PICOSTRAIN..=MAX_HPOA_STRAIN_RESOLUTION_PICOSTRAIN)
            .contains(&mean_strain_resolution_picostrain)
        {
            return Err(HpoaAcousticEmissionError::StrainResolutionOutOfBounds {
                strain_picostrain: mean_strain_resolution_picostrain,
            });
        }

        let mean_acoustic_frequency_peak_hz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HPOA_ACOUSTIC_FREQ_PEAK_HZ..=MAX_HPOA_ACOUSTIC_FREQ_PEAK_HZ)
            .contains(&mean_acoustic_frequency_peak_hz)
        {
            return Err(HpoaAcousticEmissionError::AcousticFrequencyOutOfBounds {
                frequency_hz: mean_acoustic_frequency_peak_hz,
            });
        }

        let mean_signal_to_noise_ratio_scaled =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HPOA_SNR_SCALED..=MAX_HPOA_SNR_SCALED).contains(&mean_signal_to_noise_ratio_scaled)
        {
            return Err(HpoaAcousticEmissionError::SignalToNoiseRatioOutOfBounds {
                snr_scaled: mean_signal_to_noise_ratio_scaled,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HPOA_LATENCY_NS {
            return Err(HpoaAcousticEmissionError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HpoaAcousticEmissionError::EndpointIdentityCollision);
        }

        let mut interferometer_calibration_merkle_root = [0u8; 32];
        interferometer_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut acoustic_transient_digest = [0u8; 32];
        acoustic_transient_digest.copy_from_slice(&bytes[144..176]);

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
            mean_sensing_fiber_length_meters,
            mean_acoustic_sampling_rate_khz,
            mean_spatial_resolution_cm,
            mean_strain_resolution_picostrain,
            mean_acoustic_frequency_peak_hz,
            mean_signal_to_noise_ratio_scaled,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            interferometer_calibration_merkle_root,
            acoustic_transient_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HpoaAcousticEmissionError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hpoa_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HPOA-EMPTY-LEAF");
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
pub fn compute_hpoa_acoustic_emission_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HPOA_ACOUSTIC_EMISSION_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 194 Phase-Sensitive Optical Time-Domain Reflectometry (Φ-OTDR) High-Frequency Acoustic Emission & Transient Localization Mesh Engine.
#[derive(Debug)]
pub struct HpoaAcousticEmissionEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HpoaInterferometerCalibrationEntry>,
    telemetry: Vec<HpoaAcousticTransientTelemetryEntry>,
    interferometer_merkle_root: [u8; 32],
    transient_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HpoaAcousticEmissionEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            interferometer_merkle_root: [0u8; 32],
            transient_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests fiber segment interferometer calibrations and constructs Merkle root.
    pub fn step1_calibrate_interferometer(
        &mut self,
        profile_id: u16,
        calibrations: &[HpoaInterferometerCalibrationEntry],
    ) -> Result<[u8; 32], HpoaAcousticEmissionError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HpoaAcousticEmissionError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HpoaAcousticEmissionError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HPOA_SEGMENT_COUNT as usize {
            return Err(HpoaAcousticEmissionError::SegmentCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HPOA_FIBER_LENGTH_METERS..=MAX_HPOA_FIBER_LENGTH_METERS)
                .contains(&cal.sensing_fiber_length_meters)
            {
                return Err(HpoaAcousticEmissionError::FiberLengthOutOfBounds {
                    length_meters: cal.sensing_fiber_length_meters,
                });
            }
            if !(MIN_HPOA_ACOUSTIC_SAMPLING_KHZ..=MAX_HPOA_ACOUSTIC_SAMPLING_KHZ)
                .contains(&cal.acoustic_sampling_rate_khz)
            {
                return Err(HpoaAcousticEmissionError::SamplingRateOutOfBounds {
                    rate_khz: cal.acoustic_sampling_rate_khz,
                });
            }
            if !(MIN_HPOA_SPATIAL_RESOLUTION_CM..=MAX_HPOA_SPATIAL_RESOLUTION_CM)
                .contains(&cal.spatial_resolution_cm)
            {
                return Err(HpoaAcousticEmissionError::SpatialResolutionOutOfBounds {
                    resolution_cm: cal.spatial_resolution_cm,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.segment_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.sensing_fiber_length_meters.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.acoustic_sampling_rate_khz.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.spatial_resolution_cm.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hpoa_merkle_root(&leaf_hashes);
        self.interferometer_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HPOA_INTERFEROMETER_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests acoustic emission transients and constructs telemetry digest.
    pub fn step2_measure_acoustic_transients(
        &mut self,
        telemetry: &[HpoaAcousticTransientTelemetryEntry],
    ) -> Result<[u8; 32], HpoaAcousticEmissionError> {
        if self.current_flags & FLAG_HPOA_INTERFEROMETER_CALIBRATED == 0 {
            return Err(HpoaAcousticEmissionError::InvalidLifecycleOrder {
                expected_flag: FLAG_HPOA_INTERFEROMETER_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HpoaAcousticEmissionError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HpoaAcousticEmissionError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HPOA_STRAIN_RESOLUTION_PICOSTRAIN..=MAX_HPOA_STRAIN_RESOLUTION_PICOSTRAIN)
                .contains(&tel.strain_resolution_picostrain)
            {
                return Err(HpoaAcousticEmissionError::StrainResolutionOutOfBounds {
                    strain_picostrain: tel.strain_resolution_picostrain,
                });
            }
            if !(MIN_HPOA_ACOUSTIC_FREQ_PEAK_HZ..=MAX_HPOA_ACOUSTIC_FREQ_PEAK_HZ)
                .contains(&tel.acoustic_frequency_peak_hz)
            {
                return Err(HpoaAcousticEmissionError::AcousticFrequencyOutOfBounds {
                    frequency_hz: tel.acoustic_frequency_peak_hz,
                });
            }
            if !(MIN_HPOA_SNR_SCALED..=MAX_HPOA_SNR_SCALED)
                .contains(&tel.signal_to_noise_ratio_scaled)
            {
                return Err(HpoaAcousticEmissionError::SignalToNoiseRatioOutOfBounds {
                    snr_scaled: tel.signal_to_noise_ratio_scaled,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.segment_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.strain_resolution_picostrain.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.acoustic_frequency_peak_hz.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.signal_to_noise_ratio_scaled.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.transient_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HPOA_ACOUSTIC_TRANSIENT_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hpoa_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HpoaAcousticEmissionDescriptor, [u8; 240]), HpoaAcousticEmissionError> {
        if self.current_flags
            & (FLAG_HPOA_INTERFEROMETER_CALIBRATED | FLAG_HPOA_ACOUSTIC_TRANSIENT_MEASURED)
            != (FLAG_HPOA_INTERFEROMETER_CALIBRATED | FLAG_HPOA_ACOUSTIC_TRANSIENT_MEASURED)
        {
            return Err(HpoaAcousticEmissionError::InvalidLifecycleOrder {
                expected_flag: FLAG_HPOA_ACOUSTIC_TRANSIENT_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HpoaAcousticEmissionError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HpoaAcousticEmissionError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HPOA_LATENCY_NS {
            return Err(HpoaAcousticEmissionError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_sensing_fiber_length_meters = (self
            .calibrations
            .iter()
            .map(|c| c.sensing_fiber_length_meters as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_acoustic_sampling_rate_khz = (self
            .calibrations
            .iter()
            .map(|c| c.acoustic_sampling_rate_khz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_spatial_resolution_cm = (self
            .calibrations
            .iter()
            .map(|c| c.spatial_resolution_cm as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_strain_resolution_picostrain = (self
            .telemetry
            .iter()
            .map(|t| t.strain_resolution_picostrain as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_acoustic_frequency_peak_hz = (self
            .telemetry
            .iter()
            .map(|t| t.acoustic_frequency_peak_hz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_signal_to_noise_ratio_scaled = (self
            .telemetry
            .iter()
            .map(|t| t.signal_to_noise_ratio_scaled as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HPOA_STATE_LATCHED | FLAG_HPOA_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.interferometer_merkle_root);
        post_state_buf.extend_from_slice(&self.transient_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HpoaAcousticEmissionDescriptor {
            magic: HPOA_ACOUSTIC_EMISSION_MAGIC,
            version: HPOA_ACOUSTIC_EMISSION_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_segment_count: self.calibrations.len() as u32,
            mean_sensing_fiber_length_meters,
            mean_acoustic_sampling_rate_khz,
            mean_spatial_resolution_cm,
            mean_strain_resolution_picostrain,
            mean_acoustic_frequency_peak_hz,
            mean_signal_to_noise_ratio_scaled,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            interferometer_calibration_merkle_root: self.interferometer_merkle_root,
            acoustic_transient_digest: self.transient_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_hpoa_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HpoaInterferometerCalibrationEntry],
        telemetry: &[HpoaAcousticTransientTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HpoaAcousticEmissionDescriptor, [u8; 240]), HpoaAcousticEmissionError> {
        self.step1_calibrate_interferometer(profile_id, calibrations)?;
        self.step2_measure_acoustic_transients(telemetry)?;
        self.step3_latch_hpoa_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_hpoa_node(id_byte: u8) -> [u8; 32] {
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
    fn test_hpoa_acoustic_emission_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HpoaAcousticEmissionEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hpoa_node(0x11);
        let rx = make_test_hpoa_node(0x22);

        let calibrations = vec![
            HpoaInterferometerCalibrationEntry {
                segment_index: 0,
                sensing_fiber_length_meters: 5_000,
                acoustic_sampling_rate_khz: 100,
                spatial_resolution_cm: 50,
            },
            HpoaInterferometerCalibrationEntry {
                segment_index: 1,
                sensing_fiber_length_meters: 15_000,
                acoustic_sampling_rate_khz: 200,
                spatial_resolution_cm: 150,
            },
        ];

        let telemetry = vec![
            HpoaAcousticTransientTelemetryEntry {
                segment_index: 0,
                strain_resolution_picostrain: 50,
                acoustic_frequency_peak_hz: 50_000,
                signal_to_noise_ratio_scaled: 300,
            },
            HpoaAcousticTransientTelemetryEntry {
                segment_index: 1,
                strain_resolution_picostrain: 150,
                acoustic_frequency_peak_hz: 150_000,
                signal_to_noise_ratio_scaled: 500,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hpoa_lifecycle(
                PROFILE_HIGH_FREQUENCY_ULTRASONIC_ACOUSTIC_EMISSION_OTDR,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("HPOA lifecycle must succeed");

        assert_eq!(wire.len(), HPOA_ACOUSTIC_EMISSION_WIRE_LEN);
        assert_eq!(std::mem::size_of::<HpoaAcousticEmissionDescriptor>(), 240);
        assert_eq!(desc.magic, HPOA_ACOUSTIC_EMISSION_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_HPOA_STAGES);
        assert_eq!(desc.evaluated_segment_count, 2);
        assert_eq!(desc.mean_sensing_fiber_length_meters, 10_000);
        assert_eq!(desc.mean_acoustic_sampling_rate_khz, 150);
        assert_eq!(desc.mean_spatial_resolution_cm, 100);
        assert_eq!(desc.mean_strain_resolution_picostrain, 100);
        assert_eq!(desc.mean_acoustic_frequency_peak_hz, 100_000);
        assert_eq!(desc.mean_signal_to_noise_ratio_scaled, 400);

        let decoded = HpoaAcousticEmissionDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hpoa_acoustic_emission_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HpoaAcousticEmissionEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_hpoa_node(0x33);
        let rx = make_test_hpoa_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_interferometer(5, &[]);
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine.step1_calibrate_interferometer(
            PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION,
            &[],
        );
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::EmptyCalibrationEntries)
        ));

        // Fiber length out of bounds
        let bad_cals = vec![HpoaInterferometerCalibrationEntry {
            segment_index: 0,
            sensing_fiber_length_meters: 50, // Below MIN 100
            acoustic_sampling_rate_khz: 50,
            spatial_resolution_cm: 100,
        }];
        let err = engine.step1_calibrate_interferometer(
            PROFILE_PIPELINE_TRANSIENT_RUPTURE_WAVEFRONT_LOCALIZATION,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::FiberLengthOutOfBounds { length_meters: 50 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = HpoaAcousticEmissionEngine::new(0);
        let err = fresh_engine.step2_measure_acoustic_transients(&[]);
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![HpoaInterferometerCalibrationEntry {
            segment_index: 0,
            sensing_fiber_length_meters: 1_000,
            acoustic_sampling_rate_khz: 100,
            spatial_resolution_cm: 100,
        }];
        let good_tel = vec![HpoaAcousticTransientTelemetryEntry {
            segment_index: 0,
            strain_resolution_picostrain: 100,
            acoustic_frequency_peak_hz: 50_000,
            signal_to_noise_ratio_scaled: 300,
        }];
        let mut ep_engine = HpoaAcousticEmissionEngine::new(10);
        ep_engine
            .step1_calibrate_interferometer(1, &good_cals)
            .unwrap();
        ep_engine
            .step2_measure_acoustic_transients(&good_tel)
            .unwrap();
        let err = ep_engine.step3_latch_hpoa_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_hpoa_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(HpoaAcousticEmissionError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_hpoa_acoustic_emission_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HpoaAcousticEmissionEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hpoa_node(0xAA);
        let rx = make_test_hpoa_node(0xBB);

        let calibrations = vec![HpoaInterferometerCalibrationEntry {
            segment_index: 0,
            sensing_fiber_length_meters: 8_000,
            acoustic_sampling_rate_khz: 250,
            spatial_resolution_cm: 80,
        }];

        let telemetry = vec![HpoaAcousticTransientTelemetryEntry {
            segment_index: 0,
            strain_resolution_picostrain: 200,
            acoustic_frequency_peak_hz: 75_000,
            signal_to_noise_ratio_scaled: 450,
        }];

        let (_desc, wire) = engine
            .execute_full_hpoa_lifecycle(
                PROFILE_SURFACE_ACOUSTIC_WAVE_INTRUSION_INTERFEROMETRIC_MESH,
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
            12,  // Evaluated segments
            16,  // Mean sensing fiber length
            28,  // Mean strain resolution
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Interferometer Merkle root
            144, // Acoustic transient digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = HpoaAcousticEmissionDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
