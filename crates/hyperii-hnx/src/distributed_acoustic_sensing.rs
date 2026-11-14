#![forbid(unsafe_code)]
//! # Stage 184: Fiber-Optic Distributed Acoustic Sensing (DAS) & Coherent Φ-OTDR Quantum Strain Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-384: Fiber-Optic Distributed Acoustic Sensing and Coherent OTDR Interfaces
//! - ADR-415: Fiber-Optic Distributed Acoustic Sensing (DAS) & Coherent Φ-OTDR Quantum Strain Mesh Engine (Stage 184)
//! - IETF draft-hyperii-core-protocol-03: Section 9.184 (Stage 184 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 184 DAS Coherent Φ-OTDR Wire Descriptor (`HDAS` in ASCII).
pub const DISTRIBUTED_ACOUSTIC_SENSING_MAGIC: [u8; 4] = [0x48, 0x44, 0x41, 0x53];

/// Wire protocol version for Stage 184 Distributed Acoustic Sensing Engine.
pub const DISTRIBUTED_ACOUSTIC_SENSING_VERSION: u8 = 1;

/// Exact wire length for Stage 184 Canonical Wire Descriptor (240 bytes).
pub const DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 184 BLAKE3 MAC verification.
pub const DOMAIN_DISTRIBUTED_ACOUSTIC_SENSING_STR: &str =
    "HYPERII-V3-DISTRIBUTED-ACOUSTIC-SENSING-V1";

/// Stage lifecycle flags.
pub const FLAG_DAS_FIBER_CALIBRATED: u8 = 0x01;
pub const FLAG_DAS_STRAIN_MEASURED: u8 = 0x02;
pub const FLAG_DAS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_DAS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_DAS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Ultra-Low-Noise Coherent Φ-OTDR Fiber-Optic Acoustic Sensing (Sub-nanostrain regime).
pub const PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING: u16 = 1;

/// Metropolitan Telecommunications Dark Fiber Seismic & Infrastructure Telemetry.
pub const PROFILE_METROPOLITAN_DARK_FIBER_SEISMIC_TELEMETRY: u16 = 2;

/// Subsea Transoceanic Cable Acoustic Oceanography & Tsunami Monitoring Mesh.
pub const PROFILE_SUBSEA_CABLE_ACOUSTIC_OCEANOGRAPHY_MESH: u16 = 3;

/// Quantum Frequency Dissemination Active Phase-Noise Cancellation Mesh.
pub const PROFILE_QUANTUM_FREQUENCY_DISSEMINATION_PHASE_NOISE_CANCEL: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated fiber segments (1 segment).
pub const MIN_DAS_FIBER_SEGMENTS: u32 = 1;
/// Maximum allowable evaluated fiber segments (4,096 segments).
pub const MAX_DAS_FIBER_SEGMENTS: u32 = 4_096;

/// Minimum optical fiber segment length in meters (100 meters).
pub const MIN_FIBER_LENGTH_METERS: u32 = 100;
/// Maximum optical fiber segment length in meters (200,000 meters = 200 km).
pub const MAX_FIBER_LENGTH_METERS: u32 = 200_000;

/// Minimum optical interrogation pulse width in ns (10 ns).
pub const MIN_OPTICAL_PULSE_WIDTH_NS: u32 = 10;
/// Maximum optical interrogation pulse width in ns (1,000 ns).
pub const MAX_OPTICAL_PULSE_WIDTH_NS: u32 = 1_000;

/// Minimum interrogation repetition rate in Hz (100 Hz).
pub const MIN_REPETITION_RATE_HZ: u32 = 100;
/// Maximum interrogation repetition rate in Hz (50,000 Hz).
pub const MAX_REPETITION_RATE_HZ: u32 = 50_000;

/// Minimum acoustic strain in picostrain pε (1 pε).
pub const MIN_ACOUSTIC_STRAIN_PICOSTRAIN: u32 = 1;
/// Maximum acoustic strain in picostrain pε (100,000 pε = 100 nε).
pub const MAX_ACOUSTIC_STRAIN_PICOSTRAIN: u32 = 100_000;

/// Minimum phase noise spectral density in µrad/√Hz (1 µrad/√Hz).
pub const MIN_PHASE_NOISE_URAD_RT_HZ: u32 = 1;
/// Maximum phase noise spectral density in µrad/√Hz (10,000 µrad/√Hz).
pub const MAX_PHASE_NOISE_URAD_RT_HZ: u32 = 10_000;

/// Minimum optical signal-to-noise ratio in dB (10 dB).
pub const MIN_OPTICAL_SNR_DB: u32 = 10;
/// Maximum optical signal-to-noise ratio in dB (60 dB).
pub const MAX_OPTICAL_SNR_DB: u32 = 60;

/// Minimum interferometric Rayleigh fringe contrast in permille (500 ‰ = 50.0%).
pub const MIN_FRINGE_CONTRAST_PERMILLE: u32 = 500;
/// Maximum interferometric Rayleigh fringe contrast in permille (1,000 ‰ = 100.0%).
pub const MAX_FRINGE_CONTRAST_PERMILLE: u32 = 1_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_DISTRIBUTED_ACOUSTIC_LATENCY_NS: u64 = 10_000_000;
pub const MAX_DAS_LATENCY_NS: u64 = MAX_DISTRIBUTED_ACOUSTIC_LATENCY_NS;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual fiber-optic sensing segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DasFiberSegmentCalibrationEntry {
    /// Fiber segment index (0..=4095).
    pub segment_index: u32,
    /// Optical fiber length in meters (100..=200,000 m).
    pub fiber_length_meters: u32,
    /// Interrogation optical pulse width in ns (10..=1,000 ns).
    pub optical_pulse_width_ns: u32,
    /// Pulse repetition rate in Hz (100..=50,000 Hz).
    pub repetition_rate_hz: u32,
}

/// Telemetry measurement record for acoustic strain and phase interferometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DasStrainInterferometryTelemetryEntry {
    /// Fiber segment index.
    pub segment_index: u32,
    /// Measured acoustic dynamic strain in picostrain pε (1..=100,000 pε).
    pub acoustic_strain_picostrain: u32,
    /// Measured phase noise spectral density in µrad/√Hz (1..=10,000 µrad/√Hz).
    pub phase_noise_spectral_density_urad_rt_hz: u32,
    /// Optical signal-to-noise ratio in dB (10..=60 dB).
    pub optical_snr_db: u32,
    /// Rayleigh backscatter fringe contrast in permille (500..=1,000 ‰).
    pub fringe_contrast_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_strain, mean_phase_noise, mean_snr, mean_contrast).
pub type DasTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 184 DAS Coherent Φ-OTDR Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DasCoherentOtdrDescriptor {
    /// Magic header bytes (`HDAS` = `[0x48, 0x44, 0x41, 0x53]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected DAS profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated fiber segment count (1..=4,096).
    pub evaluated_segment_count: u32,
    /// Mean optical fiber segment length in meters.
    pub mean_fiber_length_meters: u32,
    /// Mean optical interrogation pulse width in ns.
    pub mean_optical_pulse_width_ns: u32,
    /// Mean dynamic acoustic strain in picostrain pε.
    pub mean_acoustic_strain_picostrain: u32,
    /// Mean phase noise spectral density in µrad/√Hz.
    pub mean_phase_noise_urad_rt_hz: u32,
    /// Mean optical signal-to-noise ratio in dB.
    pub mean_optical_snr_db: u32,
    /// Mean Rayleigh backscatter fringe contrast in permille.
    pub mean_fringe_contrast_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all fiber calibration records (32 bytes).
    pub das_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over strain interferometry records (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after DAS state synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

impl DasCoherentOtdrDescriptor {
    /// Serializes this descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN] {
        let mut buf = [0u8; DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.evaluated_segment_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mean_fiber_length_meters.to_le_bytes());
        buf[20..24].copy_from_slice(&self.mean_optical_pulse_width_ns.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mean_acoustic_strain_picostrain.to_le_bytes());
        buf[28..32].copy_from_slice(&self.mean_phase_noise_urad_rt_hz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mean_optical_snr_db.to_le_bytes());
        buf[36..40].copy_from_slice(&self.mean_fringe_contrast_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.das_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Computes the keyed BLAKE3 MAC over bytes 0..208 using the provided auth key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(auth_key, &wire[0..208])
    }

    /// Deserializes and validates a 240-byte canonical wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DistributedAcousticSensingError> {
        if bytes.len() != DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN {
            return Err(DistributedAcousticSensingError::InvalidWireLength {
                expected: DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DISTRIBUTED_ACOUSTIC_SENSING_MAGIC {
            return Err(DistributedAcousticSensingError::InvalidMagic {
                expected: DISTRIBUTED_ACOUSTIC_SENSING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DISTRIBUTED_ACOUSTIC_SENSING_VERSION {
            return Err(DistributedAcousticSensingError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_DAS_STAGES {
            return Err(DistributedAcousticSensingError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(DistributedAcousticSensingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_segment_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DAS_FIBER_SEGMENTS..=MAX_DAS_FIBER_SEGMENTS).contains(&evaluated_segment_count) {
            return Err(DistributedAcousticSensingError::SegmentCountOutOfBounds {
                count: evaluated_segment_count,
            });
        }

        let mean_fiber_length_meters =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_FIBER_LENGTH_METERS..=MAX_FIBER_LENGTH_METERS).contains(&mean_fiber_length_meters)
        {
            return Err(DistributedAcousticSensingError::FiberLengthOutOfBounds {
                length_meters: mean_fiber_length_meters,
            });
        }

        let mean_optical_pulse_width_ns =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OPTICAL_PULSE_WIDTH_NS..=MAX_OPTICAL_PULSE_WIDTH_NS)
            .contains(&mean_optical_pulse_width_ns)
        {
            return Err(DistributedAcousticSensingError::PulseWidthOutOfBounds {
                width_ns: mean_optical_pulse_width_ns,
            });
        }

        let mean_acoustic_strain_picostrain =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ACOUSTIC_STRAIN_PICOSTRAIN..=MAX_ACOUSTIC_STRAIN_PICOSTRAIN)
            .contains(&mean_acoustic_strain_picostrain)
        {
            return Err(DistributedAcousticSensingError::AcousticStrainOutOfBounds {
                strain_pico: mean_acoustic_strain_picostrain,
            });
        }

        let mean_phase_noise_urad_rt_hz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PHASE_NOISE_URAD_RT_HZ..=MAX_PHASE_NOISE_URAD_RT_HZ)
            .contains(&mean_phase_noise_urad_rt_hz)
        {
            return Err(DistributedAcousticSensingError::PhaseNoiseOutOfBounds {
                noise_urad_rt_hz: mean_phase_noise_urad_rt_hz,
            });
        }

        let mean_optical_snr_db = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_OPTICAL_SNR_DB..=MAX_OPTICAL_SNR_DB).contains(&mean_optical_snr_db) {
            return Err(DistributedAcousticSensingError::OpticalSnrOutOfBounds {
                snr_db: mean_optical_snr_db,
            });
        }

        let mean_fringe_contrast_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FRINGE_CONTRAST_PERMILLE..=MAX_FRINGE_CONTRAST_PERMILLE)
            .contains(&mean_fringe_contrast_permille)
        {
            return Err(DistributedAcousticSensingError::FringeContrastOutOfBounds {
                contrast_permille: mean_fringe_contrast_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_DAS_LATENCY_NS {
            return Err(DistributedAcousticSensingError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DistributedAcousticSensingError::EndpointIdentityCollision);
        }

        let mut das_calibration_merkle_root = [0u8; 32];
        das_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            mean_optical_pulse_width_ns,
            mean_acoustic_strain_picostrain,
            mean_phase_noise_urad_rt_hz,
            mean_optical_snr_db,
            mean_fringe_contrast_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            das_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(DistributedAcousticSensingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 184 ERROR DEFINITIONS
// ============================================================================

/// Error conditions encountered during Stage 184 Distributed Acoustic Sensing execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistributedAcousticSensingError {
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
    PulseWidthOutOfBounds {
        width_ns: u32,
    },
    RepetitionRateOutOfBounds {
        rate_hz: u32,
    },
    AcousticStrainOutOfBounds {
        strain_pico: u32,
    },
    PhaseNoiseOutOfBounds {
        noise_urad_rt_hz: u32,
    },
    OpticalSnrOutOfBounds {
        snr_db: u32,
    },
    FringeContrastOutOfBounds {
        contrast_permille: u32,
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

impl fmt::Display for DistributedAcousticSensingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid magic header: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported DAS version: {version}")
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(f, "Incomplete lifecycle flags: {flags:#04x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid DAS profile ID: {profile_id}")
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
                write!(f, "Evaluated fiber segment count out of bounds: {count}")
            }
            Self::FiberLengthOutOfBounds { length_meters } => {
                write!(f, "Fiber length out of bounds: {length_meters} m")
            }
            Self::PulseWidthOutOfBounds { width_ns } => {
                write!(f, "Optical pulse width out of bounds: {width_ns} ns")
            }
            Self::RepetitionRateOutOfBounds { rate_hz } => {
                write!(f, "Pulse repetition rate out of bounds: {rate_hz} Hz")
            }
            Self::AcousticStrainOutOfBounds { strain_pico } => {
                write!(f, "Acoustic strain out of bounds: {strain_pico} pε")
            }
            Self::PhaseNoiseOutOfBounds { noise_urad_rt_hz } => {
                write!(
                    f,
                    "Phase noise spectral density out of bounds: {noise_urad_rt_hz} µrad/√Hz"
                )
            }
            Self::OpticalSnrOutOfBounds { snr_db } => {
                write!(f, "Optical SNR out of bounds: {snr_db} dB")
            }
            Self::FringeContrastOutOfBounds { contrast_permille } => {
                write!(
                    f,
                    "Fringe contrast out of bounds: {contrast_permille} permille"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Calibration entries vector cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Telemetry entries vector cannot be empty")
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
                    "Transmitter and receiver HGEI identities must not be identical"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {latency_ns} ns exceeded maximum allowable budget"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Lifecycle order violation: expected flag {expected_flag:#04x}, current {current_flags:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for DistributedAcousticSensingError {}

// ============================================================================
// STAGE 184 ENGINE IMPLEMENTATION
// ============================================================================

/// High-performance state machine engine for Stage 184 DAS Coherent Φ-OTDR Sensing.
#[derive(Debug)]
pub struct DistributedAcousticSensingEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_segment_count: u32,
    mean_fiber_length_meters: u32,
    mean_optical_pulse_width_ns: u32,
    mean_acoustic_strain_picostrain: u32,
    mean_phase_noise_urad_rt_hz: u32,
    mean_optical_snr_db: u32,
    mean_fringe_contrast_permille: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl DistributedAcousticSensingEngine {
    /// Creates a new engine initialized at the specified baseline epoch.
    pub fn new(baseline_epoch: u32) -> Self {
        Self {
            current_epoch: baseline_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_segment_count: 0,
            mean_fiber_length_meters: 0,
            mean_optical_pulse_width_ns: 0,
            mean_acoustic_strain_picostrain: 0,
            mean_phase_noise_urad_rt_hz: 0,
            mean_optical_snr_db: 0,
            mean_fringe_contrast_permille: 0,
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets an explicit authentication key override for test reproducibility.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate optical fiber segments, length, pulse width, and repetition rate.
    pub fn step1_calibrate_fiber_segments(
        &mut self,
        profile_id: u16,
        calibrations: &[DasFiberSegmentCalibrationEntry],
    ) -> Result<[u8; 32], DistributedAcousticSensingError> {
        self.start_time = Instant::now();

        if !(1..=4).contains(&profile_id) {
            return Err(DistributedAcousticSensingError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(DistributedAcousticSensingError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_DAS_FIBER_SEGMENTS as usize {
            return Err(DistributedAcousticSensingError::SegmentCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_length: u64 = 0;
        let mut sum_width: u64 = 0;

        for (idx, entry) in calibrations.iter().enumerate() {
            if entry.segment_index != idx as u32 {
                return Err(DistributedAcousticSensingError::SegmentCountOutOfBounds {
                    count: entry.segment_index,
                });
            }
            if !(MIN_FIBER_LENGTH_METERS..=MAX_FIBER_LENGTH_METERS)
                .contains(&entry.fiber_length_meters)
            {
                return Err(DistributedAcousticSensingError::FiberLengthOutOfBounds {
                    length_meters: entry.fiber_length_meters,
                });
            }
            if !(MIN_OPTICAL_PULSE_WIDTH_NS..=MAX_OPTICAL_PULSE_WIDTH_NS)
                .contains(&entry.optical_pulse_width_ns)
            {
                return Err(DistributedAcousticSensingError::PulseWidthOutOfBounds {
                    width_ns: entry.optical_pulse_width_ns,
                });
            }
            if !(MIN_REPETITION_RATE_HZ..=MAX_REPETITION_RATE_HZ)
                .contains(&entry.repetition_rate_hz)
            {
                return Err(DistributedAcousticSensingError::RepetitionRateOutOfBounds {
                    rate_hz: entry.repetition_rate_hz,
                });
            }

            sum_length += entry.fiber_length_meters as u64;
            sum_width += entry.optical_pulse_width_ns as u64;
        }

        let n = calibrations.len() as u64;
        self.profile_id = profile_id;
        self.evaluated_segment_count = calibrations.len() as u32;
        self.mean_fiber_length_meters = (sum_length / n) as u32;
        self.mean_optical_pulse_width_ns = (sum_width / n) as u32;

        let root = compute_das_calibration_merkle_root(calibrations);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_DAS_FIBER_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure dynamic acoustic strain, phase noise, optical SNR, and fringe contrast.
    pub fn step2_measure_strain_interferometry(
        &mut self,
        telemetry: &[DasStrainInterferometryTelemetryEntry],
    ) -> Result<DasTelemetryOutput, DistributedAcousticSensingError> {
        if self.lifecycle_flags & FLAG_DAS_FIBER_CALIBRATED == 0 {
            return Err(DistributedAcousticSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_DAS_FIBER_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(DistributedAcousticSensingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_segment_count as usize {
            return Err(DistributedAcousticSensingError::MismatchedEntryCount {
                cal_count: self.evaluated_segment_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_strain: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_contrast: u64 = 0;

        for (idx, entry) in telemetry.iter().enumerate() {
            if entry.segment_index != idx as u32 {
                return Err(DistributedAcousticSensingError::SegmentCountOutOfBounds {
                    count: entry.segment_index,
                });
            }
            if !(MIN_ACOUSTIC_STRAIN_PICOSTRAIN..=MAX_ACOUSTIC_STRAIN_PICOSTRAIN)
                .contains(&entry.acoustic_strain_picostrain)
            {
                return Err(DistributedAcousticSensingError::AcousticStrainOutOfBounds {
                    strain_pico: entry.acoustic_strain_picostrain,
                });
            }
            if !(MIN_PHASE_NOISE_URAD_RT_HZ..=MAX_PHASE_NOISE_URAD_RT_HZ)
                .contains(&entry.phase_noise_spectral_density_urad_rt_hz)
            {
                return Err(DistributedAcousticSensingError::PhaseNoiseOutOfBounds {
                    noise_urad_rt_hz: entry.phase_noise_spectral_density_urad_rt_hz,
                });
            }
            if !(MIN_OPTICAL_SNR_DB..=MAX_OPTICAL_SNR_DB).contains(&entry.optical_snr_db) {
                return Err(DistributedAcousticSensingError::OpticalSnrOutOfBounds {
                    snr_db: entry.optical_snr_db,
                });
            }
            if !(MIN_FRINGE_CONTRAST_PERMILLE..=MAX_FRINGE_CONTRAST_PERMILLE)
                .contains(&entry.fringe_contrast_permille)
            {
                return Err(DistributedAcousticSensingError::FringeContrastOutOfBounds {
                    contrast_permille: entry.fringe_contrast_permille,
                });
            }

            sum_strain += entry.acoustic_strain_picostrain as u64;
            sum_noise += entry.phase_noise_spectral_density_urad_rt_hz as u64;
            sum_snr += entry.optical_snr_db as u64;
            sum_contrast += entry.fringe_contrast_permille as u64;
        }

        let n = telemetry.len() as u64;
        let mean_strain = (sum_strain / n) as u32;
        let mean_noise = (sum_noise / n) as u32;
        let mean_snr = (sum_snr / n) as u32;
        let mean_contrast = (sum_contrast / n) as u32;

        self.mean_acoustic_strain_picostrain = mean_strain;
        self.mean_phase_noise_urad_rt_hz = mean_noise;
        self.mean_optical_snr_db = mean_snr;
        self.mean_fringe_contrast_permille = mean_contrast;

        let digest = compute_das_telemetry_digest(telemetry);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_DAS_STRAIN_MEASURED;

        Ok((digest, mean_strain, mean_noise, mean_snr, mean_contrast))
    }

    /// Step 3: Latch DAS sensing state, monotonic epoch, and seal 240-byte descriptor.
    pub fn step3_latch_das_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DasCoherentOtdrDescriptor,
            [u8; DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN],
        ),
        DistributedAcousticSensingError,
    > {
        if self.lifecycle_flags & FLAG_DAS_STRAIN_MEASURED == 0 {
            return Err(DistributedAcousticSensingError::InvalidLifecycleOrder {
                expected_flag: FLAG_DAS_STRAIN_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(DistributedAcousticSensingError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(DistributedAcousticSensingError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_DAS_LATENCY_NS {
            return Err(DistributedAcousticSensingError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        // Post-state root synthesis
        let mut state_input = Vec::with_capacity(160);
        state_input.extend_from_slice(&self.calibration_merkle_root);
        state_input.extend_from_slice(&self.telemetry_digest);
        state_input.extend_from_slice(&target_epoch.to_le_bytes());
        state_input.extend_from_slice(tx_master);
        state_input.extend_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&state_input);

        self.lifecycle_flags |= FLAG_DAS_STATE_LATCHED | FLAG_DAS_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        // Assembly of descriptor slice (0..208)
        let mut wire = [0u8; DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN];
        wire[0..4].copy_from_slice(&DISTRIBUTED_ACOUSTIC_SENSING_MAGIC);
        wire[4] = DISTRIBUTED_ACOUSTIC_SENSING_VERSION;
        wire[5] = self.lifecycle_flags;
        wire[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        wire[8..12].copy_from_slice(&target_epoch.to_le_bytes());
        wire[12..16].copy_from_slice(&self.evaluated_segment_count.to_le_bytes());
        wire[16..20].copy_from_slice(&self.mean_fiber_length_meters.to_le_bytes());
        wire[20..24].copy_from_slice(&self.mean_optical_pulse_width_ns.to_le_bytes());
        wire[24..28].copy_from_slice(&self.mean_acoustic_strain_picostrain.to_le_bytes());
        wire[28..32].copy_from_slice(&self.mean_phase_noise_urad_rt_hz.to_le_bytes());
        wire[32..36].copy_from_slice(&self.mean_optical_snr_db.to_le_bytes());
        wire[36..40].copy_from_slice(&self.mean_fringe_contrast_permille.to_le_bytes());
        wire[40..48].copy_from_slice(&elapsed_ns.to_le_bytes());
        wire[48..80].copy_from_slice(tx_master);
        wire[80..112].copy_from_slice(rx_target);
        wire[112..144].copy_from_slice(&self.calibration_merkle_root);
        wire[144..176].copy_from_slice(&self.telemetry_digest);
        wire[176..208].copy_from_slice(&latched_post_state_root);

        let mut descriptor = DasCoherentOtdrDescriptor {
            magic: DISTRIBUTED_ACOUSTIC_SENSING_MAGIC,
            version: DISTRIBUTED_ACOUSTIC_SENSING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_segment_count: self.evaluated_segment_count,
            mean_fiber_length_meters: self.mean_fiber_length_meters,
            mean_optical_pulse_width_ns: self.mean_optical_pulse_width_ns,
            mean_acoustic_strain_picostrain: self.mean_acoustic_strain_picostrain,
            mean_phase_noise_urad_rt_hz: self.mean_phase_noise_urad_rt_hz,
            mean_optical_snr_db: self.mean_optical_snr_db,
            mean_fringe_contrast_permille: self.mean_fringe_contrast_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            das_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = descriptor.compute_mac(&self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_das_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[DasFiberSegmentCalibrationEntry],
        telemetry: &[DasStrainInterferometryTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DasCoherentOtdrDescriptor,
            [u8; DISTRIBUTED_ACOUSTIC_SENSING_WIRE_LEN],
        ),
        DistributedAcousticSensingError,
    > {
        self.step1_calibrate_fiber_segments(profile_id, calibrations)?;
        self.step2_measure_strain_interferometry(telemetry)?;
        self.step3_latch_das_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// HELPER FUNCTIONS & MERKLE COMPUTATION
// ============================================================================

/// Computes the cryptographic Merkle root over all DAS calibration entries.
pub fn compute_das_calibration_merkle_root(
    entries: &[DasFiberSegmentCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.segment_index.to_le_bytes());
            buf[4..8].copy_from_slice(&e.fiber_length_meters.to_le_bytes());
            buf[8..12].copy_from_slice(&e.optical_pulse_width_ns.to_le_bytes());
            buf[12..16].copy_from_slice(&e.repetition_rate_hz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&combined));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current_hashes = next_level;
    }
    current_hashes[0]
}

/// Computes the cryptographic digest over all DAS strain interferometry telemetry entries.
pub fn compute_das_telemetry_digest(entries: &[DasStrainInterferometryTelemetryEntry]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(entries.len() * 20);
    for e in entries {
        payload.extend_from_slice(&e.segment_index.to_le_bytes());
        payload.extend_from_slice(&e.acoustic_strain_picostrain.to_le_bytes());
        payload.extend_from_slice(&e.phase_noise_spectral_density_urad_rt_hz.to_le_bytes());
        payload.extend_from_slice(&e.optical_snr_db.to_le_bytes());
        payload.extend_from_slice(&e.fringe_contrast_permille.to_le_bytes());
    }
    blake3_hash(&payload)
}

/// Helper generating deterministic node test HGEI identity keys.
pub fn make_test_das_node(seed: u8) -> [u8; 32] {
    let mut key = [seed; 32];
    key[0] = seed ^ 0x7B;
    key[31] = seed ^ 0xB7;
    key
}

/// Computes the keyed BLAKE3 MAC over bytes 0..208 for a DAS descriptor.
pub fn compute_distributed_acoustic_sensing_mac(
    desc: &DasCoherentOtdrDescriptor,
    key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(key)
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_distributed_acoustic_sensing_full_lifecycle_and_wire_roundtrip() {
        let origin = make_test_das_node(0x11);
        let dest = make_test_das_node(0x22);
        let mut engine = DistributedAcousticSensingEngine::new(0);

        let mut cals = Vec::new();
        let mut telemetry = Vec::new();

        for i in 0..16 {
            cals.push(DasFiberSegmentCalibrationEntry {
                segment_index: i,
                fiber_length_meters: 10_000 + (i % 10) * 1_000,
                optical_pulse_width_ns: 100 + (i % 10) * 10,
                repetition_rate_hz: 5_000 + (i % 10) * 200,
            });
            telemetry.push(DasStrainInterferometryTelemetryEntry {
                segment_index: i,
                acoustic_strain_picostrain: 200 + (i % 10) * 20,
                phase_noise_spectral_density_urad_rt_hz: 15 + (i % 5) * 2,
                optical_snr_db: 35 + (i % 10),
                fringe_contrast_permille: 900 + (i % 10) * 5,
            });
        }

        let (desc, wire) = engine
            .execute_full_das_lifecycle(
                PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
                &cals,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("DAS lifecycle failed");

        assert_eq!(desc.magic, DISTRIBUTED_ACOUSTIC_SENSING_MAGIC);
        assert_eq!(desc.version, DISTRIBUTED_ACOUSTIC_SENSING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_DAS_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_segment_count, 16);
        assert_eq!(desc.tx_master_hgei, origin);
        assert_eq!(desc.rx_target_hgei, dest);
        assert!(desc.execution_latency_ns <= MAX_DAS_LATENCY_NS);

        let decoded =
            DasCoherentOtdrDescriptor::from_wire_bytes(&wire).expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_distributed_acoustic_sensing_bounds_and_validations() {
        let origin = make_test_das_node(0x31);
        let dest = make_test_das_node(0x32);
        let mut engine = DistributedAcousticSensingEngine::new(5);

        // 1. Invalid profile ID
        let res = engine.step1_calibrate_fiber_segments(99, &[]);
        assert!(matches!(
            res,
            Err(DistributedAcousticSensingError::InvalidProfileId { .. })
        ));

        // 2. Empty calibration entries
        let res = engine
            .step1_calibrate_fiber_segments(PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING, &[]);
        assert!(matches!(
            res,
            Err(DistributedAcousticSensingError::EmptyCalibrationEntries)
        ));

        // 3. Fiber length out of bounds
        let bad_cal = vec![DasFiberSegmentCalibrationEntry {
            segment_index: 0,
            fiber_length_meters: 50, // < MIN_FIBER_LENGTH_METERS (100)
            optical_pulse_width_ns: 100,
            repetition_rate_hz: 5_000,
        }];
        let res = engine.step1_calibrate_fiber_segments(
            PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
            &bad_cal,
        );
        assert!(matches!(
            res,
            Err(DistributedAcousticSensingError::FiberLengthOutOfBounds { .. })
        ));

        // 4. Non-monotonic epoch progression
        let valid_cal = vec![DasFiberSegmentCalibrationEntry {
            segment_index: 0,
            fiber_length_meters: 10_000,
            optical_pulse_width_ns: 100,
            repetition_rate_hz: 5_000,
        }];
        let valid_telemetry = vec![DasStrainInterferometryTelemetryEntry {
            segment_index: 0,
            acoustic_strain_picostrain: 250,
            phase_noise_spectral_density_urad_rt_hz: 20,
            optical_snr_db: 40,
            fringe_contrast_permille: 920,
        }];
        engine
            .step1_calibrate_fiber_segments(
                PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
                &valid_cal,
            )
            .unwrap();
        engine
            .step2_measure_strain_interferometry(&valid_telemetry)
            .unwrap();

        let epoch_res = engine.step3_latch_das_state(5, &origin, &dest); // proposed <= last (5 <= 5)
        assert!(matches!(
            epoch_res,
            Err(DistributedAcousticSensingError::NonMonotonicEpoch { .. })
        ));

        // 5. Endpoint identity collision
        let collision_res = engine.step3_latch_das_state(6, &origin, &origin);
        assert!(matches!(
            collision_res,
            Err(DistributedAcousticSensingError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_distributed_acoustic_sensing_16_point_tamper_matrix() {
        let origin = make_test_das_node(0x41);
        let dest = make_test_das_node(0x42);
        let mut engine = DistributedAcousticSensingEngine::new(0);

        let cal = vec![DasFiberSegmentCalibrationEntry {
            segment_index: 0,
            fiber_length_meters: 20_000,
            optical_pulse_width_ns: 80,
            repetition_rate_hz: 2_000,
        }];
        let telemetry = vec![DasStrainInterferometryTelemetryEntry {
            segment_index: 0,
            acoustic_strain_picostrain: 150,
            phase_noise_spectral_density_urad_rt_hz: 10,
            optical_snr_db: 45,
            fringe_contrast_permille: 950,
        }];

        let (_desc, wire) = engine
            .execute_full_das_lifecycle(
                PROFILE_ULTRA_LOW_NOISE_FIBER_ACOUSTIC_SENSING,
                &cal,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("Lifecycle failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = DasCoherentOtdrDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
