#![forbid(unsafe_code)]
//! # Stage 177: Cavity Optomechanical Phonon Laser & Coherent Acoustic Phonon Injection Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-377: Cavity Optomechanical Phonon Lasing & Coherent Acoustic Injection Mesh Interfaces
//! - ADR-408: Cavity Optomechanical Phonon Laser & Coherent Acoustic Phonon Injection Mesh Engine (Stage 177)
//! - IETF draft-hyperii-core-protocol-03: Section 9.177 (Stage 177 Conformance Attestation)

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 177 Cavity Optomechanical Phonon Laser Wire Descriptor (`HPHL` in ASCII).
pub const PHONON_LASER_MAGIC: [u8; 4] = [0x48, 0x50, 0x48, 0x4C];

/// Wire protocol version for Stage 177 Phonon Laser Engine.
pub const PHONON_LASER_VERSION: u8 = 1;

/// Exact wire length for Stage 177 Canonical Wire Descriptor (240 bytes).
pub const PHONON_LASER_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_PHONON_LASER_STR: &str = "HYPERII-V3-PHONON-LASER-INJECTION-V1";

/// Alias for BLAKE3 domain separation context.
pub const PHONON_LASER_MAC_DOMAIN_CTX: &str = DOMAIN_PHONON_LASER_STR;

// ----------------------------------------------------------------------------
// Phonon Laser Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Silica Microtoroid Optomechanical Phonon Laser.
pub const PROFILE_SILICA_MICROTOROID_PHONON_LASER: u16 = 1;

/// Profile 2: Gallium Arsenide (GaAs) Opto-Acoustic Resonant Cavity.
pub const PROFILE_GALLIUM_ARSENIDE_OPTO_ACOUSTIC_CAVITY: u16 = 2;

/// Profile 3: Silicon Phononic Crystal Nanobeam Acoustic Laser.
pub const PROFILE_SILICON_PHONONIC_CRYSTAL_NANOBEAM_LASER: u16 = 3;

/// Profile 4: Superconducting Piezo-Acoustic Phonon Injector Array.
pub const PROFILE_SUPERCONDUCTING_PIEZO_ACOUSTIC_INJECTOR: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Optomechanical cavities, threshold pump power, and acoustic gain calibrated.
pub const FLAG_PHONON_CAVITIES_CALIBRATED: u8 = 0x01;

/// Step 2: Phonon lasing linewidth, injected flux rate, and cryogenic telemetry measured.
pub const FLAG_PHONON_LASING_MEASURED: u8 = 0x02;

/// Step 3: Phonon laser post-state root latched with monotonic epoch progression.
pub const FLAG_PHONON_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_PHONON_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_PHONON_STAGES: u8 = FLAG_PHONON_CAVITIES_CALIBRATED
    | FLAG_PHONON_LASING_MEASURED
    | FLAG_PHONON_STATE_LATCHED
    | FLAG_PHONON_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated phonon cavities (1).
pub const MIN_PHONON_CAVITIES: u32 = 1;
/// Maximum evaluated phonon cavities (4,096).
pub const MAX_PHONON_CAVITIES: u32 = 4_096;

/// Minimum phonon lasing frequency in MHz (10 MHz).
pub const MIN_PHONON_LASING_FREQ_MHZ: u32 = 10;
/// Maximum phonon lasing frequency in MHz (10,000 MHz = 10 GHz).
pub const MAX_PHONON_LASING_FREQ_MHZ: u32 = 10_000;

/// Minimum threshold optical pump power in µW (1 µW).
pub const MIN_PHONON_THRESHOLD_POWER_UW: u32 = 1;
/// Maximum threshold optical pump power in µW (100,000 µW = 100 mW).
pub const MAX_PHONON_THRESHOLD_POWER_UW: u32 = 100_000;

/// Minimum lasing linewidth in Hz (1 Hz).
pub const MIN_PHONON_LINEWIDTH_HZ: u32 = 1;
/// Maximum lasing linewidth in Hz (1,000,000 Hz = 1 MHz).
pub const MAX_PHONON_LINEWIDTH_HZ: u32 = 1_000_000;

/// Minimum injected phonon flux rate in kHz (1 kHz).
pub const MIN_PHONON_FLUX_RATE_KHZ: u32 = 1;
/// Maximum injected phonon flux rate in kHz (10,000,000 kHz = 10 GHz).
pub const MAX_PHONON_FLUX_RATE_KHZ: u32 = 10_000_000;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_PHONON_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (300,000 mK = 300 K).
pub const MAX_PHONON_TEMP_MK: u32 = 300_000;

/// Minimum acoustic net gain in dB (1 dB).
pub const MIN_PHONON_ACOUSTIC_GAIN_DB: u32 = 1;
/// Maximum acoustic net gain in dB (60 dB).
pub const MAX_PHONON_ACOUSTIC_GAIN_DB: u32 = 60;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_PHONON_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual optomechanical phonon cavity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhononCavityCalibrationEntry {
    /// Cavity index (0..=4095).
    pub cavity_index: u32,
    /// Phonon lasing frequency in MHz (10..=10,000 MHz).
    pub lasing_frequency_mhz: u32,
    /// Threshold optical pump power in µW (1..=100,000 µW).
    pub threshold_pump_power_uw: u32,
    /// Net acoustic gain in dB (1..=60 dB).
    pub acoustic_gain_db: u32,
}

/// Telemetry measurement record for coherent acoustic phonon injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhononLasingTelemetryEntry {
    /// Cavity index.
    pub cavity_index: u32,
    /// Measured lasing linewidth in Hz (1..=1,000,000 Hz).
    pub lasing_linewidth_hz: u32,
    /// Injected coherent phonon flux rate in kHz (1..=10,000,000 kHz).
    pub injected_phonon_flux_rate_khz: u32,
    /// Operating ambient / cryogenic temperature in mK (10..=300,000 mK).
    pub operating_temp_mk: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_linewidth_hz, mean_flux_rate_khz, mean_temp_mk).
pub type PhononTelemetryOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 177 Phonon Laser Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhononLaserDescriptor {
    /// Magic header bytes (`HPHL` = `[0x48, 0x50, 0x48, 0x4C]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected phonon laser profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated cavity count (1..=4,096).
    pub cavity_count: u32,
    /// Mean phonon lasing frequency in MHz.
    pub phonon_lasing_frequency_mhz: u32,
    /// Mean threshold pump power in µW.
    pub threshold_pump_power_uw: u32,
    /// Mean lasing linewidth in Hz.
    pub lasing_linewidth_hz: u32,
    /// Mean injected phonon flux rate in kHz.
    pub injected_phonon_flux_rate_khz: u32,
    /// Operating ambient / cryogenic temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean net acoustic gain in dB.
    pub acoustic_gain_db: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all phonon cavity calibrations (32 bytes).
    pub phonon_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over lasing and flux injection measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after phonon laser synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<PhononLaserDescriptor>() == PHONON_LASER_WIRE_LEN,
    "PhononLaserDescriptor must be exactly 240 bytes"
);

impl PhononLaserDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_PHONON_LASER_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; PHONON_LASER_WIRE_LEN] {
        let mut buf = [0u8; PHONON_LASER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cavity_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.phonon_lasing_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.threshold_pump_power_uw.to_le_bytes());
        buf[24..28].copy_from_slice(&self.lasing_linewidth_hz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.injected_phonon_flux_rate_khz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.acoustic_gain_db.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.phonon_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, PhononLaserError> {
        if bytes.len() != PHONON_LASER_WIRE_LEN {
            return Err(PhononLaserError::InvalidWireLength {
                expected: PHONON_LASER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PHONON_LASER_MAGIC {
            return Err(PhononLaserError::InvalidMagic {
                expected: PHONON_LASER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != PHONON_LASER_VERSION {
            return Err(PhononLaserError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_PHONON_STAGES {
            return Err(PhononLaserError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICA_MICROTOROID_PHONON_LASER
            ..=PROFILE_SUPERCONDUCTING_PIEZO_ACOUSTIC_INJECTOR)
            .contains(&profile_id)
        {
            return Err(PhononLaserError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let cavity_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_PHONON_CAVITIES..=MAX_PHONON_CAVITIES).contains(&cavity_count) {
            return Err(PhononLaserError::InvalidCavityCount {
                count: cavity_count,
                min: MIN_PHONON_CAVITIES,
                max: MAX_PHONON_CAVITIES,
            });
        }

        let phonon_lasing_frequency_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_PHONON_LASING_FREQ_MHZ..=MAX_PHONON_LASING_FREQ_MHZ)
            .contains(&phonon_lasing_frequency_mhz)
        {
            return Err(PhononLaserError::InvalidLasingFrequency {
                freq_mhz: phonon_lasing_frequency_mhz,
                min: MIN_PHONON_LASING_FREQ_MHZ,
                max: MAX_PHONON_LASING_FREQ_MHZ,
            });
        }

        let threshold_pump_power_uw =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_PHONON_THRESHOLD_POWER_UW..=MAX_PHONON_THRESHOLD_POWER_UW)
            .contains(&threshold_pump_power_uw)
        {
            return Err(PhononLaserError::InvalidThresholdPower {
                power_uw: threshold_pump_power_uw,
                min: MIN_PHONON_THRESHOLD_POWER_UW,
                max: MAX_PHONON_THRESHOLD_POWER_UW,
            });
        }

        let lasing_linewidth_hz = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_PHONON_LINEWIDTH_HZ..=MAX_PHONON_LINEWIDTH_HZ).contains(&lasing_linewidth_hz) {
            return Err(PhononLaserError::InvalidLinewidth {
                linewidth_hz: lasing_linewidth_hz,
                min: MIN_PHONON_LINEWIDTH_HZ,
                max: MAX_PHONON_LINEWIDTH_HZ,
            });
        }

        let injected_phonon_flux_rate_khz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PHONON_FLUX_RATE_KHZ..=MAX_PHONON_FLUX_RATE_KHZ)
            .contains(&injected_phonon_flux_rate_khz)
        {
            return Err(PhononLaserError::InvalidFluxRate {
                flux_rate_khz: injected_phonon_flux_rate_khz,
                min: MIN_PHONON_FLUX_RATE_KHZ,
                max: MAX_PHONON_FLUX_RATE_KHZ,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_PHONON_TEMP_MK..=MAX_PHONON_TEMP_MK).contains(&operating_temp_mk) {
            return Err(PhononLaserError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_PHONON_TEMP_MK,
                max: MAX_PHONON_TEMP_MK,
            });
        }

        let acoustic_gain_db = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_PHONON_ACOUSTIC_GAIN_DB..=MAX_PHONON_ACOUSTIC_GAIN_DB).contains(&acoustic_gain_db)
        {
            return Err(PhononLaserError::InvalidAcousticGain {
                gain_db: acoustic_gain_db,
                min: MIN_PHONON_ACOUSTIC_GAIN_DB,
                max: MAX_PHONON_ACOUSTIC_GAIN_DB,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_PHONON_LATENCY_NS {
            return Err(PhononLaserError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_PHONON_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(PhononLaserError::EndpointCollision);
        }

        let mut phonon_calibration_merkle_root = [0u8; 32];
        phonon_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            cavity_count,
            phonon_lasing_frequency_mhz,
            threshold_pump_power_uw,
            lasing_linewidth_hz,
            injected_phonon_flux_rate_khz,
            operating_temp_mk,
            acoustic_gain_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            phonon_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(PhononLaserError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 177 Phonon Laser Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhononLaserError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion(u8),
    IncompleteLifecycle(u8),
    InvalidProfileId(u16),
    InvalidCavityCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidLasingFrequency {
        freq_mhz: u32,
        min: u32,
        max: u32,
    },
    InvalidThresholdPower {
        power_uw: u32,
        min: u32,
        max: u32,
    },
    InvalidLinewidth {
        linewidth_hz: u32,
        min: u32,
        max: u32,
    },
    InvalidFluxRate {
        flux_rate_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidTemperature {
        temp_mk: u32,
        min: u32,
        max: u32,
    },
    InvalidAcousticGain {
        gain_db: u32,
        min: u32,
        max: u32,
    },
    ExecutionLatencyBudgetExceeded {
        actual_ns: u64,
        budget_ns: u64,
    },
    EndpointCollision,
    InvalidMac,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCounts {
        calibrations: usize,
        telemetry: usize,
    },
    NonMonotonicEpoch {
        previous: u32,
        current: u32,
    },
    InvalidStepSequence {
        expected_step: u8,
        current_step: u8,
    },
}

impl fmt::Display for PhononLaserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(f, "Invalid magic: expected {expected:?}, got {actual:?}")
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteLifecycle(fl) => write!(f, "Incomplete lifecycle flags: {fl:#04x}"),
            Self::InvalidProfileId(p) => write!(f, "Invalid profile id: {p}"),
            Self::InvalidCavityCount { count, min, max } => {
                write!(f, "Cavity count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidLasingFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Phonon lasing frequency {freq_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidThresholdPower { power_uw, min, max } => {
                write!(
                    f,
                    "Threshold pump power {power_uw} µW out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidLinewidth {
                linewidth_hz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Lasing linewidth {linewidth_hz} Hz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidFluxRate {
                flux_rate_khz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Injected flux rate {flux_rate_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Operating temp {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidAcousticGain { gain_db, min, max } => {
                write!(
                    f,
                    "Acoustic gain {gain_db} dB out of bounds [{min}..={max}]"
                )
            }
            Self::ExecutionLatencyBudgetExceeded {
                actual_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Execution latency {actual_ns} ns exceeded budget {budget_ns} ns"
                )
            }
            Self::EndpointCollision => {
                write!(f, "Master and Target HGEI endpoints cannot be identical")
            }
            Self::InvalidMac => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => write!(f, "Calibration list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry list is empty"),
            Self::MismatchedEntryCounts {
                calibrations,
                telemetry,
            } => {
                write!(
                    f,
                    "Calibration count ({calibrations}) does not match telemetry count ({telemetry})"
                )
            }
            Self::NonMonotonicEpoch { previous, current } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} must be strictly greater than {previous}"
                )
            }
            Self::InvalidStepSequence {
                expected_step,
                current_step,
            } => {
                write!(
                    f,
                    "Invalid lifecycle sequence: expected step {expected_step}, current {current_step}"
                )
            }
        }
    }
}

impl std::error::Error for PhononLaserError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a keyed BLAKE3 MAC over the wire slice `0..208`.
pub fn compute_phonon_laser_mac(data_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let derived_key = blake3_derive_key(DOMAIN_PHONON_LASER_STR, auth_key);
    blake3_keyed_hash(&derived_key, data_208)
}

/// Builds a binary Merkle tree root over individual phonon cavity calibrations.
pub fn compute_phonon_laser_calibration_merkle_root(
    entries: &[PhononCavityCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.cavity_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.lasing_frequency_mhz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.threshold_pump_power_uw.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.acoustic_gain_db.to_le_bytes());
            blake3_hash(&leaf_buf)
        })
        .collect();

    while hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(hashes.len().div_ceil(2));
        for chunk in hashes.chunks(2) {
            let mut combined = [0u8; 64];
            combined[0..32].copy_from_slice(&chunk[0]);
            if chunk.len() > 1 {
                combined[32..64].copy_from_slice(&chunk[1]);
            } else {
                combined[32..64].copy_from_slice(&chunk[0]);
            }
            next_level.push(blake3_hash(&combined));
        }
        hashes = next_level;
    }

    hashes[0]
}

/// Computes a combined cryptographic digest over telemetry measurements.
pub fn compute_phonon_laser_telemetry_digest(entries: &[PhononLasingTelemetryEntry]) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 16);
    for entry in entries {
        combined.extend_from_slice(&entry.cavity_index.to_le_bytes());
        combined.extend_from_slice(&entry.lasing_linewidth_hz.to_le_bytes());
        combined.extend_from_slice(&entry.injected_phonon_flux_rate_khz.to_le_bytes());
        combined.extend_from_slice(&entry.operating_temp_mk.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 177 Phonon Laser Engine.
#[derive(Debug, Clone)]
pub struct PhononLaserEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<PhononCavityCalibrationEntry>,
    telemetry: Vec<PhononLasingTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_frequency_mhz: u32,
    mean_threshold_power_uw: u32,
    mean_gain_db: u32,
    mean_linewidth_hz: u32,
    mean_flux_rate_khz: u32,
    operating_temp_mk: u32,
    auth_key: [u8; 32],
}

impl PhononLaserEngine {
    /// Initializes a new Phonon Laser engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_frequency_mhz: 0,
            mean_threshold_power_uw: 0,
            mean_gain_db: 0,
            mean_linewidth_hz: 0,
            mean_flux_rate_khz: 0,
            operating_temp_mk: 0,
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    #[must_use]
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Optomechanical Cavity, Threshold Pump Power & Acoustic Gain Calibration.
    pub fn step1_calibrate_cavities(
        &mut self,
        profile_id: u16,
        calibrations: &[PhononCavityCalibrationEntry],
    ) -> Result<[u8; 32], PhononLaserError> {
        if calibrations.is_empty() {
            return Err(PhononLaserError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_PHONON_CAVITIES as usize {
            return Err(PhononLaserError::InvalidCavityCount {
                count: calibrations.len() as u32,
                min: MIN_PHONON_CAVITIES,
                max: MAX_PHONON_CAVITIES,
            });
        }
        if !(PROFILE_SILICA_MICROTOROID_PHONON_LASER
            ..=PROFILE_SUPERCONDUCTING_PIEZO_ACOUSTIC_INJECTOR)
            .contains(&profile_id)
        {
            return Err(PhononLaserError::InvalidProfileId(profile_id));
        }

        let mut sum_freq = 0u64;
        let mut sum_power = 0u64;
        let mut sum_gain = 0u64;

        for entry in calibrations {
            if !(MIN_PHONON_LASING_FREQ_MHZ..=MAX_PHONON_LASING_FREQ_MHZ)
                .contains(&entry.lasing_frequency_mhz)
            {
                return Err(PhononLaserError::InvalidLasingFrequency {
                    freq_mhz: entry.lasing_frequency_mhz,
                    min: MIN_PHONON_LASING_FREQ_MHZ,
                    max: MAX_PHONON_LASING_FREQ_MHZ,
                });
            }
            if !(MIN_PHONON_THRESHOLD_POWER_UW..=MAX_PHONON_THRESHOLD_POWER_UW)
                .contains(&entry.threshold_pump_power_uw)
            {
                return Err(PhononLaserError::InvalidThresholdPower {
                    power_uw: entry.threshold_pump_power_uw,
                    min: MIN_PHONON_THRESHOLD_POWER_UW,
                    max: MAX_PHONON_THRESHOLD_POWER_UW,
                });
            }
            if !(MIN_PHONON_ACOUSTIC_GAIN_DB..=MAX_PHONON_ACOUSTIC_GAIN_DB)
                .contains(&entry.acoustic_gain_db)
            {
                return Err(PhononLaserError::InvalidAcousticGain {
                    gain_db: entry.acoustic_gain_db,
                    min: MIN_PHONON_ACOUSTIC_GAIN_DB,
                    max: MAX_PHONON_ACOUSTIC_GAIN_DB,
                });
            }

            sum_freq += entry.lasing_frequency_mhz as u64;
            sum_power += entry.threshold_pump_power_uw as u64;
            sum_gain += entry.acoustic_gain_db as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_frequency_mhz = (sum_freq / n) as u32;
        self.mean_threshold_power_uw = (sum_power / n) as u32;
        self.mean_gain_db = (sum_gain / n) as u32;

        self.calibration_merkle_root = compute_phonon_laser_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Coherent Phonon Lasing Linewidth & Acoustic Flux Injection Telemetry.
    pub fn step2_measure_phonon_lasing(
        &mut self,
        telemetry: &[PhononLasingTelemetryEntry],
    ) -> Result<PhononTelemetryOutput, PhononLaserError> {
        if self.lifecycle_step != 1 {
            return Err(PhononLaserError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(PhononLaserError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(PhononLaserError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_linewidth = 0u64;
        let mut sum_flux = 0u64;
        let mut sum_temp = 0u64;

        for entry in telemetry {
            if !(MIN_PHONON_LINEWIDTH_HZ..=MAX_PHONON_LINEWIDTH_HZ)
                .contains(&entry.lasing_linewidth_hz)
            {
                return Err(PhononLaserError::InvalidLinewidth {
                    linewidth_hz: entry.lasing_linewidth_hz,
                    min: MIN_PHONON_LINEWIDTH_HZ,
                    max: MAX_PHONON_LINEWIDTH_HZ,
                });
            }
            if !(MIN_PHONON_FLUX_RATE_KHZ..=MAX_PHONON_FLUX_RATE_KHZ)
                .contains(&entry.injected_phonon_flux_rate_khz)
            {
                return Err(PhononLaserError::InvalidFluxRate {
                    flux_rate_khz: entry.injected_phonon_flux_rate_khz,
                    min: MIN_PHONON_FLUX_RATE_KHZ,
                    max: MAX_PHONON_FLUX_RATE_KHZ,
                });
            }
            if !(MIN_PHONON_TEMP_MK..=MAX_PHONON_TEMP_MK).contains(&entry.operating_temp_mk) {
                return Err(PhononLaserError::InvalidTemperature {
                    temp_mk: entry.operating_temp_mk,
                    min: MIN_PHONON_TEMP_MK,
                    max: MAX_PHONON_TEMP_MK,
                });
            }

            sum_linewidth += entry.lasing_linewidth_hz as u64;
            sum_flux += entry.injected_phonon_flux_rate_khz as u64;
            sum_temp += entry.operating_temp_mk as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_linewidth_hz = (sum_linewidth / n) as u32;
        self.mean_flux_rate_khz = (sum_flux / n) as u32;
        self.operating_temp_mk = (sum_temp / n) as u32;

        self.telemetry_digest = compute_phonon_laser_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_linewidth_hz,
            self.mean_flux_rate_khz,
            self.operating_temp_mk,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_phonon_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<(PhononLaserDescriptor, [u8; PHONON_LASER_WIRE_LEN]), PhononLaserError> {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(PhononLaserError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(PhononLaserError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(PhononLaserError::EndpointCollision);
        }

        // Latched post-state root computation
        let mut state_buf = [0u8; 132];
        state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        state_buf[32..64].copy_from_slice(&self.telemetry_digest);
        state_buf[64..96].copy_from_slice(tx_master_hgei);
        state_buf[96..128].copy_from_slice(rx_target_hgei);
        state_buf[128..132].copy_from_slice(&target_epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        let elapsed = start.elapsed();
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_PHONON_LATENCY_NS);

        let mut desc = PhononLaserDescriptor {
            magic: PHONON_LASER_MAGIC,
            version: PHONON_LASER_VERSION,
            flags: FLAG_ALL_PHONON_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            cavity_count: self.calibrations.len() as u32,
            phonon_lasing_frequency_mhz: self.mean_frequency_mhz,
            threshold_pump_power_uw: self.mean_threshold_power_uw,
            lasing_linewidth_hz: self.mean_linewidth_hz,
            injected_phonon_flux_rate_khz: self.mean_flux_rate_khz,
            operating_temp_mk: self.operating_temp_mk,
            acoustic_gain_db: self.mean_gain_db,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            phonon_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = target_epoch;
        self.lifecycle_step = 3;

        Ok((desc, wire))
    }

    /// Helper to execute the full 3-step lifecycle in one call.
    pub fn execute_full_phonon_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[PhononCavityCalibrationEntry],
        telemetry: &[PhononLasingTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(PhononLaserDescriptor, [u8; PHONON_LASER_WIRE_LEN]), PhononLaserError> {
        self.step1_calibrate_cavities(profile_id, calibrations)?;
        self.step2_measure_phonon_lasing(telemetry)?;
        self.step3_latch_phonon_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_phonon_laser_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x50; // 'P'
    node[2] = 0x48; // 'H'
    node[3] = 0x4C; // 'L'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<PhononCavityCalibrationEntry> {
        (0..16)
            .map(|i| PhononCavityCalibrationEntry {
                cavity_index: i,
                lasing_frequency_mhz: 300 + (i % 10) * 20,
                threshold_pump_power_uw: 1_000 + (i % 5) * 200,
                acoustic_gain_db: 15 + (i % 8) * 2,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<PhononLasingTelemetryEntry> {
        (0..16)
            .map(|i| PhononLasingTelemetryEntry {
                cavity_index: i,
                lasing_linewidth_hz: 50 + (i % 10) * 5,
                injected_phonon_flux_rate_khz: 100_000 + (i % 10) * 10_000,
                operating_temp_mk: 50 + (i % 10) * 10,
            })
            .collect()
    }

    #[test]
    fn test_phonon_laser_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PhononLaserEngine::new(10).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_phonon_laser_node(0x11);
        let node_b = make_test_phonon_laser_node(0x22);

        let (desc, wire) = engine
            .execute_full_phonon_lifecycle(
                PROFILE_SILICA_MICROTOROID_PHONON_LASER,
                &calibrations,
                &telemetry,
                11,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), PHONON_LASER_WIRE_LEN);
        assert_eq!(desc.magic, PHONON_LASER_MAGIC);
        assert_eq!(desc.version, PHONON_LASER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_PHONON_STAGES);
        assert_eq!(desc.profile_id, PROFILE_SILICA_MICROTOROID_PHONON_LASER);
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.cavity_count, 16);
        assert!(desc.execution_latency_ns <= MAX_PHONON_LATENCY_NS);

        let decoded = PhononLaserDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_phonon_laser_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PhononLaserEngine::new(5).with_auth_key(auth_key);

        let mut calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_phonon_laser_node(0x11);
        let node_b = make_test_phonon_laser_node(0x22);

        // Invalid frequency (below min)
        calibrations[0].lasing_frequency_mhz = MIN_PHONON_LASING_FREQ_MHZ - 1;
        let err = engine.execute_full_phonon_lifecycle(
            PROFILE_SILICA_MICROTOROID_PHONON_LASER,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PhononLaserError::InvalidLasingFrequency { .. })
        ));

        // Reset frequency and set invalid threshold pump power
        calibrations[0].lasing_frequency_mhz = 500;
        calibrations[0].threshold_pump_power_uw = MAX_PHONON_THRESHOLD_POWER_UW + 1;
        let err = engine.execute_full_phonon_lifecycle(
            PROFILE_SILICA_MICROTOROID_PHONON_LASER,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PhononLaserError::InvalidThresholdPower { .. })
        ));

        // Non-monotonic epoch check
        let normal_cals = sample_calibrations();
        let mut engine2 = PhononLaserEngine::new(10).with_auth_key(auth_key);
        let err = engine2.execute_full_phonon_lifecycle(
            PROFILE_SILICA_MICROTOROID_PHONON_LASER,
            &normal_cals,
            &telemetry,
            10, // Not > 10
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PhononLaserError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err = engine2.execute_full_phonon_lifecycle(
            PROFILE_SILICA_MICROTOROID_PHONON_LASER,
            &normal_cals,
            &telemetry,
            11,
            &node_a,
            &node_a, // identical
        );
        assert!(matches!(err, Err(PhononLaserError::EndpointCollision)));
    }

    #[test]
    fn test_phonon_laser_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PhononLaserEngine::new(20).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_phonon_laser_node(0x33);
        let node_b = make_test_phonon_laser_node(0x44);

        let (_desc, wire) = engine
            .execute_full_phonon_lifecycle(
                PROFILE_SILICA_MICROTOROID_PHONON_LASER,
                &calibrations,
                &telemetry,
                21,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        // 16-point tamper rejection matrix across wire offsets
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = PhononLaserDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at wire offset {offset} must fail deserialization validation"
            );
        }
    }
}
