#![forbid(unsafe_code)]
//! # Stage 171: Superconducting Nanowire Single-Photon Detector (SNSPD) Multi-Element Array & High-Count-Rate Low-Jitter Quantum Timing Receiver Mesh Engine
//!
//! Master Specification Chapter 3, 155, Table 13.6 (`CONF-153`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Provides verifiable cryogenic multi-element superconducting nanowire single-photon detector (SNSPD)
//! array calibration, sub-10-picosecond timing jitter profiling, ultra-high system detection efficiency (SDE),
//! multi-gigahertz count rate recovery, and polarization-insensitive quantum timing synchronization across
//! distributed quantum networks. Enforces Tungsten Silicide (WSi), Niobium Nitride (NbN), Niobium Titanium
//! Nitride (NbTiN), and Molybdenum Silicide (MoSi) profiles, bias current ($1..=10{,}000\text{ }\mu\text{A}$),
//! critical current ($1..=20{,}000\text{ }\mu\text{A}$), system detection efficiency ($500..=999\text{ permille}$ = $50.0..=99.9\%$),
//! timing jitter ($1..=1{,}000\text{ ps}$), dark count rate ($\le 10{,}000\text{ Hz}$), operating temperature
//! ($10..=4{,}200\text{ mK}$), strictly monotonic epoch progression, and canonical 240-byte wire descriptors
//! (`HSNA`) authenticated under domain `HYPERII-V3-SNSPD-ARRAY-TIMING-RECEIVER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 171 SNSPD Array Receiver.
pub const DOMAIN_SNSPD_ARRAY_RECEIVER_STR: &str = "HYPERII-V3-SNSPD-ARRAY-TIMING-RECEIVER-V1";

/// Domain separation byte slice.
pub const DOMAIN_SNSPD_ARRAY_RECEIVER: &[u8] = b"HYPERII-V3-SNSPD-ARRAY-TIMING-RECEIVER-V1";

/// 4-byte wire magic header bytes `HSNA` (`[0x48, 0x53, 0x4E, 0x41]`).
pub const SNSPD_ARRAY_RECEIVER_MAGIC: [u8; 4] = [0x48, 0x53, 0x4E, 0x41];

/// Canonical wire length for `SnspdArrayReceiverDescriptor` (240 bytes).
pub const SNSPD_ARRAY_RECEIVER_WIRE_LEN: usize = 240;

/// Wire protocol version (`1`).
pub const SNSPD_ARRAY_RECEIVER_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Tungsten Silicide (WSi) Interleaved High-Efficiency Nanowire Array.
pub const PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY: u16 = 1;

/// Profile 2: Niobium Nitride (NbN) Meander Focal Plane Array.
pub const PROFILE_NIOBIUM_NITRIDE_NBN_MEANDER_FOCAL_PLANE: u16 = 2;

/// Profile 3: Niobium Titanium Nitride (NbTiN) Multi-Element High-Count-Rate Mesh.
pub const PROFILE_NIOBIUM_TITANIUM_NITRIDE_NBTIN_MULTI_ELEMENT: u16 = 3;

/// Profile 4: Molybdenum Silicide (MoSi) High-Speed Coplanar Stripline Array.
pub const PROFILE_MOLYBDENUM_SILICIDE_MOSI_HIGH_SPEED_STRIPLINE: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: SNSPD array nanowire elements, bias currents, and critical currents calibrated.
pub const FLAG_SNSPD_ARRAY_CHANNELS_CALIBRATED: u8 = 0x01;

/// Step 2: Timing jitter, dark count rate, dead time, and count rates measured.
pub const FLAG_SNSPD_ARRAY_TIMING_JITTER_MEASURED: u8 = 0x02;

/// Step 3: SNSPD array post-state root latched with monotonic epoch progression.
pub const FLAG_SNSPD_ARRAY_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_SNSPD_ARRAY_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_SNSPD_ARRAY_STAGES: u8 = FLAG_SNSPD_ARRAY_CHANNELS_CALIBRATED
    | FLAG_SNSPD_ARRAY_TIMING_JITTER_MEASURED
    | FLAG_SNSPD_ARRAY_STATE_LATCHED
    | FLAG_SNSPD_ARRAY_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated detector elements (1).
pub const MIN_SNSPD_ARRAY_ELEMENTS: u32 = 1;
/// Maximum evaluated detector elements (4096).
pub const MAX_SNSPD_ARRAY_ELEMENTS: u32 = 4096;

/// Minimum detector bias current in µA (1 µA).
pub const MIN_SNSPD_ARRAY_BIAS_CURRENT_UA: u32 = 1;
/// Maximum detector bias current in µA (10,000 µA = 10 mA).
pub const MAX_SNSPD_ARRAY_BIAS_CURRENT_UA: u32 = 10_000;

/// Minimum critical current in µA (1 µA).
pub const MIN_SNSPD_ARRAY_CRITICAL_CURRENT_UA: u32 = 1;
/// Maximum critical current in µA (20,000 µA = 20 mA).
pub const MAX_SNSPD_ARRAY_CRITICAL_CURRENT_UA: u32 = 20_000;

/// Minimum system detection efficiency in permille (500 = 50.0%).
pub const MIN_SNSPD_ARRAY_SDE_PERMILLE: u32 = 500;
/// Maximum system detection efficiency in permille (999 = 99.9%).
pub const MAX_SNSPD_ARRAY_SDE_PERMILLE: u32 = 999;

/// Minimum timing jitter in picoseconds (1 ps).
pub const MIN_SNSPD_ARRAY_TIMING_JITTER_PS: u32 = 1;
/// Maximum timing jitter in picoseconds (1,000 ps = 1 ns).
pub const MAX_SNSPD_ARRAY_TIMING_JITTER_PS: u32 = 1_000;

/// Maximum dark count rate in Hz (10,000 Hz).
pub const MAX_SNSPD_ARRAY_DCR_HZ: u32 = 10_000;

/// Minimum dead time in picoseconds (100 ps = 0.1 ns).
pub const MIN_SNSPD_ARRAY_DEAD_TIME_PS: u32 = 100;
/// Maximum dead time in picoseconds (100,000 ps = 100 ns).
pub const MAX_SNSPD_ARRAY_DEAD_TIME_PS: u32 = 100_000;

/// Minimum maximum count rate in MHz (1 MHz).
pub const MIN_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ: u32 = 1;
/// Maximum maximum count rate in MHz (10,000 MHz = 10 GHz).
pub const MAX_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ: u32 = 10_000;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_SNSPD_ARRAY_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (4,200 mK = 4.2 K).
pub const MAX_SNSPD_ARRAY_TEMP_MK: u32 = 4_200;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_SNSPD_ARRAY_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual SNSPD array nanowire element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnspdElementCalibrationEntry {
    /// Element channel index (0..=4095).
    pub element_index: u32,
    /// Element bias current in µA.
    pub bias_current_ua: u32,
    /// Superconducting critical current in µA.
    pub critical_current_ua: u32,
    /// System detection efficiency in permille.
    pub system_detection_efficiency_permille: u32,
}

/// Telemetry measurement record for SNSPD array timing jitter and performance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnspdTimingTelemetryEntry {
    /// Element channel index.
    pub element_index: u32,
    /// Measured timing jitter (FWHM) in picoseconds.
    pub timing_jitter_ps: u32,
    /// Dark count rate in Hz.
    pub dark_count_rate_hz: u32,
    /// Recovery dead time in picoseconds.
    pub dead_time_ps: u32,
    /// Maximum count rate in MHz.
    pub max_count_rate_mhz: u32,
}

/// Output of step 2 timing telemetry: (telemetry_digest, mean_jitter_ps, mean_dcr_hz, mean_count_rate_mhz, mean_temp_mk).
pub type SnspdTimingTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 171 SNSPD Array Receiver Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnspdArrayReceiverDescriptor {
    /// Magic header bytes (`HSNA` = `[0x48, 0x53, 0x4E, 0x41]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected SNSPD array profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated array element count (1..=4096).
    pub element_count: u32,
    /// Mean element bias current in µA.
    pub bias_current_ua: u32,
    /// Mean system detection efficiency in permille.
    pub system_detection_efficiency_permille: u32,
    /// Mean timing jitter in picoseconds.
    pub timing_jitter_ps: u32,
    /// Mean dark count rate in Hz.
    pub dark_count_rate_hz: u32,
    /// Mean maximum count rate in MHz.
    pub max_count_rate_mhz: u32,
    /// Cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all element calibration records (32 bytes).
    pub snspd_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over timing and count rate measurements (32 bytes).
    pub timing_telemetry_digest: [u8; 32],
    /// Latched post-state root after SNSPD array synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<SnspdArrayReceiverDescriptor>() == SNSPD_ARRAY_RECEIVER_WIRE_LEN,
    "SnspdArrayReceiverDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 171 SNSPD Array Receiver operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnspdArrayReceiverError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HSNA`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Element count was outside permissible bounds.
    InvalidElementCount { count: u32, min: u32, max: u32 },
    /// Bias current was outside permissible bounds.
    InvalidBiasCurrent { current_ua: u32, min: u32, max: u32 },
    /// Critical current was outside permissible bounds.
    InvalidCriticalCurrent { current_ua: u32, min: u32, max: u32 },
    /// Bias current exceeded critical current (causing superconductivity breakdown).
    BiasExceedsCriticalCurrent { bias_ua: u32, critical_ua: u32 },
    /// System detection efficiency was outside permissible bounds.
    InvalidDetectionEfficiency {
        sde_permille: u32,
        min: u32,
        max: u32,
    },
    /// Timing jitter was outside permissible bounds.
    InvalidTimingJitter { jitter_ps: u32, min: u32, max: u32 },
    /// Dark count rate exceeded permissible threshold.
    InvalidDarkCountRate { dcr_hz: u32, max: u32 },
    /// Recovery dead time was outside permissible bounds.
    InvalidDeadTime {
        dead_time_ps: u32,
        min: u32,
        max: u32,
    },
    /// Maximum count rate was outside permissible bounds.
    InvalidMaxCountRate { rate_mhz: u32, min: u32, max: u32 },
    /// Operating temperature was outside permissible bounds.
    InvalidOperatingTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Master and Target endpoint HGEIs are identical.
    IdenticalEndpoints,
    /// Target epoch is not strictly monotonic.
    NonMonotonicEpoch { previous: u32, current: u32 },
    /// Lifecycle step executed out of sequence.
    StepOutOfSequence { expected_step: u8, actual_step: u8 },
    /// Wire MAC verification failed.
    MacVerificationFailed,
    /// Stage execution latency budget exceeded.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
}

impl fmt::Display for SnspdArrayReceiverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid SNSPD array wire length: {len} (expected 240)")
            }
            Self::InvalidMagic(magic) => write!(f, "Invalid SNSPD array magic: {magic:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported SNSPD array version: {v}"),
            Self::UnknownProfile(p) => write!(f, "Unknown SNSPD array profile: {p}"),
            Self::EmptyCalibrationEntries => write!(f, "Empty element calibration entries"),
            Self::EmptyTelemetryEntries => write!(f, "Empty timing telemetry entries"),
            Self::InvalidElementCount { count, min, max } => {
                write!(f, "Element count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidBiasCurrent {
                current_ua,
                min,
                max,
            } => {
                write!(
                    f,
                    "Bias current {current_ua} µA out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCriticalCurrent {
                current_ua,
                min,
                max,
            } => {
                write!(
                    f,
                    "Critical current {current_ua} µA out of bounds [{min}..={max}]"
                )
            }
            Self::BiasExceedsCriticalCurrent {
                bias_ua,
                critical_ua,
            } => {
                write!(
                    f,
                    "Bias current {bias_ua} µA exceeds critical current {critical_ua} µA"
                )
            }
            Self::InvalidDetectionEfficiency {
                sde_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Detection efficiency {sde_permille} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTimingJitter {
                jitter_ps,
                min,
                max,
            } => {
                write!(
                    f,
                    "Timing jitter {jitter_ps} ps out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidDarkCountRate { dcr_hz, max } => {
                write!(f, "Dark count rate {dcr_hz} Hz exceeds maximum {max} Hz")
            }
            Self::InvalidDeadTime {
                dead_time_ps,
                min,
                max,
            } => {
                write!(
                    f,
                    "Dead time {dead_time_ps} ps out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidMaxCountRate { rate_mhz, min, max } => {
                write!(
                    f,
                    "Max count rate {rate_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidOperatingTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Operating temperature {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::IdenticalEndpoints => write!(f, "Master and Target endpoint HGEIs are identical"),
            Self::NonMonotonicEpoch { previous, current } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} <= previous {previous}"
                )
            }
            Self::StepOutOfSequence {
                expected_step,
                actual_step,
            } => {
                write!(
                    f,
                    "Lifecycle step out of sequence: expected {expected_step}, got {actual_step}"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {latency_ns} ns > {max_budget_ns} ns"
                )
            }
        }
    }
}

impl std::error::Error for SnspdArrayReceiverError {}

// ============================================================================
// DESCRIPTOR IMPLEMENTATION
// ============================================================================

impl SnspdArrayReceiverDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_SNSPD_ARRAY_RECEIVER_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serialize descriptor to canonical 240-byte wire representation.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; SNSPD_ARRAY_RECEIVER_WIRE_LEN] {
        let mut buf = [0u8; SNSPD_ARRAY_RECEIVER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.element_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.bias_current_ua.to_le_bytes());
        buf[20..24].copy_from_slice(&self.system_detection_efficiency_permille.to_le_bytes());
        buf[24..28].copy_from_slice(&self.timing_jitter_ps.to_le_bytes());
        buf[28..32].copy_from_slice(&self.dark_count_rate_hz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.max_count_rate_mhz.to_le_bytes());
        buf[36..40].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.snspd_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.timing_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserialize descriptor from canonical 240-byte wire representation and verify integrity.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SnspdArrayReceiverError> {
        if bytes.len() != SNSPD_ARRAY_RECEIVER_WIRE_LEN {
            return Err(SnspdArrayReceiverError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNSPD_ARRAY_RECEIVER_MAGIC {
            return Err(SnspdArrayReceiverError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SNSPD_ARRAY_RECEIVER_VERSION {
            return Err(SnspdArrayReceiverError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnspdArrayReceiverError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let element_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNSPD_ARRAY_ELEMENTS..=MAX_SNSPD_ARRAY_ELEMENTS).contains(&element_count) {
            return Err(SnspdArrayReceiverError::InvalidElementCount {
                count: element_count,
                min: MIN_SNSPD_ARRAY_ELEMENTS,
                max: MAX_SNSPD_ARRAY_ELEMENTS,
            });
        }

        let bias_current_ua = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNSPD_ARRAY_BIAS_CURRENT_UA..=MAX_SNSPD_ARRAY_BIAS_CURRENT_UA)
            .contains(&bias_current_ua)
        {
            return Err(SnspdArrayReceiverError::InvalidBiasCurrent {
                current_ua: bias_current_ua,
                min: MIN_SNSPD_ARRAY_BIAS_CURRENT_UA,
                max: MAX_SNSPD_ARRAY_BIAS_CURRENT_UA,
            });
        }

        let system_detection_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNSPD_ARRAY_SDE_PERMILLE..=MAX_SNSPD_ARRAY_SDE_PERMILLE)
            .contains(&system_detection_efficiency_permille)
        {
            return Err(SnspdArrayReceiverError::InvalidDetectionEfficiency {
                sde_permille: system_detection_efficiency_permille,
                min: MIN_SNSPD_ARRAY_SDE_PERMILLE,
                max: MAX_SNSPD_ARRAY_SDE_PERMILLE,
            });
        }

        let timing_jitter_ps = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNSPD_ARRAY_TIMING_JITTER_PS..=MAX_SNSPD_ARRAY_TIMING_JITTER_PS)
            .contains(&timing_jitter_ps)
        {
            return Err(SnspdArrayReceiverError::InvalidTimingJitter {
                jitter_ps: timing_jitter_ps,
                min: MIN_SNSPD_ARRAY_TIMING_JITTER_PS,
                max: MAX_SNSPD_ARRAY_TIMING_JITTER_PS,
            });
        }

        let dark_count_rate_hz = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if dark_count_rate_hz > MAX_SNSPD_ARRAY_DCR_HZ {
            return Err(SnspdArrayReceiverError::InvalidDarkCountRate {
                dcr_hz: dark_count_rate_hz,
                max: MAX_SNSPD_ARRAY_DCR_HZ,
            });
        }

        let max_count_rate_mhz = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ..=MAX_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ)
            .contains(&max_count_rate_mhz)
        {
            return Err(SnspdArrayReceiverError::InvalidMaxCountRate {
                rate_mhz: max_count_rate_mhz,
                min: MIN_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ,
                max: MAX_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNSPD_ARRAY_TEMP_MK..=MAX_SNSPD_ARRAY_TEMP_MK).contains(&operating_temp_mk) {
            return Err(SnspdArrayReceiverError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_SNSPD_ARRAY_TEMP_MK,
                max: MAX_SNSPD_ARRAY_TEMP_MK,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNSPD_ARRAY_LATENCY_NS {
            return Err(SnspdArrayReceiverError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_SNSPD_ARRAY_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnspdArrayReceiverError::IdenticalEndpoints);
        }

        let mut snspd_calibration_merkle_root = [0u8; 32];
        snspd_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut timing_telemetry_digest = [0u8; 32];
        timing_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            element_count,
            bias_current_ua,
            system_detection_efficiency_permille,
            timing_jitter_ps,
            dark_count_rate_hz,
            max_count_rate_mhz,
            operating_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            snspd_calibration_merkle_root,
            timing_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        // Authenticate with default derivation context
        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnspdArrayReceiverError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 171 SNSPD Array Receiver operations.
#[derive(Debug)]
pub struct SnspdArrayReceiverEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    element_count: u32,
    mean_bias_current_ua: u32,
    mean_sde_permille: u32,
    mean_timing_jitter_ps: u32,
    mean_dark_count_rate_hz: u32,
    mean_max_count_rate_mhz: u32,
    operating_temp_mk: u32,
    calibration_merkle_root: [u8; 32],
    timing_telemetry_digest: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    auth_key: [u8; 32],
}

impl SnspdArrayReceiverEngine {
    /// Initialize a new SNSPD array receiver engine at given epoch.
    #[must_use]
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_step: 0,
            profile_id: 1,
            element_count: 0,
            mean_bias_current_ua: 0,
            mean_sde_permille: 0,
            mean_timing_jitter_ps: 0,
            mean_dark_count_rate_hz: 0,
            mean_max_count_rate_mhz: 0,
            operating_temp_mk: 0,
            calibration_merkle_root: [0u8; 32],
            timing_telemetry_digest: [0u8; 32],
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate SNSPD array elements, bias currents, and critical currents.
    pub fn step1_calibrate_array_elements(
        &mut self,
        profile_id: u16,
        entries: &[SnspdElementCalibrationEntry],
    ) -> Result<[u8; 32], SnspdArrayReceiverError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnspdArrayReceiverError::UnknownProfile(profile_id));
        }
        if entries.is_empty() {
            return Err(SnspdArrayReceiverError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNSPD_ARRAY_ELEMENTS..=MAX_SNSPD_ARRAY_ELEMENTS).contains(&count) {
            return Err(SnspdArrayReceiverError::InvalidElementCount {
                count,
                min: MIN_SNSPD_ARRAY_ELEMENTS,
                max: MAX_SNSPD_ARRAY_ELEMENTS,
            });
        }

        let mut total_bias: u64 = 0;
        let mut total_sde: u64 = 0;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(entries.len());

        for entry in entries {
            if !(MIN_SNSPD_ARRAY_BIAS_CURRENT_UA..=MAX_SNSPD_ARRAY_BIAS_CURRENT_UA)
                .contains(&entry.bias_current_ua)
            {
                return Err(SnspdArrayReceiverError::InvalidBiasCurrent {
                    current_ua: entry.bias_current_ua,
                    min: MIN_SNSPD_ARRAY_BIAS_CURRENT_UA,
                    max: MAX_SNSPD_ARRAY_BIAS_CURRENT_UA,
                });
            }
            if !(MIN_SNSPD_ARRAY_CRITICAL_CURRENT_UA..=MAX_SNSPD_ARRAY_CRITICAL_CURRENT_UA)
                .contains(&entry.critical_current_ua)
            {
                return Err(SnspdArrayReceiverError::InvalidCriticalCurrent {
                    current_ua: entry.critical_current_ua,
                    min: MIN_SNSPD_ARRAY_CRITICAL_CURRENT_UA,
                    max: MAX_SNSPD_ARRAY_CRITICAL_CURRENT_UA,
                });
            }
            if entry.bias_current_ua >= entry.critical_current_ua {
                return Err(SnspdArrayReceiverError::BiasExceedsCriticalCurrent {
                    bias_ua: entry.bias_current_ua,
                    critical_ua: entry.critical_current_ua,
                });
            }
            if !(MIN_SNSPD_ARRAY_SDE_PERMILLE..=MAX_SNSPD_ARRAY_SDE_PERMILLE)
                .contains(&entry.system_detection_efficiency_permille)
            {
                return Err(SnspdArrayReceiverError::InvalidDetectionEfficiency {
                    sde_permille: entry.system_detection_efficiency_permille,
                    min: MIN_SNSPD_ARRAY_SDE_PERMILLE,
                    max: MAX_SNSPD_ARRAY_SDE_PERMILLE,
                });
            }

            total_bias += entry.bias_current_ua as u64;
            total_sde += entry.system_detection_efficiency_permille as u64;

            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.element_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.bias_current_ua.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.critical_current_ua.to_le_bytes());
            leaf_buf[12..16]
                .copy_from_slice(&entry.system_detection_efficiency_permille.to_le_bytes());
            leaf_hashes.push(blake3_hash(&leaf_buf));
        }

        // Compute Merkle root
        let mut layer = leaf_hashes;
        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[0]);
                    next_layer.push(blake3_hash(&combined));
                }
            }
            layer = next_layer;
        }

        let root = layer[0];
        self.profile_id = profile_id;
        self.element_count = count;
        self.mean_bias_current_ua = (total_bias / count as u64) as u32;
        self.mean_sde_permille = (total_sde / count as u64) as u32;
        self.calibration_merkle_root = root;
        self.lifecycle_step = 1;

        Ok(root)
    }

    /// Step 2: Measure timing jitter, dark count rate, dead time, and count rates.
    pub fn step2_measure_timing_jitter(
        &mut self,
        telemetry_entries: &[SnspdTimingTelemetryEntry],
        operating_temp_mk: u32,
    ) -> Result<SnspdTimingTelemetryOutput, SnspdArrayReceiverError> {
        if self.lifecycle_step != 1 {
            return Err(SnspdArrayReceiverError::StepOutOfSequence {
                expected_step: 1,
                actual_step: self.lifecycle_step,
            });
        }
        if telemetry_entries.is_empty() {
            return Err(SnspdArrayReceiverError::EmptyTelemetryEntries);
        }
        if !(MIN_SNSPD_ARRAY_TEMP_MK..=MAX_SNSPD_ARRAY_TEMP_MK).contains(&operating_temp_mk) {
            return Err(SnspdArrayReceiverError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_SNSPD_ARRAY_TEMP_MK,
                max: MAX_SNSPD_ARRAY_TEMP_MK,
            });
        }

        let count = telemetry_entries.len() as u32;
        let mut total_jitter: u64 = 0;
        let mut total_dcr: u64 = 0;
        let mut total_rate: u64 = 0;
        let mut combined_telemetry = Vec::with_capacity(telemetry_entries.len() * 20);

        for entry in telemetry_entries {
            if !(MIN_SNSPD_ARRAY_TIMING_JITTER_PS..=MAX_SNSPD_ARRAY_TIMING_JITTER_PS)
                .contains(&entry.timing_jitter_ps)
            {
                return Err(SnspdArrayReceiverError::InvalidTimingJitter {
                    jitter_ps: entry.timing_jitter_ps,
                    min: MIN_SNSPD_ARRAY_TIMING_JITTER_PS,
                    max: MAX_SNSPD_ARRAY_TIMING_JITTER_PS,
                });
            }
            if entry.dark_count_rate_hz > MAX_SNSPD_ARRAY_DCR_HZ {
                return Err(SnspdArrayReceiverError::InvalidDarkCountRate {
                    dcr_hz: entry.dark_count_rate_hz,
                    max: MAX_SNSPD_ARRAY_DCR_HZ,
                });
            }
            if !(MIN_SNSPD_ARRAY_DEAD_TIME_PS..=MAX_SNSPD_ARRAY_DEAD_TIME_PS)
                .contains(&entry.dead_time_ps)
            {
                return Err(SnspdArrayReceiverError::InvalidDeadTime {
                    dead_time_ps: entry.dead_time_ps,
                    min: MIN_SNSPD_ARRAY_DEAD_TIME_PS,
                    max: MAX_SNSPD_ARRAY_DEAD_TIME_PS,
                });
            }
            if !(MIN_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ..=MAX_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ)
                .contains(&entry.max_count_rate_mhz)
            {
                return Err(SnspdArrayReceiverError::InvalidMaxCountRate {
                    rate_mhz: entry.max_count_rate_mhz,
                    min: MIN_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ,
                    max: MAX_SNSPD_ARRAY_MAX_COUNT_RATE_MHZ,
                });
            }

            total_jitter += entry.timing_jitter_ps as u64;
            total_dcr += entry.dark_count_rate_hz as u64;
            total_rate += entry.max_count_rate_mhz as u64;

            combined_telemetry.extend_from_slice(&entry.element_index.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.timing_jitter_ps.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.dark_count_rate_hz.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.dead_time_ps.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.max_count_rate_mhz.to_le_bytes());
        }

        let digest = blake3_hash(&combined_telemetry);
        let mean_jitter = (total_jitter / count as u64) as u32;
        let mean_dcr = (total_dcr / count as u64) as u32;
        let mean_rate = (total_rate / count as u64) as u32;

        self.mean_timing_jitter_ps = mean_jitter;
        self.mean_dark_count_rate_hz = mean_dcr;
        self.mean_max_count_rate_mhz = mean_rate;
        self.operating_temp_mk = operating_temp_mk;
        self.timing_telemetry_digest = digest;
        self.lifecycle_step = 2;

        Ok((digest, mean_jitter, mean_dcr, mean_rate, operating_temp_mk))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_receiver_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<
        (
            SnspdArrayReceiverDescriptor,
            [u8; SNSPD_ARRAY_RECEIVER_WIRE_LEN],
        ),
        SnspdArrayReceiverError,
    > {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(SnspdArrayReceiverError::StepOutOfSequence {
                expected_step: 2,
                actual_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(SnspdArrayReceiverError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(SnspdArrayReceiverError::IdenticalEndpoints);
        }

        self.current_epoch = target_epoch;
        self.tx_master_hgei = *tx_master_hgei;
        self.rx_target_hgei = *rx_target_hgei;

        // Derive latched post-state root
        let mut state_buf = [0u8; 128];
        state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        state_buf[32..64].copy_from_slice(&self.timing_telemetry_digest);
        state_buf[64..96].copy_from_slice(tx_master_hgei);
        state_buf[96..128].copy_from_slice(rx_target_hgei);
        let latched_post_state_root = blake3_hash(&state_buf);

        let execution_latency_ns = start.elapsed().as_nanos() as u64;

        let mut desc = SnspdArrayReceiverDescriptor {
            magic: SNSPD_ARRAY_RECEIVER_MAGIC,
            version: SNSPD_ARRAY_RECEIVER_VERSION,
            flags: FLAG_ALL_SNSPD_ARRAY_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            element_count: self.element_count,
            bias_current_ua: self.mean_bias_current_ua,
            system_detection_efficiency_permille: self.mean_sde_permille,
            timing_jitter_ps: self.mean_timing_jitter_ps,
            dark_count_rate_hz: self.mean_dark_count_rate_hz,
            max_count_rate_mhz: self.mean_max_count_rate_mhz,
            operating_temp_mk: self.operating_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            snspd_calibration_merkle_root: self.calibration_merkle_root,
            timing_telemetry_digest: self.timing_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Compute and attach keyed BLAKE3 MAC
        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.lifecycle_step = 3;

        Ok((desc, wire))
    }

    /// Helper to execute the full 3-step lifecycle in one call.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_snspd_array_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[SnspdElementCalibrationEntry],
        telemetry: &[SnspdTimingTelemetryEntry],
        operating_temp_mk: u32,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SnspdArrayReceiverDescriptor,
            [u8; SNSPD_ARRAY_RECEIVER_WIRE_LEN],
        ),
        SnspdArrayReceiverError,
    > {
        self.step1_calibrate_array_elements(profile_id, calibrations)?;
        self.step2_measure_timing_jitter(telemetry, operating_temp_mk)?;
        self.step3_latch_receiver_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_snspd_array_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x53; // 'S'
    node[2] = 0x4E; // 'N'
    node[3] = 0x41; // 'A'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<SnspdElementCalibrationEntry> {
        (0..16)
            .map(|i| SnspdElementCalibrationEntry {
                element_index: i,
                bias_current_ua: 15 + (i % 5) * 2,
                critical_current_ua: 25 + (i % 5) * 2,
                system_detection_efficiency_permille: 950 + (i % 20),
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<SnspdTimingTelemetryEntry> {
        (0..16)
            .map(|i| SnspdTimingTelemetryEntry {
                element_index: i,
                timing_jitter_ps: 8 + (i % 4),
                dark_count_rate_hz: 5 + (i % 10),
                dead_time_ps: 2000 + (i % 500),
                max_count_rate_mhz: 2000 + (i % 200),
            })
            .collect()
    }

    #[test]
    fn test_snspd_array_full_lifecycle_and_wire_roundtrip() {
        let mut engine = SnspdArrayReceiverEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snspd_array_lifecycle(
                PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
                &calibrations,
                &telemetry,
                800,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, SNSPD_ARRAY_RECEIVER_MAGIC);
        assert_eq!(desc.version, SNSPD_ARRAY_RECEIVER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNSPD_ARRAY_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.element_count, 16);
        assert!(desc.bias_current_ua >= 15);
        assert!(desc.system_detection_efficiency_permille >= 950);
        assert!(desc.timing_jitter_ps <= 15);
        assert!(desc.dark_count_rate_hz <= 20);
        assert!(desc.max_count_rate_mhz >= 2000);
        assert_eq!(desc.operating_temp_mk, 800);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);

        let parsed = SnspdArrayReceiverDescriptor::from_wire_bytes(&wire)
            .expect("Roundtrip parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_snspd_array_bounds_and_validations() {
        let mut engine = SnspdArrayReceiverEngine::new(5);

        // Unknown profile
        let mut cal = sample_calibrations();
        assert!(matches!(
            engine.step1_calibrate_array_elements(999, &cal),
            Err(SnspdArrayReceiverError::UnknownProfile(999))
        ));

        // Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_array_elements(
                PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
                &[]
            ),
            Err(SnspdArrayReceiverError::EmptyCalibrationEntries)
        ));

        // Bias exceeds critical current
        cal[0].bias_current_ua = 50;
        cal[0].critical_current_ua = 40;
        assert!(matches!(
            engine.step1_calibrate_array_elements(
                PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
                &cal
            ),
            Err(SnspdArrayReceiverError::BiasExceedsCriticalCurrent { .. })
        ));

        // Out of sequence
        let tel = sample_telemetry();
        assert!(matches!(
            engine.step2_measure_timing_jitter(&tel, 800),
            Err(SnspdArrayReceiverError::StepOutOfSequence { .. })
        ));

        // Non-monotonic epoch
        let mut valid_engine = SnspdArrayReceiverEngine::new(5);
        let valid_cal = sample_calibrations();
        valid_engine
            .step1_calibrate_array_elements(
                PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
                &valid_cal,
            )
            .unwrap();
        valid_engine.step2_measure_timing_jitter(&tel, 800).unwrap();
        let tx = [1u8; 32];
        let rx = [2u8; 32];
        assert!(matches!(
            valid_engine.step3_latch_receiver_state(5, &tx, &rx),
            Err(SnspdArrayReceiverError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_receiver_state(6, &tx, &tx),
            Err(SnspdArrayReceiverError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_snspd_array_16_point_tamper_matrix() {
        let mut engine = SnspdArrayReceiverEngine::new(0);
        let cal = sample_calibrations();
        let tel = sample_telemetry();
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let (_desc, canonical_wire) = engine
            .execute_full_snspd_array_lifecycle(
                PROFILE_TUNGSTEN_SILICIDE_WSIN_INTERLEAVED_ARRAY,
                &cal,
                &tel,
                800,
                1,
                &tx,
                &rx,
            )
            .unwrap();

        // 16 distinct tamper points across the 240-byte wire layout
        let tamper_indices: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            3,   // Point 2: Magic byte 3
            4,   // Point 3: Protocol version
            5,   // Point 4: Flags
            6,   // Point 5: Profile ID lo
            7,   // Point 6: Profile ID hi
            8,   // Point 7: Epoch
            12,  // Point 8: Element count
            16,  // Point 9: Bias current
            20,  // Point 10: Detection efficiency
            24,  // Point 11: Timing jitter
            28,  // Point 12: Dark count rate
            36,  // Point 13: Operating temp
            48,  // Point 14: TX master HGEI
            80,  // Point 15: RX target HGEI
            220, // Point 16: Keyed BLAKE3 MAC
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x55;
            let res = SnspdArrayReceiverDescriptor::from_wire_bytes(&corrupted);
            assert!(
                res.is_err(),
                "Tampered wire at index {idx} must be rejected by integrity check"
            );
        }
    }
}
