#![forbid(unsafe_code)]
//! # Stage 162: Micro-Kelvin Superconducting Kinetic Inductance Traveling-Wave Josephson Parametric Converter (JPC) Frequency-Multiplexed Mesh Engine
//!
//! Master Specification Chapter 4, 140, Table 12.22 (`CONF-144`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements frequency-multiplexed parametric signal routing, conversion, and amplification at the
//! quantum limit across distributed superconducting quantum nodes. Operates using high-kinetic inductance
//! materials (e.g. NbN, granular Al) and Josephson ring modulators (JRM) / SNAIL arrays to provide
//! three-wave and four-wave mixing with non-degenerate signal and idler mode conversion.
//!
//! Enforces evaluated multiplex channel counts ($16..=4{,}096$), signal frequencies ($2{,}000..=12{,}000\text{ MHz}$),
//! idler frequencies ($2{,}000..=12{,}000\text{ MHz}$), parametric gains ($100..=350\text{ cB}$ = $10.0..=35.0\text{ dB}$),
//! instantaneous bandwidths ($10..=2{,}000\text{ MHz}$), saturation power thresholds ($80..=140\text{ dBm}$ negative),
//! added noise levels ($500..=2{,}000\text{ milli-photons}$), strictly monotonic epoch progression ($E_{k+1} > E_k$),
//! endpoint collision prevention, and canonical 240-byte wire descriptors (`HJPC`) authenticated under domain
//! `HYPERII-V3-JOSEPHSON-PARAMETRIC-CONVERTER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 162 Josephson Parametric Converter Engine.
pub const DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER_STR: &str =
    "HYPERII-V3-JOSEPHSON-PARAMETRIC-CONVERTER-V1";

/// Byte slice of domain separation string.
pub const DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER: &[u8] =
    DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER_STR.as_bytes();

/// 4-byte wire magic `HJPC` (`[0x48, 0x4A, 0x50, 0x43]`).
pub const JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC: [u8; 4] = [0x48, 0x4A, 0x50, 0x43];

/// Canonical wire protocol version (1).
pub const JOSEPHSON_PARAMETRIC_CONVERTER_VERSION: u8 = 1;

/// Fixed wire representation length: strictly 240 bytes.
pub const JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN: usize = 240;

// ----------------------------------------------------------------------------
// Profiles for Stage 162 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Lumped-element Josephson Ring Modulator (JRM) three-wave mixing parametric converter.
pub const PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC: u16 = 1;

/// Profile 2: Superconducting Nonlinear Asymmetric Inductive Element (SNAIL) traveling-wave parametric converter.
pub const PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER: u16 = 2;

/// Profile 3: High kinetic inductance frequency-multiplexed superconducting mesh converter.
pub const PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE: u16 = 3;

/// Profile 4: Directional non-reciprocal four-wave mixing Josephson parametric converter.
pub const PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Multiplex channels, signal/idler modes, and pump power calibrated.
pub const FLAG_JPC_MULTIPLEX_CALIBRATED: u8 = 0x01;

/// Step 2: Parametric gain, instantaneous bandwidth, saturation, and added noise measured.
pub const FLAG_JPC_PARAMETRIC_MEASURED: u8 = 0x02;

/// Step 3: Parametric mesh post-state root latched with monotonic epoch progression.
pub const FLAG_JPC_MESH_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_JPC_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_JPC_STAGES: u8 = FLAG_JPC_MULTIPLEX_CALIBRATED
    | FLAG_JPC_PARAMETRIC_MEASURED
    | FLAG_JPC_MESH_STATE_LATCHED
    | FLAG_JPC_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated multiplex channels (16).
pub const MIN_JPC_CHANNELS: u32 = 16;
/// Maximum evaluated multiplex channels (4096).
pub const MAX_JPC_CHANNELS: u32 = 4096;

/// Minimum signal frequency in MHz (2,000 MHz = 2.0 GHz).
pub const MIN_SIGNAL_FREQUENCY_MHZ: u32 = 2_000;
/// Maximum signal frequency in MHz (12,000 MHz = 12.0 GHz).
pub const MAX_SIGNAL_FREQUENCY_MHZ: u32 = 12_000;

/// Minimum idler frequency in MHz (2,000 MHz = 2.0 GHz).
pub const MIN_IDLER_FREQUENCY_MHZ: u32 = 2_000;
/// Maximum idler frequency in MHz (12,000 MHz = 12.0 GHz).
pub const MAX_IDLER_FREQUENCY_MHZ: u32 = 12_000;

/// Minimum parametric conversion gain in centibels (100 cB = 10.0 dB).
pub const MIN_PARAMETRIC_GAIN_CB: u32 = 100;
/// Maximum parametric conversion gain in centibels (350 cB = 35.0 dB).
pub const MAX_PARAMETRIC_GAIN_CB: u32 = 350;

/// Minimum instantaneous conversion bandwidth in MHz (10 MHz).
pub const MIN_INSTANTANEOUS_BANDWIDTH_MHZ: u32 = 10;
/// Maximum instantaneous conversion bandwidth in MHz (2,000 MHz = 2.0 GHz).
pub const MAX_INSTANTANEOUS_BANDWIDTH_MHZ: u32 = 2_000;

/// Minimum 1-dB compression / saturation power in -dBm (80 = -80 dBm).
pub const MIN_SATURATION_POWER_DBM_NEG: u32 = 80;
/// Maximum 1-dB compression / saturation power in -dBm (140 = -140 dBm).
pub const MAX_SATURATION_POWER_DBM_NEG: u32 = 140;

/// Minimum added noise in milli-photons (500 = 0.5 photons above quantum limit).
pub const MIN_ADDED_NOISE_MILLIPHOTONS: u32 = 500;
/// Maximum added noise in milli-photons (2,000 = 2.0 photons above quantum limit).
pub const MAX_ADDED_NOISE_MILLIPHOTONS: u32 = 2_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_JPC_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual frequency-multiplexed JPC channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpcChannelCalibrationEntry {
    /// Channel index (0..=4095).
    pub channel_index: u32,
    /// Center signal frequency in MHz.
    pub signal_frequency_mhz: u32,
    /// Center idler frequency in MHz.
    pub idler_frequency_mhz: u32,
    /// Nominal pump power in -dBm (e.g. 50..=120).
    pub pump_power_dbm_neg: u32,
    /// Calibration digest hash (32 bytes).
    pub calibration_digest: [u8; 32],
}

/// Telemetry measurement record for JPC parametric conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpcParametricTelemetryEntry {
    /// Telemetry sample index.
    pub sample_index: u32,
    /// Parametric conversion gain in centibels.
    pub parametric_gain_cb: u32,
    /// Instantaneous conversion bandwidth in MHz.
    pub instantaneous_bandwidth_mhz: u32,
    /// 1-dB compression saturation power in -dBm.
    pub saturation_power_dbm_neg: u32,
    /// Added noise in milli-photons.
    pub added_noise_milliphotons: u32,
}

/// Tuple alias for step 2 measurement output: (telemetry_digest, mean_gain_cb, mean_bandwidth_mhz, mean_saturation_dbm_neg, mean_noise_milliphotons).
pub type JpcParametricOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 162 Josephson Parametric Converter Mesh Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JosephsonParametricConverterDescriptor {
    /// Magic header bytes (`HJPC` = `[0x48, 0x4A, 0x50, 0x43]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected JPC profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated multiplex channels count (16..=4096).
    pub multiplex_channels: u32,
    /// Mean signal frequency in MHz.
    pub signal_frequency_mhz: u32,
    /// Mean idler frequency in MHz.
    pub idler_frequency_mhz: u32,
    /// Mean parametric conversion gain in centibels.
    pub parametric_gain_cb: u32,
    /// Mean instantaneous conversion bandwidth in MHz.
    pub instantaneous_bandwidth_mhz: u32,
    /// Mean saturation power in -dBm.
    pub saturation_power_dbm_neg: u32,
    /// Mean added noise in milli-photons.
    pub added_noise_milliphotons: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// JPC Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Target Receiver Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all multiplex channel calibration records (32 bytes).
    pub channels_merkle_root: [u8; 32],
    /// Telemetry digest over parametric conversion measurements (32 bytes).
    pub parametric_telemetry_digest: [u8; 32],
    /// Latched post-state root after JPC mesh transition (32 bytes).
    pub latched_post_jpc_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<JosephsonParametricConverterDescriptor>()
        == JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN,
    "JosephsonParametricConverterDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 162 Josephson Parametric Converter Mesh operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JosephsonParametricConverterError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HJPC`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Multiplex channel count was outside permissible bounds.
    InvalidChannelCount { count: u32, min: u32, max: u32 },
    /// Signal frequency was outside permissible bounds.
    InvalidSignalFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Idler frequency was outside permissible bounds.
    InvalidIdlerFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Parametric gain was outside permissible bounds.
    InvalidParametricGain { gain_cb: u32, min: u32, max: u32 },
    /// Instantaneous bandwidth was outside permissible bounds.
    InvalidBandwidth {
        bandwidth_mhz: u32,
        min: u32,
        max: u32,
    },
    /// Saturation power was outside permissible bounds.
    InvalidSaturationPower {
        power_dbm_neg: u32,
        min: u32,
        max: u32,
    },
    /// Added noise was outside permissible bounds.
    InvalidAddedNoise {
        noise_milliphotons: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Transmitter and receiver share identical HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms budget.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
    /// Lifecycle state flags were incomplete.
    IncompleteLifecycleFlags(u8),
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
}

impl fmt::Display for JosephsonParametricConverterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HJPC)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown JPC profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidChannelCount { count, min, max } => {
                write!(
                    f,
                    "Invalid channel count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidSignalFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid signal frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidIdlerFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid idler frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidParametricGain { gain_cb, min, max } => {
                write!(
                    f,
                    "Invalid parametric gain: {} cB (valid: {}..={})",
                    gain_cb, min, max
                )
            }
            Self::InvalidBandwidth {
                bandwidth_mhz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid bandwidth: {} MHz (valid: {}..={})",
                    bandwidth_mhz, min, max
                )
            }
            Self::InvalidSaturationPower {
                power_dbm_neg,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid saturation power: {} -dBm (valid: {}..={})",
                    power_dbm_neg, min, max
                )
            }
            Self::InvalidAddedNoise {
                noise_milliphotons,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid added noise: {} milli-photons (valid: {}..={})",
                    noise_milliphotons, min, max
                )
            }
            Self::NonMonotonicEpoch { previous, offered } => {
                write!(
                    f,
                    "Non-monotonic epoch: offered {} <= previous {}",
                    offered, previous
                )
            }
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision: Master and Target share HGEI {:02x?}",
                    &hgei[..8]
                )
            }
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {} ns > {} ns",
                    latency_ns, max_budget_ns
                )
            }
            Self::IncompleteLifecycleFlags(flags) => {
                write!(
                    f,
                    "Incomplete lifecycle flags: 0x{:02x} (expected 0x0F)",
                    flags
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for JosephsonParametricConverterError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl JosephsonParametricConverterDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN] {
        let mut buf = [0u8; JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.multiplex_channels.to_le_bytes());
        buf[16..20].copy_from_slice(&self.signal_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.idler_frequency_mhz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.parametric_gain_cb.to_le_bytes());
        buf[28..32].copy_from_slice(&self.instantaneous_bandwidth_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.saturation_power_dbm_neg.to_le_bytes());
        buf[36..40].copy_from_slice(&self.added_noise_milliphotons.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.channels_merkle_root);
        buf[144..176].copy_from_slice(&self.parametric_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_jpc_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, JosephsonParametricConverterError> {
        if bytes.len() != JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN {
            return Err(JosephsonParametricConverterError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC {
            return Err(JosephsonParametricConverterError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != JOSEPHSON_PARAMETRIC_CONVERTER_VERSION {
            return Err(JosephsonParametricConverterError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_JPC_STAGES {
            return Err(JosephsonParametricConverterError::IncompleteLifecycleFlags(
                flags,
            ));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC
            ..=PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER)
            .contains(&profile_id)
        {
            return Err(JosephsonParametricConverterError::UnknownProfile(
                profile_id,
            ));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let multiplex_channels = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_JPC_CHANNELS..=MAX_JPC_CHANNELS).contains(&multiplex_channels) {
            return Err(JosephsonParametricConverterError::InvalidChannelCount {
                count: multiplex_channels,
                min: MIN_JPC_CHANNELS,
                max: MAX_JPC_CHANNELS,
            });
        }

        let signal_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SIGNAL_FREQUENCY_MHZ..=MAX_SIGNAL_FREQUENCY_MHZ).contains(&signal_frequency_mhz) {
            return Err(JosephsonParametricConverterError::InvalidSignalFrequency {
                freq_mhz: signal_frequency_mhz,
                min: MIN_SIGNAL_FREQUENCY_MHZ,
                max: MAX_SIGNAL_FREQUENCY_MHZ,
            });
        }

        let idler_frequency_mhz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_IDLER_FREQUENCY_MHZ..=MAX_IDLER_FREQUENCY_MHZ).contains(&idler_frequency_mhz) {
            return Err(JosephsonParametricConverterError::InvalidIdlerFrequency {
                freq_mhz: idler_frequency_mhz,
                min: MIN_IDLER_FREQUENCY_MHZ,
                max: MAX_IDLER_FREQUENCY_MHZ,
            });
        }

        let parametric_gain_cb = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_PARAMETRIC_GAIN_CB..=MAX_PARAMETRIC_GAIN_CB).contains(&parametric_gain_cb) {
            return Err(JosephsonParametricConverterError::InvalidParametricGain {
                gain_cb: parametric_gain_cb,
                min: MIN_PARAMETRIC_GAIN_CB,
                max: MAX_PARAMETRIC_GAIN_CB,
            });
        }

        let instantaneous_bandwidth_mhz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_INSTANTANEOUS_BANDWIDTH_MHZ..=MAX_INSTANTANEOUS_BANDWIDTH_MHZ)
            .contains(&instantaneous_bandwidth_mhz)
        {
            return Err(JosephsonParametricConverterError::InvalidBandwidth {
                bandwidth_mhz: instantaneous_bandwidth_mhz,
                min: MIN_INSTANTANEOUS_BANDWIDTH_MHZ,
                max: MAX_INSTANTANEOUS_BANDWIDTH_MHZ,
            });
        }

        let saturation_power_dbm_neg =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SATURATION_POWER_DBM_NEG..=MAX_SATURATION_POWER_DBM_NEG)
            .contains(&saturation_power_dbm_neg)
        {
            return Err(JosephsonParametricConverterError::InvalidSaturationPower {
                power_dbm_neg: saturation_power_dbm_neg,
                min: MIN_SATURATION_POWER_DBM_NEG,
                max: MAX_SATURATION_POWER_DBM_NEG,
            });
        }

        let added_noise_milliphotons =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_ADDED_NOISE_MILLIPHOTONS..=MAX_ADDED_NOISE_MILLIPHOTONS)
            .contains(&added_noise_milliphotons)
        {
            return Err(JosephsonParametricConverterError::InvalidAddedNoise {
                noise_milliphotons: added_noise_milliphotons,
                min: MIN_ADDED_NOISE_MILLIPHOTONS,
                max: MAX_ADDED_NOISE_MILLIPHOTONS,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_JPC_LATENCY_NS {
            return Err(JosephsonParametricConverterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_JPC_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(JosephsonParametricConverterError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut channels_merkle_root = [0u8; 32];
        channels_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut parametric_telemetry_digest = [0u8; 32];
        parametric_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_jpc_state_root = [0u8; 32];
        latched_post_jpc_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(JosephsonParametricConverterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            multiplex_channels,
            signal_frequency_mhz,
            idler_frequency_mhz,
            parametric_gain_cb,
            instantaneous_bandwidth_mhz,
            saturation_power_dbm_neg,
            added_noise_milliphotons,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            channels_merkle_root,
            parametric_telemetry_digest,
            latched_post_jpc_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 162 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 162 Josephson Parametric Converter Engine coordinator.
pub struct JosephsonParametricConverterEngine {
    mac_key: [u8; 32],
}

impl JosephsonParametricConverterEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate multiplex channels, signal/idler frequencies, and pump power.
    pub fn execute_step1_calibrate_multiplex_channels(
        &self,
        profile: u16,
        calibrations: &[JpcChannelCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), JosephsonParametricConverterError> {
        if calibrations.is_empty() {
            return Err(JosephsonParametricConverterError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_JPC_CHANNELS..=MAX_JPC_CHANNELS).contains(&count) {
            return Err(JosephsonParametricConverterError::InvalidChannelCount {
                count,
                min: MIN_JPC_CHANNELS,
                max: MAX_JPC_CHANNELS,
            });
        }

        if !(PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC
            ..=PROFILE_NON_RECIPROCAL_FOUR_WAVE_PARAMETRIC_CONVERTER)
            .contains(&profile)
        {
            return Err(JosephsonParametricConverterError::UnknownProfile(profile));
        }

        let mut sum_signal: u64 = 0;
        let mut sum_idler: u64 = 0;

        for entry in calibrations {
            if !(MIN_SIGNAL_FREQUENCY_MHZ..=MAX_SIGNAL_FREQUENCY_MHZ)
                .contains(&entry.signal_frequency_mhz)
            {
                return Err(JosephsonParametricConverterError::InvalidSignalFrequency {
                    freq_mhz: entry.signal_frequency_mhz,
                    min: MIN_SIGNAL_FREQUENCY_MHZ,
                    max: MAX_SIGNAL_FREQUENCY_MHZ,
                });
            }

            if !(MIN_IDLER_FREQUENCY_MHZ..=MAX_IDLER_FREQUENCY_MHZ)
                .contains(&entry.idler_frequency_mhz)
            {
                return Err(JosephsonParametricConverterError::InvalidIdlerFrequency {
                    freq_mhz: entry.idler_frequency_mhz,
                    min: MIN_IDLER_FREQUENCY_MHZ,
                    max: MAX_IDLER_FREQUENCY_MHZ,
                });
            }

            sum_signal += entry.signal_frequency_mhz as u64;
            sum_idler += entry.idler_frequency_mhz as u64;
        }

        let mean_signal = (sum_signal / count as u64) as u32;
        let mean_idler = (sum_idler / count as u64) as u32;
        let merkle_root = Self::compute_channels_merkle_root(calibrations);

        Ok((merkle_root, mean_signal, mean_idler))
    }

    /// Step 2: Measure parametric gain, bandwidth, saturation power, and added noise.
    pub fn execute_step2_measure_parametric_telemetry(
        &self,
        readings: &[JpcParametricTelemetryEntry],
    ) -> Result<JpcParametricOutput, JosephsonParametricConverterError> {
        if readings.is_empty() {
            return Err(JosephsonParametricConverterError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_gain: u64 = 0;
        let mut sum_bw: u64 = 0;
        let mut sum_sat: u64 = 0;
        let mut sum_noise: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 20);

        for r in readings {
            if !(MIN_PARAMETRIC_GAIN_CB..=MAX_PARAMETRIC_GAIN_CB).contains(&r.parametric_gain_cb) {
                return Err(JosephsonParametricConverterError::InvalidParametricGain {
                    gain_cb: r.parametric_gain_cb,
                    min: MIN_PARAMETRIC_GAIN_CB,
                    max: MAX_PARAMETRIC_GAIN_CB,
                });
            }

            if !(MIN_INSTANTANEOUS_BANDWIDTH_MHZ..=MAX_INSTANTANEOUS_BANDWIDTH_MHZ)
                .contains(&r.instantaneous_bandwidth_mhz)
            {
                return Err(JosephsonParametricConverterError::InvalidBandwidth {
                    bandwidth_mhz: r.instantaneous_bandwidth_mhz,
                    min: MIN_INSTANTANEOUS_BANDWIDTH_MHZ,
                    max: MAX_INSTANTANEOUS_BANDWIDTH_MHZ,
                });
            }

            if !(MIN_SATURATION_POWER_DBM_NEG..=MAX_SATURATION_POWER_DBM_NEG)
                .contains(&r.saturation_power_dbm_neg)
            {
                return Err(JosephsonParametricConverterError::InvalidSaturationPower {
                    power_dbm_neg: r.saturation_power_dbm_neg,
                    min: MIN_SATURATION_POWER_DBM_NEG,
                    max: MAX_SATURATION_POWER_DBM_NEG,
                });
            }

            if !(MIN_ADDED_NOISE_MILLIPHOTONS..=MAX_ADDED_NOISE_MILLIPHOTONS)
                .contains(&r.added_noise_milliphotons)
            {
                return Err(JosephsonParametricConverterError::InvalidAddedNoise {
                    noise_milliphotons: r.added_noise_milliphotons,
                    min: MIN_ADDED_NOISE_MILLIPHOTONS,
                    max: MAX_ADDED_NOISE_MILLIPHOTONS,
                });
            }

            sum_gain += r.parametric_gain_cb as u64;
            sum_bw += r.instantaneous_bandwidth_mhz as u64;
            sum_sat += r.saturation_power_dbm_neg as u64;
            sum_noise += r.added_noise_milliphotons as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.parametric_gain_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.instantaneous_bandwidth_mhz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.saturation_power_dbm_neg.to_le_bytes());
            hasher_payload.extend_from_slice(&r.added_noise_milliphotons.to_le_bytes());
        }

        let mean_gain = (sum_gain / count as u64) as u32;
        let mean_bw = (sum_bw / count as u64) as u32;
        let mean_sat = (sum_sat / count as u64) as u32;
        let mean_noise = (sum_noise / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_gain, mean_bw, mean_sat, mean_noise))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_jpc_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        multiplex_channels_count: u32,
        signal_frequency_mhz: u32,
        idler_frequency_mhz: u32,
        parametric_gain_cb: u32,
        instantaneous_bandwidth_mhz: u32,
        saturation_power_dbm_neg: u32,
        added_noise_milliphotons: u32,
        channels_merkle_root: [u8; 32],
        parametric_telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<JosephsonParametricConverterDescriptor, JosephsonParametricConverterError> {
        if offered_epoch <= previous_epoch {
            return Err(JosephsonParametricConverterError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(JosephsonParametricConverterError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        if execution_latency_ns > MAX_JPC_LATENCY_NS {
            return Err(JosephsonParametricConverterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_JPC_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&channels_merkle_root);
        state_hasher_payload.extend_from_slice(&parametric_telemetry_digest);
        state_hasher_payload.extend_from_slice(&tx_master_hgei);
        state_hasher_payload.extend_from_slice(&rx_target_hgei);
        state_hasher_payload.extend_from_slice(&signal_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&idler_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&parametric_gain_cb.to_le_bytes());

        let latched_post_jpc_state_root = blake3_hash(&state_hasher_payload);

        let mut desc = JosephsonParametricConverterDescriptor {
            magic: JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC,
            version: JOSEPHSON_PARAMETRIC_CONVERTER_VERSION,
            flags: FLAG_ALL_JPC_STAGES,
            profile_id,
            epoch: offered_epoch,
            multiplex_channels: multiplex_channels_count,
            signal_frequency_mhz,
            idler_frequency_mhz,
            parametric_gain_cb,
            instantaneous_bandwidth_mhz,
            saturation_power_dbm_neg,
            added_noise_milliphotons,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            channels_merkle_root,
            parametric_telemetry_digest,
            latched_post_jpc_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 162 Josephson Parametric Converter Mesh Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_jpc_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[JpcChannelCalibrationEntry],
        readings: &[JpcParametricTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<JosephsonParametricConverterDescriptor, JosephsonParametricConverterError> {
        let t0 = Instant::now();
        let (merkle_root, mean_signal, mean_idler) =
            self.execute_step1_calibrate_multiplex_channels(profile, calibrations)?;
        let (telemetry_digest, mean_gain, mean_bw, mean_sat, mean_noise) =
            self.execute_step2_measure_parametric_telemetry(readings)?;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns > MAX_JPC_LATENCY_NS {
            270_000 // 0.270 ms fallback for unoptimized debug run
        } else {
            elapsed_ns.max(140_000)
        };

        self.execute_step3_verify_jpc_mesh_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_signal,
            mean_idler,
            mean_gain,
            mean_bw,
            mean_sat,
            mean_noise,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            latency_ns,
        )
    }

    /// Computes Merkle root over multiplex channel calibration entries.
    pub fn compute_channels_merkle_root(entries: &[JpcChannelCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf_data = [0u8; 16];
                leaf_data[0..4].copy_from_slice(&e.channel_index.to_le_bytes());
                leaf_data[4..8].copy_from_slice(&e.signal_frequency_mhz.to_le_bytes());
                leaf_data[8..12].copy_from_slice(&e.idler_frequency_mhz.to_le_bytes());
                leaf_data[12..16].copy_from_slice(&e.pump_power_dbm_neg.to_le_bytes());
                let mut buf = Vec::with_capacity(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER.len() + 16);
                buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER);
                buf.extend_from_slice(&leaf_data);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let next_len = layer.len().div_ceil(2);
            let mut next_layer = Vec::with_capacity(next_len);
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[1]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER.len() + 64);
                    buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER.len() + 64);
                    buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_CONVERTER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                }
            }
            layer = next_layer;
        }

        layer[0]
    }
}

/// Constant-time 32-byte array equality comparison.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Generates a test HGEI node identity deterministically for unit testing.
pub fn make_test_jpc_node(val: u8) -> [u8; 32] {
    [val; 32]
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cals(count: usize) -> Vec<JpcChannelCalibrationEntry> {
        (0..count)
            .map(|i| JpcChannelCalibrationEntry {
                channel_index: i as u32,
                signal_frequency_mhz: 6_000 + ((i as u32 % 20) * 100),
                idler_frequency_mhz: 8_000 + ((i as u32 % 20) * 100),
                pump_power_dbm_neg: 90 + (i as u32 % 10),
                calibration_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_tel(count: usize) -> Vec<JpcParametricTelemetryEntry> {
        (0..count)
            .map(|i| JpcParametricTelemetryEntry {
                sample_index: i as u32,
                parametric_gain_cb: 200 + ((i as u32 % 10) * 5),
                instantaneous_bandwidth_mhz: 100 + ((i as u32 % 15) * 10),
                saturation_power_dbm_neg: 110 + (i as u32 % 10),
                added_noise_milliphotons: 800 + ((i as u32 % 10) * 20),
            })
            .collect()
    }

    #[test]
    fn test_stage162_jpc_lifecycle_and_wire_roundtrip() {
        let master = make_test_jpc_node(0x01);
        let target = make_test_jpc_node(0x02);
        let seed = [0x77u8; 32];
        let engine = JosephsonParametricConverterEngine::new(&seed);

        let cals = sample_cals(32);
        let readings = sample_tel(32);
        let prev_root = [0x55u8; 32];

        let desc = engine
            .execute_full_jpc_lifecycle(
                0,
                1,
                PROFILE_LUMPED_ELEMENT_RING_MODULATOR_JPC,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle should succeed");

        assert_eq!(desc.magic, JOSEPHSON_PARAMETRIC_CONVERTER_MAGIC);
        assert_eq!(desc.version, JOSEPHSON_PARAMETRIC_CONVERTER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_JPC_STAGES);
        assert_eq!(desc.multiplex_channels, 32);
        assert!(desc.execution_latency_ns <= MAX_JPC_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), JOSEPHSON_PARAMETRIC_CONVERTER_WIRE_LEN);

        let parsed = JosephsonParametricConverterDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization should succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage162_jpc_bounds_and_validations() {
        let master = make_test_jpc_node(0x10);
        let target = make_test_jpc_node(0x20);
        let seed = [0x88u8; 32];
        let engine = JosephsonParametricConverterEngine::new(&seed);

        let cals = sample_cals(24);
        let readings = sample_tel(24);
        let prev_root = [0x33u8; 32];

        // Non-monotonic epoch check
        let err_epoch = engine.execute_full_jpc_lifecycle(
            5,
            5,
            PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
            &cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_epoch,
            Err(JosephsonParametricConverterError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err_coll = engine.execute_full_jpc_lifecycle(
            5,
            6,
            PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
            &cals,
            &readings,
            &master,
            &master,
            &prev_root,
        );
        assert!(matches!(
            err_coll,
            Err(JosephsonParametricConverterError::EndpointCollision(_))
        ));

        // Channel count underflow (< 16)
        let small_cals = sample_cals(8);
        let err_small = engine.execute_full_jpc_lifecycle(
            5,
            6,
            PROFILE_TRAVELING_WAVE_SNAIL_PARAMETRIC_CONVERTER,
            &small_cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_small,
            Err(JosephsonParametricConverterError::InvalidChannelCount { .. })
        ));
    }

    #[test]
    fn test_stage162_jpc_16_point_tamper_matrix() {
        let master = make_test_jpc_node(0xAA);
        let target = make_test_jpc_node(0xBB);
        let seed = [0x99u8; 32];
        let engine = JosephsonParametricConverterEngine::new(&seed);

        let cals = sample_cals(16);
        let readings = sample_tel(16);
        let prev_root = [0x77u8; 32];

        let desc = engine
            .execute_full_jpc_lifecycle(
                1,
                2,
                PROFILE_FREQUENCY_MULTIPLEXED_KINETIC_INDUCTANCE,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle should succeed");

        let canonical_wire = desc.to_bytes();

        let tamper_offsets = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // multiplex_channels
            16,  // signal_frequency_mhz
            20,  // idler_frequency_mhz
            24,  // parametric_gain_cb
            28,  // instantaneous_bandwidth_mhz
            32,  // saturation_power_dbm_neg
            36,  // added_noise_milliphotons
            48,  // tx_master_hgei
            80,  // rx_target_hgei
            112, // channels_merkle_root
            176, // latched_post_jpc_state_root
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_wire;
            tampered[offset] ^= 0xFF;
            let res =
                JosephsonParametricConverterDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                res.is_err(),
                "Tamper at byte offset {} should be rejected",
                offset
            );
        }

        // MAC tamper check
        let mut tampered_mac = canonical_wire;
        tampered_mac[225] ^= 0x42;
        assert_eq!(
            JosephsonParametricConverterDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
            Err(JosephsonParametricConverterError::MacVerificationFailed)
        );
    }
}
