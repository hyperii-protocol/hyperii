#![forbid(unsafe_code)]
//! # Stage 151: Quantum Optical Frequency Comb & Verifiable Micro-Resonator Soliton Synthesizer Engine
//!
//! Master Specification Chapter 4, 131, Table 12.13 (`CONF-133`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements dissipative Kerr soliton (DKS) optical micro-combs, octave-spanning frequency synthesis,
//! self-referencing carrier-envelope offset frequency ($f_{ceo}$) stabilization, and ultra-low phase noise
//! optical-to-microwave clock dissemination across planetary quantum mesh backbones, coherent optical
//! interconnects, and relativistic optical frequency networks. Enforces silicon nitride ($\text{Si}_3\text{N}_4$),
//! thin-film lithium niobate ($\text{TFLN}$), silica micro-toroids ($\text{SiO}_2$), and aluminum gallium
//! arsenide on insulator ($\text{AlGaAsOI}$) comb profiles, evaluated channel lines ($16..=4{,}096$), optical
//! carrier center frequencies ($180{,}000..=220{,}000\text{ GHz}$, $180..=220\text{ THz}$), repetition rates
//! ($10..=1{,}000\text{ GHz}$), carrier-envelope offset frequencies ($0..=50{,}000\text{ MHz}$), optical signal-to-noise
//! ratios ($200..=800\text{ cB}$, $20.0..=80.0\text{ dB}$), soliton pulse widths ($10..=1{,}000\text{ fs}$),
//! relative intensity noise ($100..=160\text{ -dBc/Hz}$), strictly monotonic epoch progression, and canonical
//! 240-byte wire descriptors (`HQFC`) authenticated under domain `HYPERII-V3-QUANTUM-OPTICAL-FREQUENCY-COMB-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 151 Quantum Optical Frequency Comb Engine.
pub const DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB_STR: &str =
    "HYPERII-V3-QUANTUM-OPTICAL-FREQUENCY-COMB-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB: &[u8] =
    b"HYPERII-V3-QUANTUM-OPTICAL-FREQUENCY-COMB-V1";

/// 4-byte wire magic `HQFC` (`[0x48, 0x51, 0x46, 0x43]`).
pub const QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC: [u8; 4] = [0x48, 0x51, 0x46, 0x43];

/// Canonical wire length for `QuantumOpticalFrequencyCombDescriptor` (240 bytes).
pub const QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_OPTICAL_FREQUENCY_COMB_VERSION: u8 = 1;

/// Stage flag bit 0: Micro-resonator dispersion and anomalous group velocity dispersion characterized.
pub const FLAG_MICRO_RESONATOR_DISPERSION_CHARACTERIZED: u8 = 0x01;
/// Stage flag bit 1: Dissipative Kerr soliton locked and f_ceo self-referencing stabilized.
pub const FLAG_DISSIPATIVE_KERR_SOLITON_LOCKED: u8 = 0x02;
/// Stage flag bit 2: Optical frequency comb mesh state latched and epoch progression verified.
pub const FLAG_OPTICAL_COMB_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Quantum optical frequency comb wire descriptor sealed.
pub const FLAG_OPTICAL_COMB_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_OPTICAL_COMB_STAGES: u8 = FLAG_MICRO_RESONATOR_DISPERSION_CHARACTERIZED
    | FLAG_DISSIPATIVE_KERR_SOLITON_LOCKED
    | FLAG_OPTICAL_COMB_STATE_LATCHED
    | FLAG_OPTICAL_COMB_DESCRIPTOR_SEALED;

/// Profile 1: Silicon Nitride (Si3N4) Kerr Micro-Resonator Dissipative Soliton.
pub const PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR: u16 = 1;
/// Profile 2: Thin-Film Lithium Niobate (TFLN) Electro-Optic Comb on Insulator.
pub const PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB: u16 = 2;
/// Profile 3: Silica Micro-Toroid Whispering Gallery Resonator.
pub const PROFILE_SILICA_MICRO_TOROID_WHISPERING_GALLERY: u16 = 3;
/// Profile 4: Aluminum Gallium Arsenide on Insulator (AlGaAsOI) High-Nonlinearity Comb.
pub const PROFILE_ALUMINUM_GALLIUM_ARSENIDE_ALGAAS_ON_INSULATOR: u16 = 4;

/// Minimum allowable evaluated comb line channels (`16` lines).
pub const MIN_COMB_LINES: u32 = 16;
/// Maximum allowable evaluated comb line channels (`4,096` lines).
pub const MAX_COMB_LINES: u32 = 4_096;

/// Minimum optical carrier frequency in gigahertz (`180,000 GHz` = `180 THz`).
pub const MIN_OPTICAL_CARRIER_GHZ: u32 = 180_000;
/// Maximum optical carrier frequency in gigahertz (`220,000 GHz` = `220 THz`).
pub const MAX_OPTICAL_CARRIER_GHZ: u32 = 220_000;

/// Minimum comb repetition rate in gigahertz (`10 GHz`).
pub const MIN_REPETITION_RATE_GHZ: u32 = 10;
/// Maximum comb repetition rate in gigahertz (`1,000 GHz` = `1 THz`).
pub const MAX_REPETITION_RATE_GHZ: u32 = 1_000;

/// Minimum carrier-envelope offset frequency in megahertz (`0 MHz`).
pub const MIN_CEO_FREQUENCY_MHZ: u32 = 0;
/// Maximum carrier-envelope offset frequency in megahertz (`50,000 MHz` = `50.0 GHz`).
pub const MAX_CEO_FREQUENCY_MHZ: u32 = 50_000;

/// Minimum optical signal-to-noise ratio in centibels (`200 cB` = `20.0 dB`).
pub const MIN_COMB_OSNR_CB: u32 = 200;
/// Maximum optical signal-to-noise ratio in centibels (`800 cB` = `80.0 dB`).
pub const MAX_COMB_OSNR_CB: u32 = 800;

/// Minimum soliton pulse duration in femtoseconds (`10 fs`).
pub const MIN_PULSE_DURATION_FS: u32 = 10;
/// Maximum soliton pulse duration in femtoseconds (`1,000 fs` = `1.0 ps`).
pub const MAX_PULSE_DURATION_FS: u32 = 1_000;

/// Minimum relative intensity noise offset parameter in dBc/Hz (`100` = `-100 dBc/Hz`).
pub const MIN_RIN_DBC_PER_HZ: u32 = 100;
/// Maximum relative intensity noise offset parameter in dBc/Hz (`160` = `-160 dBc/Hz`).
pub const MAX_RIN_DBC_PER_HZ: u32 = 160;

/// Maximum execution latency SLO for frequency comb lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_OPTICAL_COMB_LATENCY_NS: u64 = 10_000_000;

/// Individual micro-resonator dispersion and spectral line calibration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CombChannelCalibrationEntry {
    /// Zero-based channel index within optical frequency comb array ($0..=4{,}095$).
    pub channel_index: u32,
    /// Absolute optical line center frequency in gigahertz ($180{,}000..=220{,}000\text{ GHz}$).
    pub optical_frequency_ghz: u32,
    /// Loaded optical quality factor $Q_L$ in thousands ($100..=50{,}000$).
    pub loaded_q_thousands: u32,
    /// Local channel optical power in microwatts ($10..=50{,}000\text{ }\mu\text{W}$).
    pub optical_power_uw: u32,
    /// Dispersion parameter $D_2/2\pi$ in kilohertz ($10..=5{,}000\text{ kHz}$).
    pub dispersion_parameter_khz: u32,
    /// Channel-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from dissipative Kerr soliton stabilization and f_ceo locking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolitonStabilizationTelemetryEntry {
    /// Zero-based telemetry epoch or sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Measured carrier-envelope offset frequency in megahertz ($0..=50{,}000\text{ MHz}$).
    pub ceo_frequency_mhz: u32,
    /// Optical signal-to-noise ratio in centibels ($200..=800\text{ cB}$).
    pub comb_osnr_cb: u32,
    /// Soliton pulse duration in femtoseconds ($10..=1{,}000\text{ fs}$).
    pub pulse_duration_fs: u32,
    /// Relative intensity noise parameter in dBc/Hz ($100..=160$).
    pub rin_dbc_per_hz: u32,
    /// Soliton phase lock error in microradians ($1..=50{,}000\text{ }\mu\text{rad}$).
    pub phase_lock_error_urad: u32,
}

/// Canonical 240-byte wire descriptor for Stage 151 Quantum Optical Frequency Comb Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuantumOpticalFrequencyCombDescriptor {
    /// Magic identifier bytes (`HQFC` = `[0x48, 0x51, 0x46, 0x43]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Comb architecture profile (`PROFILE_*`, 1..=4).
    pub comb_profile: u16,
    /// Strictly monotonic comb epoch counter ($E_{i+1} > E_i$).
    pub comb_epoch: u32,
    /// Total evaluated comb line channels ($16..=4{,}096$).
    pub line_count: u32,
    /// Center optical carrier frequency in gigahertz ($180{,}000..=220{,}000\text{ GHz}$).
    pub carrier_frequency_ghz: u32,
    /// Comb line spacing / repetition rate in gigahertz ($10..=1{,}000\text{ GHz}$).
    pub repetition_rate_ghz: u32,
    /// Carrier-envelope offset frequency in megahertz ($0..=50{,}000\text{ MHz}$).
    pub ceo_frequency_mhz: u32,
    /// Mean optical signal-to-noise ratio in centibels ($200..=800\text{ cB}$).
    pub comb_osnr_cb: u32,
    /// Soliton pulse duration in femtoseconds ($10..=1{,}000\text{ fs}$).
    pub pulse_duration_fs: u32,
    /// Relative intensity noise offset parameter in dBc/Hz ($100..=160$).
    pub rin_dbc_per_hz: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the primary optical comb source node.
    pub comb_source_node_hgei: [u8; 32],
    /// HGEI identity of the destination optical mesh node.
    pub optical_mesh_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all comb channel calibration entries.
    pub comb_channels_merkle_root: [u8; 32],
    /// Digest over all soliton stabilization telemetry entries.
    pub soliton_telemetry_digest: [u8; 32],
    /// Latched post-comb state root binding previous epoch and current telemetry.
    pub latched_post_comb_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuantumOpticalFrequencyCombDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantumOpticalFrequencyCombDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("comb_profile", &self.comb_profile)
            .field("comb_epoch", &self.comb_epoch)
            .field("line_count", &self.line_count)
            .field("carrier_frequency_ghz", &self.carrier_frequency_ghz)
            .field("repetition_rate_ghz", &self.repetition_rate_ghz)
            .field("ceo_frequency_mhz", &self.ceo_frequency_mhz)
            .field("comb_osnr_cb", &self.comb_osnr_cb)
            .field("pulse_duration_fs", &self.pulse_duration_fs)
            .field("rin_dbc_per_hz", &self.rin_dbc_per_hz)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "comb_source_node_hgei",
                &format_args!("{:02x?}...", &self.comb_source_node_hgei[..8]),
            )
            .field(
                "optical_mesh_target_node_hgei",
                &format_args!("{:02x?}...", &self.optical_mesh_target_node_hgei[..8]),
            )
            .field(
                "comb_channels_merkle_root",
                &format_args!("{:02x?}...", &self.comb_channels_merkle_root[..8]),
            )
            .field(
                "soliton_telemetry_digest",
                &format_args!("{:02x?}...", &self.soliton_telemetry_digest[..8]),
            )
            .field(
                "latched_post_comb_state_root",
                &format_args!("{:02x?}...", &self.latched_post_comb_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 151 Quantum Optical Frequency Comb operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumOpticalFrequencyCombError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HQFC`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Comb architecture profile is invalid.
    InvalidProfile(u16),
    /// Evaluated comb line channel count outside permitted bounds ($16..=4{,}096$).
    InvalidLineCount { count: u32, min: u32, max: u32 },
    /// Optical carrier center frequency outside permitted bounds ($180{,}000..=220{,}000\text{ GHz}$).
    InvalidCarrierFrequency { freq_ghz: u32, min: u32, max: u32 },
    /// Repetition rate outside permitted bounds ($10..=1{,}000\text{ GHz}$).
    InvalidRepetitionRate { rate_ghz: u32, min: u32, max: u32 },
    /// Carrier-envelope offset frequency outside permitted bounds ($0..=50{,}000\text{ MHz}$).
    InvalidCeoFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Optical signal-to-noise ratio outside permitted bounds ($200..=800\text{ cB}$).
    InvalidOsnr { osnr_cb: u32, min: u32, max: u32 },
    /// Soliton pulse duration outside permitted bounds ($10..=1{,}000\text{ fs}$).
    InvalidPulseDuration {
        duration_fs: u32,
        min: u32,
        max: u32,
    },
    /// Relative intensity noise outside permitted bounds ($100..=160\text{ dBc/Hz}$).
    InvalidRin { rin: u32, min: u32, max: u32 },
    /// Strictly monotonic epoch progression violated.
    NonMonotonicEpoch { previous: u32, next: u32 },
    /// Endpoint collision: source node equals target node.
    EndpointCollision([u8; 32]),
    /// Keyed BLAKE3 MAC verification failure.
    MacVerificationFailure,
    /// Lifecycle execution latency exceeded SLO budget ($> 10.0\text{ ms}$).
    LatencyBudgetExceeded { latency_ns: u64, budget_ns: u64 },
    /// Incomplete lifecycle stage flags.
    IncompleteStages { current: u8, expected: u8 },
    /// Serialization or buffer parsing error.
    SerializationError(String),
}

impl fmt::Display for QuantumOpticalFrequencyCombError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Comb wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic(m) => write!(f, "Invalid optical comb magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported comb version: {v}"),
            Self::InvalidProfile(p) => write!(f, "Invalid comb profile: {p}"),
            Self::InvalidLineCount { count, min, max } => {
                write!(
                    f,
                    "Comb line count {count} outside permitted range [{min}, {max}]"
                )
            }
            Self::InvalidCarrierFrequency { freq_ghz, min, max } => {
                write!(
                    f,
                    "Optical carrier frequency {freq_ghz} GHz outside range [{min}, {max}] GHz"
                )
            }
            Self::InvalidRepetitionRate { rate_ghz, min, max } => {
                write!(
                    f,
                    "Repetition rate {rate_ghz} GHz outside range [{min}, {max}] GHz"
                )
            }
            Self::InvalidCeoFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "f_ceo frequency {freq_mhz} MHz outside range [{min}, {max}] MHz"
                )
            }
            Self::InvalidOsnr { osnr_cb, min, max } => {
                write!(f, "Comb OSNR {osnr_cb} cB outside range [{min}, {max}] cB")
            }
            Self::InvalidPulseDuration {
                duration_fs,
                min,
                max,
            } => {
                write!(
                    f,
                    "Soliton pulse duration {duration_fs} fs outside range [{min}, {max}] fs"
                )
            }
            Self::InvalidRin { rin, min, max } => {
                write!(
                    f,
                    "Relative intensity noise parameter {rin} outside range [{min}, {max}]"
                )
            }
            Self::NonMonotonicEpoch { previous, next } => {
                write!(f, "Non-monotonic epoch progression: {next} <= {previous}")
            }
            Self::EndpointCollision(node) => {
                write!(
                    f,
                    "Endpoint collision: source and target share identity {node:02x?}"
                )
            }
            Self::MacVerificationFailure => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LatencyBudgetExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Comb latency {latency_ns} ns exceeded budget {budget_ns} ns"
                )
            }
            Self::IncompleteStages { current, expected } => {
                write!(
                    f,
                    "Incomplete stage flags: 0x{current:02X} != 0x{expected:02X}"
                )
            }
            Self::SerializationError(msg) => write!(f, "Serialization error: {msg}"),
        }
    }
}

impl std::error::Error for QuantumOpticalFrequencyCombError {}

impl QuantumOpticalFrequencyCombDescriptor {
    /// Serializes descriptor to canonical 240-byte wire layout.
    pub fn to_bytes(&self) -> [u8; QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.comb_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.comb_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.line_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.carrier_frequency_ghz.to_be_bytes());
        buf[20..24].copy_from_slice(&self.repetition_rate_ghz.to_be_bytes());
        buf[24..28].copy_from_slice(&self.ceo_frequency_mhz.to_be_bytes());
        buf[28..32].copy_from_slice(&self.comb_osnr_cb.to_be_bytes());
        buf[32..36].copy_from_slice(&self.pulse_duration_fs.to_be_bytes());
        buf[36..40].copy_from_slice(&self.rin_dbc_per_hz.to_be_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[48..80].copy_from_slice(&self.comb_source_node_hgei);
        buf[80..112].copy_from_slice(&self.optical_mesh_target_node_hgei);
        buf[112..144].copy_from_slice(&self.comb_channels_merkle_root);
        buf[144..176].copy_from_slice(&self.soliton_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_comb_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, QuantumOpticalFrequencyCombError> {
        if bytes.len() != QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN {
            return Err(QuantumOpticalFrequencyCombError::WireLengthMismatch {
                expected: QUANTUM_OPTICAL_FREQUENCY_COMB_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC {
            return Err(QuantumOpticalFrequencyCombError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_OPTICAL_FREQUENCY_COMB_VERSION {
            return Err(QuantumOpticalFrequencyCombError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        let comb_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&comb_profile) {
            return Err(QuantumOpticalFrequencyCombError::InvalidProfile(
                comb_profile,
            ));
        }

        let comb_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let line_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_COMB_LINES..=MAX_COMB_LINES).contains(&line_count) {
            return Err(QuantumOpticalFrequencyCombError::InvalidLineCount {
                count: line_count,
                min: MIN_COMB_LINES,
                max: MAX_COMB_LINES,
            });
        }

        let carrier_frequency_ghz =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OPTICAL_CARRIER_GHZ..=MAX_OPTICAL_CARRIER_GHZ).contains(&carrier_frequency_ghz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidCarrierFrequency {
                freq_ghz: carrier_frequency_ghz,
                min: MIN_OPTICAL_CARRIER_GHZ,
                max: MAX_OPTICAL_CARRIER_GHZ,
            });
        }

        let repetition_rate_ghz = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_REPETITION_RATE_GHZ..=MAX_REPETITION_RATE_GHZ).contains(&repetition_rate_ghz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidRepetitionRate {
                rate_ghz: repetition_rate_ghz,
                min: MIN_REPETITION_RATE_GHZ,
                max: MAX_REPETITION_RATE_GHZ,
            });
        }

        let ceo_frequency_mhz = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_CEO_FREQUENCY_MHZ..=MAX_CEO_FREQUENCY_MHZ).contains(&ceo_frequency_mhz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidCeoFrequency {
                freq_mhz: ceo_frequency_mhz,
                min: MIN_CEO_FREQUENCY_MHZ,
                max: MAX_CEO_FREQUENCY_MHZ,
            });
        }

        let comb_osnr_cb = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_COMB_OSNR_CB..=MAX_COMB_OSNR_CB).contains(&comb_osnr_cb) {
            return Err(QuantumOpticalFrequencyCombError::InvalidOsnr {
                osnr_cb: comb_osnr_cb,
                min: MIN_COMB_OSNR_CB,
                max: MAX_COMB_OSNR_CB,
            });
        }

        let pulse_duration_fs = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_PULSE_DURATION_FS..=MAX_PULSE_DURATION_FS).contains(&pulse_duration_fs) {
            return Err(QuantumOpticalFrequencyCombError::InvalidPulseDuration {
                duration_fs: pulse_duration_fs,
                min: MIN_PULSE_DURATION_FS,
                max: MAX_PULSE_DURATION_FS,
            });
        }

        let rin_dbc_per_hz = u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_RIN_DBC_PER_HZ..=MAX_RIN_DBC_PER_HZ).contains(&rin_dbc_per_hz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidRin {
                rin: rin_dbc_per_hz,
                min: MIN_RIN_DBC_PER_HZ,
                max: MAX_RIN_DBC_PER_HZ,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OPTICAL_COMB_LATENCY_NS {
            return Err(QuantumOpticalFrequencyCombError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_OPTICAL_COMB_LATENCY_NS,
            });
        }

        let mut comb_source_node_hgei = [0u8; 32];
        comb_source_node_hgei.copy_from_slice(&bytes[48..80]);

        let mut optical_mesh_target_node_hgei = [0u8; 32];
        optical_mesh_target_node_hgei.copy_from_slice(&bytes[80..112]);

        if comb_source_node_hgei == optical_mesh_target_node_hgei {
            return Err(QuantumOpticalFrequencyCombError::EndpointCollision(
                comb_source_node_hgei,
            ));
        }

        let mut comb_channels_merkle_root = [0u8; 32];
        comb_channels_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut soliton_telemetry_digest = [0u8; 32];
        soliton_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_comb_state_root = [0u8; 32];
        latched_post_comb_state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(QuantumOpticalFrequencyCombError::MacVerificationFailure);
        }

        Ok(Self {
            magic,
            version,
            flags,
            comb_profile,
            comb_epoch,
            line_count,
            carrier_frequency_ghz,
            repetition_rate_ghz,
            ceo_frequency_mhz,
            comb_osnr_cb,
            pulse_duration_fs,
            rin_dbc_per_hz,
            execution_latency_ns,
            comb_source_node_hgei,
            optical_mesh_target_node_hgei,
            comb_channels_merkle_root,
            soliton_telemetry_digest,
            latched_post_comb_state_root,
            mac,
        })
    }
}

/// Stage 151 Quantum Optical Frequency Comb Engine.
pub struct QuantumOpticalFrequencyCombEngine {
    mac_key: [u8; 32],
}

impl QuantumOpticalFrequencyCombEngine {
    /// Creates a new optical comb engine with a derived key.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let derived = blake3_derive_key(DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB_STR, seed_key);
        Self { mac_key: derived }
    }

    /// Accessor for the derived keyed MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Characterize micro-resonator dispersion and comb line channel array.
    pub fn execute_step1_characterize_micro_resonator_dispersion(
        &self,
        profile: u16,
        carrier_freq_ghz: u32,
        repetition_rate_ghz: u32,
        entries: &[CombChannelCalibrationEntry],
    ) -> Result<[u8; 32], QuantumOpticalFrequencyCombError> {
        if !(1..=4).contains(&profile) {
            return Err(QuantumOpticalFrequencyCombError::InvalidProfile(profile));
        }
        if !(MIN_OPTICAL_CARRIER_GHZ..=MAX_OPTICAL_CARRIER_GHZ).contains(&carrier_freq_ghz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidCarrierFrequency {
                freq_ghz: carrier_freq_ghz,
                min: MIN_OPTICAL_CARRIER_GHZ,
                max: MAX_OPTICAL_CARRIER_GHZ,
            });
        }
        if !(MIN_REPETITION_RATE_GHZ..=MAX_REPETITION_RATE_GHZ).contains(&repetition_rate_ghz) {
            return Err(QuantumOpticalFrequencyCombError::InvalidRepetitionRate {
                rate_ghz: repetition_rate_ghz,
                min: MIN_REPETITION_RATE_GHZ,
                max: MAX_REPETITION_RATE_GHZ,
            });
        }
        let count = entries.len() as u32;
        if !(MIN_COMB_LINES..=MAX_COMB_LINES).contains(&count) {
            return Err(QuantumOpticalFrequencyCombError::InvalidLineCount {
                count,
                min: MIN_COMB_LINES,
                max: MAX_COMB_LINES,
            });
        }

        let merkle_root = Self::compute_comb_channels_merkle_root(entries);
        Ok(merkle_root)
    }

    /// Step 2: Lock dissipative Kerr soliton state and stabilize f_ceo self-referencing.
    pub fn execute_step2_lock_dissipative_kerr_soliton_state(
        &self,
        readings: &[SolitonStabilizationTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32, u32, u32), QuantumOpticalFrequencyCombError> {
        if readings.is_empty() {
            return Err(QuantumOpticalFrequencyCombError::InvalidLineCount {
                count: 0,
                min: MIN_COMB_LINES,
                max: MAX_COMB_LINES,
            });
        }

        let mean_ceo = (readings
            .iter()
            .map(|r| r.ceo_frequency_mhz as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_CEO_FREQUENCY_MHZ..=MAX_CEO_FREQUENCY_MHZ).contains(&mean_ceo) {
            return Err(QuantumOpticalFrequencyCombError::InvalidCeoFrequency {
                freq_mhz: mean_ceo,
                min: MIN_CEO_FREQUENCY_MHZ,
                max: MAX_CEO_FREQUENCY_MHZ,
            });
        }

        let mean_osnr = (readings.iter().map(|r| r.comb_osnr_cb as u64).sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_COMB_OSNR_CB..=MAX_COMB_OSNR_CB).contains(&mean_osnr) {
            return Err(QuantumOpticalFrequencyCombError::InvalidOsnr {
                osnr_cb: mean_osnr,
                min: MIN_COMB_OSNR_CB,
                max: MAX_COMB_OSNR_CB,
            });
        }

        let mean_pulse = (readings
            .iter()
            .map(|r| r.pulse_duration_fs as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_PULSE_DURATION_FS..=MAX_PULSE_DURATION_FS).contains(&mean_pulse) {
            return Err(QuantumOpticalFrequencyCombError::InvalidPulseDuration {
                duration_fs: mean_pulse,
                min: MIN_PULSE_DURATION_FS,
                max: MAX_PULSE_DURATION_FS,
            });
        }

        let mean_rin = (readings
            .iter()
            .map(|r| r.rin_dbc_per_hz as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_RIN_DBC_PER_HZ..=MAX_RIN_DBC_PER_HZ).contains(&mean_rin) {
            return Err(QuantumOpticalFrequencyCombError::InvalidRin {
                rin: mean_rin,
                min: MIN_RIN_DBC_PER_HZ,
                max: MAX_RIN_DBC_PER_HZ,
            });
        }

        let soliton_digest = Self::compute_soliton_telemetry_digest(readings);
        Ok((soliton_digest, mean_ceo, mean_osnr, mean_pulse, mean_rin))
    }

    /// Step 3: Verify optical comb mesh state, advance epoch, and latch wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_optical_comb_mesh_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        carrier_freq_ghz: u32,
        repetition_rate_ghz: u32,
        ceo_freq_mhz: u32,
        osnr_cb: u32,
        pulse_fs: u32,
        rin: u32,
        line_count: u32,
        source_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        soliton_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        elapsed_start: Instant,
    ) -> Result<QuantumOpticalFrequencyCombDescriptor, QuantumOpticalFrequencyCombError> {
        if new_epoch <= previous_epoch {
            return Err(QuantumOpticalFrequencyCombError::NonMonotonicEpoch {
                previous: previous_epoch,
                next: new_epoch,
            });
        }
        if source_hgei.0 == target_hgei.0 {
            return Err(QuantumOpticalFrequencyCombError::EndpointCollision(
                source_hgei.0,
            ));
        }

        let latched_post_comb_state_root = Self::compute_latched_post_comb_state_root(
            previous_state_root,
            merkle_root,
            soliton_digest,
            new_epoch,
            carrier_freq_ghz,
            repetition_rate_ghz,
            osnr_cb,
        );

        let execution_latency_ns = elapsed_start.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_OPTICAL_COMB_LATENCY_NS {
            return Err(QuantumOpticalFrequencyCombError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_OPTICAL_COMB_LATENCY_NS,
            });
        }

        let mut desc = QuantumOpticalFrequencyCombDescriptor {
            magic: QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC,
            version: QUANTUM_OPTICAL_FREQUENCY_COMB_VERSION,
            flags: FLAG_ALL_OPTICAL_COMB_STAGES,
            comb_profile: profile,
            comb_epoch: new_epoch,
            line_count,
            carrier_frequency_ghz: carrier_freq_ghz,
            repetition_rate_ghz,
            ceo_frequency_mhz: ceo_freq_mhz,
            comb_osnr_cb: osnr_cb,
            pulse_duration_fs: pulse_fs,
            rin_dbc_per_hz: rin,
            execution_latency_ns,
            comb_source_node_hgei: source_hgei.0,
            optical_mesh_target_node_hgei: target_hgei.0,
            comb_channels_merkle_root: *merkle_root,
            soliton_telemetry_digest: *soliton_digest,
            latched_post_comb_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step frequency comb execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_comb_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        carrier_freq_ghz: u32,
        repetition_rate_ghz: u32,
        calibrations: &[CombChannelCalibrationEntry],
        readings: &[SolitonStabilizationTelemetryEntry],
        source_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<QuantumOpticalFrequencyCombDescriptor, QuantumOpticalFrequencyCombError> {
        let start = Instant::now();
        let merkle_root = self.execute_step1_characterize_micro_resonator_dispersion(
            profile,
            carrier_freq_ghz,
            repetition_rate_ghz,
            calibrations,
        )?;
        let (soliton_digest, ceo, osnr, pulse, rin) =
            self.execute_step2_lock_dissipative_kerr_soliton_state(readings)?;
        self.execute_step3_verify_optical_comb_mesh_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            carrier_freq_ghz,
            repetition_rate_ghz,
            ceo,
            osnr,
            pulse,
            rin,
            calibrations.len() as u32,
            source_hgei,
            target_hgei,
            &merkle_root,
            &soliton_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over comb channel calibration entries.
    pub fn compute_comb_channels_merkle_root(entries: &[CombChannelCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }
        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(52);
                buf.extend_from_slice(&e.channel_index.to_be_bytes());
                buf.extend_from_slice(&e.optical_frequency_ghz.to_be_bytes());
                buf.extend_from_slice(&e.loaded_q_thousands.to_be_bytes());
                buf.extend_from_slice(&e.optical_power_uw.to_be_bytes());
                buf.extend_from_slice(&e.dispersion_parameter_khz.to_be_bytes());
                buf.extend_from_slice(&e.calibration_digest);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    next_layer.push(chunk[0]);
                }
            }
            layer = next_layer;
        }

        layer[0]
    }

    /// Computes cryptographic digest over soliton stabilization telemetry entries.
    pub fn compute_soliton_telemetry_digest(
        readings: &[SolitonStabilizationTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(readings.len() * 24);
        for r in readings {
            buf.extend_from_slice(&r.sample_index.to_be_bytes());
            buf.extend_from_slice(&r.ceo_frequency_mhz.to_be_bytes());
            buf.extend_from_slice(&r.comb_osnr_cb.to_be_bytes());
            buf.extend_from_slice(&r.pulse_duration_fs.to_be_bytes());
            buf.extend_from_slice(&r.rin_dbc_per_hz.to_be_bytes());
            buf.extend_from_slice(&r.phase_lock_error_urad.to_be_bytes());
        }
        blake3_hash(&buf)
    }

    /// Computes post-comb state root binding previous epoch and current telemetry.
    pub fn compute_latched_post_comb_state_root(
        previous_state_root: &[u8; 32],
        merkle_root: &[u8; 32],
        soliton_digest: &[u8; 32],
        epoch: u32,
        carrier_freq_ghz: u32,
        repetition_rate_ghz: u32,
        osnr_cb: u32,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(110);
        buf.extend_from_slice(DOMAIN_QUANTUM_OPTICAL_FREQUENCY_COMB);
        buf.extend_from_slice(previous_state_root);
        buf.extend_from_slice(merkle_root);
        buf.extend_from_slice(soliton_digest);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&carrier_freq_ghz.to_be_bytes());
        buf.extend_from_slice(&repetition_rate_ghz.to_be_bytes());
        buf.extend_from_slice(&osnr_cb.to_be_bytes());
        blake3_hash(&buf)
    }
}

/// Generates a deterministic test HGEI identity for Stage 151 optical comb verification.
pub fn make_test_comb_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0x48; // 'H'
    bytes[1] = 0x51; // 'Q'
    bytes[2] = 0x46; // 'F'
    bytes[3] = 0x43; // 'C'
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<CombChannelCalibrationEntry> {
        (0..count)
            .map(|i| CombChannelCalibrationEntry {
                channel_index: i as u32,
                optical_frequency_ghz: 193_400 + ((i as u32 % 50) * 100),
                loaded_q_thousands: 2_500 + ((i as u32 % 20) * 50),
                optical_power_uw: 150 + ((i as u32 % 15) * 10),
                dispersion_parameter_khz: 120 + ((i as u32 % 10) * 5),
                calibration_digest: blake3_hash(format!("comb-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<SolitonStabilizationTelemetryEntry> {
        (0..count)
            .map(|i| SolitonStabilizationTelemetryEntry {
                sample_index: i as u32,
                ceo_frequency_mhz: 20_000 + ((i as u32 % 10) * 100),
                comb_osnr_cb: 450 + ((i as u32 % 15) * 10),
                pulse_duration_fs: 120 + ((i as u32 % 20) * 5),
                rin_dbc_per_hz: 135 + ((i as u32 % 5) * 2),
                phase_lock_error_urad: 250 + ((i as u32 % 10) * 20),
            })
            .collect()
    }

    #[test]
    fn test_stage151_lifecycle_and_wire_roundtrip() {
        let seed = [0x57u8; 32];
        let engine = QuantumOpticalFrequencyCombEngine::new(&seed);

        let source_hgei = make_test_comb_node(0x10);
        let target_hgei = make_test_comb_node(0x20);

        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xA5u8; 32];

        let desc = engine
            .execute_full_comb_lifecycle(
                0,
                1,
                PROFILE_SILICON_NITRIDE_KERR_MICRO_RESONATOR,
                193_400,
                100,
                &cals,
                &readings,
                &source_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, QUANTUM_OPTICAL_FREQUENCY_COMB_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_OPTICAL_COMB_STAGES);
        assert_eq!(desc.line_count, 32);
        assert_eq!(desc.carrier_frequency_ghz, 193_400);
        assert_eq!(desc.repetition_rate_ghz, 100);
        assert!(desc.comb_osnr_cb >= MIN_COMB_OSNR_CB);
        assert!(desc.pulse_duration_fs >= MIN_PULSE_DURATION_FS);
        assert!(desc.execution_latency_ns <= MAX_OPTICAL_COMB_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = QuantumOpticalFrequencyCombDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage151_bounds_and_validations() {
        let seed = [0x78u8; 32];
        let engine = QuantumOpticalFrequencyCombEngine::new(&seed);
        let source_hgei = make_test_comb_node(0x30);
        let target_hgei = make_test_comb_node(0x40);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xB5u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_comb_lifecycle(
            5,
            5,
            PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB,
            195_000,
            50,
            &cals,
            &readings,
            &source_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumOpticalFrequencyCombError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_comb_lifecycle(
            0,
            1,
            PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB,
            195_000,
            50,
            &cals,
            &readings,
            &source_hgei,
            &source_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumOpticalFrequencyCombError::EndpointCollision(_))
        ));

        // Invalid carrier frequency bounds
        let err = engine.execute_full_comb_lifecycle(
            0,
            1,
            PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_COMB,
            150_000, // < 180,000 GHz
            50,
            &cals,
            &readings,
            &source_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumOpticalFrequencyCombError::InvalidCarrierFrequency { .. })
        ));
    }

    #[test]
    fn test_stage151_16_point_tamper_matrix() {
        let seed = [0x9Bu8; 32];
        let engine = QuantumOpticalFrequencyCombEngine::new(&seed);
        let source_hgei = make_test_comb_node(0x50);
        let target_hgei = make_test_comb_node(0x60);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xC5u8; 32];

        let desc = engine
            .execute_full_comb_lifecycle(
                0,
                1,
                PROFILE_SILICA_MICRO_TOROID_WHISPERING_GALLERY,
                200_000,
                200,
                &cals,
                &readings,
                &source_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let valid_bytes = desc.to_bytes();

        // 16 distinct tamper points across the canonical 240-byte descriptor
        let tamper_indices: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            7,   // Comb profile byte
            10,  // Epoch byte
            14,  // Line count byte
            18,  // Carrier frequency byte
            22,  // Repetition rate byte
            26,  // CEO frequency byte
            30,  // OSNR byte
            34,  // Pulse duration byte
            38,  // RIN byte
            52,  // Source HGEI identity byte
            84,  // Target HGEI identity byte
            124, // Comb channels Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result =
                QuantumOpticalFrequencyCombDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
