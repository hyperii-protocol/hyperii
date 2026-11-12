#![forbid(unsafe_code)]
//! # Stage 142: Sub-Kelvin Superconducting Kinetic Inductance Traveling-Wave Parametric Amplifier (KITWPA) Mesh Engine
//!
//! Master Specification Chapter 3, 126, Table 11.7 (`CONF-124`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).
//!
//! Provides verifiable broadband near-quantum-limited microwave parametric amplification, four-wave mixing
//! (FWM) Kerr nonlinear dispersion engineering, and high-fidelity quantum readout routing across distributed
//! sub-Kelvin cryogenic quantum processor relays. Enforces NbTiN dispersion-engineered, granular aluminum (grAl),
//! vanadium-silicide ($V_3Si$), and high-Tc YBCO thin-film profiles, parametric amplifier gain ($1{,}000..=3{,}500\text{ cB}$ =
//! $10.0..=35.0\text{ dB}$), instantaneous 3-dB bandwidth ($1{,}000..=8{,}000\text{ MHz}$), near-quantum-limited noise
//! temperatures ($10..=600\text{ mK}$), strictly monotonic epoch progression, and canonical 240-byte wire descriptors
//! (`HKIT`) authenticated under domain `HYPERII-V3-KITWPA-PARAMETRIC-AMPLIFIER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 142 KITWPA Parametric Amplifier.
pub const DOMAIN_KITWPA_PARAMETRIC_AMPLIFIER_STR: &str =
    "HYPERII-V3-KITWPA-PARAMETRIC-AMPLIFIER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_KITWPA_PARAMETRIC_AMPLIFIER: &[u8] = b"HYPERII-V3-KITWPA-PARAMETRIC-AMPLIFIER-V1";

/// 4-byte wire magic `HKIT` (`[0x48, 0x4B, 0x49, 0x54]`).
pub const KITWPA_PARAMETRIC_AMPLIFIER_MAGIC: [u8; 4] = [0x48, 0x4B, 0x49, 0x54];

/// Canonical wire length for `KitwpaParametricAmplifierDescriptor` (240 bytes).
pub const KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const KITWPA_PARAMETRIC_AMPLIFIER_VERSION: u8 = 1;

/// Stage flag bit 0: Four-wave mixing Kerr nonlinearity and pump phase matching calibrated.
pub const FLAG_FOUR_WAVE_MIXING_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Parametric amplification gain and instantaneous bandwidth synthesized.
pub const FLAG_PARAMETRIC_GAIN_SYNTHESIZED: u8 = 0x02;
/// Stage flag bit 2: Quantum-limited noise temperature and 1-dB compression power latched.
pub const FLAG_QUANTUM_NOISE_TEMPERATURE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: KITWPA parametric amplifier state root sealed and epoch progression finalized.
pub const FLAG_KITWPA_AMPLIFIER_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_KITWPA_STAGES: u8 = FLAG_FOUR_WAVE_MIXING_CALIBRATED
    | FLAG_PARAMETRIC_GAIN_SYNTHESIZED
    | FLAG_QUANTUM_NOISE_TEMPERATURE_LATCHED
    | FLAG_KITWPA_AMPLIFIER_SEALED;

/// Amplifier Profile 1: NbTiN Dispersion-Engineered High Sheet Kinetic Inductance Transmission Line.
pub const PROFILE_NBTIN_DISPERSION_ENGINEERED: u16 = 1;
/// Amplifier Profile 2: Granular Aluminum (grAl) High-Impedance Low-Loss Kinetic Inductance Line.
pub const PROFILE_GRANULAR_ALUMINUM_GRAL: u16 = 2;
/// Amplifier Profile 3: Vanadium Silicon (V3Si) High-Critical-Field Superconducting Alloy.
pub const PROFILE_VANADIUM_SILICON_V3SI: u16 = 3;
/// Amplifier Profile 4: High-Tc YBa2Cu3O7-x (YBCO) Cuprate Thin-Film Parametric Amplifier.
pub const PROFILE_HIGH_TC_YBC_CUPRATE: u16 = 4;

/// Minimum allowable calibration spectral sample points (`64`).
pub const MIN_KITWPA_SPECTRAL_POINTS: u32 = 64;
/// Maximum allowable calibration spectral sample points (`65,536`).
pub const MAX_KITWPA_SPECTRAL_POINTS: u32 = 65_536;

/// Minimum parametric amplifier gain in centi-Bels (`1,000 cB` = `10.0 dB`).
pub const MIN_AMPLIFIER_GAIN_CB: u16 = 1_000;
/// Maximum parametric amplifier gain in centi-Bels (`3,500 cB` = `35.0 dB`).
pub const MAX_AMPLIFIER_GAIN_CB: u16 = 3_500;

/// Minimum instantaneous 3-dB bandwidth in megahertz (`1,000 MHz` = `1.0 GHz`).
pub const MIN_GAIN_BANDWIDTH_MHZ: u32 = 1_000;
/// Maximum instantaneous 3-dB bandwidth in megahertz (`8,000 MHz` = `8.0 GHz`).
pub const MAX_GAIN_BANDWIDTH_MHZ: u32 = 8_000;

/// Minimum center operating frequency in megahertz (`2,000 MHz` = `2.0 GHz`).
pub const MIN_CENTER_FREQ_MHZ: u32 = 2_000;
/// Maximum center operating frequency in megahertz (`12,000 MHz` = `12.0 GHz`).
pub const MAX_CENTER_FREQ_MHZ: u32 = 12_000;

/// Minimum noise temperature in milliKelvin (`10 mK`).
pub const MIN_NOISE_TEMPERATURE_MK: u16 = 10;
/// Maximum allowable noise temperature in milliKelvin (`600 mK`).
pub const MAX_NOISE_TEMPERATURE_MK: u16 = 600;

/// Minimum operating bath temperature in milliKelvin (`10 mK`).
pub const MIN_BATH_TEMP_MK: u16 = 10;
/// Maximum operating bath temperature in milliKelvin (`500 mK`).
pub const MAX_BATH_TEMP_MK: u16 = 500;

/// Maximum execution latency SLO for KITWPA amplifier lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_KITWPA_LATENCY_NS: u64 = 10_000_000;

/// Individual four-wave mixing pump phase-matching calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FwmPumpCalibrationEntry {
    /// Zero-based calibration sample index.
    pub sample_index: u32,
    /// Applied microwave pump drive frequency in megahertz (`4,000..=16,000 MHz`).
    pub pump_frequency_mhz: u32,
    /// Applied microwave pump power in tenths of dBm (`-600..=-100` = `-60.0..=-10.0 dBm`).
    pub pump_power_tenth_dbm: i16,
    /// Phase mismatch $\Delta k$ in milli-radians per meter.
    pub phase_mismatch_rad_milli: i16,
    /// Calibration sample commitment digest.
    pub sample_digest: [u8; 32],
}

/// Parametric gain, bandwidth, and compression power telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GainCompressionTelemetryEntry {
    /// Zero-based signal channel identifier ($0..=63$).
    pub channel_id: u16,
    /// Signal test frequency in megahertz (`2,000..=12,000 MHz`).
    pub signal_frequency_mhz: u32,
    /// Measured parametric power gain in centi-Bels (`1,000..=3,500 cB`).
    pub gain_cb: u16,
    /// Input 1-dB compression power $P_{-1\text{dB}}$ in tenths of dBm (`-1,000..=-400` = `-100.0..=-40.0 dBm`).
    pub p1db_tenth_dbm: i16,
    /// Measured input-referred noise temperature in milliKelvin (`10..=600 mK`).
    pub noise_temp_mk: u16,
    /// Telemetry measurement commitment digest.
    pub entry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 142 KITWPA Parametric Amplifier Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KitwpaParametricAmplifierDescriptor {
    /// Magic identifier bytes (`HKIT` = `[0x48, 0x4B, 0x49, 0x54]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Amplifier architecture profile (`PROFILE_*`, 1..=4).
    pub amplifier_profile: u16,
    /// Strictly monotonic amplifier epoch counter ($E_{i+1} > E_i$).
    pub amplifier_epoch: u32,
    /// Total calibration spectral sample points evaluated ($64..=65{,}536$).
    pub spectral_points: u32,
    /// Instantaneous 3-dB amplification bandwidth in megahertz ($1{,}000..=8{,}000\text{ MHz}$).
    pub gain_bandwidth_mhz: u32,
    /// Center operating carrier frequency in megahertz ($2{,}000..=12{,}000\text{ MHz}$).
    pub center_frequency_mhz: u32,
    /// Peak parametric gain in centi-Bels ($1{,}000..=3{,}500\text{ cB}$).
    pub amplifier_gain_cb: u16,
    /// Mean input-referred noise temperature in milliKelvin ($10..=600\text{ mK}$).
    pub noise_temperature_mk: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the quantum readout source node.
    pub quantum_readout_source_node_hgei: [u8; 32],
    /// HGEI identity of the cryogenic receiver or relay node.
    pub cryogenic_receiver_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all FWM pump phase-matching entries.
    pub pump_phase_matching_merkle_root: [u8; 32],
    /// Digest over all gain and compression telemetry entries.
    pub gain_compression_digest: [u8; 32],
    /// Latched post-amplifier state root binding previous epoch and current telemetry.
    pub latched_post_amplifier_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for KitwpaParametricAmplifierDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KitwpaParametricAmplifierDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("amplifier_profile", &self.amplifier_profile)
            .field("amplifier_epoch", &self.amplifier_epoch)
            .field("spectral_points", &self.spectral_points)
            .field("gain_bandwidth_mhz", &self.gain_bandwidth_mhz)
            .field("center_frequency_mhz", &self.center_frequency_mhz)
            .field("amplifier_gain_cb", &self.amplifier_gain_cb)
            .field("noise_temperature_mk", &self.noise_temperature_mk)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "quantum_readout_source_node_hgei",
                &format_args!("{:02X?}...", &self.quantum_readout_source_node_hgei[0..4]),
            )
            .field(
                "cryogenic_receiver_node_hgei",
                &format_args!("{:02X?}...", &self.cryogenic_receiver_node_hgei[0..4]),
            )
            .field(
                "pump_phase_matching_merkle_root",
                &format_args!("{:02X?}...", &self.pump_phase_matching_merkle_root[0..4]),
            )
            .field(
                "gain_compression_digest",
                &format_args!("{:02X?}...", &self.gain_compression_digest[0..4]),
            )
            .field(
                "latched_post_amplifier_state_root",
                &format_args!("{:02X?}...", &self.latched_post_amplifier_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the KITWPA Parametric Amplifier Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitwpaParametricAmplifierError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid amplifier profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicAmplifierEpoch { current: u32, next: u32 },
    /// Spectral point count out of bounds.
    InvalidSpectralPointCount { count: u32, min: u32, max: u32 },
    /// Amplifier gain out of bounds.
    InvalidAmplifierGain { gain_cb: u16, min: u16, max: u16 },
    /// Instantaneous bandwidth out of bounds.
    InvalidBandwidth {
        bandwidth_mhz: u32,
        min: u32,
        max: u32,
    },
    /// Center frequency out of bounds.
    InvalidCenterFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Noise temperature out of bounds.
    InvalidNoiseTemperature { temp_mk: u16, min: u16, max: u16 },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (readout node == receiver node).
    EndpointCollision([u8; 32]),
    /// Wire serialization buffer length mismatch.
    WireLengthMismatch { actual: usize, expected: usize },
    /// Reserved padding bytes non-zero.
    NonZeroReservedBytes,
    /// Cryptographic BLAKE3 MAC verification failure.
    MacVerificationFailed,
    /// Step executed out of order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for KitwpaParametricAmplifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid KITWPA amplifier magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported KITWPA amplifier version: {v}")
            }
            Self::IncompleteFlags(fl) => {
                write!(f, "Incomplete KITWPA amplifier flags: 0x{fl:02X}")
            }
            Self::InvalidProfile(p) => write!(f, "Invalid KITWPA amplifier profile: {p}"),
            Self::NonMonotonicAmplifierEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic amplifier epoch: current {current}, attempted {next}"
                )
            }
            Self::InvalidSpectralPointCount { count, min, max } => {
                write!(
                    f,
                    "Spectral point count {count} outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidAmplifierGain { gain_cb, min, max } => {
                write!(
                    f,
                    "Amplifier gain {gain_cb} cB outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidBandwidth {
                bandwidth_mhz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Bandwidth {bandwidth_mhz} MHz outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidCenterFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Center frequency {freq_mhz} MHz outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidNoiseTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Noise temperature {temp_mk} mK outside permitted range [{min}..={max}]"
                )
            }
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => {
                write!(
                    f,
                    "Execution latency {latency_ns} ns exceeded SLO limit {limit_ns} ns"
                )
            }
            Self::EndpointCollision(node) => {
                write!(
                    f,
                    "Endpoint collision: readout and receiver share identity {node:02X?}"
                )
            }
            Self::WireLengthMismatch { actual, expected } => {
                write!(
                    f,
                    "Wire length mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::NonZeroReservedBytes => write!(f, "Reserved padding bytes must be all zero"),
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload corrupted")
            }
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle step out of order: {msg}"),
        }
    }
}

impl std::error::Error for KitwpaParametricAmplifierError {}

impl KitwpaParametricAmplifierDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(readout_node: &[u8; 32], receiver_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(readout_node);
        key_material[32..64].copy_from_slice(receiver_node);
        blake3_derive_key(DOMAIN_KITWPA_PARAMETRIC_AMPLIFIER_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN] {
        let mut out = [0u8; KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.amplifier_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.amplifier_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.spectral_points.to_be_bytes());
        out[16..20].copy_from_slice(&self.gain_bandwidth_mhz.to_be_bytes());
        out[20..24].copy_from_slice(&self.center_frequency_mhz.to_be_bytes());
        out[24..26].copy_from_slice(&self.amplifier_gain_cb.to_be_bytes());
        out[26..28].copy_from_slice(&self.noise_temperature_mk.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.quantum_readout_source_node_hgei);
        out[68..100].copy_from_slice(&self.cryogenic_receiver_node_hgei);
        out[100..132].copy_from_slice(&self.pump_phase_matching_merkle_root);
        out[132..164].copy_from_slice(&self.gain_compression_digest);
        out[164..196].copy_from_slice(&self.latched_post_amplifier_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, KitwpaParametricAmplifierError> {
        if bytes.len() != KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN {
            return Err(KitwpaParametricAmplifierError::WireLengthMismatch {
                actual: bytes.len(),
                expected: KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != KITWPA_PARAMETRIC_AMPLIFIER_MAGIC {
            return Err(KitwpaParametricAmplifierError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != KITWPA_PARAMETRIC_AMPLIFIER_VERSION {
            return Err(KitwpaParametricAmplifierError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_KITWPA_STAGES {
            return Err(KitwpaParametricAmplifierError::IncompleteFlags(flags));
        }

        let amplifier_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NBTIN_DISPERSION_ENGINEERED..=PROFILE_HIGH_TC_YBC_CUPRATE)
            .contains(&amplifier_profile)
        {
            return Err(KitwpaParametricAmplifierError::InvalidProfile(
                amplifier_profile,
            ));
        }

        let amplifier_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let spectral_points = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_KITWPA_SPECTRAL_POINTS..=MAX_KITWPA_SPECTRAL_POINTS).contains(&spectral_points) {
            return Err(KitwpaParametricAmplifierError::InvalidSpectralPointCount {
                count: spectral_points,
                min: MIN_KITWPA_SPECTRAL_POINTS,
                max: MAX_KITWPA_SPECTRAL_POINTS,
            });
        }

        let gain_bandwidth_mhz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_GAIN_BANDWIDTH_MHZ..=MAX_GAIN_BANDWIDTH_MHZ).contains(&gain_bandwidth_mhz) {
            return Err(KitwpaParametricAmplifierError::InvalidBandwidth {
                bandwidth_mhz: gain_bandwidth_mhz,
                min: MIN_GAIN_BANDWIDTH_MHZ,
                max: MAX_GAIN_BANDWIDTH_MHZ,
            });
        }

        let center_frequency_mhz = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CENTER_FREQ_MHZ..=MAX_CENTER_FREQ_MHZ).contains(&center_frequency_mhz) {
            return Err(KitwpaParametricAmplifierError::InvalidCenterFrequency {
                freq_mhz: center_frequency_mhz,
                min: MIN_CENTER_FREQ_MHZ,
                max: MAX_CENTER_FREQ_MHZ,
            });
        }

        let amplifier_gain_cb = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_AMPLIFIER_GAIN_CB..=MAX_AMPLIFIER_GAIN_CB).contains(&amplifier_gain_cb) {
            return Err(KitwpaParametricAmplifierError::InvalidAmplifierGain {
                gain_cb: amplifier_gain_cb,
                min: MIN_AMPLIFIER_GAIN_CB,
                max: MAX_AMPLIFIER_GAIN_CB,
            });
        }

        let noise_temperature_mk = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_NOISE_TEMPERATURE_MK..=MAX_NOISE_TEMPERATURE_MK).contains(&noise_temperature_mk) {
            return Err(KitwpaParametricAmplifierError::InvalidNoiseTemperature {
                temp_mk: noise_temperature_mk,
                min: MIN_NOISE_TEMPERATURE_MK,
                max: MAX_NOISE_TEMPERATURE_MK,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_KITWPA_LATENCY_NS {
            return Err(KitwpaParametricAmplifierError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_KITWPA_LATENCY_NS,
            });
        }

        let mut quantum_readout_source_node_hgei = [0u8; 32];
        quantum_readout_source_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut cryogenic_receiver_node_hgei = [0u8; 32];
        cryogenic_receiver_node_hgei.copy_from_slice(&bytes[68..100]);

        if quantum_readout_source_node_hgei == cryogenic_receiver_node_hgei {
            return Err(KitwpaParametricAmplifierError::EndpointCollision(
                quantum_readout_source_node_hgei,
            ));
        }

        let mut pump_phase_matching_merkle_root = [0u8; 32];
        pump_phase_matching_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut gain_compression_digest = [0u8; 32];
        gain_compression_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_amplifier_state_root = [0u8; 32];
        latched_post_amplifier_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(KitwpaParametricAmplifierError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            amplifier_profile,
            amplifier_epoch,
            spectral_points,
            gain_bandwidth_mhz,
            center_frequency_mhz,
            amplifier_gain_cb,
            noise_temperature_mk,
            execution_latency_ns,
            quantum_readout_source_node_hgei,
            cryogenic_receiver_node_hgei,
            pump_phase_matching_merkle_root,
            gain_compression_digest,
            latched_post_amplifier_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), KitwpaParametricAmplifierError> {
        let key = Self::derive_mac_key(
            &self.quantum_readout_source_node_hgei,
            &self.cryogenic_receiver_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected_mac {
            Ok(())
        } else {
            Err(KitwpaParametricAmplifierError::MacVerificationFailed)
        }
    }
}

/// KITWPA Parametric Amplifier Engine.
#[derive(Debug, Clone)]
pub struct KitwpaParametricAmplifierEngine {
    /// Monotonically tracked epoch counter.
    pub current_epoch: u32,
    /// Active amplifier profile.
    pub profile: u16,
    /// Total evaluated spectral points.
    pub spectral_points: u32,
    /// Instantaneous 3-dB bandwidth in megahertz.
    pub gain_bandwidth_mhz: u32,
    /// Center operating carrier frequency in megahertz.
    pub center_frequency_mhz: u32,
    /// Peak parametric gain in centi-Bels.
    pub amplifier_gain_cb: u16,
    /// Input-referred noise temperature in milliKelvin.
    pub noise_temperature_mk: u16,
    /// Merkle root of the FWM pump phase-matching calibration (Step 1).
    pub phase_matching_merkle_root: Option<[u8; 32]>,
    /// Gain and compression telemetry digest (Step 2).
    pub gain_compression_digest: Option<[u8; 32]>,
    /// Latched post-amplifier state root (Step 3).
    pub latched_state_root: Option<[u8; 32]>,
    /// Accumulated state flags.
    pub flags: u8,
}

impl KitwpaParametricAmplifierEngine {
    /// Creates a new KITWPA parametric amplifier engine at initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            profile: PROFILE_NBTIN_DISPERSION_ENGINEERED,
            spectral_points: 0,
            gain_bandwidth_mhz: 4_000,
            center_frequency_mhz: 6_000,
            amplifier_gain_cb: 2_000,  // 20.0 dB
            noise_temperature_mk: 140, // ~140 mK quantum limit at 6 GHz
            phase_matching_merkle_root: None,
            gain_compression_digest: None,
            latched_state_root: None,
            flags: 0,
        }
    }

    /// Step 1: Calibrate four-wave mixing pump phase-matching and build pairwise Merkle root.
    pub fn execute_step1_calibrate_pump_phase_matching(
        &mut self,
        profile: u16,
        samples: &[FwmPumpCalibrationEntry],
        gain_bandwidth_mhz: u32,
        center_frequency_mhz: u32,
    ) -> Result<[u8; 32], KitwpaParametricAmplifierError> {
        if !(PROFILE_NBTIN_DISPERSION_ENGINEERED..=PROFILE_HIGH_TC_YBC_CUPRATE).contains(&profile) {
            return Err(KitwpaParametricAmplifierError::InvalidProfile(profile));
        }

        let count = samples.len() as u32;
        if !(MIN_KITWPA_SPECTRAL_POINTS..=MAX_KITWPA_SPECTRAL_POINTS).contains(&count) {
            return Err(KitwpaParametricAmplifierError::InvalidSpectralPointCount {
                count,
                min: MIN_KITWPA_SPECTRAL_POINTS,
                max: MAX_KITWPA_SPECTRAL_POINTS,
            });
        }

        if !(MIN_GAIN_BANDWIDTH_MHZ..=MAX_GAIN_BANDWIDTH_MHZ).contains(&gain_bandwidth_mhz) {
            return Err(KitwpaParametricAmplifierError::InvalidBandwidth {
                bandwidth_mhz: gain_bandwidth_mhz,
                min: MIN_GAIN_BANDWIDTH_MHZ,
                max: MAX_GAIN_BANDWIDTH_MHZ,
            });
        }

        if !(MIN_CENTER_FREQ_MHZ..=MAX_CENTER_FREQ_MHZ).contains(&center_frequency_mhz) {
            return Err(KitwpaParametricAmplifierError::InvalidCenterFrequency {
                freq_mhz: center_frequency_mhz,
                min: MIN_CENTER_FREQ_MHZ,
                max: MAX_CENTER_FREQ_MHZ,
            });
        }

        let mut sample_hashes: Vec<[u8; 32]> = Vec::with_capacity(samples.len());
        for sample in samples {
            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(&sample.sample_index.to_be_bytes());
            buf.extend_from_slice(&sample.pump_frequency_mhz.to_be_bytes());
            buf.extend_from_slice(&sample.pump_power_tenth_dbm.to_be_bytes());
            buf.extend_from_slice(&sample.phase_mismatch_rad_milli.to_be_bytes());
            buf.extend_from_slice(&sample.sample_digest);
            sample_hashes.push(blake3_hash(&buf));
        }

        // Pairwise Merkle reduction
        let mut layer = sample_hashes;
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut pair = [0u8; 64];
                    pair[0..32].copy_from_slice(&chunk[0]);
                    pair[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&pair));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        let root = layer[0];
        self.profile = profile;
        self.spectral_points = count;
        self.gain_bandwidth_mhz = gain_bandwidth_mhz;
        self.center_frequency_mhz = center_frequency_mhz;
        self.phase_matching_merkle_root = Some(root);
        self.flags |= FLAG_FOUR_WAVE_MIXING_CALIBRATED;
        Ok(root)
    }

    /// Step 2: Synthesize parametric amplification gain and verify quantum-limited noise temperature.
    pub fn execute_step2_synthesize_parametric_gain(
        &mut self,
        telemetry_entries: &[GainCompressionTelemetryEntry],
        amplifier_gain_cb: u16,
        noise_temperature_mk: u16,
    ) -> Result<[u8; 32], KitwpaParametricAmplifierError> {
        if self.flags & FLAG_FOUR_WAVE_MIXING_CALIBRATED == 0 {
            return Err(KitwpaParametricAmplifierError::LifecycleOutOfOrder(
                "Step 1 (calibrate pump phase matching) must precede Step 2",
            ));
        }

        if telemetry_entries.is_empty() {
            return Err(KitwpaParametricAmplifierError::LifecycleOutOfOrder(
                "At least one gain compression telemetry entry is required",
            ));
        }

        if !(MIN_AMPLIFIER_GAIN_CB..=MAX_AMPLIFIER_GAIN_CB).contains(&amplifier_gain_cb) {
            return Err(KitwpaParametricAmplifierError::InvalidAmplifierGain {
                gain_cb: amplifier_gain_cb,
                min: MIN_AMPLIFIER_GAIN_CB,
                max: MAX_AMPLIFIER_GAIN_CB,
            });
        }

        if !(MIN_NOISE_TEMPERATURE_MK..=MAX_NOISE_TEMPERATURE_MK).contains(&noise_temperature_mk) {
            return Err(KitwpaParametricAmplifierError::InvalidNoiseTemperature {
                temp_mk: noise_temperature_mk,
                min: MIN_NOISE_TEMPERATURE_MK,
                max: MAX_NOISE_TEMPERATURE_MK,
            });
        }

        let mut buf = Vec::with_capacity(telemetry_entries.len() * 48);
        for entry in telemetry_entries {
            buf.extend_from_slice(&entry.channel_id.to_be_bytes());
            buf.extend_from_slice(&entry.signal_frequency_mhz.to_be_bytes());
            buf.extend_from_slice(&entry.gain_cb.to_be_bytes());
            buf.extend_from_slice(&entry.p1db_tenth_dbm.to_be_bytes());
            buf.extend_from_slice(&entry.noise_temp_mk.to_be_bytes());
            buf.extend_from_slice(&entry.entry_digest);
        }

        let digest = blake3_hash(&buf);
        self.amplifier_gain_cb = amplifier_gain_cb;
        self.noise_temperature_mk = noise_temperature_mk;
        self.gain_compression_digest = Some(digest);
        self.flags |= FLAG_PARAMETRIC_GAIN_SYNTHESIZED | FLAG_QUANTUM_NOISE_TEMPERATURE_LATCHED;
        Ok(digest)
    }

    /// Step 3: Latch post-amplifier state root, enforce monotonic epoch progression, and seal wire descriptor.
    pub fn execute_step3_latch_kitwpa_state(
        &mut self,
        next_epoch: u32,
        readout_node: &[u8; 32],
        receiver_node: &[u8; 32],
    ) -> Result<
        (
            KitwpaParametricAmplifierDescriptor,
            [u8; KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN],
        ),
        KitwpaParametricAmplifierError,
    > {
        let t0 = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(KitwpaParametricAmplifierError::NonMonotonicAmplifierEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if readout_node == receiver_node {
            return Err(KitwpaParametricAmplifierError::EndpointCollision(
                *readout_node,
            ));
        }

        let step1_root = self.phase_matching_merkle_root.ok_or(
            KitwpaParametricAmplifierError::LifecycleOutOfOrder("Step 1 root missing"),
        )?;
        let step2_digest = self.gain_compression_digest.ok_or(
            KitwpaParametricAmplifierError::LifecycleOutOfOrder("Step 2 digest missing"),
        )?;

        // State root derivation
        let mut state_buf = [0u8; 96];
        state_buf[0..32].copy_from_slice(&step1_root);
        state_buf[32..64].copy_from_slice(&step2_digest);
        state_buf[64..96].copy_from_slice(&blake3_hash(&next_epoch.to_be_bytes()));
        let latched_root = blake3_hash(&state_buf);

        self.current_epoch = next_epoch;
        self.latched_state_root = Some(latched_root);
        self.flags |= FLAG_KITWPA_AMPLIFIER_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;

        let mut desc = KitwpaParametricAmplifierDescriptor {
            magic: KITWPA_PARAMETRIC_AMPLIFIER_MAGIC,
            version: KITWPA_PARAMETRIC_AMPLIFIER_VERSION,
            flags: self.flags,
            amplifier_profile: self.profile,
            amplifier_epoch: next_epoch,
            spectral_points: self.spectral_points,
            gain_bandwidth_mhz: self.gain_bandwidth_mhz,
            center_frequency_mhz: self.center_frequency_mhz,
            amplifier_gain_cb: self.amplifier_gain_cb,
            noise_temperature_mk: self.noise_temperature_mk,
            execution_latency_ns: elapsed_ns,
            quantum_readout_source_node_hgei: *readout_node,
            cryogenic_receiver_node_hgei: *receiver_node,
            pump_phase_matching_merkle_root: step1_root,
            gain_compression_digest: step2_digest,
            latched_post_amplifier_state_root: latched_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = KitwpaParametricAmplifierDescriptor::derive_mac_key(readout_node, receiver_node);
        let wire_pre = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire_pre[0..208]);

        let final_wire = desc.to_wire_bytes();
        Ok((desc, final_wire))
    }

    /// Full end-to-end execution of all 3 lifecycle steps.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_kitwpa_amplifier(
        &mut self,
        profile: u16,
        samples: &[FwmPumpCalibrationEntry],
        telemetry_entries: &[GainCompressionTelemetryEntry],
        gain_bandwidth_mhz: u32,
        center_frequency_mhz: u32,
        amplifier_gain_cb: u16,
        noise_temperature_mk: u16,
        next_epoch: u32,
        readout_node: &[u8; 32],
        receiver_node: &[u8; 32],
    ) -> Result<
        (
            KitwpaParametricAmplifierDescriptor,
            [u8; KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN],
        ),
        KitwpaParametricAmplifierError,
    > {
        self.execute_step1_calibrate_pump_phase_matching(
            profile,
            samples,
            gain_bandwidth_mhz,
            center_frequency_mhz,
        )?;
        self.execute_step2_synthesize_parametric_gain(
            telemetry_entries,
            amplifier_gain_cb,
            noise_temperature_mk,
        )?;
        self.execute_step3_latch_kitwpa_state(next_epoch, readout_node, receiver_node)
    }
}

/// Helper function to create deterministic test nodes.
pub fn make_test_kitwpa_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_pump_samples(count: usize) -> Vec<FwmPumpCalibrationEntry> {
        (0..count)
            .map(|i| FwmPumpCalibrationEntry {
                sample_index: i as u32,
                pump_frequency_mhz: 11_500 + ((i as u32 % 20) * 10),
                pump_power_tenth_dbm: -350 + (i as i16 % 10),
                phase_mismatch_rad_milli: -20 + (i as i16 % 5),
                sample_digest: [(((i + 1) * 23) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn generate_test_gain_entries(count: usize) -> Vec<GainCompressionTelemetryEntry> {
        (0..count)
            .map(|i| GainCompressionTelemetryEntry {
                channel_id: i as u16,
                signal_frequency_mhz: 5_500 + ((i as u32 % 10) * 100),
                gain_cb: 2_050 + ((i as u16 % 5) * 20),
                p1db_tenth_dbm: -620 + (i as i16 % 5),
                noise_temp_mk: 135 + (i as u16 % 10),
                entry_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage142_kitwpa_amplifier_lifecycle_and_wire_roundtrip() {
        let mut engine = KitwpaParametricAmplifierEngine::new(0);
        let readout = make_test_kitwpa_node(0xA1);
        let receiver = make_test_kitwpa_node(0xB2);

        let samples = generate_test_pump_samples(64);
        let telemetry_entries = generate_test_gain_entries(4);

        let (desc, wire) = engine
            .execute_full_kitwpa_amplifier(
                PROFILE_NBTIN_DISPERSION_ENGINEERED,
                &samples,
                &telemetry_entries,
                4_000, // 4.0 GHz bandwidth
                6_000, // 6.0 GHz center freq
                2_100, // 21.0 dB gain
                145,   // 145 mK noise temp
                1,
                &readout.0,
                &receiver.0,
            )
            .expect("full kitwpa execution failed");

        assert_eq!(desc.magic, KITWPA_PARAMETRIC_AMPLIFIER_MAGIC);
        assert_eq!(desc.version, KITWPA_PARAMETRIC_AMPLIFIER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_KITWPA_STAGES);
        assert_eq!(desc.amplifier_profile, PROFILE_NBTIN_DISPERSION_ENGINEERED);
        assert_eq!(desc.amplifier_epoch, 1);
        assert_eq!(desc.spectral_points, 64);
        assert_eq!(desc.gain_bandwidth_mhz, 4_000);
        assert_eq!(desc.center_frequency_mhz, 6_000);
        assert_eq!(desc.amplifier_gain_cb, 2_100);
        assert_eq!(desc.noise_temperature_mk, 145);
        assert_eq!(desc.quantum_readout_source_node_hgei, readout.0);
        assert_eq!(desc.cryogenic_receiver_node_hgei, receiver.0);
        assert_eq!(wire.len(), KITWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

        let decoded =
            KitwpaParametricAmplifierDescriptor::from_wire_bytes(&wire).expect("decoding failed");
        assert_eq!(desc, decoded);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage142_parameter_bounds_and_gain_limits() {
        let mut engine = KitwpaParametricAmplifierEngine::new(0);
        let readout = make_test_kitwpa_node(0x11);
        let receiver = make_test_kitwpa_node(0x22);

        // Under min spectral points
        let too_few_samples = generate_test_pump_samples(63);
        let err_count = engine.execute_step1_calibrate_pump_phase_matching(
            PROFILE_GRANULAR_ALUMINUM_GRAL,
            &too_few_samples,
            4_000,
            6_000,
        );
        assert!(matches!(
            err_count,
            Err(KitwpaParametricAmplifierError::InvalidSpectralPointCount { .. })
        ));

        // Valid Step 1
        let valid_samples = generate_test_pump_samples(64);
        engine
            .execute_step1_calibrate_pump_phase_matching(
                PROFILE_GRANULAR_ALUMINUM_GRAL,
                &valid_samples,
                4_000,
                6_000,
            )
            .unwrap();

        // Gain below 1,000 cB (10.0 dB)
        let entries = generate_test_gain_entries(4);
        let err_gain = engine.execute_step2_synthesize_parametric_gain(
            &entries, 800, // 8.0 dB < 10.0 dB limit
            150,
        );
        assert!(matches!(
            err_gain,
            Err(KitwpaParametricAmplifierError::InvalidAmplifierGain { .. })
        ));

        // Valid Step 2
        engine
            .execute_step2_synthesize_parametric_gain(&entries, 2_000, 150)
            .unwrap();

        // Epoch regression test
        let err_epoch = engine.execute_step3_latch_kitwpa_state(0, &readout.0, &receiver.0);
        assert!(matches!(
            err_epoch,
            Err(KitwpaParametricAmplifierError::NonMonotonicAmplifierEpoch { .. })
        ));

        // Endpoint collision test
        let err_coll = engine.execute_step3_latch_kitwpa_state(1, &readout.0, &readout.0);
        assert!(matches!(
            err_coll,
            Err(KitwpaParametricAmplifierError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage142_16_point_tamper_matrix() {
        let mut engine = KitwpaParametricAmplifierEngine::new(0);
        let readout = make_test_kitwpa_node(0x55);
        let receiver = make_test_kitwpa_node(0x66);

        let samples = generate_test_pump_samples(64);
        let entries = generate_test_gain_entries(4);

        let (_desc, wire) = engine
            .execute_full_kitwpa_amplifier(
                PROFILE_VANADIUM_SILICON_V3SI,
                &samples,
                &entries,
                5_000,
                7_000,
                2_400,
                180,
                1,
                &readout.0,
                &receiver.0,
            )
            .unwrap();

        // Test 16 distinct byte corruption offsets across header, payload, Merkle roots, and MAC
        let tamper_offsets = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile
            8,   // Epoch
            12,  // Spectral points
            16,  // Bandwidth
            20,  // Center freq
            24,  // Gain
            26,  // Noise temp
            36,  // Readout node
            68,  // Receiver node
            100, // Phase matching Merkle root
            132, // Gain compression digest
            164, // Latched state root
            208, // BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x2A;
            let res = KitwpaParametricAmplifierDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at byte offset {offset} must fail deserialization or MAC check"
            );
        }
    }
}
