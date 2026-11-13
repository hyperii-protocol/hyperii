#![forbid(unsafe_code)]
//! # Stage 157: Quantum Optical Parametric Oscillator (OPO) Squeezed Light & Continuous-Variable Quantum Key Distribution (CV-QKD) Mesh Engine
//!
//! Master Specification Chapter 4, 137, Table 12.19 (`CONF-139`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements sub-shot-noise squeezed vacuum and bright squeezed light generation, optical parametric
//! down-conversion, balanced homodyne detection calibration, and continuous-variable quantum key
//! distribution (CV-QKD) across distributed optical quantum repeaters and atmospheric free-space links.
//! Enforces optical carrier wavelengths ($775{,}000..=1{,}650{,}000\text{ pm}$ = $775..=1{,}650\text{ nm}$),
//! evaluated OPO channel configurations ($16..=4{,}096$), quadrature squeezing levels
//! ($30..=200\text{ cB}$ = $3.0..=20.0\text{ dB}$ below shot noise), anti-squeezing variances
//! ($50..=350\text{ cB}$ = $5.0..=35.0\text{ dB}$), pump laser powers ($5..=5{,}000\text{ mW}$), homodyne
//! detection quantum efficiencies ($850..=999\text{ \textperthousand}$ = $85.0\%..=99.9\%$), excess noise
//! variances ($1..=500\text{ milli-SNU}$), strictly monotonic epoch progression, and canonical 240-byte
//! wire descriptors (`HOPO`) authenticated under domain `HYPERII-V3-OPTICAL-PARAMETRIC-OSCILLATOR-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 157 Optical Parametric Oscillator Engine.
pub const DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR_STR: &str =
    "HYPERII-V3-OPTICAL-PARAMETRIC-OSCILLATOR-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR: &[u8] =
    b"HYPERII-V3-OPTICAL-PARAMETRIC-OSCILLATOR-V1";

/// 4-byte wire magic `HOPO` (`[0x48, 0x4F, 0x50, 0x4F]`).
pub const OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC: [u8; 4] = [0x48, 0x4F, 0x50, 0x4F];

/// Canonical wire length for `OpticalParametricOscillatorDescriptor` (240 bytes).
pub const OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const OPTICAL_PARAMETRIC_OSCILLATOR_VERSION: u8 = 1;

/// Stage flag bit 0: OPO pump laser resonance, cavity finesse, and phase matching calibrated.
pub const FLAG_OPO_PUMP_RESONANCE_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Squeezed light quadrature variance, homodyne efficiency, and excess noise measured.
pub const FLAG_SQUEEZED_LIGHT_QUADRATURE_MEASURED: u8 = 0x02;
/// Stage flag bit 2: CV-QKD entanglement state latched and epoch progression verified.
pub const FLAG_CV_QKD_ENTANGLEMENT_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Optical parametric oscillator wire descriptor sealed.
pub const FLAG_OPO_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_OPO_STAGES: u8 = FLAG_OPO_PUMP_RESONANCE_CALIBRATED
    | FLAG_SQUEEZED_LIGHT_QUADRATURE_MEASURED
    | FLAG_CV_QKD_ENTANGLEMENT_LATCHED
    | FLAG_OPO_DESCRIPTOR_SEALED;

/// Profile 1: Periodically Poled KTiOPO4 (PPKTP) Degenerate Squeezed Vacuum State Generator (1550 nm).
pub const PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO: u16 = 1;
/// Profile 2: Periodically Poled Lithium Niobate (PPLN) Nanophotonic Ridge Waveguide Squeezer (1550 nm).
pub const PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING: u16 = 2;
/// Profile 3: CMOS-Compatible Silicon Nitride (Si3N4) Kerr Micro-Ring Bright Squeezed Source.
pub const PROFILE_SILICON_NITRIDE_KERR_SQUEEZER: u16 = 3;
/// Profile 4: Dual-OPO Entangled Einstein-Podolsky-Rosen (EPR) Continuous-Variable QKD Node.
pub const PROFILE_CONTINUOUS_VARIABLE_EPR_NODE: u16 = 4;

/// Minimum allowable evaluated OPO channels (`16` channels).
pub const MIN_OPO_CHANNELS: u32 = 16;
/// Maximum allowable evaluated OPO channels (`4,096` channels).
pub const MAX_OPO_CHANNELS: u32 = 4_096;

/// Minimum optical carrier wavelength in picometers (`775,000 pm` = `775 nm`).
pub const MIN_OPO_WAVELENGTH_PM: u32 = 775_000;
/// Maximum optical carrier wavelength in picometers (`1,650,000 pm` = `1,650 nm`).
pub const MAX_OPO_WAVELENGTH_PM: u32 = 1_650_000;

/// Minimum quadrature squeezing level in centibels (`30 cB` = `3.0 dB`).
pub const MIN_SQUEEZING_LEVEL_CB: u32 = 30;
/// Maximum quadrature squeezing level in centibels (`200 cB` = `20.0 dB`).
pub const MAX_SQUEEZING_LEVEL_CB: u32 = 200;

/// Minimum anti-squeezing variance in centibels (`50 cB` = `5.0 dB`).
pub const MIN_ANTI_SQUEEZING_CB: u32 = 50;
/// Maximum anti-squeezing variance in centibels (`350 cB` = `35.0 dB`).
pub const MAX_ANTI_SQUEEZING_CB: u32 = 350;

/// Minimum pump laser power in milliwatts (`5 mW`).
pub const MIN_PUMP_POWER_MW: u32 = 5;
/// Maximum pump laser power in milliwatts (`5,000 mW` = `5.0 W`).
pub const MAX_PUMP_POWER_MW: u32 = 5_000;

/// Minimum balanced homodyne detection quantum efficiency in permille (`850` = `85.0%`).
pub const MIN_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 850;
/// Maximum balanced homodyne detection quantum efficiency in permille (`999` = `99.9%`).
pub const MAX_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 999;

/// Minimum excess noise variance in milli-SNU (`1 milli-SNU` = `0.001 SNU`).
pub const MIN_EXCESS_NOISE_MILLI_SNU: u32 = 1;
/// Maximum excess noise variance in milli-SNU (`500 milli-SNU` = `0.500 SNU`).
pub const MAX_EXCESS_NOISE_MILLI_SNU: u32 = 500;

/// Maximum execution latency SLO for OPO CV-QKD lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_OPO_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual optical parametric oscillator channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpoChannelCalibrationEntry {
    /// Zero-based channel index ($0..=4{,}095$).
    pub channel_index: u32,
    /// Optical transition/carrier wavelength in picometers ($775{,}000..=1{,}650{,}000\text{ pm}$).
    pub optical_wavelength_pm: u32,
    /// Optical cavity finesse ($100..=50{,}000$).
    pub cavity_finesse: u32,
    /// Pump laser power in milliwatts ($5..=5{,}000\text{ mW}$).
    pub pump_power_mw: u32,
    /// Phase-matching crystal temperature in millikelvin ($280{,}000..=380{,}000\text{ mK}$ = $7..=107\text{ }^\circ\text{C}$).
    pub phase_matching_temp_mk: u32,
    /// Channel-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from balanced homodyne detection and quadrature squeezing measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomodyneTelemetryEntry {
    /// Zero-based sample index within homodyne quadrature sweep ($0..=4{,}095$).
    pub sample_index: u32,
    /// Measured quadrature squeezing level in centibels ($30..=200\text{ cB}$).
    pub squeezing_level_cb: u32,
    /// Measured anti-squeezing variance in centibels ($50..=350\text{ cB}$).
    pub anti_squeezing_cb: u32,
    /// Balanced homodyne detection quantum efficiency in permille ($850..=999\text{ \textperthousand}$).
    pub homodyne_efficiency_permille: u32,
    /// Excess noise variance in milli-SNU ($1..=500\text{ milli-SNU}$).
    pub excess_noise_milli_snu: u32,
    /// Quadrature rotation angle $\theta$ in milliradians ($0..=6{,}283\text{ mrad}$).
    pub quadrature_angle_mrad: u16,
    /// Asymptotic secret key rate in kilobits per second ($10..=100{,}000\text{ kbps}$).
    pub secret_key_rate_kbps: u16,
}

/// Canonical 240-byte wire descriptor for Stage 157 Optical Parametric Oscillator Squeezed Light Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OpticalParametricOscillatorDescriptor {
    /// Magic identifier bytes (`HOPO` = `[0x48, 0x4F, 0x50, 0x4F]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Optical parametric oscillator profile (`PROFILE_*`, 1..=4).
    pub opo_profile: u16,
    /// Strictly monotonic OPO CV-QKD epoch counter ($E_{i+1} > E_i$).
    pub opo_epoch: u32,
    /// Total evaluated OPO channels ($16..=4{,}096$).
    pub channel_count: u32,
    /// Optical carrier wavelength in picometers ($775{,}000..=1{,}650{,}000\text{ pm}$).
    pub wavelength_pm: u32,
    /// Squeezing level below shot noise in centibels ($30..=200\text{ cB}$).
    pub squeezing_level_cb: u32,
    /// Anti-squeezing variance in centibels ($50..=350\text{ cB}$).
    pub anti_squeezing_cb: u32,
    /// Pump laser power in milliwatts ($5..=5{,}000\text{ mW}$).
    pub pump_power_mw: u32,
    /// Homodyne detection quantum efficiency in permille ($850..=999\text{ \textperthousand}$).
    pub homodyne_efficiency_permille: u32,
    /// Excess noise variance in milli-SNU ($1..=500\text{ milli-SNU}$).
    pub excess_noise_milli_snu: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the transmitter master node (Alice).
    pub transmitter_master_node_hgei: [u8; 32],
    /// HGEI identity of the receiver target node (Bob).
    pub receiver_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all OPO channel calibration records.
    pub opo_channels_merkle_root: [u8; 32],
    /// Digest over all balanced homodyne detection telemetry entries.
    pub homodyne_telemetry_digest: [u8; 32],
    /// Latched post-CV-QKD state root binding previous epoch and current telemetry.
    pub latched_post_cv_qkd_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for OpticalParametricOscillatorDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpticalParametricOscillatorDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("opo_profile", &self.opo_profile)
            .field("opo_epoch", &self.opo_epoch)
            .field("channel_count", &self.channel_count)
            .field("wavelength_pm", &self.wavelength_pm)
            .field("squeezing_level_cb", &self.squeezing_level_cb)
            .field("anti_squeezing_cb", &self.anti_squeezing_cb)
            .field("pump_power_mw", &self.pump_power_mw)
            .field(
                "homodyne_efficiency_permille",
                &self.homodyne_efficiency_permille,
            )
            .field("excess_noise_milli_snu", &self.excess_noise_milli_snu)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "transmitter_master_node_hgei",
                &format_args!("{:02x?}...", &self.transmitter_master_node_hgei[..8]),
            )
            .field(
                "receiver_target_node_hgei",
                &format_args!("{:02x?}...", &self.receiver_target_node_hgei[..8]),
            )
            .field(
                "opo_channels_merkle_root",
                &format_args!("{:02x?}...", &self.opo_channels_merkle_root[..8]),
            )
            .field(
                "homodyne_telemetry_digest",
                &format_args!("{:02x?}...", &self.homodyne_telemetry_digest[..8]),
            )
            .field(
                "latched_post_cv_qkd_state_root",
                &format_args!("{:02x?}...", &self.latched_post_cv_qkd_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 157 Optical Parametric Oscillator operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpticalParametricOscillatorError {
    /// Wire magic bytes did not match `HOPO`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized OPO profile ID.
    UnknownProfile(u16),
    /// OPO channel count was outside permissible bounds.
    InvalidChannelCount { count: u32, min: u32, max: u32 },
    /// Optical carrier wavelength outside allowable limits.
    InvalidWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Quadrature squeezing level outside allowable bounds.
    InvalidSqueezingLevel {
        squeezing_cb: u32,
        min: u32,
        max: u32,
    },
    /// Anti-squeezing variance outside permissible bounds.
    InvalidAntiSqueezing {
        anti_squeezing_cb: u32,
        min: u32,
        max: u32,
    },
    /// Pump laser power outside permissible bounds.
    InvalidPumpPower { power_mw: u32, min: u32, max: u32 },
    /// Homodyne detection quantum efficiency outside permissible bounds.
    InvalidHomodyneEfficiency {
        efficiency_permille: u32,
        min: u32,
        max: u32,
    },
    /// Excess noise variance outside permissible bounds.
    InvalidExcessNoise {
        noise_milli_snu: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Transmitter and receiver share the same HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    LatencyBudgetExceeded { latency_ns: u64, max_ns: u64 },
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Empty calibration entries slice provided.
    EmptyCalibrationEntries,
    /// Empty telemetry sweep entries slice provided.
    EmptyTelemetryEntries,
}

impl fmt::Display for OpticalParametricOscillatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid OPO magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown OPO profile: {}", p),
            Self::InvalidChannelCount { count, min, max } => {
                write!(
                    f,
                    "Invalid channel count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidWavelength {
                wavelength_pm,
                min,
                max,
            } => write!(
                f,
                "Invalid wavelength: {} pm (valid: {}..={})",
                wavelength_pm, min, max
            ),
            Self::InvalidSqueezingLevel {
                squeezing_cb,
                min,
                max,
            } => write!(
                f,
                "Invalid squeezing level: {} cB (valid: {}..={})",
                squeezing_cb, min, max
            ),
            Self::InvalidAntiSqueezing {
                anti_squeezing_cb,
                min,
                max,
            } => write!(
                f,
                "Invalid anti-squeezing: {} cB (valid: {}..={})",
                anti_squeezing_cb, min, max
            ),
            Self::InvalidPumpPower { power_mw, min, max } => write!(
                f,
                "Invalid pump power: {} mW (valid: {}..={})",
                power_mw, min, max
            ),
            Self::InvalidHomodyneEfficiency {
                efficiency_permille,
                min,
                max,
            } => write!(
                f,
                "Invalid homodyne efficiency: {} permille (valid: {}..={})",
                efficiency_permille, min, max
            ),
            Self::InvalidExcessNoise {
                noise_milli_snu,
                min,
                max,
            } => write!(
                f,
                "Invalid excess noise: {} milli-SNU (valid: {}..={})",
                noise_milli_snu, min, max
            ),
            Self::NonMonotonicEpoch { previous, offered } => write!(
                f,
                "Non-monotonic epoch progression: previous={}, offered={}",
                previous, offered
            ),
            Self::EndpointCollision(hgei) => {
                write!(f, "Endpoint collision between Alice and Bob: {:02X?}", hgei)
            }
            Self::LatencyBudgetExceeded { latency_ns, max_ns } => write!(
                f,
                "Latency budget exceeded: {} ns (max: {} ns)",
                latency_ns, max_ns
            ),
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => write!(f, "Empty calibration entries slice provided"),
            Self::EmptyTelemetryEntries => write!(f, "Empty telemetry entries slice provided"),
        }
    }
}

impl std::error::Error for OpticalParametricOscillatorError {}

impl OpticalParametricOscillatorDescriptor {
    /// Serializes the descriptor into a canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN] {
        let mut buf = [0u8; OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.opo_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.opo_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.channel_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.wavelength_pm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.squeezing_level_cb.to_le_bytes());
        buf[24..28].copy_from_slice(&self.anti_squeezing_cb.to_le_bytes());
        buf[28..32].copy_from_slice(&self.pump_power_mw.to_le_bytes());
        buf[32..36].copy_from_slice(&self.homodyne_efficiency_permille.to_le_bytes());
        buf[36..40].copy_from_slice(&self.excess_noise_milli_snu.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.transmitter_master_node_hgei);
        buf[80..112].copy_from_slice(&self.receiver_target_node_hgei);
        buf[112..144].copy_from_slice(&self.opo_channels_merkle_root);
        buf[144..176].copy_from_slice(&self.homodyne_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_cv_qkd_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire slice using the provided derived MAC key.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, OpticalParametricOscillatorError> {
        if bytes.len() != OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN {
            return Err(OpticalParametricOscillatorError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC {
            return Err(OpticalParametricOscillatorError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != OPTICAL_PARAMETRIC_OSCILLATOR_VERSION {
            return Err(OpticalParametricOscillatorError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OPO_STAGES {
            return Err(OpticalParametricOscillatorError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO..=PROFILE_CONTINUOUS_VARIABLE_EPR_NODE)
            .contains(&profile)
        {
            return Err(OpticalParametricOscillatorError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let channels = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OPO_CHANNELS..=MAX_OPO_CHANNELS).contains(&channels) {
            return Err(OpticalParametricOscillatorError::InvalidChannelCount {
                count: channels,
                min: MIN_OPO_CHANNELS,
                max: MAX_OPO_CHANNELS,
            });
        }

        let wavelength_pm = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OPO_WAVELENGTH_PM..=MAX_OPO_WAVELENGTH_PM).contains(&wavelength_pm) {
            return Err(OpticalParametricOscillatorError::InvalidWavelength {
                wavelength_pm,
                min: MIN_OPO_WAVELENGTH_PM,
                max: MAX_OPO_WAVELENGTH_PM,
            });
        }

        let squeezing_cb = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SQUEEZING_LEVEL_CB..=MAX_SQUEEZING_LEVEL_CB).contains(&squeezing_cb) {
            return Err(OpticalParametricOscillatorError::InvalidSqueezingLevel {
                squeezing_cb,
                min: MIN_SQUEEZING_LEVEL_CB,
                max: MAX_SQUEEZING_LEVEL_CB,
            });
        }

        let anti_squeezing_cb = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ANTI_SQUEEZING_CB..=MAX_ANTI_SQUEEZING_CB).contains(&anti_squeezing_cb) {
            return Err(OpticalParametricOscillatorError::InvalidAntiSqueezing {
                anti_squeezing_cb,
                min: MIN_ANTI_SQUEEZING_CB,
                max: MAX_ANTI_SQUEEZING_CB,
            });
        }

        let pump_power_mw = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PUMP_POWER_MW..=MAX_PUMP_POWER_MW).contains(&pump_power_mw) {
            return Err(OpticalParametricOscillatorError::InvalidPumpPower {
                power_mw: pump_power_mw,
                min: MIN_PUMP_POWER_MW,
                max: MAX_PUMP_POWER_MW,
            });
        }

        let homodyne_efficiency = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HOMODYNE_EFFICIENCY_PERMILLE)
            .contains(&homodyne_efficiency)
        {
            return Err(
                OpticalParametricOscillatorError::InvalidHomodyneEfficiency {
                    efficiency_permille: homodyne_efficiency,
                    min: MIN_HOMODYNE_EFFICIENCY_PERMILLE,
                    max: MAX_HOMODYNE_EFFICIENCY_PERMILLE,
                },
            );
        }

        let excess_noise = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_EXCESS_NOISE_MILLI_SNU..=MAX_EXCESS_NOISE_MILLI_SNU).contains(&excess_noise) {
            return Err(OpticalParametricOscillatorError::InvalidExcessNoise {
                noise_milli_snu: excess_noise,
                min: MIN_EXCESS_NOISE_MILLI_SNU,
                max: MAX_EXCESS_NOISE_MILLI_SNU,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_OPO_LATENCY_NS {
            return Err(OpticalParametricOscillatorError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_OPO_LATENCY_NS,
            });
        }

        let mut tx_node = [0u8; 32];
        tx_node.copy_from_slice(&bytes[48..80]);

        let mut rx_node = [0u8; 32];
        rx_node.copy_from_slice(&bytes[80..112]);

        if tx_node == rx_node {
            return Err(OpticalParametricOscillatorError::EndpointCollision(tx_node));
        }

        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(OpticalParametricOscillatorError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            opo_profile: profile,
            opo_epoch: epoch,
            channel_count: channels,
            wavelength_pm,
            squeezing_level_cb: squeezing_cb,
            anti_squeezing_cb,
            pump_power_mw,
            homodyne_efficiency_permille: homodyne_efficiency,
            excess_noise_milli_snu: excess_noise,
            execution_latency_ns: latency_ns,
            transmitter_master_node_hgei: tx_node,
            receiver_target_node_hgei: rx_node,
            opo_channels_merkle_root: merkle_root,
            homodyne_telemetry_digest: telemetry_digest,
            latched_post_cv_qkd_state_root: state_root,
            mac,
        })
    }
}

/// Stage 157 Optical Parametric Oscillator Engine coordinator.
pub struct OpticalParametricOscillatorEngine {
    mac_key: [u8; 32],
}

impl OpticalParametricOscillatorEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate OPO pump laser resonance, cavity finesse, and phase-matching temperature.
    pub fn execute_step1_calibrate_pump_resonance_and_cavity(
        &self,
        profile: u16,
        calibrations: &[OpoChannelCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), OpticalParametricOscillatorError> {
        if calibrations.is_empty() {
            return Err(OpticalParametricOscillatorError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_OPO_CHANNELS..=MAX_OPO_CHANNELS).contains(&count) {
            return Err(OpticalParametricOscillatorError::InvalidChannelCount {
                count,
                min: MIN_OPO_CHANNELS,
                max: MAX_OPO_CHANNELS,
            });
        }

        if !(PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO..=PROFILE_CONTINUOUS_VARIABLE_EPR_NODE)
            .contains(&profile)
        {
            return Err(OpticalParametricOscillatorError::UnknownProfile(profile));
        }

        let mut sum_wavelength: u64 = 0;
        let mut sum_power: u64 = 0;

        for entry in calibrations {
            if !(MIN_OPO_WAVELENGTH_PM..=MAX_OPO_WAVELENGTH_PM)
                .contains(&entry.optical_wavelength_pm)
            {
                return Err(OpticalParametricOscillatorError::InvalidWavelength {
                    wavelength_pm: entry.optical_wavelength_pm,
                    min: MIN_OPO_WAVELENGTH_PM,
                    max: MAX_OPO_WAVELENGTH_PM,
                });
            }

            if !(MIN_PUMP_POWER_MW..=MAX_PUMP_POWER_MW).contains(&entry.pump_power_mw) {
                return Err(OpticalParametricOscillatorError::InvalidPumpPower {
                    power_mw: entry.pump_power_mw,
                    min: MIN_PUMP_POWER_MW,
                    max: MAX_PUMP_POWER_MW,
                });
            }

            sum_wavelength += entry.optical_wavelength_pm as u64;
            sum_power += entry.pump_power_mw as u64;
        }

        let mean_wavelength = (sum_wavelength / count as u64) as u32;
        let mean_power = (sum_power / count as u64) as u32;

        let merkle_root = Self::compute_opo_channels_merkle_root(calibrations);

        Ok((merkle_root, mean_wavelength, mean_power))
    }

    /// Step 2: Measure balanced homodyne detection quadrature squeezing, anti-squeezing, and excess noise.
    pub fn execute_step2_measure_squeezed_light_quadrature(
        &self,
        readings: &[HomodyneTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32, u32, u32), OpticalParametricOscillatorError> {
        if readings.is_empty() {
            return Err(OpticalParametricOscillatorError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_squeezing: u64 = 0;
        let mut sum_anti: u64 = 0;
        let mut sum_efficiency: u64 = 0;
        let mut sum_excess: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 24);

        for r in readings {
            if !(MIN_SQUEEZING_LEVEL_CB..=MAX_SQUEEZING_LEVEL_CB).contains(&r.squeezing_level_cb) {
                return Err(OpticalParametricOscillatorError::InvalidSqueezingLevel {
                    squeezing_cb: r.squeezing_level_cb,
                    min: MIN_SQUEEZING_LEVEL_CB,
                    max: MAX_SQUEEZING_LEVEL_CB,
                });
            }

            if !(MIN_ANTI_SQUEEZING_CB..=MAX_ANTI_SQUEEZING_CB).contains(&r.anti_squeezing_cb) {
                return Err(OpticalParametricOscillatorError::InvalidAntiSqueezing {
                    anti_squeezing_cb: r.anti_squeezing_cb,
                    min: MIN_ANTI_SQUEEZING_CB,
                    max: MAX_ANTI_SQUEEZING_CB,
                });
            }

            if !(MIN_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HOMODYNE_EFFICIENCY_PERMILLE)
                .contains(&r.homodyne_efficiency_permille)
            {
                return Err(
                    OpticalParametricOscillatorError::InvalidHomodyneEfficiency {
                        efficiency_permille: r.homodyne_efficiency_permille,
                        min: MIN_HOMODYNE_EFFICIENCY_PERMILLE,
                        max: MAX_HOMODYNE_EFFICIENCY_PERMILLE,
                    },
                );
            }

            if !(MIN_EXCESS_NOISE_MILLI_SNU..=MAX_EXCESS_NOISE_MILLI_SNU)
                .contains(&r.excess_noise_milli_snu)
            {
                return Err(OpticalParametricOscillatorError::InvalidExcessNoise {
                    noise_milli_snu: r.excess_noise_milli_snu,
                    min: MIN_EXCESS_NOISE_MILLI_SNU,
                    max: MAX_EXCESS_NOISE_MILLI_SNU,
                });
            }

            sum_squeezing += r.squeezing_level_cb as u64;
            sum_anti += r.anti_squeezing_cb as u64;
            sum_efficiency += r.homodyne_efficiency_permille as u64;
            sum_excess += r.excess_noise_milli_snu as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.squeezing_level_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.anti_squeezing_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.homodyne_efficiency_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.excess_noise_milli_snu.to_le_bytes());
            hasher_payload.extend_from_slice(&r.quadrature_angle_mrad.to_le_bytes());
            hasher_payload.extend_from_slice(&r.secret_key_rate_kbps.to_le_bytes());
        }

        let mean_squeezing = (sum_squeezing / count as u64) as u32;
        let mean_anti = (sum_anti / count as u64) as u32;
        let mean_efficiency = (sum_efficiency / count as u64) as u32;
        let mean_excess = (sum_excess / count as u64) as u32;
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((
            telemetry_digest,
            mean_squeezing,
            mean_anti,
            mean_efficiency,
            mean_excess,
        ))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_cv_qkd_entanglement_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_wavelength: u32,
        mean_power: u32,
        mean_squeezing: u32,
        mean_anti: u32,
        mean_efficiency: u32,
        mean_excess: u32,
        channel_count: u32,
        alice_hgei: &HgeiV3,
        bob_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<OpticalParametricOscillatorDescriptor, OpticalParametricOscillatorError> {
        if new_epoch <= previous_epoch {
            return Err(OpticalParametricOscillatorError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if alice_hgei.0 == bob_hgei.0 {
            return Err(OpticalParametricOscillatorError::EndpointCollision(
                alice_hgei.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_OPO_LATENCY_NS {
            return Err(OpticalParametricOscillatorError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_OPO_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_wavelength.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_squeezing.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_efficiency.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_OPTICAL_PARAMETRIC_OSCILLATOR[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = OpticalParametricOscillatorDescriptor {
            magic: OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC,
            version: OPTICAL_PARAMETRIC_OSCILLATOR_VERSION,
            flags: FLAG_ALL_OPO_STAGES,
            opo_profile: profile,
            opo_epoch: new_epoch,
            channel_count,
            wavelength_pm: mean_wavelength,
            squeezing_level_cb: mean_squeezing,
            anti_squeezing_cb: mean_anti,
            pump_power_mw: mean_power,
            homodyne_efficiency_permille: mean_efficiency,
            excess_noise_milli_snu: mean_excess,
            execution_latency_ns: elapsed_ns,
            transmitter_master_node_hgei: alice_hgei.0,
            receiver_target_node_hgei: bob_hgei.0,
            opo_channels_merkle_root: *merkle_root,
            homodyne_telemetry_digest: *telemetry_digest,
            latched_post_cv_qkd_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step OPO CV-QKD execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_opo_cv_qkd_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[OpoChannelCalibrationEntry],
        readings: &[HomodyneTelemetryEntry],
        alice_hgei: &HgeiV3,
        bob_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<OpticalParametricOscillatorDescriptor, OpticalParametricOscillatorError> {
        let start = Instant::now();
        let (merkle_root, wavelength, power) =
            self.execute_step1_calibrate_pump_resonance_and_cavity(profile, calibrations)?;
        let (telemetry_digest, squeezing, anti, efficiency, excess) =
            self.execute_step2_measure_squeezed_light_quadrature(readings)?;
        self.execute_step3_verify_cv_qkd_entanglement_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            wavelength,
            power,
            squeezing,
            anti,
            efficiency,
            excess,
            calibrations.len() as u32,
            alice_hgei,
            bob_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over OPO channel calibration entries.
    pub fn compute_opo_channels_merkle_root(entries: &[OpoChannelCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.channel_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.optical_wavelength_pm.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.cavity_finesse.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.pump_power_mw.to_le_bytes());
                leaf[16..48].copy_from_slice(&e.calibration_digest);
                blake3_hash(&leaf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&combined));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        layer[0]
    }
}

/// Helper constructor to manufacture distinct test nodes for Stage 157.
pub fn make_test_opo_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x4F; // 'O'
    hgei[1] = 0x50; // 'P'
    hgei[2] = 0x4F; // 'O'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<OpoChannelCalibrationEntry> {
        (0..count)
            .map(|i| OpoChannelCalibrationEntry {
                channel_index: i as u32,
                optical_wavelength_pm: 1_550_000 + ((i as u32 % 20) * 100),
                cavity_finesse: 5_000 + ((i as u32 % 15) * 200),
                pump_power_mw: 50 + ((i as u32 % 10) * 15),
                phase_matching_temp_mk: 320_000 + ((i as u32 % 25) * 500),
                calibration_digest: blake3_hash(format!("opo-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<HomodyneTelemetryEntry> {
        (0..count)
            .map(|i| HomodyneTelemetryEntry {
                sample_index: i as u32,
                squeezing_level_cb: 100 + ((i as u32 % 20) * 2),
                anti_squeezing_cb: 180 + ((i as u32 % 15) * 3),
                homodyne_efficiency_permille: 950 + (i as u32 % 10),
                excess_noise_milli_snu: 20 + (i as u32 % 15),
                quadrature_angle_mrad: 1_570 + (i as u16 % 100),
                secret_key_rate_kbps: 1_200 + (i as u16 % 500),
            })
            .collect()
    }

    #[test]
    fn test_stage157_opo_lifecycle_and_wire_roundtrip() {
        let alice = make_test_opo_node(0x10);
        let bob = make_test_opo_node(0x20);
        let seed = [0x7Au8; 32];
        let engine = OpticalParametricOscillatorEngine::new(&seed);

        let calibrations = generate_test_calibrations(24);
        let telemetry = generate_test_telemetry(24);
        let prev_root = [0x55u8; 32];

        let desc = engine
            .execute_full_opo_cv_qkd_lifecycle(
                0,
                1,
                PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO,
                &calibrations,
                &telemetry,
                &alice,
                &bob,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, OPTICAL_PARAMETRIC_OSCILLATOR_MAGIC);
        assert_eq!(desc.version, OPTICAL_PARAMETRIC_OSCILLATOR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OPO_STAGES);
        assert_eq!(desc.opo_profile, PROFILE_PPKTP_SUB_HARMONIC_DEGENERATE_OPO);
        assert_eq!(desc.opo_epoch, 1);
        assert_eq!(desc.channel_count, 24);
        assert!(desc.wavelength_pm >= MIN_OPO_WAVELENGTH_PM);
        assert!(desc.wavelength_pm <= MAX_OPO_WAVELENGTH_PM);
        assert!(desc.squeezing_level_cb >= MIN_SQUEEZING_LEVEL_CB);
        assert!(desc.squeezing_level_cb <= MAX_SQUEEZING_LEVEL_CB);
        assert!(desc.anti_squeezing_cb >= MIN_ANTI_SQUEEZING_CB);
        assert!(desc.anti_squeezing_cb <= MAX_ANTI_SQUEEZING_CB);
        assert!(desc.pump_power_mw >= MIN_PUMP_POWER_MW);
        assert!(desc.pump_power_mw <= MAX_PUMP_POWER_MW);
        assert!(desc.homodyne_efficiency_permille >= MIN_HOMODYNE_EFFICIENCY_PERMILLE);
        assert!(desc.homodyne_efficiency_permille <= MAX_HOMODYNE_EFFICIENCY_PERMILLE);
        assert!(desc.excess_noise_milli_snu >= MIN_EXCESS_NOISE_MILLI_SNU);
        assert!(desc.excess_noise_milli_snu <= MAX_EXCESS_NOISE_MILLI_SNU);
        assert!(desc.execution_latency_ns <= MAX_OPO_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), OPTICAL_PARAMETRIC_OSCILLATOR_WIRE_LEN);

        let parsed = OpticalParametricOscillatorDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Wire decoding must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage157_opo_bounds_and_validations() {
        let alice = make_test_opo_node(0x11);
        let bob = make_test_opo_node(0x22);
        let seed = [0x7Bu8; 32];
        let engine = OpticalParametricOscillatorEngine::new(&seed);

        let calibrations = generate_test_calibrations(20);
        let telemetry = generate_test_telemetry(20);
        let prev_root = [0x66u8; 32];

        // Non-monotonic epoch progression test
        let err_epoch = engine.execute_full_opo_cv_qkd_lifecycle(
            3,
            2,
            PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING,
            &calibrations,
            &telemetry,
            &alice,
            &bob,
            &prev_root,
        );
        assert_eq!(
            err_epoch,
            Err(OpticalParametricOscillatorError::NonMonotonicEpoch {
                previous: 3,
                offered: 2
            })
        );

        // Endpoint collision test
        let err_collision = engine.execute_full_opo_cv_qkd_lifecycle(
            0,
            1,
            PROFILE_PPLN_WAVEGUIDE_HIGH_SQUEEZING,
            &calibrations,
            &telemetry,
            &alice,
            &alice,
            &prev_root,
        );
        assert_eq!(
            err_collision,
            Err(OpticalParametricOscillatorError::EndpointCollision(alice.0))
        );
    }

    #[test]
    fn test_stage157_opo_16_point_tamper_matrix() {
        let alice = make_test_opo_node(0x33);
        let bob = make_test_opo_node(0x44);
        let seed = [0x7Cu8; 32];
        let engine = OpticalParametricOscillatorEngine::new(&seed);

        let calibrations = generate_test_calibrations(16);
        let telemetry = generate_test_telemetry(16);
        let prev_root = [0x77u8; 32];

        let desc = engine
            .execute_full_opo_cv_qkd_lifecycle(
                1,
                2,
                PROFILE_SILICON_NITRIDE_KERR_SQUEEZER,
                &calibrations,
                &telemetry,
                &alice,
                &bob,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), 240);

        let tamper_offsets: [usize; 16] = [
            0,   // Magic byte 0
            1,   // Magic byte 1
            4,   // Version
            5,   // Flags
            6,   // Profile byte 0
            8,   // Epoch byte 0
            12,  // Channel count byte 0
            16,  // Wavelength byte 0
            20,  // Squeezing level byte 0
            24,  // Anti-squeezing byte 0
            28,  // Pump power byte 0
            32,  // Homodyne efficiency byte 0
            36,  // Excess noise byte 0
            48,  // Alice node byte 0
            112, // Merkle root byte 0
            208, // MAC byte 0
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5C;
            let result =
                OpticalParametricOscillatorDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at offset {} must be detected and rejected",
                offset
            );
        }
    }
}
