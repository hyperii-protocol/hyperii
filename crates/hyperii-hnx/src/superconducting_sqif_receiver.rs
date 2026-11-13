#![forbid(unsafe_code)]
//! # Stage 158: Micro-Kelvin Superconducting Quantum Interference Filter (SQIF) High-Dynamic-Range Absolute RF Magnetometer & Wideband Receiver Mesh Engine
//!
//! Master Specification Chapter 4, 138, Table 12.20 (`CONF-140`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements absolute RF magnetic field sensing, high-dynamic-range microwave and sub-THz receiving,
//! incommensurate SQUID array loop distribution calibration, and non-periodic magnetic response
//! characterization for superconducting quantum interference filters (SQIFs). Solves the phase-slip and
//! periodic flux ambiguity of classical single-loop SQUIDs by synthesizing a single sharp delta-like
//! voltage anti-peak at zero magnetic field. Enforces absolute sensitivities ($1..=5{,}000\text{ fT}/\sqrt{\text{Hz}}$),
//! evaluated SQIF cell counts ($16..=4{,}096$), dynamic ranges ($80..=160\text{ dB}$), RF bandwidths
//! ($10..=20{,}000\text{ MHz}$ = $10\text{ MHz}..=20\text{ GHz}$), transfer response peak voltages
//! ($10..=10{,}000\text{ }\mu\text{V}$), operating temperatures ($10..=80{,}000\text{ mK}$), noise temperatures
//! ($50..=50{,}000\text{ mK}$), strictly monotonic epoch progression, and canonical 240-byte wire
//! descriptors (`HSQF`) authenticated under domain `HYPERII-V3-SUPERCONDUCTING-SQIF-RECEIVER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 158 Superconducting SQIF Receiver Engine.
pub const DOMAIN_SUPERCONDUCTING_SQIF_STR: &str = "HYPERII-V3-SUPERCONDUCTING-SQIF-RECEIVER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_SUPERCONDUCTING_SQIF: &[u8] = b"HYPERII-V3-SUPERCONDUCTING-SQIF-RECEIVER-V1";

/// 4-byte wire magic `HSQF` (`[0x48, 0x53, 0x51, 0x46]`).
pub const SUPERCONDUCTING_SQIF_MAGIC: [u8; 4] = [0x48, 0x53, 0x51, 0x46];

/// Canonical wire length for `SuperconductingSqifDescriptor` (240 bytes).
pub const SUPERCONDUCTING_SQIF_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const SUPERCONDUCTING_SQIF_VERSION: u8 = 1;

/// Stage flag bit 0: SQIF cell loop distribution, critical currents, and normal state resistance calibrated.
pub const FLAG_SQIF_ARRAY_DISTRIBUTION_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Absolute magnetic field response voltage, dynamic range, and RF bandwidth measured.
pub const FLAG_MAGNETIC_RESPONSE_VOLTAGE_MEASURED: u8 = 0x02;
/// Stage flag bit 2: Superconducting SQIF mesh state latched and epoch progression verified.
pub const FLAG_SQIF_MESH_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Superconducting SQIF wire descriptor sealed.
pub const FLAG_SQIF_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_SQIF_STAGES: u8 = FLAG_SQIF_ARRAY_DISTRIBUTION_CALIBRATED
    | FLAG_MAGNETIC_RESPONSE_VOLTAGE_MEASURED
    | FLAG_SQIF_MESH_STATE_LATCHED
    | FLAG_SQIF_DESCRIPTOR_SEALED;

/// Profile 1: Series-Parallel 2D SQIF Array with Incommensurate Loop Areas (10,000 Loops).
pub const PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY: u16 = 1;
/// Profile 2: High-Tc YBCO Bi-crystal Grain Boundary SQIF (Cryo-free Absolute Magnetometer).
pub const PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF: u16 = 2;
/// Profile 3: Differential Balanced SQUID Microwave Low-Noise Amplifier and RF Receiver.
pub const PROFILE_DIFFERENTIAL_BALANCED_RF_SQIF: u16 = 3;
/// Profile 4: Sub-Kelvin Direct Microwave-to-Baseband Quantum Transceiver Sensor.
pub const PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF: u16 = 4;

/// Minimum allowable evaluated SQIF cells (`16` cells).
pub const MIN_SQIF_CELLS: u32 = 16;
/// Maximum allowable evaluated SQIF cells (`4,096` cells).
pub const MAX_SQIF_CELLS: u32 = 4_096;

/// Minimum absolute magnetic field sensitivity in femtoteslas per root-Hz (`1 fT/rtHz`).
pub const MIN_SQIF_SENSITIVITY_FT: u32 = 1;
/// Maximum absolute magnetic field sensitivity in femtoteslas per root-Hz (`5,000 fT/rtHz` = `5 pT/rtHz`).
pub const MAX_SQIF_SENSITIVITY_FT: u32 = 5_000;

/// Minimum spurious-free dynamic range in decibels (`80 dB`).
pub const MIN_DYNAMIC_RANGE_DB: u32 = 80;
/// Maximum spurious-free dynamic range in decibels (`160 dB`).
pub const MAX_DYNAMIC_RANGE_DB: u32 = 160;

/// Minimum RF bandwidth in megahertz (`10 MHz`).
pub const MIN_RF_BANDWIDTH_MHZ: u32 = 10;
/// Maximum RF bandwidth in megahertz (`20,000 MHz` = `20.0 GHz`).
pub const MAX_RF_BANDWIDTH_MHZ: u32 = 20_000;

/// Minimum transfer voltage peak-to-peak swing in microvolts (`10 uV`).
pub const MIN_TRANSFER_VOLTAGE_UV: u32 = 10;
/// Maximum transfer voltage peak-to-peak swing in microvolts (`10,000 uV` = `10.0 mV`).
pub const MAX_TRANSFER_VOLTAGE_UV: u32 = 10_000;

/// Minimum cryogenic operating temperature in millikelvin (`10 mK`).
pub const MIN_SQIF_TEMP_MK: u32 = 10;
/// Maximum cryogenic operating temperature in millikelvin (`80,000 mK` = `80.0 K`).
pub const MAX_SQIF_TEMP_MK: u32 = 80_000;

/// Minimum receiver noise temperature in millikelvin (`50 mK`).
pub const MIN_NOISE_TEMP_MK: u32 = 50;
/// Maximum receiver noise temperature in millikelvin (`50,000 mK` = `50.0 K`).
pub const MAX_NOISE_TEMP_MK: u32 = 50_000;

/// Maximum execution latency SLO for SQIF receiver lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_SQIF_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual SQIF cell loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqifCellCalibrationEntry {
    /// Zero-based cell index within incommensurate SQIF array ($0..=4{,}095$).
    pub cell_index: u32,
    /// Loop area in square micrometers ($2..=2{,}000\text{ }\mu\text{m}^2$).
    pub loop_area_um2: u32,
    /// Josephson junction critical current in microamperes ($1..=200\text{ }\mu\text{A}$).
    pub critical_current_ua: u32,
    /// Junction normal state resistance in milliohms ($50..=5{,}000\text{ m}\Omega$).
    pub normal_resistance_mohm: u32,
    /// Loop geometric inductance in picohenries ($5..=500\text{ pH}$).
    pub loop_inductance_ph: u32,
    /// Cell-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from wideband RF spectroscopy and magnetic transfer voltage measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqifRfSpectroscopyTelemetryEntry {
    /// Zero-based sample index within RF sweep ($0..=4{,}095$).
    pub sample_index: u32,
    /// Measured magnetic field sensitivity in femtoteslas per root-Hz ($1..=5{,}000\text{ fT}/\sqrt{\text{Hz}}$).
    pub sensitivity_ft: u32,
    /// Measured spurious-free dynamic range in decibels ($80..=160\text{ dB}$).
    pub dynamic_range_db: u32,
    /// Peak-to-peak transfer voltage response in microvolts ($10..=10{,}000\text{ }\mu\text{V}$).
    pub transfer_voltage_uv: u32,
    /// Receiver equivalent noise temperature in millikelvin ($50..=50{,}000\text{ mK}$).
    pub noise_temp_mk: u32,
    /// Signal carrier frequency in megahertz ($10..=20{,}000\text{ MHz}$).
    pub signal_frequency_mhz: u32,
    /// Third-order intermodulation distortion suppression in centibels ($300..=1{,}200\text{ cB}$).
    pub intermodulation_suppression_cb: u16,
    /// Voltage response linearity score in permille ($900..=1{,}000\text{ \textperthousand}$).
    pub linearity_score_permille: u16,
}

/// Canonical 240-byte wire descriptor for Stage 158 Superconducting SQIF Wideband Receiver Mesh Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SuperconductingSqifDescriptor {
    /// Magic identifier bytes (`HSQF` = `[0x48, 0x53, 0x51, 0x46]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// SQIF receiver profile (`PROFILE_*`, 1..=4).
    pub sqif_profile: u16,
    /// Strictly monotonic SQIF epoch counter ($E_{i+1} > E_i$).
    pub sqif_epoch: u32,
    /// Total evaluated SQIF cells ($16..=4{,}096$).
    pub cell_count: u32,
    /// Absolute magnetic field sensitivity in femtoteslas per root-Hz ($1..=5{,}000\text{ fT}/\sqrt{\text{Hz}}$).
    pub sensitivity_ft: u32,
    /// Spurious-free dynamic range in decibels ($80..=160\text{ dB}$).
    pub dynamic_range_db: u32,
    /// RF receiving bandwidth in megahertz ($10..=20{,}000\text{ MHz}$).
    pub rf_bandwidth_mhz: u32,
    /// Transfer voltage response swing in microvolts ($10..=10{,}000\text{ }\mu\text{V}$).
    pub transfer_voltage_uv: u32,
    /// Cryogenic operating temperature in millikelvin ($10..=80{,}000\text{ mK}$).
    pub operating_temp_mk: u32,
    /// Noise temperature in millikelvin ($50..=50{,}000\text{ mK}$).
    pub noise_temp_mk: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master SQIF receiver node.
    pub sqif_master_node_hgei: [u8; 32],
    /// HGEI identity of the destination telemetry target node.
    pub telemetry_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all SQIF cell calibration records.
    pub sqif_cells_merkle_root: [u8; 32],
    /// Digest over all RF spectroscopy telemetry entries.
    pub rf_spectroscopy_digest: [u8; 32],
    /// Latched post-SQIF state root binding previous epoch and current telemetry.
    pub latched_post_sqif_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for SuperconductingSqifDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuperconductingSqifDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("sqif_profile", &self.sqif_profile)
            .field("sqif_epoch", &self.sqif_epoch)
            .field("cell_count", &self.cell_count)
            .field("sensitivity_ft", &self.sensitivity_ft)
            .field("dynamic_range_db", &self.dynamic_range_db)
            .field("rf_bandwidth_mhz", &self.rf_bandwidth_mhz)
            .field("transfer_voltage_uv", &self.transfer_voltage_uv)
            .field("operating_temp_mk", &self.operating_temp_mk)
            .field("noise_temp_mk", &self.noise_temp_mk)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "sqif_master_node_hgei",
                &format_args!("{:02x?}...", &self.sqif_master_node_hgei[..8]),
            )
            .field(
                "telemetry_target_node_hgei",
                &format_args!("{:02x?}...", &self.telemetry_target_node_hgei[..8]),
            )
            .field(
                "sqif_cells_merkle_root",
                &format_args!("{:02x?}...", &self.sqif_cells_merkle_root[..8]),
            )
            .field(
                "rf_spectroscopy_digest",
                &format_args!("{:02x?}...", &self.rf_spectroscopy_digest[..8]),
            )
            .field(
                "latched_post_sqif_state_root",
                &format_args!("{:02x?}...", &self.latched_post_sqif_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 158 Superconducting SQIF operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuperconductingSqifError {
    /// Wire magic bytes did not match `HSQF`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized SQIF receiver profile ID.
    UnknownProfile(u16),
    /// SQIF cell count was outside permissible bounds.
    InvalidCellCount { count: u32, min: u32, max: u32 },
    /// Absolute sensitivity outside allowable bounds.
    InvalidSensitivity {
        sensitivity_ft: u32,
        min: u32,
        max: u32,
    },
    /// Dynamic range outside allowable bounds.
    InvalidDynamicRange {
        dynamic_range_db: u32,
        min: u32,
        max: u32,
    },
    /// RF bandwidth outside allowable bounds.
    InvalidRfBandwidth {
        bandwidth_mhz: u32,
        min: u32,
        max: u32,
    },
    /// Transfer voltage response swing outside allowable bounds.
    InvalidTransferVoltage { voltage_uv: u32, min: u32, max: u32 },
    /// Cryogenic operating temperature outside allowable bounds.
    InvalidOperatingTemp { temp_mk: u32, min: u32, max: u32 },
    /// Noise temperature outside allowable bounds.
    InvalidNoiseTemp { temp_mk: u32, min: u32, max: u32 },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Master receiver and target node share the same HGEI identity.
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

impl fmt::Display for SuperconductingSqifError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid SQIF magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown SQIF profile: {}", p),
            Self::InvalidCellCount { count, min, max } => {
                write!(
                    f,
                    "Invalid cell count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidSensitivity {
                sensitivity_ft,
                min,
                max,
            } => write!(
                f,
                "Invalid sensitivity: {} fT/rtHz (valid: {}..={})",
                sensitivity_ft, min, max
            ),
            Self::InvalidDynamicRange {
                dynamic_range_db,
                min,
                max,
            } => write!(
                f,
                "Invalid dynamic range: {} dB (valid: {}..={})",
                dynamic_range_db, min, max
            ),
            Self::InvalidRfBandwidth {
                bandwidth_mhz,
                min,
                max,
            } => write!(
                f,
                "Invalid RF bandwidth: {} MHz (valid: {}..={})",
                bandwidth_mhz, min, max
            ),
            Self::InvalidTransferVoltage {
                voltage_uv,
                min,
                max,
            } => write!(
                f,
                "Invalid transfer voltage: {} uV (valid: {}..={})",
                voltage_uv, min, max
            ),
            Self::InvalidOperatingTemp { temp_mk, min, max } => write!(
                f,
                "Invalid operating temp: {} mK (valid: {}..={})",
                temp_mk, min, max
            ),
            Self::InvalidNoiseTemp { temp_mk, min, max } => write!(
                f,
                "Invalid noise temp: {} mK (valid: {}..={})",
                temp_mk, min, max
            ),
            Self::NonMonotonicEpoch { previous, offered } => write!(
                f,
                "Non-monotonic epoch progression: previous={}, offered={}",
                previous, offered
            ),
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision between master and target: {:02X?}",
                    hgei
                )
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

impl std::error::Error for SuperconductingSqifError {}

impl SuperconductingSqifDescriptor {
    /// Serializes the descriptor into a canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; SUPERCONDUCTING_SQIF_WIRE_LEN] {
        let mut buf = [0u8; SUPERCONDUCTING_SQIF_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.sqif_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.sqif_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cell_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.sensitivity_ft.to_le_bytes());
        buf[20..24].copy_from_slice(&self.dynamic_range_db.to_le_bytes());
        buf[24..28].copy_from_slice(&self.rf_bandwidth_mhz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.transfer_voltage_uv.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.noise_temp_mk.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.sqif_master_node_hgei);
        buf[80..112].copy_from_slice(&self.telemetry_target_node_hgei);
        buf[112..144].copy_from_slice(&self.sqif_cells_merkle_root);
        buf[144..176].copy_from_slice(&self.rf_spectroscopy_digest);
        buf[176..208].copy_from_slice(&self.latched_post_sqif_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire slice using the provided derived MAC key.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, SuperconductingSqifError> {
        if bytes.len() != SUPERCONDUCTING_SQIF_WIRE_LEN {
            return Err(SuperconductingSqifError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SUPERCONDUCTING_SQIF_MAGIC {
            return Err(SuperconductingSqifError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SUPERCONDUCTING_SQIF_VERSION {
            return Err(SuperconductingSqifError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SQIF_STAGES {
            return Err(SuperconductingSqifError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY..=PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF)
            .contains(&profile)
        {
            return Err(SuperconductingSqifError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let cells = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SQIF_CELLS..=MAX_SQIF_CELLS).contains(&cells) {
            return Err(SuperconductingSqifError::InvalidCellCount {
                count: cells,
                min: MIN_SQIF_CELLS,
                max: MAX_SQIF_CELLS,
            });
        }

        let sensitivity_ft = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SQIF_SENSITIVITY_FT..=MAX_SQIF_SENSITIVITY_FT).contains(&sensitivity_ft) {
            return Err(SuperconductingSqifError::InvalidSensitivity {
                sensitivity_ft,
                min: MIN_SQIF_SENSITIVITY_FT,
                max: MAX_SQIF_SENSITIVITY_FT,
            });
        }

        let dynamic_range_db = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_DYNAMIC_RANGE_DB..=MAX_DYNAMIC_RANGE_DB).contains(&dynamic_range_db) {
            return Err(SuperconductingSqifError::InvalidDynamicRange {
                dynamic_range_db,
                min: MIN_DYNAMIC_RANGE_DB,
                max: MAX_DYNAMIC_RANGE_DB,
            });
        }

        let rf_bandwidth_mhz = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RF_BANDWIDTH_MHZ..=MAX_RF_BANDWIDTH_MHZ).contains(&rf_bandwidth_mhz) {
            return Err(SuperconductingSqifError::InvalidRfBandwidth {
                bandwidth_mhz: rf_bandwidth_mhz,
                min: MIN_RF_BANDWIDTH_MHZ,
                max: MAX_RF_BANDWIDTH_MHZ,
            });
        }

        let transfer_voltage_uv = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_TRANSFER_VOLTAGE_UV..=MAX_TRANSFER_VOLTAGE_UV).contains(&transfer_voltage_uv) {
            return Err(SuperconductingSqifError::InvalidTransferVoltage {
                voltage_uv: transfer_voltage_uv,
                min: MIN_TRANSFER_VOLTAGE_UV,
                max: MAX_TRANSFER_VOLTAGE_UV,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SQIF_TEMP_MK..=MAX_SQIF_TEMP_MK).contains(&operating_temp_mk) {
            return Err(SuperconductingSqifError::InvalidOperatingTemp {
                temp_mk: operating_temp_mk,
                min: MIN_SQIF_TEMP_MK,
                max: MAX_SQIF_TEMP_MK,
            });
        }

        let noise_temp_mk = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_NOISE_TEMP_MK..=MAX_NOISE_TEMP_MK).contains(&noise_temp_mk) {
            return Err(SuperconductingSqifError::InvalidNoiseTemp {
                temp_mk: noise_temp_mk,
                min: MIN_NOISE_TEMP_MK,
                max: MAX_NOISE_TEMP_MK,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_SQIF_LATENCY_NS {
            return Err(SuperconductingSqifError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_SQIF_LATENCY_NS,
            });
        }

        let mut master_node = [0u8; 32];
        master_node.copy_from_slice(&bytes[48..80]);

        let mut target_node = [0u8; 32];
        target_node.copy_from_slice(&bytes[80..112]);

        if master_node == target_node {
            return Err(SuperconductingSqifError::EndpointCollision(master_node));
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
            return Err(SuperconductingSqifError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            sqif_profile: profile,
            sqif_epoch: epoch,
            cell_count: cells,
            sensitivity_ft,
            dynamic_range_db,
            rf_bandwidth_mhz,
            transfer_voltage_uv,
            operating_temp_mk,
            noise_temp_mk,
            execution_latency_ns: latency_ns,
            sqif_master_node_hgei: master_node,
            telemetry_target_node_hgei: target_node,
            sqif_cells_merkle_root: merkle_root,
            rf_spectroscopy_digest: telemetry_digest,
            latched_post_sqif_state_root: state_root,
            mac,
        })
    }
}

/// Step 2 RF spectroscopy measurements: `(telemetry_digest, sensitivity_ft, dynamic_range_db, rf_bw_mhz, transfer_voltage_uv, operating_temp_mk, noise_temp_mk)`.
pub type SqifRfSpectroscopyOutput = ([u8; 32], u32, u32, u32, u32, u32, u32);

/// Stage 158 Superconducting SQIF Receiver Engine coordinator.
pub struct SuperconductingSqifEngine {
    mac_key: [u8; 32],
}

impl SuperconductingSqifEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_SUPERCONDUCTING_SQIF_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate incommensurate SQIF cell loop distribution, critical currents, and inductance.
    pub fn execute_step1_calibrate_sqif_distribution(
        &self,
        profile: u16,
        calibrations: &[SqifCellCalibrationEntry],
    ) -> Result<[u8; 32], SuperconductingSqifError> {
        if calibrations.is_empty() {
            return Err(SuperconductingSqifError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_SQIF_CELLS..=MAX_SQIF_CELLS).contains(&count) {
            return Err(SuperconductingSqifError::InvalidCellCount {
                count,
                min: MIN_SQIF_CELLS,
                max: MAX_SQIF_CELLS,
            });
        }

        if !(PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY..=PROFILE_SUB_KELVIN_WIDEBAND_E_FIELD_SQIF)
            .contains(&profile)
        {
            return Err(SuperconductingSqifError::UnknownProfile(profile));
        }

        let merkle_root = Self::compute_sqif_cells_merkle_root(calibrations);
        Ok(merkle_root)
    }

    /// Step 2: Measure absolute magnetic field sensitivity, dynamic range, RF bandwidth, and transfer voltage.
    #[allow(clippy::type_complexity)]
    pub fn execute_step2_measure_rf_spectroscopy(
        &self,
        readings: &[SqifRfSpectroscopyTelemetryEntry],
    ) -> Result<SqifRfSpectroscopyOutput, SuperconductingSqifError> {
        if readings.is_empty() {
            return Err(SuperconductingSqifError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_sens: u64 = 0;
        let mut sum_dr: u64 = 0;
        let mut sum_v: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_freq: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 28);

        for r in readings {
            if !(MIN_SQIF_SENSITIVITY_FT..=MAX_SQIF_SENSITIVITY_FT).contains(&r.sensitivity_ft) {
                return Err(SuperconductingSqifError::InvalidSensitivity {
                    sensitivity_ft: r.sensitivity_ft,
                    min: MIN_SQIF_SENSITIVITY_FT,
                    max: MAX_SQIF_SENSITIVITY_FT,
                });
            }

            if !(MIN_DYNAMIC_RANGE_DB..=MAX_DYNAMIC_RANGE_DB).contains(&r.dynamic_range_db) {
                return Err(SuperconductingSqifError::InvalidDynamicRange {
                    dynamic_range_db: r.dynamic_range_db,
                    min: MIN_DYNAMIC_RANGE_DB,
                    max: MAX_DYNAMIC_RANGE_DB,
                });
            }

            if !(MIN_TRANSFER_VOLTAGE_UV..=MAX_TRANSFER_VOLTAGE_UV).contains(&r.transfer_voltage_uv)
            {
                return Err(SuperconductingSqifError::InvalidTransferVoltage {
                    voltage_uv: r.transfer_voltage_uv,
                    min: MIN_TRANSFER_VOLTAGE_UV,
                    max: MAX_TRANSFER_VOLTAGE_UV,
                });
            }

            if !(MIN_NOISE_TEMP_MK..=MAX_NOISE_TEMP_MK).contains(&r.noise_temp_mk) {
                return Err(SuperconductingSqifError::InvalidNoiseTemp {
                    temp_mk: r.noise_temp_mk,
                    min: MIN_NOISE_TEMP_MK,
                    max: MAX_NOISE_TEMP_MK,
                });
            }

            sum_sens += r.sensitivity_ft as u64;
            sum_dr += r.dynamic_range_db as u64;
            sum_v += r.transfer_voltage_uv as u64;
            sum_noise += r.noise_temp_mk as u64;
            sum_freq += r.signal_frequency_mhz as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.sensitivity_ft.to_le_bytes());
            hasher_payload.extend_from_slice(&r.dynamic_range_db.to_le_bytes());
            hasher_payload.extend_from_slice(&r.transfer_voltage_uv.to_le_bytes());
            hasher_payload.extend_from_slice(&r.noise_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.signal_frequency_mhz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.intermodulation_suppression_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.linearity_score_permille.to_le_bytes());
        }

        let mean_sens = (sum_sens / count as u64) as u32;
        let mean_dr = (sum_dr / count as u64) as u32;
        let mean_v = (sum_v / count as u64) as u32;
        let mean_noise = (sum_noise / count as u64) as u32;
        let mean_rf_bw = (sum_freq / count as u64) as u32;

        let operating_temp_mk = if mean_noise < 1_000 { 15 } else { 77_000 };
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((
            telemetry_digest,
            mean_sens,
            mean_dr,
            mean_rf_bw,
            mean_v,
            operating_temp_mk,
            mean_noise,
        ))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_sqif_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_sens: u32,
        mean_dr: u32,
        mean_rf_bw: u32,
        mean_v: u32,
        operating_temp: u32,
        noise_temp: u32,
        cell_count: u32,
        master_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<SuperconductingSqifDescriptor, SuperconductingSqifError> {
        if new_epoch <= previous_epoch {
            return Err(SuperconductingSqifError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if master_hgei.0 == target_hgei.0 {
            return Err(SuperconductingSqifError::EndpointCollision(master_hgei.0));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_SQIF_LATENCY_NS {
            return Err(SuperconductingSqifError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_SQIF_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_sens.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_dr.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_v.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_SUPERCONDUCTING_SQIF[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = SuperconductingSqifDescriptor {
            magic: SUPERCONDUCTING_SQIF_MAGIC,
            version: SUPERCONDUCTING_SQIF_VERSION,
            flags: FLAG_ALL_SQIF_STAGES,
            sqif_profile: profile,
            sqif_epoch: new_epoch,
            cell_count,
            sensitivity_ft: mean_sens,
            dynamic_range_db: mean_dr,
            rf_bandwidth_mhz: mean_rf_bw,
            transfer_voltage_uv: mean_v,
            operating_temp_mk: operating_temp,
            noise_temp_mk: noise_temp,
            execution_latency_ns: elapsed_ns,
            sqif_master_node_hgei: master_hgei.0,
            telemetry_target_node_hgei: target_hgei.0,
            sqif_cells_merkle_root: *merkle_root,
            rf_spectroscopy_digest: *telemetry_digest,
            latched_post_sqif_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step SQIF RF receiver execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_sqif_receiver_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[SqifCellCalibrationEntry],
        readings: &[SqifRfSpectroscopyTelemetryEntry],
        master_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<SuperconductingSqifDescriptor, SuperconductingSqifError> {
        let start = Instant::now();
        let merkle_root = self.execute_step1_calibrate_sqif_distribution(profile, calibrations)?;
        let (telemetry_digest, sens, dr, rf_bw, v, op_temp, noise_temp) =
            self.execute_step2_measure_rf_spectroscopy(readings)?;
        self.execute_step3_verify_sqif_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            sens,
            dr,
            rf_bw,
            v,
            op_temp,
            noise_temp,
            calibrations.len() as u32,
            master_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over SQIF cell calibration entries.
    pub fn compute_sqif_cells_merkle_root(entries: &[SqifCellCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.cell_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.loop_area_um2.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.critical_current_ua.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.loop_inductance_ph.to_le_bytes());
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

/// Helper constructor to manufacture distinct test nodes for Stage 158.
pub fn make_test_sqif_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x53; // 'S'
    hgei[1] = 0x51; // 'Q'
    hgei[2] = 0x46; // 'F'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<SqifCellCalibrationEntry> {
        (0..count)
            .map(|i| SqifCellCalibrationEntry {
                cell_index: i as u32,
                loop_area_um2: 10 + ((i as u32 % 30) * 15),
                critical_current_ua: 25 + ((i as u32 % 15) * 5),
                normal_resistance_mohm: 200 + ((i as u32 % 20) * 50),
                loop_inductance_ph: 40 + ((i as u32 % 10) * 10),
                calibration_digest: blake3_hash(format!("sqif-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<SqifRfSpectroscopyTelemetryEntry> {
        (0..count)
            .map(|i| SqifRfSpectroscopyTelemetryEntry {
                sample_index: i as u32,
                sensitivity_ft: 15 + ((i as u32 % 20) * 2),
                dynamic_range_db: 110 + ((i as u32 % 15) * 2),
                transfer_voltage_uv: 450 + ((i as u32 % 25) * 20),
                noise_temp_mk: 100 + ((i as u32 % 10) * 20),
                signal_frequency_mhz: 2_400 + ((i as u32 % 20) * 100),
                intermodulation_suppression_cb: 750 + (i as u16 % 50),
                linearity_score_permille: 975 + (i as u16 % 20),
            })
            .collect()
    }

    #[test]
    fn test_stage158_sqif_lifecycle_and_wire_roundtrip() {
        let master = make_test_sqif_node(0x10);
        let target = make_test_sqif_node(0x20);
        let seed = [0x6Bu8; 32];
        let engine = SuperconductingSqifEngine::new(&seed);

        let calibrations = generate_test_calibrations(32);
        let telemetry = generate_test_telemetry(32);
        let prev_root = [0x55u8; 32];

        let desc = engine
            .execute_full_sqif_receiver_lifecycle(
                0,
                1,
                PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY,
                &calibrations,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_SQIF_MAGIC);
        assert_eq!(desc.version, SUPERCONDUCTING_SQIF_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SQIF_STAGES);
        assert_eq!(desc.sqif_profile, PROFILE_SERIES_PARALLEL_2D_SQIF_ARRAY);
        assert_eq!(desc.sqif_epoch, 1);
        assert_eq!(desc.cell_count, 32);
        assert!(desc.sensitivity_ft >= MIN_SQIF_SENSITIVITY_FT);
        assert!(desc.sensitivity_ft <= MAX_SQIF_SENSITIVITY_FT);
        assert!(desc.dynamic_range_db >= MIN_DYNAMIC_RANGE_DB);
        assert!(desc.dynamic_range_db <= MAX_DYNAMIC_RANGE_DB);
        assert!(desc.rf_bandwidth_mhz >= MIN_RF_BANDWIDTH_MHZ);
        assert!(desc.rf_bandwidth_mhz <= MAX_RF_BANDWIDTH_MHZ);
        assert!(desc.transfer_voltage_uv >= MIN_TRANSFER_VOLTAGE_UV);
        assert!(desc.transfer_voltage_uv <= MAX_TRANSFER_VOLTAGE_UV);
        assert!(desc.operating_temp_mk >= MIN_SQIF_TEMP_MK);
        assert!(desc.operating_temp_mk <= MAX_SQIF_TEMP_MK);
        assert!(desc.noise_temp_mk >= MIN_NOISE_TEMP_MK);
        assert!(desc.noise_temp_mk <= MAX_NOISE_TEMP_MK);
        assert!(desc.execution_latency_ns <= MAX_SQIF_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), SUPERCONDUCTING_SQIF_WIRE_LEN);

        let parsed = SuperconductingSqifDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Wire decoding must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage158_sqif_bounds_and_validations() {
        let master = make_test_sqif_node(0x11);
        let target = make_test_sqif_node(0x22);
        let seed = [0x6Cu8; 32];
        let engine = SuperconductingSqifEngine::new(&seed);

        let calibrations = generate_test_calibrations(20);
        let telemetry = generate_test_telemetry(20);
        let prev_root = [0x66u8; 32];

        // Non-monotonic epoch test
        let err_epoch = engine.execute_full_sqif_receiver_lifecycle(
            2,
            1,
            PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF,
            &calibrations,
            &telemetry,
            &master,
            &target,
            &prev_root,
        );
        assert_eq!(
            err_epoch,
            Err(SuperconductingSqifError::NonMonotonicEpoch {
                previous: 2,
                offered: 1
            })
        );

        // Endpoint collision test
        let err_collision = engine.execute_full_sqif_receiver_lifecycle(
            0,
            1,
            PROFILE_HIGH_TC_YBCO_BIEXPONENTIAL_SQIF,
            &calibrations,
            &telemetry,
            &master,
            &master,
            &prev_root,
        );
        assert_eq!(
            err_collision,
            Err(SuperconductingSqifError::EndpointCollision(master.0))
        );
    }

    #[test]
    fn test_stage158_sqif_16_point_tamper_matrix() {
        let master = make_test_sqif_node(0x33);
        let target = make_test_sqif_node(0x44);
        let seed = [0x6Du8; 32];
        let engine = SuperconductingSqifEngine::new(&seed);

        let calibrations = generate_test_calibrations(16);
        let telemetry = generate_test_telemetry(16);
        let prev_root = [0x77u8; 32];

        let desc = engine
            .execute_full_sqif_receiver_lifecycle(
                1,
                2,
                PROFILE_DIFFERENTIAL_BALANCED_RF_SQIF,
                &calibrations,
                &telemetry,
                &master,
                &target,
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
            12,  // Cell count byte 0
            16,  // Sensitivity byte 0
            20,  // Dynamic range byte 0
            24,  // RF bandwidth byte 0
            28,  // Transfer voltage byte 0
            32,  // Operating temp byte 0
            36,  // Noise temp byte 0
            48,  // Master node byte 0
            112, // Merkle root byte 0
            208, // MAC byte 0
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x7E;
            let result = SuperconductingSqifDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at offset {} must be detected and rejected",
                offset
            );
        }
    }
}
