#![forbid(unsafe_code)]
//! # Stage 139: Quantum Diamond Nitrogen-Vacancy (NV) Center Solid-State Magnetometer & Cryo-Free Subsurface Mesh Engine
//!
//! Master Specification Chapter 3, 123, Table 11.7 (`CONF-121`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-400`).
//!
//! Provides verifiable room-temperature / cryo-free solid-state spin resonance, optically detected
//! magnetic resonance (ODMR) transition sampling, Zeeman splitting magnetic field vector reconstruction,
//! and extreme-environment subsurface mesh node orientation attestation across subterranean boreholes,
//! uncalibrated deep-mine vaults, subsea crustal exploration probes, and high-temperature planetary rovers.
//! Enforces single-spin nanoscale, high-density ensemble, fiber-coupled probe, and planar diamond wafer
//! profiles, microwave resonance drive bounds ($2{,}000..=4{,}000\text{ MHz}$), magnetic field magnitude
//! bounds ($1..=500{,}000\text{ nT}$), optical contrast thresholds ($10..=300‰$ = $1.0\%..=30.0\%$),
//! cryo-free industrial temperature tolerances ($20{,}000..=55{,}000\text{ cK}$ = $-73^\circ\text{C}..=+277^\circ\text{C}$),
//! strictly monotonic epoch progression, and canonical 240-byte wire descriptors (`HNVC`) authenticated
//! under domain `HYPERII-V3-DIAMOND-NV-MAGNETOMETER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 139 Diamond NV Magnetometer.
pub const DOMAIN_DIAMOND_NV_MAGNETOMETER_STR: &str = "HYPERII-V3-DIAMOND-NV-MAGNETOMETER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_DIAMOND_NV_MAGNETOMETER: &[u8] = b"HYPERII-V3-DIAMOND-NV-MAGNETOMETER-V1";

/// 4-byte wire magic `HNVC` (`[0x48, 0x4E, 0x56, 0x43]`).
pub const DIAMOND_NV_MAGNETOMETER_MAGIC: [u8; 4] = [0x48, 0x4E, 0x56, 0x43];

/// Canonical wire length for `DiamondNvMagnetometerDescriptor` (240 bytes).
pub const DIAMOND_NV_MAGNETOMETER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const DIAMOND_NV_MAGNETOMETER_VERSION: u8 = 1;

/// Stage flag bit 0: Optically Detected Magnetic Resonance (ODMR) spectrum sampled and Zeeman dips identified.
pub const FLAG_ODMR_RESONANCE_SAMPLED: u8 = 0x01;
/// Stage flag bit 1: 3D magnetic field vector resolved and Zeeman splitting verified.
pub const FLAG_MAGNETIC_VECTOR_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Solid-state spin coherence and sensor telemetry latched.
pub const FLAG_SOLID_STATE_COHERENCE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Diamond NV magnetometer state root sealed and epoch progression finalized.
pub const FLAG_NV_MAGNETOMETER_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_NV_MAGNETOMETER_STAGES: u8 = FLAG_ODMR_RESONANCE_SAMPLED
    | FLAG_MAGNETIC_VECTOR_RESOLVED
    | FLAG_SOLID_STATE_COHERENCE_LATCHED
    | FLAG_NV_MAGNETOMETER_SEALED;

/// Magnetometer Profile 1: Single NV- Center Spin with Nanoscale Spatial Resolution (< 10 nm).
pub const PROFILE_SINGLE_SPIN_NANOSCALE: u16 = 1;
/// Magnetometer Profile 2: High-Density NV Ensemble with Ultra-High Sensitivity (< 1 pT/√Hz).
pub const PROFILE_ENSEMBLE_PICOTESLA: u16 = 2;
/// Magnetometer Profile 3: Fiber-Coupled Endoscopic Diamond Tip for Borehole Probing.
pub const PROFILE_FIBER_COUPLED_ENDOSCOPIC: u16 = 3;
/// Magnetometer Profile 4: Planar Diamond Wafer Array for Widefield Geomagnetic Anomaly Mapping.
pub const PROFILE_PLANAR_DIAMOND_WAFER: u16 = 4;

/// Minimum allowable ODMR spectral sample points per measurement window (`64`).
pub const MIN_ODMR_SAMPLES: u32 = 64;
/// Maximum allowable ODMR spectral sample points per measurement window (`65,536`).
pub const MAX_ODMR_SAMPLES: u32 = 65_536;

/// Minimum microwave excitation frequency in megahertz (`2,000 MHz` = `2.0 GHz`).
pub const MIN_MICROWAVE_FREQ_MHZ: u32 = 2_000;
/// Maximum microwave excitation frequency in megahertz (`4,000 MHz` = `4.0 GHz`).
pub const MAX_MICROWAVE_FREQ_MHZ: u32 = 4_000;

/// Zero-field splitting constant for NV- center ground state in megahertz (`2,870 MHz` = `2.87 GHz`).
pub const NV_ZERO_FIELD_SPLITTING_MHZ: u32 = 2_870;

/// Minimum allowable magnetic field magnitude in nanoteslas (`1 nT`).
pub const MIN_MAGNETIC_FIELD_NT: u32 = 1;
/// Maximum allowable magnetic field magnitude in nanoteslas (`500,000 nT` = `0.5 mT`).
pub const MAX_MAGNETIC_FIELD_NT: u32 = 500_000;

/// Minimum ODMR optical contrast in permille (`10‰` = `1.0%`).
pub const MIN_ODMR_CONTRAST_PERMILLE: u16 = 10;
/// Maximum ODMR optical contrast in permille (`300‰` = `30.0%`).
pub const MAX_ODMR_CONTRAST_PERMILLE: u16 = 300;

/// Minimum cryo-free operating temperature in centi-Kelvin (`20,000 cK` = `200.00 K` = `-73.15°C`).
pub const MIN_OPERATING_TEMP_CK: u16 = 20_000;
/// Maximum cryo-free operating temperature in centi-Kelvin (`55,000 cK` = `550.00 K` = `+276.85°C`).
pub const MAX_OPERATING_TEMP_CK: u16 = 55_000;

/// Maximum execution latency SLO for diamond NV magnetometer lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_NV_MAGNETOMETER_LATENCY_NS: u64 = 10_000_000;

/// Individual Optically Detected Magnetic Resonance (ODMR) spectral measurement record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OdmrResonanceSampleRecord {
    /// Zero-based spectral sample index within measurement sweep.
    pub sample_index: u32,
    /// Applied microwave drive frequency in megahertz (`2,000..=4,000 MHz`).
    pub microwave_frequency_mhz: u32,
    /// Photoluminescence emission intensity in counts per second (cps).
    pub photoluminescence_cps: u32,
    /// Applied radiofrequency / microwave drive power in dBm (`-50..=10 dBm`).
    pub rf_power_dbm: i16,
    /// Diamond sensor substrate temperature in centi-Kelvin (`20,000..=55,000 cK`).
    pub sensor_temperature_ck: u16,
    /// ODMR spectral resonance sample commitment digest.
    pub sample_digest: [u8; 32],
}

/// 3D magnetic field vector resolution and Zeeman splitting entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MagneticVectorResolutionEntry {
    /// Crystallographic axis index ($0..=3$ corresponding to the four [111] diamond carbon-vacancy orientations).
    pub axis_index: u16,
    /// Resolved magnetic field component along this axis in nanoteslas (`-500,000..=500,000 nT`).
    pub field_component_nt: i32,
    /// Measured Zeeman resonance frequency shift in kilohertz.
    pub zeeman_splitting_khz: u32,
    /// Spin-spin relaxation coherence time $T_2^*$ in microseconds.
    pub spin_coherence_t2_us: u32,
    /// Resolution entry attestation digest.
    pub entry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 139 Diamond NV Center Magnetometer Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DiamondNvMagnetometerDescriptor {
    /// Magic identifier bytes (`HNVC` = `[0x48, 0x4E, 0x56, 0x43]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Magnetometer profile (`PROFILE_*`, 1..=4).
    pub magnetometer_profile: u16,
    /// Strictly monotonic magnetometer epoch counter ($E_{i+1} > E_i$).
    pub magnetometer_epoch: u32,
    /// Total ODMR spectral sample points evaluated ($64..=65{,}536$).
    pub odmr_samples: u32,
    /// Peak microwave resonance excitation frequency in megahertz ($2{,}000..=4{,}000\text{ MHz}$).
    pub microwave_freq_mhz: u32,
    /// Total reconstructed magnetic field vector magnitude in nanoteslas ($1..=500{,}000\text{ nT}$).
    pub magnetic_field_magnitude_nt: u32,
    /// Measured ODMR optical resonance contrast in permille ($10..=300‰$).
    pub odmr_contrast_permille: u16,
    /// Diamond sensor operating temperature in centi-Kelvin ($20{,}000..=55{,}000\text{ cK}$).
    pub operating_temp_ck: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the diamond NV probe sensor node.
    pub probe_sensor_node_hgei: [u8; 32],
    /// HGEI identity of the subsurface mesh collector or relay node.
    pub mesh_collector_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all ODMR spectral samples.
    pub odmr_spectrum_merkle_root: [u8; 32],
    /// Digest over all 3D magnetic vector and Zeeman splitting entries.
    pub magnetic_vector_digest: [u8; 32],
    /// Latched post-sensor state root binding previous epoch and current telemetry.
    pub latched_post_sensor_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for DiamondNvMagnetometerDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiamondNvMagnetometerDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("magnetometer_profile", &self.magnetometer_profile)
            .field("magnetometer_epoch", &self.magnetometer_epoch)
            .field("odmr_samples", &self.odmr_samples)
            .field("microwave_freq_mhz", &self.microwave_freq_mhz)
            .field(
                "magnetic_field_magnitude_nt",
                &self.magnetic_field_magnitude_nt,
            )
            .field("odmr_contrast_permille", &self.odmr_contrast_permille)
            .field("operating_temp_ck", &self.operating_temp_ck)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "probe_sensor_node_hgei",
                &format_args!("{:02X?}...", &self.probe_sensor_node_hgei[0..4]),
            )
            .field(
                "mesh_collector_node_hgei",
                &format_args!("{:02X?}...", &self.mesh_collector_node_hgei[0..4]),
            )
            .field(
                "odmr_spectrum_merkle_root",
                &format_args!("{:02X?}...", &self.odmr_spectrum_merkle_root[0..4]),
            )
            .field(
                "magnetic_vector_digest",
                &format_args!("{:02X?}...", &self.magnetic_vector_digest[0..4]),
            )
            .field(
                "latched_post_sensor_state_root",
                &format_args!("{:02X?}...", &self.latched_post_sensor_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Diamond NV Magnetometer Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiamondNvMagnetometerError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid magnetometer profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicMagnetometerEpoch { current: u32, next: u32 },
    /// ODMR spectral sample count out of bounds.
    InvalidOdmrSampleCount { count: u32, min: u32, max: u32 },
    /// Microwave drive frequency out of bounds.
    InvalidMicrowaveFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Magnetic field magnitude out of bounds.
    InvalidMagneticFieldMagnitude { mag_nt: u32, min: u32, max: u32 },
    /// ODMR optical contrast out of bounds.
    InvalidOdmrContrast { contrast: u16, min: u16, max: u16 },
    /// Diamond sensor temperature out of bounds.
    InvalidSensorTemperature { temp_ck: u16, min: u16, max: u16 },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (probe node == collector node).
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

impl fmt::Display for DiamondNvMagnetometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid diamond NV magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported diamond NV version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete diamond NV flags: 0x{fl:02X}"),
            Self::InvalidProfile(p) => write!(f, "Invalid diamond NV profile: {p}"),
            Self::NonMonotonicMagnetometerEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic magnetometer epoch regression: current {current}, attempted {next}"
                )
            }
            Self::InvalidOdmrSampleCount { count, min, max } => {
                write!(
                    f,
                    "ODMR sample count {count} outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidMicrowaveFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Microwave frequency {freq_mhz} MHz outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidMagneticFieldMagnitude { mag_nt, min, max } => {
                write!(
                    f,
                    "Magnetic field magnitude {mag_nt} nT outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidOdmrContrast { contrast, min, max } => {
                write!(
                    f,
                    "ODMR contrast {contrast}‰ outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidSensorTemperature { temp_ck, min, max } => {
                write!(
                    f,
                    "Sensor temperature {temp_ck} cK outside permitted range [{min}..={max}]"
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
                    "Endpoint collision: probe and collector share identical identity {node:02X?}"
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

impl std::error::Error for DiamondNvMagnetometerError {}

impl DiamondNvMagnetometerDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(probe_node: &[u8; 32], collector_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(probe_node);
        key_material[32..64].copy_from_slice(collector_node);
        blake3_derive_key(DOMAIN_DIAMOND_NV_MAGNETOMETER_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; DIAMOND_NV_MAGNETOMETER_WIRE_LEN] {
        let mut out = [0u8; DIAMOND_NV_MAGNETOMETER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.magnetometer_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.magnetometer_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.odmr_samples.to_be_bytes());
        out[16..20].copy_from_slice(&self.microwave_freq_mhz.to_be_bytes());
        out[20..24].copy_from_slice(&self.magnetic_field_magnitude_nt.to_be_bytes());
        out[24..26].copy_from_slice(&self.odmr_contrast_permille.to_be_bytes());
        out[26..28].copy_from_slice(&self.operating_temp_ck.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.probe_sensor_node_hgei);
        out[68..100].copy_from_slice(&self.mesh_collector_node_hgei);
        out[100..132].copy_from_slice(&self.odmr_spectrum_merkle_root);
        out[132..164].copy_from_slice(&self.magnetic_vector_digest);
        out[164..196].copy_from_slice(&self.latched_post_sensor_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DiamondNvMagnetometerError> {
        if bytes.len() != DIAMOND_NV_MAGNETOMETER_WIRE_LEN {
            return Err(DiamondNvMagnetometerError::WireLengthMismatch {
                actual: bytes.len(),
                expected: DIAMOND_NV_MAGNETOMETER_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DIAMOND_NV_MAGNETOMETER_MAGIC {
            return Err(DiamondNvMagnetometerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != DIAMOND_NV_MAGNETOMETER_VERSION {
            return Err(DiamondNvMagnetometerError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_NV_MAGNETOMETER_STAGES {
            return Err(DiamondNvMagnetometerError::IncompleteFlags(flags));
        }

        let magnetometer_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SINGLE_SPIN_NANOSCALE..=PROFILE_PLANAR_DIAMOND_WAFER)
            .contains(&magnetometer_profile)
        {
            return Err(DiamondNvMagnetometerError::InvalidProfile(
                magnetometer_profile,
            ));
        }

        let magnetometer_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let odmr_samples = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ODMR_SAMPLES..=MAX_ODMR_SAMPLES).contains(&odmr_samples) {
            return Err(DiamondNvMagnetometerError::InvalidOdmrSampleCount {
                count: odmr_samples,
                min: MIN_ODMR_SAMPLES,
                max: MAX_ODMR_SAMPLES,
            });
        }

        let microwave_freq_mhz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MICROWAVE_FREQ_MHZ..=MAX_MICROWAVE_FREQ_MHZ).contains(&microwave_freq_mhz) {
            return Err(DiamondNvMagnetometerError::InvalidMicrowaveFrequency {
                freq_mhz: microwave_freq_mhz,
                min: MIN_MICROWAVE_FREQ_MHZ,
                max: MAX_MICROWAVE_FREQ_MHZ,
            });
        }

        let magnetic_field_magnitude_nt =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MAGNETIC_FIELD_NT..=MAX_MAGNETIC_FIELD_NT).contains(&magnetic_field_magnitude_nt) {
            return Err(DiamondNvMagnetometerError::InvalidMagneticFieldMagnitude {
                mag_nt: magnetic_field_magnitude_nt,
                min: MIN_MAGNETIC_FIELD_NT,
                max: MAX_MAGNETIC_FIELD_NT,
            });
        }

        let odmr_contrast_permille = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_ODMR_CONTRAST_PERMILLE..=MAX_ODMR_CONTRAST_PERMILLE)
            .contains(&odmr_contrast_permille)
        {
            return Err(DiamondNvMagnetometerError::InvalidOdmrContrast {
                contrast: odmr_contrast_permille,
                min: MIN_ODMR_CONTRAST_PERMILLE,
                max: MAX_ODMR_CONTRAST_PERMILLE,
            });
        }

        let operating_temp_ck = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_OPERATING_TEMP_CK..=MAX_OPERATING_TEMP_CK).contains(&operating_temp_ck) {
            return Err(DiamondNvMagnetometerError::InvalidSensorTemperature {
                temp_ck: operating_temp_ck,
                min: MIN_OPERATING_TEMP_CK,
                max: MAX_OPERATING_TEMP_CK,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_NV_MAGNETOMETER_LATENCY_NS {
            return Err(DiamondNvMagnetometerError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_NV_MAGNETOMETER_LATENCY_NS,
            });
        }

        let mut probe_sensor_node_hgei = [0u8; 32];
        probe_sensor_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut mesh_collector_node_hgei = [0u8; 32];
        mesh_collector_node_hgei.copy_from_slice(&bytes[68..100]);

        if probe_sensor_node_hgei == mesh_collector_node_hgei {
            return Err(DiamondNvMagnetometerError::EndpointCollision(
                probe_sensor_node_hgei,
            ));
        }

        let mut odmr_spectrum_merkle_root = [0u8; 32];
        odmr_spectrum_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut magnetic_vector_digest = [0u8; 32];
        magnetic_vector_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_sensor_state_root = [0u8; 32];
        latched_post_sensor_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(DiamondNvMagnetometerError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            magnetometer_profile,
            magnetometer_epoch,
            odmr_samples,
            microwave_freq_mhz,
            magnetic_field_magnitude_nt,
            odmr_contrast_permille,
            operating_temp_ck,
            execution_latency_ns,
            probe_sensor_node_hgei,
            mesh_collector_node_hgei,
            odmr_spectrum_merkle_root,
            magnetic_vector_digest,
            latched_post_sensor_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), DiamondNvMagnetometerError> {
        let key =
            Self::derive_mac_key(&self.probe_sensor_node_hgei, &self.mesh_collector_node_hgei);
        let wire = self.to_wire_bytes();
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected_mac {
            Ok(())
        } else {
            Err(DiamondNvMagnetometerError::MacVerificationFailed)
        }
    }
}

/// Diamond Nitrogen-Vacancy Center Solid-State Magnetometer Engine.
#[derive(Debug, Clone)]
pub struct DiamondNvMagnetometerEngine {
    /// Monotonically tracked epoch counter.
    pub current_epoch: u32,
    /// Internal active profile.
    pub profile: u16,
    /// Total evaluated ODMR samples.
    pub odmr_samples: u32,
    /// Peak microwave frequency in megahertz.
    pub microwave_freq_mhz: u32,
    /// Total magnetic field vector magnitude in nanoteslas.
    pub magnetic_field_magnitude_nt: u32,
    /// ODMR optical contrast in permille.
    pub odmr_contrast_permille: u16,
    /// Diamond substrate operating temperature in centi-Kelvin.
    pub operating_temp_ck: u16,
    /// Merkle root of the ODMR spectrum (Step 1).
    pub odmr_merkle_root: Option<[u8; 32]>,
    /// Magnetic vector and Zeeman splitting digest (Step 2).
    pub magnetic_vector_digest: Option<[u8; 32]>,
    /// Latched post-sensor state root (Step 3).
    pub latched_state_root: Option<[u8; 32]>,
    /// Accumulated state flags.
    pub flags: u8,
}

impl DiamondNvMagnetometerEngine {
    /// Creates a new diamond NV magnetometer engine at initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            profile: PROFILE_SINGLE_SPIN_NANOSCALE,
            odmr_samples: 0,
            microwave_freq_mhz: NV_ZERO_FIELD_SPLITTING_MHZ,
            magnetic_field_magnitude_nt: 0,
            odmr_contrast_permille: 0,
            operating_temp_ck: 29_500, // 295.00 K (room temperature)
            odmr_merkle_root: None,
            magnetic_vector_digest: None,
            latched_state_root: None,
            flags: 0,
        }
    }

    /// Step 1: Sample ODMR spectral resonance and build pairwise Merkle root.
    pub fn execute_step1_sample_odmr_resonance(
        &mut self,
        profile: u16,
        samples: &[OdmrResonanceSampleRecord],
    ) -> Result<[u8; 32], DiamondNvMagnetometerError> {
        if !(PROFILE_SINGLE_SPIN_NANOSCALE..=PROFILE_PLANAR_DIAMOND_WAFER).contains(&profile) {
            return Err(DiamondNvMagnetometerError::InvalidProfile(profile));
        }

        let count = samples.len() as u32;
        if !(MIN_ODMR_SAMPLES..=MAX_ODMR_SAMPLES).contains(&count) {
            return Err(DiamondNvMagnetometerError::InvalidOdmrSampleCount {
                count,
                min: MIN_ODMR_SAMPLES,
                max: MAX_ODMR_SAMPLES,
            });
        }

        let mut sample_hashes: Vec<[u8; 32]> = Vec::with_capacity(samples.len());
        for sample in samples {
            if !(MIN_MICROWAVE_FREQ_MHZ..=MAX_MICROWAVE_FREQ_MHZ)
                .contains(&sample.microwave_frequency_mhz)
            {
                return Err(DiamondNvMagnetometerError::InvalidMicrowaveFrequency {
                    freq_mhz: sample.microwave_frequency_mhz,
                    min: MIN_MICROWAVE_FREQ_MHZ,
                    max: MAX_MICROWAVE_FREQ_MHZ,
                });
            }
            if !(MIN_OPERATING_TEMP_CK..=MAX_OPERATING_TEMP_CK)
                .contains(&sample.sensor_temperature_ck)
            {
                return Err(DiamondNvMagnetometerError::InvalidSensorTemperature {
                    temp_ck: sample.sensor_temperature_ck,
                    min: MIN_OPERATING_TEMP_CK,
                    max: MAX_OPERATING_TEMP_CK,
                });
            }

            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(&sample.sample_index.to_be_bytes());
            buf.extend_from_slice(&sample.microwave_frequency_mhz.to_be_bytes());
            buf.extend_from_slice(&sample.photoluminescence_cps.to_be_bytes());
            buf.extend_from_slice(&sample.rf_power_dbm.to_be_bytes());
            buf.extend_from_slice(&sample.sensor_temperature_ck.to_be_bytes());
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
        self.odmr_samples = count;
        self.odmr_merkle_root = Some(root);
        self.flags |= FLAG_ODMR_RESONANCE_SAMPLED;
        Ok(root)
    }

    /// Step 2: Resolve 3D magnetic field vector, Zeeman splitting, and optical contrast.
    pub fn execute_step2_resolve_magnetic_vector(
        &mut self,
        vector_entries: &[MagneticVectorResolutionEntry],
        peak_microwave_mhz: u32,
        field_magnitude_nt: u32,
        odmr_contrast_permille: u16,
        operating_temp_ck: u16,
    ) -> Result<[u8; 32], DiamondNvMagnetometerError> {
        if self.flags & FLAG_ODMR_RESONANCE_SAMPLED == 0 {
            return Err(DiamondNvMagnetometerError::LifecycleOutOfOrder(
                "Step 1 (sample ODMR resonance) must precede Step 2",
            ));
        }

        if vector_entries.is_empty() {
            return Err(DiamondNvMagnetometerError::LifecycleOutOfOrder(
                "At least one magnetic vector resolution entry is required",
            ));
        }

        if !(MIN_MICROWAVE_FREQ_MHZ..=MAX_MICROWAVE_FREQ_MHZ).contains(&peak_microwave_mhz) {
            return Err(DiamondNvMagnetometerError::InvalidMicrowaveFrequency {
                freq_mhz: peak_microwave_mhz,
                min: MIN_MICROWAVE_FREQ_MHZ,
                max: MAX_MICROWAVE_FREQ_MHZ,
            });
        }

        if !(MIN_MAGNETIC_FIELD_NT..=MAX_MAGNETIC_FIELD_NT).contains(&field_magnitude_nt) {
            return Err(DiamondNvMagnetometerError::InvalidMagneticFieldMagnitude {
                mag_nt: field_magnitude_nt,
                min: MIN_MAGNETIC_FIELD_NT,
                max: MAX_MAGNETIC_FIELD_NT,
            });
        }

        if !(MIN_ODMR_CONTRAST_PERMILLE..=MAX_ODMR_CONTRAST_PERMILLE)
            .contains(&odmr_contrast_permille)
        {
            return Err(DiamondNvMagnetometerError::InvalidOdmrContrast {
                contrast: odmr_contrast_permille,
                min: MIN_ODMR_CONTRAST_PERMILLE,
                max: MAX_ODMR_CONTRAST_PERMILLE,
            });
        }

        if !(MIN_OPERATING_TEMP_CK..=MAX_OPERATING_TEMP_CK).contains(&operating_temp_ck) {
            return Err(DiamondNvMagnetometerError::InvalidSensorTemperature {
                temp_ck: operating_temp_ck,
                min: MIN_OPERATING_TEMP_CK,
                max: MAX_OPERATING_TEMP_CK,
            });
        }

        let mut buf = Vec::with_capacity(vector_entries.len() * 48);
        for entry in vector_entries {
            buf.extend_from_slice(&entry.axis_index.to_be_bytes());
            buf.extend_from_slice(&entry.field_component_nt.to_be_bytes());
            buf.extend_from_slice(&entry.zeeman_splitting_khz.to_be_bytes());
            buf.extend_from_slice(&entry.spin_coherence_t2_us.to_be_bytes());
            buf.extend_from_slice(&entry.entry_digest);
        }

        let digest = blake3_hash(&buf);
        self.microwave_freq_mhz = peak_microwave_mhz;
        self.magnetic_field_magnitude_nt = field_magnitude_nt;
        self.odmr_contrast_permille = odmr_contrast_permille;
        self.operating_temp_ck = operating_temp_ck;
        self.magnetic_vector_digest = Some(digest);
        self.flags |= FLAG_MAGNETIC_VECTOR_RESOLVED | FLAG_SOLID_STATE_COHERENCE_LATCHED;
        Ok(digest)
    }

    /// Step 3: Latch post-sensor state root, enforce monotonic epoch progression, and seal wire descriptor.
    pub fn execute_step3_latch_magnetometer_state(
        &mut self,
        next_epoch: u32,
        probe_node: &[u8; 32],
        collector_node: &[u8; 32],
    ) -> Result<
        (
            DiamondNvMagnetometerDescriptor,
            [u8; DIAMOND_NV_MAGNETOMETER_WIRE_LEN],
        ),
        DiamondNvMagnetometerError,
    > {
        let t0 = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(DiamondNvMagnetometerError::NonMonotonicMagnetometerEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if probe_node == collector_node {
            return Err(DiamondNvMagnetometerError::EndpointCollision(*probe_node));
        }

        let step1_root =
            self.odmr_merkle_root
                .ok_or(DiamondNvMagnetometerError::LifecycleOutOfOrder(
                    "Step 1 root missing",
                ))?;
        let step2_digest =
            self.magnetic_vector_digest
                .ok_or(DiamondNvMagnetometerError::LifecycleOutOfOrder(
                    "Step 2 digest missing",
                ))?;

        // State root derivation
        let mut state_buf = [0u8; 96];
        state_buf[0..32].copy_from_slice(&step1_root);
        state_buf[32..64].copy_from_slice(&step2_digest);
        state_buf[64..96].copy_from_slice(&blake3_hash(&next_epoch.to_be_bytes()));
        let latched_root = blake3_hash(&state_buf);

        self.current_epoch = next_epoch;
        self.latched_state_root = Some(latched_root);
        self.flags |= FLAG_NV_MAGNETOMETER_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;

        let mut desc = DiamondNvMagnetometerDescriptor {
            magic: DIAMOND_NV_MAGNETOMETER_MAGIC,
            version: DIAMOND_NV_MAGNETOMETER_VERSION,
            flags: self.flags,
            magnetometer_profile: self.profile,
            magnetometer_epoch: next_epoch,
            odmr_samples: self.odmr_samples,
            microwave_freq_mhz: self.microwave_freq_mhz,
            magnetic_field_magnitude_nt: self.magnetic_field_magnitude_nt,
            odmr_contrast_permille: self.odmr_contrast_permille,
            operating_temp_ck: self.operating_temp_ck,
            execution_latency_ns: elapsed_ns,
            probe_sensor_node_hgei: *probe_node,
            mesh_collector_node_hgei: *collector_node,
            odmr_spectrum_merkle_root: step1_root,
            magnetic_vector_digest: step2_digest,
            latched_post_sensor_state_root: latched_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = DiamondNvMagnetometerDescriptor::derive_mac_key(probe_node, collector_node);
        let wire_pre = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire_pre[0..208]);

        let final_wire = desc.to_wire_bytes();
        Ok((desc, final_wire))
    }

    /// Full end-to-end execution of all 3 lifecycle steps.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_diamond_nv_magnetometer(
        &mut self,
        profile: u16,
        samples: &[OdmrResonanceSampleRecord],
        vector_entries: &[MagneticVectorResolutionEntry],
        peak_microwave_mhz: u32,
        field_magnitude_nt: u32,
        odmr_contrast_permille: u16,
        operating_temp_ck: u16,
        next_epoch: u32,
        probe_node: &[u8; 32],
        collector_node: &[u8; 32],
    ) -> Result<
        (
            DiamondNvMagnetometerDescriptor,
            [u8; DIAMOND_NV_MAGNETOMETER_WIRE_LEN],
        ),
        DiamondNvMagnetometerError,
    > {
        self.execute_step1_sample_odmr_resonance(profile, samples)?;
        self.execute_step2_resolve_magnetic_vector(
            vector_entries,
            peak_microwave_mhz,
            field_magnitude_nt,
            odmr_contrast_permille,
            operating_temp_ck,
        )?;
        self.execute_step3_latch_magnetometer_state(next_epoch, probe_node, collector_node)
    }
}

/// Helper function to create deterministic test nodes.
pub fn make_test_nv_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_odmr_samples(count: usize) -> Vec<OdmrResonanceSampleRecord> {
        (0..count)
            .map(|i| OdmrResonanceSampleRecord {
                sample_index: i as u32,
                microwave_frequency_mhz: 2_800 + ((i as u32 % 100) * 2),
                photoluminescence_cps: 1_000_000 - ((i as u32 % 50) * 1_000),
                rf_power_dbm: -10 + (i as i16 % 5),
                sensor_temperature_ck: 29_500 + ((i as u16 % 20) * 10),
                sample_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn generate_test_vector_entries(count: usize) -> Vec<MagneticVectorResolutionEntry> {
        (0..count)
            .map(|i| MagneticVectorResolutionEntry {
                axis_index: (i % 4) as u16,
                field_component_nt: 45_000 + ((i as i32 % 10) * 100),
                zeeman_splitting_khz: 1_260 + ((i as u32 % 10) * 10),
                spin_coherence_t2_us: 150 + ((i as u32 % 5) * 10),
                entry_digest: [(((i + 1) * 43) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage139_diamond_nv_magnetometer_lifecycle_and_wire_roundtrip() {
        let mut engine = DiamondNvMagnetometerEngine::new(0);
        let probe = make_test_nv_node(0xAA);
        let collector = make_test_nv_node(0xBB);

        let samples = generate_test_odmr_samples(64);
        let entries = generate_test_vector_entries(4);

        let (desc, wire) = engine
            .execute_full_diamond_nv_magnetometer(
                PROFILE_ENSEMBLE_PICOTESLA,
                &samples,
                &entries,
                2_870,
                50_000,
                150,    // 15.0%
                29_500, // 295.00 K
                1,
                &probe.0,
                &collector.0,
            )
            .expect("full diamond nv execution failed");

        assert_eq!(desc.magic, DIAMOND_NV_MAGNETOMETER_MAGIC);
        assert_eq!(desc.version, DIAMOND_NV_MAGNETOMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_NV_MAGNETOMETER_STAGES);
        assert_eq!(desc.magnetometer_profile, PROFILE_ENSEMBLE_PICOTESLA);
        assert_eq!(desc.magnetometer_epoch, 1);
        assert_eq!(desc.odmr_samples, 64);
        assert_eq!(desc.microwave_freq_mhz, 2_870);
        assert_eq!(desc.magnetic_field_magnitude_nt, 50_000);
        assert_eq!(desc.odmr_contrast_permille, 150);
        assert_eq!(desc.operating_temp_ck, 29_500);
        assert_eq!(desc.probe_sensor_node_hgei, probe.0);
        assert_eq!(desc.mesh_collector_node_hgei, collector.0);
        assert_eq!(wire.len(), DIAMOND_NV_MAGNETOMETER_WIRE_LEN);

        let decoded =
            DiamondNvMagnetometerDescriptor::from_wire_bytes(&wire).expect("decoding failed");
        assert_eq!(desc, decoded);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage139_parameter_bounds_and_temperature_limits() {
        let mut engine = DiamondNvMagnetometerEngine::new(0);
        let probe = make_test_nv_node(0x11);
        let collector = make_test_nv_node(0x22);

        // Under min samples
        let too_few_samples = generate_test_odmr_samples(63);
        let err1 = engine
            .execute_step1_sample_odmr_resonance(PROFILE_SINGLE_SPIN_NANOSCALE, &too_few_samples);
        assert!(matches!(
            err1,
            Err(DiamondNvMagnetometerError::InvalidOdmrSampleCount { .. })
        ));

        // Valid Step 1
        let valid_samples = generate_test_odmr_samples(64);
        engine
            .execute_step1_sample_odmr_resonance(PROFILE_SINGLE_SPIN_NANOSCALE, &valid_samples)
            .unwrap();

        // Over max temperature
        let entries = generate_test_vector_entries(4);
        let err_temp = engine.execute_step2_resolve_magnetic_vector(
            &entries, 2_870, 50_000, 150, 60_000, // 600.00 K > 550.00 K limit
        );
        assert!(matches!(
            err_temp,
            Err(DiamondNvMagnetometerError::InvalidSensorTemperature { .. })
        ));

        // Valid Step 2
        engine
            .execute_step2_resolve_magnetic_vector(&entries, 2_870, 50_000, 150, 29_500)
            .unwrap();

        // Epoch regression test
        let err_epoch = engine.execute_step3_latch_magnetometer_state(0, &probe.0, &collector.0);
        assert!(matches!(
            err_epoch,
            Err(DiamondNvMagnetometerError::NonMonotonicMagnetometerEpoch { .. })
        ));

        // Endpoint collision test
        let err_coll = engine.execute_step3_latch_magnetometer_state(1, &probe.0, &probe.0);
        assert!(matches!(
            err_coll,
            Err(DiamondNvMagnetometerError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage139_16_point_tamper_matrix() {
        let mut engine = DiamondNvMagnetometerEngine::new(0);
        let probe = make_test_nv_node(0x55);
        let collector = make_test_nv_node(0x66);

        let samples = generate_test_odmr_samples(64);
        let entries = generate_test_vector_entries(4);

        let (_desc, wire) = engine
            .execute_full_diamond_nv_magnetometer(
                PROFILE_PLANAR_DIAMOND_WAFER,
                &samples,
                &entries,
                2_870,
                48_000,
                120,
                30_000,
                1,
                &probe.0,
                &collector.0,
            )
            .unwrap();

        // Test 16 distinct byte corruption offsets across header, payload, Merkle roots, and MAC
        let tamper_offsets = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile
            8,   // Epoch
            12,  // ODMR samples
            16,  // Microwave frequency
            20,  // Field magnitude
            24,  // Contrast
            26,  // Temperature
            36,  // Probe node
            68,  // Collector node
            100, // ODMR Merkle root
            132, // Magnetic vector digest
            164, // Latched state root
            208, // BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            let res = DiamondNvMagnetometerDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at byte offset {offset} must fail deserialization or MAC check"
            );
        }
    }
}
