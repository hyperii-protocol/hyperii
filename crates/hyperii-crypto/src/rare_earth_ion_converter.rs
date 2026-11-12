#![forbid(unsafe_code)]
//! # Stage 155: Quantum Rare-Earth Ion (Er³⁺/Yb³⁺:YSO) Optical Quantum Frequency Converter & Long-Lived Nuclear Spin Memory Engine
//!
//! Master Specification Chapter 4, 135, Table 12.17 (`CONF-137`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements rare-earth-ion-doped solid-state crystal quantum frequency converters and ultra-long-coherence
//! optical quantum memories ($\text{Er}^{3+}$, $\text{Yb}^{3+}$, $\text{Eu}^{3+}$, $\text{Pr}^{3+}$ in
//! $\text{Y}_2\text{SiO}_5$ / YSO and $\text{LiNbO}_3$). Leverages atomic frequency comb (AFC) optical storage,
//! zero first-order Zeeman (ZEFOZ) clock transitions, and narrow optical homogeneous transitions to provide
//! telecom C-band ($1.536\text{ }\mu\text{m}$) quantum repeaters, microwave-to-telecom state conversion, and
//! minutes-scale nuclear spin memory backbones. Enforces optical transition wavelengths
//! ($500{,}000..=1{,}650{,}000\text{ pm}$), evaluated crystal site channels ($16..=4{,}096$), homogeneous
//! linewidths ($1..=5{,}000\text{ kHz}$), nuclear spin coherence lifetimes $T_2$ ($10..=600{,}000\text{ ms}$),
//! optical conversion efficiencies ($200..=990\text{ \textperthousand}$), AFC storage fidelities
//! ($900..=999\text{ \textperthousand}$), magnetic bias fields ($10..=5{,}000\text{ mT}$), strictly monotonic
//! epoch progression, and canonical 240-byte wire descriptors (`HREI`) authenticated under domain
//! `HYPERII-V3-RARE-EARTH-ION-CONVERTER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 155 Rare-Earth Ion Converter Engine.
pub const DOMAIN_RARE_EARTH_ION_CONVERTER_STR: &str = "HYPERII-V3-RARE-EARTH-ION-CONVERTER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_RARE_EARTH_ION_CONVERTER: &[u8] = b"HYPERII-V3-RARE-EARTH-ION-CONVERTER-V1";

/// 4-byte wire magic `HREI` (`[0x48, 0x52, 0x45, 0x49]`).
pub const RARE_EARTH_ION_CONVERTER_MAGIC: [u8; 4] = [0x48, 0x52, 0x45, 0x49];

/// Canonical wire length for `RareEarthIonConverterDescriptor` (240 bytes).
pub const RARE_EARTH_ION_CONVERTER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const RARE_EARTH_ION_CONVERTER_VERSION: u8 = 1;

/// Stage flag bit 0: Crystal channel absorption and ZEFOZ magnetic bias calibrated.
pub const FLAG_ION_CRYSTAL_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Atomic frequency comb (AFC) storage and quantum frequency conversion resolved.
pub const FLAG_QUANTUM_CONVERSION_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Rare-earth ion memory state latched and epoch progression verified.
pub const FLAG_ION_CONVERTER_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Rare-earth ion converter wire descriptor sealed.
pub const FLAG_ION_CONVERTER_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_ION_CONVERTER_STAGES: u8 = FLAG_ION_CRYSTAL_CALIBRATED
    | FLAG_QUANTUM_CONVERSION_RESOLVED
    | FLAG_ION_CONVERTER_STATE_LATCHED
    | FLAG_ION_CONVERTER_DESCRIPTOR_SEALED;

/// Profile 1: Erbium (Er3+:YSO) Telecom C-Band Direct Optical Repeater Interface (1536 nm).
pub const PROFILE_ERBIUM_YSO_TELECOM_C_BAND: u16 = 1;
/// Profile 2: Ytterbium (Yb3+:YSO) Clock-Transition Hyperfine Nuclear Memory (979 nm).
pub const PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY: u16 = 2;
/// Profile 3: Europium (Eu3+:YSO) ZEFOZ Extended Hours-Scale Storage Lattice (580 nm).
pub const PROFILE_EUROPIUM_YSO_ZEFOZ_LONG_LIVED: u16 = 3;
/// Profile 4: Praseodymium (Pr3+:YSO) High-Efficiency AFC Quantum Transceiver (606 nm).
pub const PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING: u16 = 4;

/// Minimum allowable evaluated ion crystal channels (`16` channels).
pub const MIN_ION_CRYSTAL_SITES: u32 = 16;
/// Maximum allowable evaluated ion crystal channels (`4,096` channels).
pub const MAX_ION_CRYSTAL_SITES: u32 = 4_096;

/// Minimum optical transition wavelength in picometers (`500,000 pm` = `500 nm`).
pub const MIN_ION_WAVELENGTH_PM: u32 = 500_000;
/// Maximum optical transition wavelength in picometers (`1,650,000 pm` = `1,650 nm`).
pub const MAX_ION_WAVELENGTH_PM: u32 = 1_650_000;

/// Minimum optical homogeneous linewidth in kilohertz (`1 kHz`).
pub const MIN_HOMOGENEOUS_LINEWIDTH_KHZ: u32 = 1;
/// Maximum optical homogeneous linewidth in kilohertz (`5,000 kHz` = `5 MHz`).
pub const MAX_HOMOGENEOUS_LINEWIDTH_KHZ: u32 = 5_000;

/// Minimum nuclear spin coherence lifetime $T_2$ in milliseconds (`10 ms`).
pub const MIN_NUCLEAR_SPIN_T2_MS: u32 = 10;
/// Maximum nuclear spin coherence lifetime $T_2$ in milliseconds (`600,000 ms` = `10 minutes`).
pub const MAX_NUCLEAR_SPIN_T2_MS: u32 = 600_000;

/// Minimum optical quantum conversion efficiency in permille (`200` = `20.0%`).
pub const MIN_REI_CONVERSION_EFFICIENCY_PERMILLE: u32 = 200;
/// Maximum optical quantum conversion efficiency in permille (`990` = `99.0%`).
pub const MAX_REI_CONVERSION_EFFICIENCY_PERMILLE: u32 = 990;

/// Minimum AFC optical storage fidelity in permille (`900` = `90.0%`).
pub const MIN_STORAGE_FIDELITY_PERMILLE: u32 = 900;
/// Maximum AFC optical storage fidelity in permille (`999` = `99.9%`).
pub const MAX_STORAGE_FIDELITY_PERMILLE: u32 = 999;

/// Minimum cryogenic magnetic bias field in milliteslas (`10 mT`).
pub const MIN_MAGNETIC_BIAS_MT: u32 = 10;
/// Maximum cryogenic magnetic bias field in milliteslas (`5,000 mT` = `5.0 T`).
pub const MAX_MAGNETIC_BIAS_MT: u32 = 5_000;

/// Maximum execution latency SLO for ion converter lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_ION_CONVERTER_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual rare-earth ion doped crystal channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RareEarthIonCalibrationEntry {
    /// Zero-based crystal channel index ($0..=4{,}095$).
    pub channel_index: u32,
    /// Optical transition wavelength in picometers ($500{,}000..=1{,}650{,}000\text{ pm}$).
    pub optical_wavelength_pm: u32,
    /// Optical homogeneous linewidth in kilohertz ($1..=5{,}000\text{ kHz}$).
    pub homogeneous_linewidth_khz: u32,
    /// Applied cryogenic magnetic bias field in milliteslas ($10..=5{,}000\text{ mT}$).
    pub magnetic_bias_mt: u32,
    /// Optical absorption optical depth (OD) in centi-OD ($10..=2{,}000\text{ cOD}$).
    pub absorption_depth_cod: u32,
    /// Channel-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from atomic frequency comb (AFC) storage and quantum frequency conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IonSpectroscopyTelemetryEntry {
    /// Zero-based telemetry sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Nuclear spin coherence lifetime $T_2$ in milliseconds ($10..=600{,}000\text{ ms}$).
    pub nuclear_spin_t2_ms: u32,
    /// Optical quantum conversion efficiency in permille ($200..=990\text{ \textperthousand}$).
    pub conversion_efficiency_permille: u32,
    /// AFC optical storage state fidelity in permille ($900..=999\text{ \textperthousand}$).
    pub storage_fidelity_permille: u32,
    /// Single-photon readout signal-to-noise ratio in centibels ($150..=800\text{ cB}$).
    pub readout_snr_cb: u16,
    /// Spectral hole burning contrast in permille ($500..=1{,}000\text{ \textperthousand}$).
    pub hole_burning_contrast_permille: u16,
}

/// Canonical 240-byte wire descriptor for Stage 155 Rare-Earth Ion Converter Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RareEarthIonConverterDescriptor {
    /// Magic identifier bytes (`HREI` = `[0x48, 0x52, 0x45, 0x49]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Rare-earth ion dopant profile (`PROFILE_*`, 1..=4).
    pub ion_profile: u16,
    /// Strictly monotonic ion converter epoch counter ($E_{i+1} > E_i$).
    pub ion_epoch: u32,
    /// Total evaluated crystal site channels ($16..=4{,}096$).
    pub site_count: u32,
    /// Optical transition wavelength in picometers ($500{,}000..=1{,}650{,}000\text{ pm}$).
    pub optical_wavelength_pm: u32,
    /// Optical homogeneous linewidth in kilohertz ($1..=5{,}000\text{ kHz}$).
    pub homogeneous_linewidth_khz: u32,
    /// Nuclear spin coherence lifetime $T_2$ in milliseconds ($10..=600{,}000\text{ ms}$).
    pub nuclear_spin_t2_ms: u32,
    /// Optical quantum conversion efficiency in permille ($200..=990\text{ \textperthousand}$).
    pub conversion_efficiency_permille: u32,
    /// AFC optical storage state fidelity in permille ($900..=999\text{ \textperthousand}$).
    pub storage_fidelity_permille: u32,
    /// Applied cryogenic magnetic bias field in milliteslas ($10..=5{,}000\text{ mT}$).
    pub magnetic_bias_mt: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master rare-earth crystal node.
    pub crystal_master_node_hgei: [u8; 32],
    /// HGEI identity of the target optical quantum repeater node.
    pub target_repeater_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all crystal channel calibration records.
    pub crystal_channels_merkle_root: [u8; 32],
    /// Digest over all AFC spectroscopy telemetry entries.
    pub spectroscopy_telemetry_digest: [u8; 32],
    /// Latched post-converter state root binding previous epoch and current telemetry.
    pub latched_post_converter_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for RareEarthIonConverterDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RareEarthIonConverterDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("ion_profile", &self.ion_profile)
            .field("ion_epoch", &self.ion_epoch)
            .field("site_count", &self.site_count)
            .field("optical_wavelength_pm", &self.optical_wavelength_pm)
            .field("homogeneous_linewidth_khz", &self.homogeneous_linewidth_khz)
            .field("nuclear_spin_t2_ms", &self.nuclear_spin_t2_ms)
            .field(
                "conversion_efficiency_permille",
                &self.conversion_efficiency_permille,
            )
            .field("storage_fidelity_permille", &self.storage_fidelity_permille)
            .field("magnetic_bias_mt", &self.magnetic_bias_mt)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "crystal_master_node_hgei",
                &format_args!("{:02x?}...", &self.crystal_master_node_hgei[..8]),
            )
            .field(
                "target_repeater_node_hgei",
                &format_args!("{:02x?}...", &self.target_repeater_node_hgei[..8]),
            )
            .field(
                "crystal_channels_merkle_root",
                &format_args!("{:02x?}...", &self.crystal_channels_merkle_root[..8]),
            )
            .field(
                "spectroscopy_telemetry_digest",
                &format_args!("{:02x?}...", &self.spectroscopy_telemetry_digest[..8]),
            )
            .field(
                "latched_post_converter_state_root",
                &format_args!("{:02x?}...", &self.latched_post_converter_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 155 Rare-Earth Ion Converter operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RareEarthIonConverterError {
    /// Wire magic bytes did not match `HREI`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized rare-earth ion profile ID.
    UnknownProfile(u16),
    /// Crystal site count was outside permissible bounds.
    InvalidSiteCount { count: u32, min: u32, max: u32 },
    /// Optical transition wavelength outside allowable limits.
    InvalidOpticalWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Homogeneous linewidth outside permissible bounds.
    InvalidHomogeneousLinewidth {
        linewidth_khz: u32,
        min: u32,
        max: u32,
    },
    /// Nuclear spin coherence lifetime T2 was outside allowable bounds.
    InvalidNuclearSpinLifetime { t2_ms: u32, min: u32, max: u32 },
    /// Optical quantum conversion efficiency outside permissible bounds.
    InvalidConversionEfficiency {
        efficiency_permille: u32,
        min: u32,
        max: u32,
    },
    /// AFC storage state fidelity was below required threshold.
    InvalidStorageFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Cryogenic magnetic bias field was outside permissible bounds.
    InvalidMagneticBiasField { bias_mt: u32, min: u32, max: u32 },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Master crystal and target repeater nodes share the same HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    LatencyBudgetExceeded { latency_ns: u64, max_ns: u64 },
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Empty calibration entries slice provided.
    EmptyCalibrationEntries,
    /// Empty telemetry entries slice provided.
    EmptyTelemetryEntries,
}

impl fmt::Display for RareEarthIonConverterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid rare-earth ion magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown rare-earth ion profile: {}", p),
            Self::InvalidSiteCount { count, min, max } => {
                write!(
                    f,
                    "Invalid site count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidOpticalWavelength {
                wavelength_pm,
                min,
                max,
            } => write!(
                f,
                "Invalid optical wavelength: {} pm (valid: {}..={})",
                wavelength_pm, min, max
            ),
            Self::InvalidHomogeneousLinewidth {
                linewidth_khz,
                min,
                max,
            } => write!(
                f,
                "Invalid homogeneous linewidth: {} kHz (valid: {}..={})",
                linewidth_khz, min, max
            ),
            Self::InvalidNuclearSpinLifetime { t2_ms, min, max } => write!(
                f,
                "Invalid nuclear spin T2: {} ms (valid: {}..={})",
                t2_ms, min, max
            ),
            Self::InvalidConversionEfficiency {
                efficiency_permille,
                min,
                max,
            } => write!(
                f,
                "Invalid conversion efficiency: {} permille (valid: {}..={})",
                efficiency_permille, min, max
            ),
            Self::InvalidStorageFidelity {
                fidelity_permille,
                min,
                max,
            } => write!(
                f,
                "Invalid storage fidelity: {} permille (valid: {}..={})",
                fidelity_permille, min, max
            ),
            Self::InvalidMagneticBiasField { bias_mt, min, max } => write!(
                f,
                "Invalid magnetic bias field: {} mT (valid: {}..={})",
                bias_mt, min, max
            ),
            Self::NonMonotonicEpoch { previous, offered } => write!(
                f,
                "Non-monotonic epoch: previous {}, offered {}",
                previous, offered
            ),
            Self::EndpointCollision(hgei) => {
                write!(f, "Endpoint collision on HGEI: {:02x?}...", &hgei[..8])
            }
            Self::LatencyBudgetExceeded { latency_ns, max_ns } => write!(
                f,
                "Latency SLO exceeded: {} ns (max {} ns)",
                latency_ns, max_ns
            ),
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => {
                write!(f, "Calibration entries slice must not be empty")
            }
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries slice must not be empty"),
        }
    }
}

impl std::error::Error for RareEarthIonConverterError {}

impl RareEarthIonConverterDescriptor {
    /// Serializes the canonical 240-byte wire descriptor.
    pub fn to_bytes(&self) -> [u8; RARE_EARTH_ION_CONVERTER_WIRE_LEN] {
        let mut buf = [0u8; RARE_EARTH_ION_CONVERTER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.ion_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.ion_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.site_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.optical_wavelength_pm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.homogeneous_linewidth_khz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.nuclear_spin_t2_ms.to_le_bytes());
        buf[28..32].copy_from_slice(&self.conversion_efficiency_permille.to_le_bytes());
        buf[32..36].copy_from_slice(&self.storage_fidelity_permille.to_le_bytes());
        buf[36..40].copy_from_slice(&self.magnetic_bias_mt.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.crystal_master_node_hgei);
        buf[80..112].copy_from_slice(&self.target_repeater_node_hgei);
        buf[112..144].copy_from_slice(&self.crystal_channels_merkle_root);
        buf[144..176].copy_from_slice(&self.spectroscopy_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_converter_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and verifies a 240-byte wire descriptor against the derived MAC key.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, RareEarthIonConverterError> {
        if bytes.len() != RARE_EARTH_ION_CONVERTER_WIRE_LEN {
            return Err(RareEarthIonConverterError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != RARE_EARTH_ION_CONVERTER_MAGIC {
            return Err(RareEarthIonConverterError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != RARE_EARTH_ION_CONVERTER_VERSION {
            return Err(RareEarthIonConverterError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_ION_CONVERTER_STAGES {
            return Err(RareEarthIonConverterError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_ERBIUM_YSO_TELECOM_C_BAND..=PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING)
            .contains(&profile)
        {
            return Err(RareEarthIonConverterError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sites = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ION_CRYSTAL_SITES..=MAX_ION_CRYSTAL_SITES).contains(&sites) {
            return Err(RareEarthIonConverterError::InvalidSiteCount {
                count: sites,
                min: MIN_ION_CRYSTAL_SITES,
                max: MAX_ION_CRYSTAL_SITES,
            });
        }

        let wavelength_pm = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ION_WAVELENGTH_PM..=MAX_ION_WAVELENGTH_PM).contains(&wavelength_pm) {
            return Err(RareEarthIonConverterError::InvalidOpticalWavelength {
                wavelength_pm,
                min: MIN_ION_WAVELENGTH_PM,
                max: MAX_ION_WAVELENGTH_PM,
            });
        }

        let linewidth_khz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HOMOGENEOUS_LINEWIDTH_KHZ..=MAX_HOMOGENEOUS_LINEWIDTH_KHZ).contains(&linewidth_khz)
        {
            return Err(RareEarthIonConverterError::InvalidHomogeneousLinewidth {
                linewidth_khz,
                min: MIN_HOMOGENEOUS_LINEWIDTH_KHZ,
                max: MAX_HOMOGENEOUS_LINEWIDTH_KHZ,
            });
        }

        let t2_ms = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_NUCLEAR_SPIN_T2_MS..=MAX_NUCLEAR_SPIN_T2_MS).contains(&t2_ms) {
            return Err(RareEarthIonConverterError::InvalidNuclearSpinLifetime {
                t2_ms,
                min: MIN_NUCLEAR_SPIN_T2_MS,
                max: MAX_NUCLEAR_SPIN_T2_MS,
            });
        }

        let eff = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_REI_CONVERSION_EFFICIENCY_PERMILLE..=MAX_REI_CONVERSION_EFFICIENCY_PERMILLE)
            .contains(&eff)
        {
            return Err(RareEarthIonConverterError::InvalidConversionEfficiency {
                efficiency_permille: eff,
                min: MIN_REI_CONVERSION_EFFICIENCY_PERMILLE,
                max: MAX_REI_CONVERSION_EFFICIENCY_PERMILLE,
            });
        }

        let fidelity = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_STORAGE_FIDELITY_PERMILLE..=MAX_STORAGE_FIDELITY_PERMILLE).contains(&fidelity) {
            return Err(RareEarthIonConverterError::InvalidStorageFidelity {
                fidelity_permille: fidelity,
                min: MIN_STORAGE_FIDELITY_PERMILLE,
                max: MAX_STORAGE_FIDELITY_PERMILLE,
            });
        }

        let bias_mt = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_MAGNETIC_BIAS_MT..=MAX_MAGNETIC_BIAS_MT).contains(&bias_mt) {
            return Err(RareEarthIonConverterError::InvalidMagneticBiasField {
                bias_mt,
                min: MIN_MAGNETIC_BIAS_MT,
                max: MAX_MAGNETIC_BIAS_MT,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_ION_CONVERTER_LATENCY_NS {
            return Err(RareEarthIonConverterError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_ION_CONVERTER_LATENCY_NS,
            });
        }

        let mut crystal_node = [0u8; 32];
        crystal_node.copy_from_slice(&bytes[48..80]);

        let mut target_node = [0u8; 32];
        target_node.copy_from_slice(&bytes[80..112]);

        if crystal_node == target_node {
            return Err(RareEarthIonConverterError::EndpointCollision(crystal_node));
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
            return Err(RareEarthIonConverterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            ion_profile: profile,
            ion_epoch: epoch,
            site_count: sites,
            optical_wavelength_pm: wavelength_pm,
            homogeneous_linewidth_khz: linewidth_khz,
            nuclear_spin_t2_ms: t2_ms,
            conversion_efficiency_permille: eff,
            storage_fidelity_permille: fidelity,
            magnetic_bias_mt: bias_mt,
            execution_latency_ns: latency_ns,
            crystal_master_node_hgei: crystal_node,
            target_repeater_node_hgei: target_node,
            crystal_channels_merkle_root: merkle_root,
            spectroscopy_telemetry_digest: telemetry_digest,
            latched_post_converter_state_root: state_root,
            mac,
        })
    }
}

/// Stage 155 Rare-Earth Ion Converter Engine coordinator.
pub struct RareEarthIonConverterEngine {
    mac_key: [u8; 32],
}

impl RareEarthIonConverterEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_RARE_EARTH_ION_CONVERTER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Initialize crystal channel absorption, calibrate homogeneous linewidth and ZEFOZ magnetic bias.
    pub fn execute_step1_calibrate_crystal_absorption_and_zefoz(
        &self,
        profile: u16,
        calibrations: &[RareEarthIonCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), RareEarthIonConverterError> {
        if calibrations.is_empty() {
            return Err(RareEarthIonConverterError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_ION_CRYSTAL_SITES..=MAX_ION_CRYSTAL_SITES).contains(&count) {
            return Err(RareEarthIonConverterError::InvalidSiteCount {
                count,
                min: MIN_ION_CRYSTAL_SITES,
                max: MAX_ION_CRYSTAL_SITES,
            });
        }

        if !(PROFILE_ERBIUM_YSO_TELECOM_C_BAND..=PROFILE_PRASEODYMIUM_YSO_SPECTRAL_HOLE_BURNING)
            .contains(&profile)
        {
            return Err(RareEarthIonConverterError::UnknownProfile(profile));
        }

        let mut sum_wavelength: u64 = 0;
        let mut sum_linewidth: u64 = 0;
        let mut sum_bias: u64 = 0;

        for entry in calibrations {
            if !(MIN_ION_WAVELENGTH_PM..=MAX_ION_WAVELENGTH_PM)
                .contains(&entry.optical_wavelength_pm)
            {
                return Err(RareEarthIonConverterError::InvalidOpticalWavelength {
                    wavelength_pm: entry.optical_wavelength_pm,
                    min: MIN_ION_WAVELENGTH_PM,
                    max: MAX_ION_WAVELENGTH_PM,
                });
            }

            if !(MIN_HOMOGENEOUS_LINEWIDTH_KHZ..=MAX_HOMOGENEOUS_LINEWIDTH_KHZ)
                .contains(&entry.homogeneous_linewidth_khz)
            {
                return Err(RareEarthIonConverterError::InvalidHomogeneousLinewidth {
                    linewidth_khz: entry.homogeneous_linewidth_khz,
                    min: MIN_HOMOGENEOUS_LINEWIDTH_KHZ,
                    max: MAX_HOMOGENEOUS_LINEWIDTH_KHZ,
                });
            }

            if !(MIN_MAGNETIC_BIAS_MT..=MAX_MAGNETIC_BIAS_MT).contains(&entry.magnetic_bias_mt) {
                return Err(RareEarthIonConverterError::InvalidMagneticBiasField {
                    bias_mt: entry.magnetic_bias_mt,
                    min: MIN_MAGNETIC_BIAS_MT,
                    max: MAX_MAGNETIC_BIAS_MT,
                });
            }

            sum_wavelength += entry.optical_wavelength_pm as u64;
            sum_linewidth += entry.homogeneous_linewidth_khz as u64;
            sum_bias += entry.magnetic_bias_mt as u64;
        }

        let mean_wavelength = (sum_wavelength / count as u64) as u32;
        let mean_linewidth = (sum_linewidth / count as u64) as u32;
        let mean_bias = (sum_bias / count as u64) as u32;

        let merkle_root = Self::compute_crystal_channels_merkle_root(calibrations);

        Ok((merkle_root, mean_wavelength, mean_linewidth, mean_bias))
    }

    /// Step 2: Resolve atomic frequency comb (AFC) storage, nuclear spin lifetime and conversion efficiency.
    pub fn execute_step2_resolve_afc_storage_and_conversion(
        &self,
        readings: &[IonSpectroscopyTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32, u32), RareEarthIonConverterError> {
        if readings.is_empty() {
            return Err(RareEarthIonConverterError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_t2: u64 = 0;
        let mut sum_eff: u64 = 0;
        let mut sum_fidelity: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 16);

        for r in readings {
            if !(MIN_NUCLEAR_SPIN_T2_MS..=MAX_NUCLEAR_SPIN_T2_MS).contains(&r.nuclear_spin_t2_ms) {
                return Err(RareEarthIonConverterError::InvalidNuclearSpinLifetime {
                    t2_ms: r.nuclear_spin_t2_ms,
                    min: MIN_NUCLEAR_SPIN_T2_MS,
                    max: MAX_NUCLEAR_SPIN_T2_MS,
                });
            }

            if !(MIN_REI_CONVERSION_EFFICIENCY_PERMILLE..=MAX_REI_CONVERSION_EFFICIENCY_PERMILLE)
                .contains(&r.conversion_efficiency_permille)
            {
                return Err(RareEarthIonConverterError::InvalidConversionEfficiency {
                    efficiency_permille: r.conversion_efficiency_permille,
                    min: MIN_REI_CONVERSION_EFFICIENCY_PERMILLE,
                    max: MAX_REI_CONVERSION_EFFICIENCY_PERMILLE,
                });
            }

            if !(MIN_STORAGE_FIDELITY_PERMILLE..=MAX_STORAGE_FIDELITY_PERMILLE)
                .contains(&r.storage_fidelity_permille)
            {
                return Err(RareEarthIonConverterError::InvalidStorageFidelity {
                    fidelity_permille: r.storage_fidelity_permille,
                    min: MIN_STORAGE_FIDELITY_PERMILLE,
                    max: MAX_STORAGE_FIDELITY_PERMILLE,
                });
            }

            sum_t2 += r.nuclear_spin_t2_ms as u64;
            sum_eff += r.conversion_efficiency_permille as u64;
            sum_fidelity += r.storage_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.nuclear_spin_t2_ms.to_le_bytes());
            hasher_payload.extend_from_slice(&r.conversion_efficiency_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.storage_fidelity_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.readout_snr_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.hole_burning_contrast_permille.to_le_bytes());
        }

        let mean_t2 = (sum_t2 / count as u64) as u32;
        let mean_eff = (sum_eff / count as u64) as u32;
        let mean_fidelity = (sum_fidelity / count as u64) as u32;
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((telemetry_digest, mean_t2, mean_eff, mean_fidelity))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_ion_converter_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_wavelength: u32,
        mean_linewidth: u32,
        mean_t2: u32,
        mean_eff: u32,
        mean_fidelity: u32,
        mean_bias: u32,
        site_count: u32,
        crystal_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<RareEarthIonConverterDescriptor, RareEarthIonConverterError> {
        if new_epoch <= previous_epoch {
            return Err(RareEarthIonConverterError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if crystal_hgei.0 == target_hgei.0 {
            return Err(RareEarthIonConverterError::EndpointCollision(
                crystal_hgei.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_ION_CONVERTER_LATENCY_NS {
            return Err(RareEarthIonConverterError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_ION_CONVERTER_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_wavelength.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_eff.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_fidelity.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_RARE_EARTH_ION_CONVERTER[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = RareEarthIonConverterDescriptor {
            magic: RARE_EARTH_ION_CONVERTER_MAGIC,
            version: RARE_EARTH_ION_CONVERTER_VERSION,
            flags: FLAG_ALL_ION_CONVERTER_STAGES,
            ion_profile: profile,
            ion_epoch: new_epoch,
            site_count,
            optical_wavelength_pm: mean_wavelength,
            homogeneous_linewidth_khz: mean_linewidth,
            nuclear_spin_t2_ms: mean_t2,
            conversion_efficiency_permille: mean_eff,
            storage_fidelity_permille: mean_fidelity,
            magnetic_bias_mt: mean_bias,
            execution_latency_ns: elapsed_ns,
            crystal_master_node_hgei: crystal_hgei.0,
            target_repeater_node_hgei: target_hgei.0,
            crystal_channels_merkle_root: *merkle_root,
            spectroscopy_telemetry_digest: *telemetry_digest,
            latched_post_converter_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step rare-earth ion converter execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_ion_converter_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[RareEarthIonCalibrationEntry],
        readings: &[IonSpectroscopyTelemetryEntry],
        crystal_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<RareEarthIonConverterDescriptor, RareEarthIonConverterError> {
        let start = Instant::now();
        let (merkle_root, wavelength, linewidth, bias) =
            self.execute_step1_calibrate_crystal_absorption_and_zefoz(profile, calibrations)?;
        let (telemetry_digest, t2, eff, fidelity) =
            self.execute_step2_resolve_afc_storage_and_conversion(readings)?;
        self.execute_step3_verify_ion_converter_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            wavelength,
            linewidth,
            t2,
            eff,
            fidelity,
            bias,
            calibrations.len() as u32,
            crystal_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over crystal channel calibration entries.
    pub fn compute_crystal_channels_merkle_root(
        entries: &[RareEarthIonCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.channel_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.optical_wavelength_pm.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.homogeneous_linewidth_khz.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.magnetic_bias_mt.to_le_bytes());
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

/// Helper constructor to manufacture distinct test nodes for Stage 155.
pub fn make_test_rei_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x52; // 'R'
    hgei[1] = 0x45; // 'E'
    hgei[2] = 0x49; // 'I'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<RareEarthIonCalibrationEntry> {
        (0..count)
            .map(|i| RareEarthIonCalibrationEntry {
                channel_index: i as u32,
                optical_wavelength_pm: 1_536_000 + ((i as u32 % 20) * 100),
                homogeneous_linewidth_khz: 5 + ((i as u32 % 10) * 2),
                magnetic_bias_mt: 300 + ((i as u32 % 15) * 20),
                absorption_depth_cod: 150 + ((i as u32 % 10) * 10),
                calibration_digest: blake3_hash(format!("rei-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<IonSpectroscopyTelemetryEntry> {
        (0..count)
            .map(|i| IonSpectroscopyTelemetryEntry {
                sample_index: i as u32,
                nuclear_spin_t2_ms: 500 + ((i as u32 % 20) * 50),
                conversion_efficiency_permille: 850 + (i as u32 % 10),
                storage_fidelity_permille: 991 + (i as u32 % 6),
                readout_snr_cb: 350 + (i as u16 % 30),
                hole_burning_contrast_permille: 880 + (i as u16 % 20),
            })
            .collect()
    }

    #[test]
    fn test_stage155_lifecycle_and_wire_roundtrip() {
        let seed = [0x8Eu8; 32];
        let engine = RareEarthIonConverterEngine::new(&seed);
        let crystal_hgei = make_test_rei_node(0x10);
        let target_hgei = make_test_rei_node(0x20);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xA9u8; 32];

        let desc = engine
            .execute_full_ion_converter_lifecycle(
                0,
                1,
                PROFILE_ERBIUM_YSO_TELECOM_C_BAND,
                &cals,
                &readings,
                &crystal_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, RARE_EARTH_ION_CONVERTER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_ION_CONVERTER_STAGES);
        assert_eq!(desc.site_count, 32);
        assert!(desc.optical_wavelength_pm >= MIN_ION_WAVELENGTH_PM);
        assert!(desc.optical_wavelength_pm <= MAX_ION_WAVELENGTH_PM);
        assert!(desc.homogeneous_linewidth_khz >= MIN_HOMOGENEOUS_LINEWIDTH_KHZ);
        assert!(desc.homogeneous_linewidth_khz <= MAX_HOMOGENEOUS_LINEWIDTH_KHZ);
        assert!(desc.nuclear_spin_t2_ms >= MIN_NUCLEAR_SPIN_T2_MS);
        assert!(desc.nuclear_spin_t2_ms <= MAX_NUCLEAR_SPIN_T2_MS);
        assert!(desc.conversion_efficiency_permille >= MIN_REI_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.conversion_efficiency_permille <= MAX_REI_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.storage_fidelity_permille >= MIN_STORAGE_FIDELITY_PERMILLE);
        assert!(desc.storage_fidelity_permille <= MAX_STORAGE_FIDELITY_PERMILLE);
        assert!(desc.magnetic_bias_mt >= MIN_MAGNETIC_BIAS_MT);
        assert!(desc.magnetic_bias_mt <= MAX_MAGNETIC_BIAS_MT);
        assert!(desc.execution_latency_ns <= MAX_ION_CONVERTER_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = RareEarthIonConverterDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage155_bounds_and_validations() {
        let seed = [0x9Fu8; 32];
        let engine = RareEarthIonConverterEngine::new(&seed);
        let crystal_hgei = make_test_rei_node(0x30);
        let target_hgei = make_test_rei_node(0x40);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xB9u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_ion_converter_lifecycle(
            5,
            5,
            PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY,
            &cals,
            &readings,
            &crystal_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(RareEarthIonConverterError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_ion_converter_lifecycle(
            0,
            1,
            PROFILE_YTTERBIUM_YSO_HYPERFINE_MEMORY,
            &cals,
            &readings,
            &crystal_hgei,
            &crystal_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(RareEarthIonConverterError::EndpointCollision(_))
        ));

        // Invalid profile rejection
        let err = engine.execute_full_ion_converter_lifecycle(
            0,
            1,
            99, // unknown profile
            &cals,
            &readings,
            &crystal_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(RareEarthIonConverterError::UnknownProfile(99))
        ));
    }

    #[test]
    fn test_stage155_16_point_tamper_matrix() {
        let seed = [0xAFu8; 32];
        let engine = RareEarthIonConverterEngine::new(&seed);
        let crystal_hgei = make_test_rei_node(0x50);
        let target_hgei = make_test_rei_node(0x60);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xC9u8; 32];

        let desc = engine
            .execute_full_ion_converter_lifecycle(
                0,
                1,
                PROFILE_EUROPIUM_YSO_ZEFOZ_LONG_LIVED,
                &cals,
                &readings,
                &crystal_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let valid_bytes = desc.to_bytes();

        let tamper_indices: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            7,   // Ion profile byte
            10,  // Epoch byte
            14,  // Site count byte
            18,  // Wavelength byte
            22,  // Linewidth byte
            26,  // T2 lifetime byte
            30,  // Conversion efficiency byte
            34,  // Storage fidelity byte
            38,  // Magnetic bias byte
            52,  // Master crystal HGEI byte
            84,  // Target repeater HGEI byte
            124, // Calibration Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result = RareEarthIonConverterDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
