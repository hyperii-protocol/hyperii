#![forbid(unsafe_code)]
//! # Stage 153: Quantum Diamond Color Center (SiV/SnV) Single-Photon Memory & Deterministic Spin-Photon Entanglement Interface Engine
//!
//! Master Specification Chapter 4, 133, Table 12.15 (`CONF-135`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements inversion-symmetric Group IV diamond color centers (Silicon-Vacancy $\text{SiV}^-$, Tin-Vacancy
//! $\text{SnV}^-$, Germanium-Vacancy $\text{GeV}^-$, Lead-Vacancy $\text{PbV}^-$) with vanishing permanent
//! electric dipole moments ($D_{3d}$ point group symmetry), eliminating spectral diffusion and first-order
//! electrical noise for deterministic spin-photon entanglement interfaces, nanophotonic diamond crystal
//! waveguide-coupled optical quantum memories, and quantum telemetry routing backbones. Enforces optical
//! zero-phonon line (ZPL) wavelengths ($500{,}000..=800{,}000\text{ pm}$), evaluated color center emitter
//! sites ($16..=4{,}096$), ground-state orbital splittings ($40..=1{,}500\text{ GHz}$), Debye-Waller factors
//! ($400..=900\text{ \textperthousand}$), single-photon cavity Purcell factors ($10..=500$), spin coherence
//! lifetimes $T_2$ ($10..=50{,}000\text{ }\mu\text{s}$), spin-photon entanglement fidelities
//! ($900..=999\text{ \textperthousand}$), strictly monotonic epoch progression, and canonical 240-byte wire
//! descriptors (`HSIV`) authenticated under domain `HYPERII-V3-DIAMOND-SIV-COLOR-CENTER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 153 Quantum Diamond Color Center Engine.
pub const DOMAIN_DIAMOND_SIV_COLOR_CENTER_STR: &str = "HYPERII-V3-DIAMOND-SIV-COLOR-CENTER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_DIAMOND_SIV_COLOR_CENTER: &[u8] = b"HYPERII-V3-DIAMOND-SIV-COLOR-CENTER-V1";

/// 4-byte wire magic `HSIV` (`[0x48, 0x53, 0x49, 0x56]`).
pub const QUANTUM_DIAMOND_SIV_MAGIC: [u8; 4] = [0x48, 0x53, 0x49, 0x56];

/// Canonical wire length for `QuantumDiamondSivDescriptor` (240 bytes).
pub const QUANTUM_DIAMOND_SIV_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_DIAMOND_SIV_VERSION: u8 = 1;

/// Stage flag bit 0: Nanophotonic cavity coupling initialized and ZPL resonance aligned.
pub const FLAG_CAVITY_COUPLING_INITIALIZED: u8 = 0x01;
/// Stage flag bit 1: Deterministic spin-photon entanglement generated and telemetry resolved.
pub const FLAG_SPIN_PHOTON_ENTANGLED: u8 = 0x02;
/// Stage flag bit 2: Diamond color center quantum memory state latched and epoch progression verified.
pub const FLAG_COLOR_CENTER_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Quantum Diamond Color Center wire descriptor sealed.
pub const FLAG_COLOR_CENTER_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_COLOR_CENTER_STAGES: u8 = FLAG_CAVITY_COUPLING_INITIALIZED
    | FLAG_SPIN_PHOTON_ENTANGLED
    | FLAG_COLOR_CENTER_STATE_LATCHED
    | FLAG_COLOR_CENTER_DESCRIPTOR_SEALED;

/// Profile 1: Silicon-Vacancy (SiV-) in 1D Nanophotonic Diamond Waveguide Cavity (737 nm ZPL).
pub const PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY: u16 = 1;
/// Profile 2: Tin-Vacancy (SnV-) High-Temperature Membrane Array (619 nm ZPL, 1-4 K operation).
pub const PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE: u16 = 2;
/// Profile 3: Germanium-Vacancy (GeV-) High Debye-Waller Optical Quantum Interface (602 nm ZPL).
pub const PROFILE_GERMANIUM_VACANCY_GEV_OPTICAL_INTERFACE: u16 = 3;
/// Profile 4: Lead-Vacancy (PbV-) Massive Spin-Orbit Splitting Cryo-Free Interface (520-550 nm ZPL).
pub const PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING: u16 = 4;

/// Minimum allowable evaluated color center sites (`16` sites).
pub const MIN_COLOR_CENTER_SITES: u32 = 16;
/// Maximum allowable evaluated color center sites (`4,096` sites).
pub const MAX_COLOR_CENTER_SITES: u32 = 4_096;

/// Minimum zero-phonon line (ZPL) wavelength in picometers (`500,000 pm` = `500 nm`).
pub const MIN_ZPL_WAVELENGTH_PM: u32 = 500_000;
/// Maximum zero-phonon line (ZPL) wavelength in picometers (`800,000 pm` = `800 nm`).
pub const MAX_ZPL_WAVELENGTH_PM: u32 = 800_000;

/// Minimum ground-state orbital splitting in gigahertz (`40 GHz`).
pub const MIN_GROUND_STATE_SPLITTING_GHZ: u32 = 40;
/// Maximum ground-state orbital splitting in gigahertz (`1,500 GHz`).
pub const MAX_GROUND_STATE_SPLITTING_GHZ: u32 = 1_500;

/// Minimum Debye-Waller factor in permille (`400` = `40.0%`).
pub const MIN_DEBYE_WALLER_PERMILLE: u32 = 400;
/// Maximum Debye-Waller factor in permille (`900` = `90.0%`).
pub const MAX_DEBYE_WALLER_PERMILLE: u32 = 900;

/// Minimum single-photon Purcell enhancement factor (`10`).
pub const MIN_PURCELL_FACTOR: u32 = 10;
/// Maximum single-photon Purcell enhancement factor (`500`).
pub const MAX_PURCELL_FACTOR: u32 = 500;

/// Minimum spin coherence lifetime $T_2$ in microseconds (`10 us`).
pub const MIN_SPIN_COHERENCE_T2_US: u32 = 10;
/// Maximum spin coherence lifetime $T_2$ in microseconds (`50,000 us` = `50 ms`).
pub const MAX_SPIN_COHERENCE_T2_US: u32 = 50_000;

/// Minimum spin-photon entanglement fidelity in permille (`900` = `90.0%`).
pub const MIN_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 900;
/// Maximum spin-photon entanglement fidelity in permille (`999` = `99.9%`).
pub const MAX_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 999;

/// Maximum execution latency SLO for color center lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_COLOR_CENTER_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual diamond color center emitter site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColorCenterCalibrationEntry {
    /// Zero-based emitter site index ($0..=4{,}095$).
    pub site_index: u32,
    /// Optical zero-phonon line (ZPL) wavelength in picometers ($500{,}000..=800{,}000\text{ pm}$).
    pub zero_phonon_wavelength_pm: u32,
    /// Ground-state orbital splitting in gigahertz ($40..=1{,}500\text{ GHz}$).
    pub ground_state_splitting_ghz: u32,
    /// Cavity Purcell enhancement factor ($10..=500$).
    pub purcell_factor: u32,
    /// Debye-Waller factor in permille ($400..=900\text{ \textperthousand}$).
    pub debye_waller_permille: u32,
    /// Emitter-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from spin-photon entanglement generation and state verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpinPhotonTelemetryEntry {
    /// Zero-based telemetry sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Spin coherence lifetime $T_2$ in microseconds ($10..=50{,}000\text{ }\mu\text{s}$).
    pub spin_coherence_t2_us: u32,
    /// Spin-photon entanglement fidelity in permille ($900..=999\text{ \textperthousand}$).
    pub entanglement_fidelity_permille: u32,
    /// Single-photon optical indistinguishability in permille ($850..=999\text{ \textperthousand}$).
    pub photon_indistinguishability_permille: u16,
    /// Optical signal-to-noise ratio in centibels ($200..=800\text{ cB}$).
    pub optical_snr_cb: u16,
}

/// Canonical 240-byte wire descriptor for Stage 153 Quantum Diamond Color Center Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuantumDiamondSivDescriptor {
    /// Magic identifier bytes (`HSIV` = `[0x48, 0x53, 0x49, 0x56]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Diamond color center profile (`PROFILE_*`, 1..=4).
    pub color_center_profile: u16,
    /// Strictly monotonic color center epoch counter ($E_{i+1} > E_i$).
    pub color_center_epoch: u32,
    /// Total evaluated color center emitter sites ($16..=4{,}096$).
    pub site_count: u32,
    /// Optical zero-phonon line (ZPL) wavelength in picometers ($500{,}000..=800{,}000\text{ pm}$).
    pub zero_phonon_wavelength_pm: u32,
    /// Ground-state orbital splitting in gigahertz ($40..=1{,}500\text{ GHz}$).
    pub ground_state_splitting_ghz: u32,
    /// Mean Debye-Waller factor in permille ($400..=900\text{ \textperthousand}$).
    pub debye_waller_permille: u32,
    /// Mean single-photon Purcell enhancement factor ($10..=500$).
    pub purcell_enhancement_factor: u32,
    /// Spin coherence lifetime $T_2$ in microseconds ($10..=50{,}000\text{ }\mu\text{s}$).
    pub spin_coherence_t2_us: u32,
    /// Mean spin-photon entanglement fidelity in permille ($900..=999\text{ \textperthousand}$).
    pub entanglement_fidelity_permille: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master diamond color center emitter node.
    pub emitter_master_node_hgei: [u8; 32],
    /// HGEI identity of the target entangled quantum mesh node.
    pub entangled_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all color center calibration records.
    pub cavity_calibration_merkle_root: [u8; 32],
    /// Digest over all spin-photon entanglement telemetry entries.
    pub spin_photon_telemetry_digest: [u8; 32],
    /// Latched post-color-center state root binding previous epoch and current telemetry.
    pub latched_post_color_center_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuantumDiamondSivDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantumDiamondSivDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("color_center_profile", &self.color_center_profile)
            .field("color_center_epoch", &self.color_center_epoch)
            .field("site_count", &self.site_count)
            .field("zero_phonon_wavelength_pm", &self.zero_phonon_wavelength_pm)
            .field(
                "ground_state_splitting_ghz",
                &self.ground_state_splitting_ghz,
            )
            .field("debye_waller_permille", &self.debye_waller_permille)
            .field(
                "purcell_enhancement_factor",
                &self.purcell_enhancement_factor,
            )
            .field("spin_coherence_t2_us", &self.spin_coherence_t2_us)
            .field(
                "entanglement_fidelity_permille",
                &self.entanglement_fidelity_permille,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "emitter_master_node_hgei",
                &format_args!("{:02x?}...", &self.emitter_master_node_hgei[..8]),
            )
            .field(
                "entangled_target_node_hgei",
                &format_args!("{:02x?}...", &self.entangled_target_node_hgei[..8]),
            )
            .field(
                "cavity_calibration_merkle_root",
                &format_args!("{:02x?}...", &self.cavity_calibration_merkle_root[..8]),
            )
            .field(
                "spin_photon_telemetry_digest",
                &format_args!("{:02x?}...", &self.spin_photon_telemetry_digest[..8]),
            )
            .field(
                "latched_post_color_center_state_root",
                &format_args!(
                    "{:02x?}...",
                    &self.latched_post_color_center_state_root[..8]
                ),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 153 Quantum Diamond Color Center operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumDiamondSivError {
    /// Wire magic bytes did not match `HSIV`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized diamond color center profile ID.
    UnknownProfile(u16),
    /// Color center site count was outside permissible bounds.
    InvalidSiteCount { count: u32, min: u32, max: u32 },
    /// Zero-phonon line (ZPL) wavelength outside allowable limits.
    InvalidZplWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Ground-state orbital splitting outside permissible bounds.
    InvalidGroundStateSplitting {
        splitting_ghz: u32,
        min: u32,
        max: u32,
    },
    /// Debye-Waller factor outside permissible bounds.
    InvalidDebyeWallerFactor {
        factor_permille: u32,
        min: u32,
        max: u32,
    },
    /// Purcell enhancement factor outside permissible bounds.
    InvalidPurcellFactor { factor: u32, min: u32, max: u32 },
    /// Spin coherence lifetime T2 was outside allowable bounds.
    InvalidSpinCoherenceLifetime { t2_us: u32, min: u32, max: u32 },
    /// Spin-photon entanglement fidelity was below required threshold.
    InvalidEntanglementFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Master emitter and target entangled nodes share the same HGEI identity.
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

impl fmt::Display for QuantumDiamondSivError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid color center magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown color center profile: {}", p),
            Self::InvalidSiteCount { count, min, max } => {
                write!(
                    f,
                    "Invalid site count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidZplWavelength {
                wavelength_pm,
                min,
                max,
            } => write!(
                f,
                "Invalid ZPL wavelength: {} pm (valid: {}..={})",
                wavelength_pm, min, max
            ),
            Self::InvalidGroundStateSplitting {
                splitting_ghz,
                min,
                max,
            } => write!(
                f,
                "Invalid ground-state splitting: {} GHz (valid: {}..={})",
                splitting_ghz, min, max
            ),
            Self::InvalidDebyeWallerFactor {
                factor_permille,
                min,
                max,
            } => write!(
                f,
                "Invalid Debye-Waller factor: {} permille (valid: {}..={})",
                factor_permille, min, max
            ),
            Self::InvalidPurcellFactor { factor, min, max } => write!(
                f,
                "Invalid Purcell factor: {} (valid: {}..={})",
                factor, min, max
            ),
            Self::InvalidSpinCoherenceLifetime { t2_us, min, max } => write!(
                f,
                "Invalid spin coherence lifetime: {} us (valid: {}..={})",
                t2_us, min, max
            ),
            Self::InvalidEntanglementFidelity {
                fidelity_permille,
                min,
                max,
            } => write!(
                f,
                "Invalid entanglement fidelity: {} permille (valid: {}..={})",
                fidelity_permille, min, max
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

impl std::error::Error for QuantumDiamondSivError {}

impl QuantumDiamondSivDescriptor {
    /// Serializes the canonical 240-byte wire descriptor.
    pub fn to_bytes(&self) -> [u8; QUANTUM_DIAMOND_SIV_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_DIAMOND_SIV_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.color_center_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.color_center_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.site_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.zero_phonon_wavelength_pm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.ground_state_splitting_ghz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.debye_waller_permille.to_le_bytes());
        buf[28..32].copy_from_slice(&self.purcell_enhancement_factor.to_le_bytes());
        buf[32..36].copy_from_slice(&self.spin_coherence_t2_us.to_le_bytes());
        buf[36..40].copy_from_slice(&self.entanglement_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.emitter_master_node_hgei);
        buf[80..112].copy_from_slice(&self.entangled_target_node_hgei);
        buf[112..144].copy_from_slice(&self.cavity_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.spin_photon_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_color_center_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and verifies a 240-byte wire descriptor against the derived MAC key.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, QuantumDiamondSivError> {
        if bytes.len() != QUANTUM_DIAMOND_SIV_WIRE_LEN {
            return Err(QuantumDiamondSivError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_DIAMOND_SIV_MAGIC {
            return Err(QuantumDiamondSivError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_DIAMOND_SIV_VERSION {
            return Err(QuantumDiamondSivError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_COLOR_CENTER_STAGES {
            return Err(QuantumDiamondSivError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY
            ..=PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING)
            .contains(&profile)
        {
            return Err(QuantumDiamondSivError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sites = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_COLOR_CENTER_SITES..=MAX_COLOR_CENTER_SITES).contains(&sites) {
            return Err(QuantumDiamondSivError::InvalidSiteCount {
                count: sites,
                min: MIN_COLOR_CENTER_SITES,
                max: MAX_COLOR_CENTER_SITES,
            });
        }

        let zpl_pm = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ZPL_WAVELENGTH_PM..=MAX_ZPL_WAVELENGTH_PM).contains(&zpl_pm) {
            return Err(QuantumDiamondSivError::InvalidZplWavelength {
                wavelength_pm: zpl_pm,
                min: MIN_ZPL_WAVELENGTH_PM,
                max: MAX_ZPL_WAVELENGTH_PM,
            });
        }

        let splitting_ghz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_GROUND_STATE_SPLITTING_GHZ..=MAX_GROUND_STATE_SPLITTING_GHZ)
            .contains(&splitting_ghz)
        {
            return Err(QuantumDiamondSivError::InvalidGroundStateSplitting {
                splitting_ghz,
                min: MIN_GROUND_STATE_SPLITTING_GHZ,
                max: MAX_GROUND_STATE_SPLITTING_GHZ,
            });
        }

        let dw = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_DEBYE_WALLER_PERMILLE..=MAX_DEBYE_WALLER_PERMILLE).contains(&dw) {
            return Err(QuantumDiamondSivError::InvalidDebyeWallerFactor {
                factor_permille: dw,
                min: MIN_DEBYE_WALLER_PERMILLE,
                max: MAX_DEBYE_WALLER_PERMILLE,
            });
        }

        let purcell = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PURCELL_FACTOR..=MAX_PURCELL_FACTOR).contains(&purcell) {
            return Err(QuantumDiamondSivError::InvalidPurcellFactor {
                factor: purcell,
                min: MIN_PURCELL_FACTOR,
                max: MAX_PURCELL_FACTOR,
            });
        }

        let t2 = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SPIN_COHERENCE_T2_US..=MAX_SPIN_COHERENCE_T2_US).contains(&t2) {
            return Err(QuantumDiamondSivError::InvalidSpinCoherenceLifetime {
                t2_us: t2,
                min: MIN_SPIN_COHERENCE_T2_US,
                max: MAX_SPIN_COHERENCE_T2_US,
            });
        }

        let fidelity = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&fidelity)
        {
            return Err(QuantumDiamondSivError::InvalidEntanglementFidelity {
                fidelity_permille: fidelity,
                min: MIN_ENTANGLEMENT_FIDELITY_PERMILLE,
                max: MAX_ENTANGLEMENT_FIDELITY_PERMILLE,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_COLOR_CENTER_LATENCY_NS {
            return Err(QuantumDiamondSivError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_COLOR_CENTER_LATENCY_NS,
            });
        }

        let mut emitter_node = [0u8; 32];
        emitter_node.copy_from_slice(&bytes[48..80]);

        let mut target_node = [0u8; 32];
        target_node.copy_from_slice(&bytes[80..112]);

        if emitter_node == target_node {
            return Err(QuantumDiamondSivError::EndpointCollision(emitter_node));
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
            return Err(QuantumDiamondSivError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            color_center_profile: profile,
            color_center_epoch: epoch,
            site_count: sites,
            zero_phonon_wavelength_pm: zpl_pm,
            ground_state_splitting_ghz: splitting_ghz,
            debye_waller_permille: dw,
            purcell_enhancement_factor: purcell,
            spin_coherence_t2_us: t2,
            entanglement_fidelity_permille: fidelity,
            execution_latency_ns: latency_ns,
            emitter_master_node_hgei: emitter_node,
            entangled_target_node_hgei: target_node,
            cavity_calibration_merkle_root: merkle_root,
            spin_photon_telemetry_digest: telemetry_digest,
            latched_post_color_center_state_root: state_root,
            mac,
        })
    }
}

/// Stage 153 Quantum Diamond Color Center Engine coordinator.
pub struct QuantumDiamondSivEngine {
    mac_key: [u8; 32],
}

impl QuantumDiamondSivEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_DIAMOND_SIV_COLOR_CENTER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Initialize nanophotonic cavity coupling and calibrate ZPL resonance.
    pub fn execute_step1_initialize_color_center_cavity_coupling(
        &self,
        profile: u16,
        calibrations: &[ColorCenterCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32, u32), QuantumDiamondSivError> {
        if calibrations.is_empty() {
            return Err(QuantumDiamondSivError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_COLOR_CENTER_SITES..=MAX_COLOR_CENTER_SITES).contains(&count) {
            return Err(QuantumDiamondSivError::InvalidSiteCount {
                count,
                min: MIN_COLOR_CENTER_SITES,
                max: MAX_COLOR_CENTER_SITES,
            });
        }

        if !(PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY
            ..=PROFILE_LEAD_VACANCY_PBV_EXTENDED_SPLITTING)
            .contains(&profile)
        {
            return Err(QuantumDiamondSivError::UnknownProfile(profile));
        }

        let mut sum_zpl: u64 = 0;
        let mut sum_splitting: u64 = 0;
        let mut sum_dw: u64 = 0;
        let mut sum_purcell: u64 = 0;

        for entry in calibrations {
            if !(MIN_ZPL_WAVELENGTH_PM..=MAX_ZPL_WAVELENGTH_PM)
                .contains(&entry.zero_phonon_wavelength_pm)
            {
                return Err(QuantumDiamondSivError::InvalidZplWavelength {
                    wavelength_pm: entry.zero_phonon_wavelength_pm,
                    min: MIN_ZPL_WAVELENGTH_PM,
                    max: MAX_ZPL_WAVELENGTH_PM,
                });
            }

            if !(MIN_GROUND_STATE_SPLITTING_GHZ..=MAX_GROUND_STATE_SPLITTING_GHZ)
                .contains(&entry.ground_state_splitting_ghz)
            {
                return Err(QuantumDiamondSivError::InvalidGroundStateSplitting {
                    splitting_ghz: entry.ground_state_splitting_ghz,
                    min: MIN_GROUND_STATE_SPLITTING_GHZ,
                    max: MAX_GROUND_STATE_SPLITTING_GHZ,
                });
            }

            if !(MIN_DEBYE_WALLER_PERMILLE..=MAX_DEBYE_WALLER_PERMILLE)
                .contains(&entry.debye_waller_permille)
            {
                return Err(QuantumDiamondSivError::InvalidDebyeWallerFactor {
                    factor_permille: entry.debye_waller_permille,
                    min: MIN_DEBYE_WALLER_PERMILLE,
                    max: MAX_DEBYE_WALLER_PERMILLE,
                });
            }

            if !(MIN_PURCELL_FACTOR..=MAX_PURCELL_FACTOR).contains(&entry.purcell_factor) {
                return Err(QuantumDiamondSivError::InvalidPurcellFactor {
                    factor: entry.purcell_factor,
                    min: MIN_PURCELL_FACTOR,
                    max: MAX_PURCELL_FACTOR,
                });
            }

            sum_zpl += entry.zero_phonon_wavelength_pm as u64;
            sum_splitting += entry.ground_state_splitting_ghz as u64;
            sum_dw += entry.debye_waller_permille as u64;
            sum_purcell += entry.purcell_factor as u64;
        }

        let mean_zpl = (sum_zpl / count as u64) as u32;
        let mean_splitting = (sum_splitting / count as u64) as u32;
        let mean_dw = (sum_dw / count as u64) as u32;
        let mean_purcell = (sum_purcell / count as u64) as u32;

        let merkle_root = Self::compute_cavity_calibration_merkle_root(calibrations);

        Ok((merkle_root, mean_zpl, mean_splitting, mean_dw, mean_purcell))
    }

    /// Step 2: Generate deterministic spin-photon entanglement and resolve telemetry digest.
    pub fn execute_step2_generate_spin_photon_entanglement(
        &self,
        readings: &[SpinPhotonTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32), QuantumDiamondSivError> {
        if readings.is_empty() {
            return Err(QuantumDiamondSivError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_t2: u64 = 0;
        let mut sum_fidelity: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 16);

        for r in readings {
            if !(MIN_SPIN_COHERENCE_T2_US..=MAX_SPIN_COHERENCE_T2_US)
                .contains(&r.spin_coherence_t2_us)
            {
                return Err(QuantumDiamondSivError::InvalidSpinCoherenceLifetime {
                    t2_us: r.spin_coherence_t2_us,
                    min: MIN_SPIN_COHERENCE_T2_US,
                    max: MAX_SPIN_COHERENCE_T2_US,
                });
            }

            if !(MIN_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_ENTANGLEMENT_FIDELITY_PERMILLE)
                .contains(&r.entanglement_fidelity_permille)
            {
                return Err(QuantumDiamondSivError::InvalidEntanglementFidelity {
                    fidelity_permille: r.entanglement_fidelity_permille,
                    min: MIN_ENTANGLEMENT_FIDELITY_PERMILLE,
                    max: MAX_ENTANGLEMENT_FIDELITY_PERMILLE,
                });
            }

            sum_t2 += r.spin_coherence_t2_us as u64;
            sum_fidelity += r.entanglement_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.spin_coherence_t2_us.to_le_bytes());
            hasher_payload.extend_from_slice(&r.entanglement_fidelity_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.photon_indistinguishability_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.optical_snr_cb.to_le_bytes());
        }

        let mean_t2 = (sum_t2 / count as u64) as u32;
        let mean_fidelity = (sum_fidelity / count as u64) as u32;
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((telemetry_digest, mean_t2, mean_fidelity))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_color_center_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_zpl: u32,
        mean_splitting: u32,
        mean_dw: u32,
        mean_purcell: u32,
        mean_t2: u32,
        mean_fidelity: u32,
        site_count: u32,
        emitter_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<QuantumDiamondSivDescriptor, QuantumDiamondSivError> {
        if new_epoch <= previous_epoch {
            return Err(QuantumDiamondSivError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if emitter_hgei.0 == target_hgei.0 {
            return Err(QuantumDiamondSivError::EndpointCollision(emitter_hgei.0));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_COLOR_CENTER_LATENCY_NS {
            return Err(QuantumDiamondSivError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_COLOR_CENTER_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_zpl.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_splitting.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_fidelity.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_DIAMOND_SIV_COLOR_CENTER[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = QuantumDiamondSivDescriptor {
            magic: QUANTUM_DIAMOND_SIV_MAGIC,
            version: QUANTUM_DIAMOND_SIV_VERSION,
            flags: FLAG_ALL_COLOR_CENTER_STAGES,
            color_center_profile: profile,
            color_center_epoch: new_epoch,
            site_count,
            zero_phonon_wavelength_pm: mean_zpl,
            ground_state_splitting_ghz: mean_splitting,
            debye_waller_permille: mean_dw,
            purcell_enhancement_factor: mean_purcell,
            spin_coherence_t2_us: mean_t2,
            entanglement_fidelity_permille: mean_fidelity,
            execution_latency_ns: elapsed_ns,
            emitter_master_node_hgei: emitter_hgei.0,
            entangled_target_node_hgei: target_hgei.0,
            cavity_calibration_merkle_root: *merkle_root,
            spin_photon_telemetry_digest: *telemetry_digest,
            latched_post_color_center_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step color center execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_color_center_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[ColorCenterCalibrationEntry],
        readings: &[SpinPhotonTelemetryEntry],
        emitter_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<QuantumDiamondSivDescriptor, QuantumDiamondSivError> {
        let start = Instant::now();
        let (merkle_root, zpl, splitting, dw, purcell) =
            self.execute_step1_initialize_color_center_cavity_coupling(profile, calibrations)?;
        let (telemetry_digest, t2, fidelity) =
            self.execute_step2_generate_spin_photon_entanglement(readings)?;
        self.execute_step3_verify_color_center_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            zpl,
            splitting,
            dw,
            purcell,
            t2,
            fidelity,
            calibrations.len() as u32,
            emitter_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over color center calibration entries.
    pub fn compute_cavity_calibration_merkle_root(
        entries: &[ColorCenterCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.site_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.zero_phonon_wavelength_pm.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.ground_state_splitting_ghz.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.purcell_factor.to_le_bytes());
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

/// Helper constructor to manufacture distinct test nodes for Stage 153.
pub fn make_test_siv_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x53; // 'S'
    hgei[1] = 0x49; // 'I'
    hgei[2] = 0x56; // 'V'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<ColorCenterCalibrationEntry> {
        (0..count)
            .map(|i| ColorCenterCalibrationEntry {
                site_index: i as u32,
                zero_phonon_wavelength_pm: 737_000 + ((i as u32 % 20) * 100),
                ground_state_splitting_ghz: 50 + ((i as u32 % 10) * 5),
                purcell_factor: 25 + ((i as u32 % 15) * 2),
                debye_waller_permille: 700 + ((i as u32 % 10) * 5),
                calibration_digest: blake3_hash(format!("siv-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<SpinPhotonTelemetryEntry> {
        (0..count)
            .map(|i| SpinPhotonTelemetryEntry {
                sample_index: i as u32,
                spin_coherence_t2_us: 100 + ((i as u32 % 20) * 10),
                entanglement_fidelity_permille: 992 + (i as u32 % 6),
                photon_indistinguishability_permille: 960 + (i as u16 % 20),
                optical_snr_cb: 350 + (i as u16 % 30),
            })
            .collect()
    }

    #[test]
    fn test_stage153_lifecycle_and_wire_roundtrip() {
        let seed = [0x7Cu8; 32];
        let engine = QuantumDiamondSivEngine::new(&seed);
        let emitter_hgei = make_test_siv_node(0x10);
        let target_hgei = make_test_siv_node(0x20);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xA7u8; 32];

        let desc = engine
            .execute_full_color_center_lifecycle(
                0,
                1,
                PROFILE_SILICON_VACANCY_SIV_NANOPHOTONIC_CAVITY,
                &cals,
                &readings,
                &emitter_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, QUANTUM_DIAMOND_SIV_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_COLOR_CENTER_STAGES);
        assert_eq!(desc.site_count, 32);
        assert!(desc.zero_phonon_wavelength_pm >= MIN_ZPL_WAVELENGTH_PM);
        assert!(desc.zero_phonon_wavelength_pm <= MAX_ZPL_WAVELENGTH_PM);
        assert!(desc.ground_state_splitting_ghz >= MIN_GROUND_STATE_SPLITTING_GHZ);
        assert!(desc.ground_state_splitting_ghz <= MAX_GROUND_STATE_SPLITTING_GHZ);
        assert!(desc.debye_waller_permille >= MIN_DEBYE_WALLER_PERMILLE);
        assert!(desc.debye_waller_permille <= MAX_DEBYE_WALLER_PERMILLE);
        assert!(desc.purcell_enhancement_factor >= MIN_PURCELL_FACTOR);
        assert!(desc.purcell_enhancement_factor <= MAX_PURCELL_FACTOR);
        assert!(desc.spin_coherence_t2_us >= MIN_SPIN_COHERENCE_T2_US);
        assert!(desc.spin_coherence_t2_us <= MAX_SPIN_COHERENCE_T2_US);
        assert!(desc.entanglement_fidelity_permille >= MIN_ENTANGLEMENT_FIDELITY_PERMILLE);
        assert!(desc.entanglement_fidelity_permille <= MAX_ENTANGLEMENT_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_COLOR_CENTER_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = QuantumDiamondSivDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage153_bounds_and_validations() {
        let seed = [0x8Du8; 32];
        let engine = QuantumDiamondSivEngine::new(&seed);
        let emitter_hgei = make_test_siv_node(0x30);
        let target_hgei = make_test_siv_node(0x40);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xB7u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_color_center_lifecycle(
            5,
            5,
            PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE,
            &cals,
            &readings,
            &emitter_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumDiamondSivError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_color_center_lifecycle(
            0,
            1,
            PROFILE_TIN_VACANCY_SNV_HIGH_TEMP_MEMBRANE,
            &cals,
            &readings,
            &emitter_hgei,
            &emitter_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumDiamondSivError::EndpointCollision(_))
        ));

        // Invalid profile rejection
        let err = engine.execute_full_color_center_lifecycle(
            0,
            1,
            99, // unknown profile
            &cals,
            &readings,
            &emitter_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumDiamondSivError::UnknownProfile(99))
        ));
    }

    #[test]
    fn test_stage153_16_point_tamper_matrix() {
        let seed = [0x9Du8; 32];
        let engine = QuantumDiamondSivEngine::new(&seed);
        let emitter_hgei = make_test_siv_node(0x50);
        let target_hgei = make_test_siv_node(0x60);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xC7u8; 32];

        let desc = engine
            .execute_full_color_center_lifecycle(
                0,
                1,
                PROFILE_GERMANIUM_VACANCY_GEV_OPTICAL_INTERFACE,
                &cals,
                &readings,
                &emitter_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let valid_bytes = desc.to_bytes();

        let tamper_indices: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            7,   // Color center profile byte
            10,  // Epoch byte
            14,  // Site count byte
            18,  // ZPL wavelength byte
            22,  // Splitting byte
            26,  // Debye-Waller byte
            30,  // Purcell factor byte
            34,  // Spin coherence T2 byte
            38,  // Entanglement fidelity byte
            52,  // Emitter master HGEI byte
            84,  // Target entangled HGEI byte
            124, // Calibration Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result = QuantumDiamondSivDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
