#![forbid(unsafe_code)]
//! # Stage 147: Quantum Acoustoelectric Transducer & Surface Acoustic Wave (SAW) Spin-Qubit Resonance Engine
//!
//! Master Specification Chapter 4, 128, Table 12.10 (`CONF-129`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements piezoelectric surface acoustic wave (SAW) coupling to semiconductor electron/hole spin qubits,
//! acoustic phonon-mediated quantum state transduction, microwave-to-acoustic quantum frequency conversion,
//! and single-spin coherent manipulation across distributed cryogenic solid-state quantum networks,
//! phononic on-chip quantum buses, and hybrid spin-mechanical quantum transducer arrays. Enforces gallium
//! arsenide quantum dots ($\text{GaAs}/\text{AlGaAs}$), silicon-germanium valley-spins ($\text{SiGe}$),
//! diamond nitrogen-vacancy ($\text{NV-ZnO}$), and silicon carbide divacancy ($4\text{H-SiC}$) transducer
//! profiles, evaluated site counts ($16..=4{,}096$), RF center frequencies ($500..=15{,}000\text{ MHz}$),
//! electromechanical coupling coefficients ($10..=600\text{ \textperthousand}$), acoustoelectric spin Rabi frequencies
//! ($100..=50{,}000\text{ kHz}$), spin coherence times ($1..=50{,}000\text{ }\mu\text{s}$), strictly monotonic epoch progression,
//! and canonical 240-byte wire descriptors (`HQAT`) authenticated under domain `HYPERII-V3-QUANTUM-ACOUSTOELECTRIC-TRANSDUCER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 147 Quantum Acoustoelectric Transducer Engine.
pub const DOMAIN_QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_STR: &str =
    "HYPERII-V3-QUANTUM-ACOUSTOELECTRIC-TRANSDUCER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_QUANTUM_ACOUSTOELECTRIC_TRANSDUCER: &[u8] =
    b"HYPERII-V3-QUANTUM-ACOUSTOELECTRIC-TRANSDUCER-V1";

/// 4-byte wire magic `HQAT` (`[0x48, 0x51, 0x41, 0x54]`).
pub const QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC: [u8; 4] = [0x48, 0x51, 0x41, 0x54];

/// Canonical wire length for `QuantumAcoustoelectricDescriptor` (240 bytes).
pub const QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_VERSION: u8 = 1;

/// Stage flag bit 0: Piezoelectric IDT RF transduction and electromechanical coupling calibrated.
pub const FLAG_PIEZO_IDT_TRANSDUCTION_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Acoustoelectric spin Rabi oscillations and state tomography resolved.
pub const FLAG_ACOUSTO_SPIN_RABI_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Quantum acoustoelectric bus state latched and epoch progression verified.
pub const FLAG_ACOUSTOELECTRIC_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Quantum acoustoelectric transducer wire descriptor sealed.
pub const FLAG_ACOUSTOELECTRIC_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_ACOUSTOELECTRIC_STAGES: u8 = FLAG_PIEZO_IDT_TRANSDUCTION_CALIBRATED
    | FLAG_ACOUSTO_SPIN_RABI_RESOLVED
    | FLAG_ACOUSTOELECTRIC_STATE_LATCHED
    | FLAG_ACOUSTOELECTRIC_SEALED;

/// Profile 1: Gallium Arsenide / AlGaAs 2DEG Lateral Quantum Dot Electron Spin.
pub const PROFILE_GAAS_ALGAAS_QUANTUM_DOT: u16 = 1;
/// Profile 2: Silicon-Germanium (SiGe) Heterostructure Valley-Spin Qubit.
pub const PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN: u16 = 2;
/// Profile 3: Diamond Nitrogen-Vacancy (NV) Center with ZnO Piezoelectric Film.
pub const PROFILE_DIAMOND_ZNO_PIEZO_ACOUSTIC: u16 = 3;
/// Profile 4: Silicon Carbide (4H-SiC) Divacancy Defect Acoustic Resonator.
pub const PROFILE_SILICON_CARBIDE_SIC_DIVACANCY: u16 = 4;

/// Minimum allowable evaluated lattice sites (`16` sites).
pub const MIN_ACOUSTOELECTRIC_SITES: u32 = 16;
/// Maximum allowable evaluated lattice sites (`4,096` sites).
pub const MAX_ACOUSTOELECTRIC_SITES: u32 = 4_096;

/// Minimum RF center frequency in megahertz (`500 MHz` = `0.5 GHz`).
pub const MIN_RF_CENTER_FREQ_MHZ: u32 = 500;
/// Maximum RF center frequency in megahertz (`15,000 MHz` = `15.0 GHz`).
pub const MAX_RF_CENTER_FREQ_MHZ: u32 = 15_000;

/// Minimum electromechanical coupling coefficient $K^2$ in permille (`10` = `1.0%`).
pub const MIN_COUPLING_COEFFICIENT_PERMILLE: u16 = 10;
/// Maximum electromechanical coupling coefficient $K^2$ in permille (`600` = `60.0%`).
pub const MAX_COUPLING_COEFFICIENT_PERMILLE: u16 = 600;

/// Minimum acoustoelectric spin Rabi frequency in kilohertz (`100 kHz`).
pub const MIN_SPIN_RABI_FREQ_KHZ: u32 = 100;
/// Maximum acoustoelectric spin Rabi frequency in kilohertz (`50,000 kHz` = `50.0 MHz`).
pub const MAX_SPIN_RABI_FREQ_KHZ: u32 = 50_000;

/// Minimum spin coherence time $T_2^*$ in microseconds (`1 us`).
pub const MIN_SPIN_COHERENCE_US: u32 = 1;
/// Maximum spin coherence time $T_2^*$ in microseconds (`50,000 us` = `50.0 ms`).
pub const MAX_SPIN_COHERENCE_US: u32 = 50_000;

/// Minimum transduction fidelity in permille (`500` = `50.0%`).
pub const MIN_TRANSDUCTION_FIDELITY_PERMILLE: u16 = 500;
/// Maximum transduction fidelity in permille (`999` = `99.9%`).
pub const MAX_TRANSDUCTION_FIDELITY_PERMILLE: u16 = 999;

/// Maximum execution latency SLO for acoustoelectric transducer lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_ACOUSTOELECTRIC_LATENCY_NS: u64 = 10_000_000;

/// Individual piezoelectric interdigital transducer (IDT) calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcoustoelectricTransducerCalibrationEntry {
    /// Zero-based site index within piezoelectric transducer array ($0..=4{,}095$).
    pub site_index: u32,
    /// Interdigital RF acoustic resonance frequency in megahertz ($500..=15{,}000\text{ MHz}$).
    pub rf_resonance_mhz: u32,
    /// Electromechanical coupling coefficient $K^2$ in permille ($10..=600\text{ \textperthousand}$).
    pub coupling_coefficient_permille: u16,
    /// Transducer insertion loss in milli-decibels ($10..=5{,}000\text{ mdB}$).
    pub insertion_loss_mdb: u16,
    /// Acoustic Rayleigh/Lamb phase velocity in meters per second ($2{,}000..=6{,}000\text{ m/s}$).
    pub propagation_velocity_m_per_s: u16,
    /// IDT calibration commitment digest.
    pub calibration_digest: [u8; 32],
}

/// Acoustoelectric spin-qubit coherent resonance and state tomography telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpinQubitResonanceTelemetryEntry {
    /// Zero-based quantum channel index ($0..=63$).
    pub channel_index: u16,
    /// Acoustically driven spin Rabi frequency in kilohertz ($100..=50{,}000\text{ kHz}$).
    pub rabi_frequency_khz: u32,
    /// Transverse spin coherence time $T_2^*$ in microseconds ($1..=50{,}000\text{ }\mu\text{s}$).
    pub spin_coherence_us: u32,
    /// Microwave-to-acoustic quantum state transduction fidelity in permille ($500..=999\text{ \textperthousand}$).
    pub transduction_fidelity_permille: u16,
    /// State tomography quantum purity in permille ($500..=1{,}000\text{ \textperthousand}$).
    pub state_tomography_purity_permille: u16,
    /// Spin resonance commitment digest.
    pub telemetry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 147 Quantum Acoustoelectric Transducer Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuantumAcoustoelectricDescriptor {
    /// Magic identifier bytes (`HQAT` = `[0x48, 0x51, 0x41, 0x54]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Transducer architecture profile (`PROFILE_*`, 1..=4).
    pub transducer_profile: u16,
    /// Strictly monotonic transducer epoch counter ($E_{i+1} > E_i$).
    pub transducer_epoch: u32,
    /// Total evaluated transducer lattice sites ($16..=4{,}096$).
    pub site_count: u32,
    /// RF acoustic center carrier frequency in megahertz ($500..=15{,}000\text{ MHz}$).
    pub rf_center_frequency_mhz: u32,
    /// Acoustically driven spin Rabi frequency in kilohertz ($100..=50{,}000\text{ kHz}$).
    pub spin_rabi_frequency_khz: u32,
    /// Spin coherence lifetime $T_2^*$ in microseconds ($1..=50{,}000\text{ }\mu\text{s}$).
    pub spin_coherence_us: u32,
    /// Electromechanical coupling coefficient $K^2$ in permille ($10..=600\text{ \textperthousand}$).
    pub coupling_coefficient_permille: u16,
    /// Microwave-to-acoustic quantum transduction fidelity in permille ($500..=999\text{ \textperthousand}$).
    pub transduction_fidelity_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the primary transducer master node.
    pub transducer_master_node_hgei: [u8; 32],
    /// HGEI identity of the target spin-qubit register node.
    pub spin_qubit_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all transducer calibration entries.
    pub transducer_calibration_merkle_root: [u8; 32],
    /// Digest over all spin-qubit resonance telemetry entries.
    pub spin_resonance_digest: [u8; 32],
    /// Latched post-transducer state root binding previous epoch and current telemetry.
    pub latched_post_transducer_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 8],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuantumAcoustoelectricDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantumAcoustoelectricDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("transducer_profile", &self.transducer_profile)
            .field("transducer_epoch", &self.transducer_epoch)
            .field("site_count", &self.site_count)
            .field("rf_center_frequency_mhz", &self.rf_center_frequency_mhz)
            .field("spin_rabi_frequency_khz", &self.spin_rabi_frequency_khz)
            .field("spin_coherence_us", &self.spin_coherence_us)
            .field(
                "coupling_coefficient_permille",
                &self.coupling_coefficient_permille,
            )
            .field(
                "transduction_fidelity_permille",
                &self.transduction_fidelity_permille,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "transducer_master_node_hgei",
                &format_args!("{:02x?}...", &self.transducer_master_node_hgei[..8]),
            )
            .field(
                "spin_qubit_target_node_hgei",
                &format_args!("{:02x?}...", &self.spin_qubit_target_node_hgei[..8]),
            )
            .field(
                "transducer_calibration_merkle_root",
                &format_args!("{:02x?}...", &self.transducer_calibration_merkle_root[..8]),
            )
            .field(
                "spin_resonance_digest",
                &format_args!("{:02x?}...", &self.spin_resonance_digest[..8]),
            )
            .field(
                "latched_post_transducer_state_root",
                &format_args!("{:02x?}...", &self.latched_post_transducer_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 147 Quantum Acoustoelectric Transducer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumAcoustoelectricError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HQAT`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Transducer architecture profile is invalid.
    InvalidProfile(u16),
    /// Evaluated lattice site count outside permitted bounds ($16..=4{,}096$).
    InvalidSiteCount { count: u32, min: u32, max: u32 },
    /// RF center frequency outside permitted bounds ($500..=15{,}000\text{ MHz}$).
    InvalidRfCenterFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Electromechanical coupling coefficient $K^2$ outside permitted bounds ($10..=600\text{ \textperthousand}$).
    InvalidCouplingCoefficient {
        coeff_permille: u16,
        min: u16,
        max: u16,
    },
    /// Spin Rabi frequency outside permitted bounds ($100..=50{,}000\text{ kHz}$).
    InvalidSpinRabiFrequency { rabi_khz: u32, min: u32, max: u32 },
    /// Spin coherence time $T_2^*$ outside permitted bounds ($1..=50{,}000\text{ }\mu\text{s}$).
    InvalidSpinCoherence {
        coherence_us: u32,
        min: u32,
        max: u32,
    },
    /// Transduction fidelity outside permitted bounds ($500..=999\text{ \textperthousand}$).
    InvalidTransductionFidelity {
        fidelity_permille: u16,
        min: u16,
        max: u16,
    },
    /// Non-monotonic epoch sequence ($E_{i+1} \le E_i$).
    NonMonotonicAcoustoelectricEpoch { current: u32, next: u32 },
    /// Endpoint collision: master and target nodes have identical HGEI identities.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Keyed BLAKE3 MAC verification failure.
    MacVerificationFailed,
    /// Lifecycle transition called out of sequential order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for QuantumAcoustoelectricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Wire length mismatch: expected {expected} bytes, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "Invalid wire magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported protocol version: {v}"),
            Self::InvalidProfile(p) => write!(f, "Invalid transducer profile: {p}"),
            Self::InvalidSiteCount { count, min, max } => {
                write!(
                    f,
                    "Lattice site count {count} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidRfCenterFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "RF center frequency {freq_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCouplingCoefficient {
                coeff_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Coupling coefficient {coeff_permille} permille out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidSpinRabiFrequency { rabi_khz, min, max } => {
                write!(
                    f,
                    "Spin Rabi frequency {rabi_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidSpinCoherence {
                coherence_us,
                min,
                max,
            } => {
                write!(
                    f,
                    "Spin coherence {coherence_us} us out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTransductionFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Transduction fidelity {fidelity_permille} permille out of bounds [{min}..={max}]"
                )
            }
            Self::NonMonotonicAcoustoelectricEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} >= candidate {next}"
                )
            }
            Self::EndpointCollision(h) => {
                write!(
                    f,
                    "Endpoint collision: master and target node HGEI identical ({h:02x?})"
                )
            }
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => {
                write!(
                    f,
                    "Execution latency {latency_ns} ns exceeded limit {limit_ns} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle out of order: {msg}"),
        }
    }
}

impl std::error::Error for QuantumAcoustoelectricError {}

impl QuantumAcoustoelectricDescriptor {
    /// Derives the 32-byte keyed BLAKE3 MAC key bound to master and target node identities.
    pub fn derive_mac_key(master_node: &[u8; 32], target_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(master_node);
        key_material[32..64].copy_from_slice(target_node);
        blake3_derive_key(DOMAIN_QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_STR, &key_material)
    }

    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.transducer_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.transducer_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.site_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.rf_center_frequency_mhz.to_be_bytes());
        buf[20..24].copy_from_slice(&self.spin_rabi_frequency_khz.to_be_bytes());
        buf[24..28].copy_from_slice(&self.spin_coherence_us.to_be_bytes());
        buf[28..30].copy_from_slice(&self.coupling_coefficient_permille.to_be_bytes());
        buf[30..32].copy_from_slice(&self.transduction_fidelity_permille.to_be_bytes());
        buf[32..40].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[40..72].copy_from_slice(&self.transducer_master_node_hgei);
        buf[72..104].copy_from_slice(&self.spin_qubit_target_node_hgei);
        buf[104..136].copy_from_slice(&self.transducer_calibration_merkle_root);
        buf[136..168].copy_from_slice(&self.spin_resonance_digest);
        buf[168..200].copy_from_slice(&self.latched_post_transducer_state_root);
        buf[200..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Parses and verifies descriptor from wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, QuantumAcoustoelectricError> {
        if bytes.len() != QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN {
            return Err(QuantumAcoustoelectricError::WireLengthMismatch {
                expected: QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC {
            return Err(QuantumAcoustoelectricError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_VERSION {
            return Err(QuantumAcoustoelectricError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let transducer_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_GAAS_ALGAAS_QUANTUM_DOT..=PROFILE_SILICON_CARBIDE_SIC_DIVACANCY)
            .contains(&transducer_profile)
        {
            return Err(QuantumAcoustoelectricError::InvalidProfile(
                transducer_profile,
            ));
        }

        let transducer_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let site_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ACOUSTOELECTRIC_SITES..=MAX_ACOUSTOELECTRIC_SITES).contains(&site_count) {
            return Err(QuantumAcoustoelectricError::InvalidSiteCount {
                count: site_count,
                min: MIN_ACOUSTOELECTRIC_SITES,
                max: MAX_ACOUSTOELECTRIC_SITES,
            });
        }

        let rf_center_frequency_mhz =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_RF_CENTER_FREQ_MHZ..=MAX_RF_CENTER_FREQ_MHZ).contains(&rf_center_frequency_mhz) {
            return Err(QuantumAcoustoelectricError::InvalidRfCenterFrequency {
                freq_mhz: rf_center_frequency_mhz,
                min: MIN_RF_CENTER_FREQ_MHZ,
                max: MAX_RF_CENTER_FREQ_MHZ,
            });
        }

        let spin_rabi_frequency_khz =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SPIN_RABI_FREQ_KHZ..=MAX_SPIN_RABI_FREQ_KHZ).contains(&spin_rabi_frequency_khz) {
            return Err(QuantumAcoustoelectricError::InvalidSpinRabiFrequency {
                rabi_khz: spin_rabi_frequency_khz,
                min: MIN_SPIN_RABI_FREQ_KHZ,
                max: MAX_SPIN_RABI_FREQ_KHZ,
            });
        }

        let spin_coherence_us = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SPIN_COHERENCE_US..=MAX_SPIN_COHERENCE_US).contains(&spin_coherence_us) {
            return Err(QuantumAcoustoelectricError::InvalidSpinCoherence {
                coherence_us: spin_coherence_us,
                min: MIN_SPIN_COHERENCE_US,
                max: MAX_SPIN_COHERENCE_US,
            });
        }

        let coupling_coefficient_permille = u16::from_be_bytes([bytes[28], bytes[29]]);
        if !(MIN_COUPLING_COEFFICIENT_PERMILLE..=MAX_COUPLING_COEFFICIENT_PERMILLE)
            .contains(&coupling_coefficient_permille)
        {
            return Err(QuantumAcoustoelectricError::InvalidCouplingCoefficient {
                coeff_permille: coupling_coefficient_permille,
                min: MIN_COUPLING_COEFFICIENT_PERMILLE,
                max: MAX_COUPLING_COEFFICIENT_PERMILLE,
            });
        }

        let transduction_fidelity_permille = u16::from_be_bytes([bytes[30], bytes[31]]);
        if !(MIN_TRANSDUCTION_FIDELITY_PERMILLE..=MAX_TRANSDUCTION_FIDELITY_PERMILLE)
            .contains(&transduction_fidelity_permille)
        {
            return Err(QuantumAcoustoelectricError::InvalidTransductionFidelity {
                fidelity_permille: transduction_fidelity_permille,
                min: MIN_TRANSDUCTION_FIDELITY_PERMILLE,
                max: MAX_TRANSDUCTION_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);

        let mut transducer_master_node_hgei = [0u8; 32];
        transducer_master_node_hgei.copy_from_slice(&bytes[40..72]);

        let mut spin_qubit_target_node_hgei = [0u8; 32];
        spin_qubit_target_node_hgei.copy_from_slice(&bytes[72..104]);

        if transducer_master_node_hgei == spin_qubit_target_node_hgei {
            return Err(QuantumAcoustoelectricError::EndpointCollision(
                transducer_master_node_hgei,
            ));
        }

        let mut transducer_calibration_merkle_root = [0u8; 32];
        transducer_calibration_merkle_root.copy_from_slice(&bytes[104..136]);

        let mut spin_resonance_digest = [0u8; 32];
        spin_resonance_digest.copy_from_slice(&bytes[136..168]);

        let mut latched_post_transducer_state_root = [0u8; 32];
        latched_post_transducer_state_root.copy_from_slice(&bytes[168..200]);

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&bytes[200..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            transducer_profile,
            transducer_epoch,
            site_count,
            rf_center_frequency_mhz,
            spin_rabi_frequency_khz,
            spin_coherence_us,
            coupling_coefficient_permille,
            transduction_fidelity_permille,
            execution_latency_ns,
            transducer_master_node_hgei,
            spin_qubit_target_node_hgei,
            transducer_calibration_merkle_root,
            spin_resonance_digest,
            latched_post_transducer_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC against bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), QuantumAcoustoelectricError> {
        let key = Self::derive_mac_key(
            &self.transducer_master_node_hgei,
            &self.spin_qubit_target_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let computed = blake3_keyed_hash(&key, &wire[0..208]);
        if computed != self.mac {
            return Err(QuantumAcoustoelectricError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Core state machine engine for Stage 147 Quantum Acoustoelectric Transducer.
pub struct QuantumAcoustoelectricEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    transducer_merkle_root: Option<[u8; 32]>,
    spin_resonance_digest: Option<[u8; 32]>,
    cached_site_count: u32,
    cached_rf_center_freq_mhz: u32,
    cached_coupling_coeff_permille: u16,
    cached_spin_rabi_khz: u32,
    cached_spin_coherence_us: u32,
    cached_transduction_fidelity_permille: u16,
    latched_descriptor: Option<QuantumAcoustoelectricDescriptor>,
}

impl QuantumAcoustoelectricEngine {
    /// Creates a new engine initialized at specified epoch counter.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            transducer_merkle_root: None,
            spin_resonance_digest: None,
            cached_site_count: 0,
            cached_rf_center_freq_mhz: 0,
            cached_coupling_coeff_permille: 0,
            cached_spin_rabi_khz: 0,
            cached_spin_coherence_us: 0,
            cached_transduction_fidelity_permille: 0,
            latched_descriptor: None,
        }
    }

    /// Returns current monotonic epoch counter.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Returns current lifecycle stage flags bitmask.
    pub fn stage_flags(&self) -> u8 {
        self.stage_flags
    }

    /// Returns reference to latched descriptor, if lifecycle has completed.
    pub fn latched_descriptor(&self) -> Option<&QuantumAcoustoelectricDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes pairwise Merkle tree root over transducer calibration entries.
    pub fn compute_transducer_calibration_merkle_root(
        entries: &[AcoustoelectricTransducerCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return blake3_hash(b"EMPTY_TRANSDUCER_CALIBRATION_ENTRIES");
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(46);
                buf.extend_from_slice(&e.site_index.to_be_bytes());
                buf.extend_from_slice(&e.rf_resonance_mhz.to_be_bytes());
                buf.extend_from_slice(&e.coupling_coefficient_permille.to_be_bytes());
                buf.extend_from_slice(&e.insertion_loss_mdb.to_be_bytes());
                buf.extend_from_slice(&e.propagation_velocity_m_per_s.to_be_bytes());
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

    /// Computes a BLAKE3 commitment digest over spin-qubit resonance telemetry entries.
    pub fn compute_spin_resonance_digest(entries: &[SpinQubitResonanceTelemetryEntry]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 46);
        for entry in entries {
            buf.extend_from_slice(&entry.channel_index.to_be_bytes());
            buf.extend_from_slice(&entry.rabi_frequency_khz.to_be_bytes());
            buf.extend_from_slice(&entry.spin_coherence_us.to_be_bytes());
            buf.extend_from_slice(&entry.transduction_fidelity_permille.to_be_bytes());
            buf.extend_from_slice(&entry.state_tomography_purity_permille.to_be_bytes());
            buf.extend_from_slice(&entry.telemetry_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Piezoelectric IDT RF transduction and electromechanical coupling calibration.
    pub fn execute_step1_calibrate_piezo_idt_transduction(
        &mut self,
        profile: u16,
        entries: &[AcoustoelectricTransducerCalibrationEntry],
        rf_center_frequency_mhz: u32,
        coupling_coefficient_permille: u16,
    ) -> Result<[u8; 32], QuantumAcoustoelectricError> {
        if !(PROFILE_GAAS_ALGAAS_QUANTUM_DOT..=PROFILE_SILICON_CARBIDE_SIC_DIVACANCY)
            .contains(&profile)
        {
            return Err(QuantumAcoustoelectricError::InvalidProfile(profile));
        }

        let site_count = entries.len() as u32;
        if !(MIN_ACOUSTOELECTRIC_SITES..=MAX_ACOUSTOELECTRIC_SITES).contains(&site_count) {
            return Err(QuantumAcoustoelectricError::InvalidSiteCount {
                count: site_count,
                min: MIN_ACOUSTOELECTRIC_SITES,
                max: MAX_ACOUSTOELECTRIC_SITES,
            });
        }

        if !(MIN_RF_CENTER_FREQ_MHZ..=MAX_RF_CENTER_FREQ_MHZ).contains(&rf_center_frequency_mhz) {
            return Err(QuantumAcoustoelectricError::InvalidRfCenterFrequency {
                freq_mhz: rf_center_frequency_mhz,
                min: MIN_RF_CENTER_FREQ_MHZ,
                max: MAX_RF_CENTER_FREQ_MHZ,
            });
        }

        if !(MIN_COUPLING_COEFFICIENT_PERMILLE..=MAX_COUPLING_COEFFICIENT_PERMILLE)
            .contains(&coupling_coefficient_permille)
        {
            return Err(QuantumAcoustoelectricError::InvalidCouplingCoefficient {
                coeff_permille: coupling_coefficient_permille,
                min: MIN_COUPLING_COEFFICIENT_PERMILLE,
                max: MAX_COUPLING_COEFFICIENT_PERMILLE,
            });
        }

        let merkle_root = Self::compute_transducer_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.transducer_merkle_root = Some(merkle_root);
        self.cached_site_count = site_count;
        self.cached_rf_center_freq_mhz = rf_center_frequency_mhz;
        self.cached_coupling_coeff_permille = coupling_coefficient_permille;
        self.stage_flags |= FLAG_PIEZO_IDT_TRANSDUCTION_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Acoustoelectric spin Rabi driving and state tomography resolution.
    pub fn execute_step2_resolve_spin_rabi_resonance(
        &mut self,
        entries: &[SpinQubitResonanceTelemetryEntry],
        spin_rabi_frequency_khz: u32,
        spin_coherence_us: u32,
        transduction_fidelity_permille: u16,
    ) -> Result<[u8; 32], QuantumAcoustoelectricError> {
        if (self.stage_flags & FLAG_PIEZO_IDT_TRANSDUCTION_CALIBRATED) == 0 {
            return Err(QuantumAcoustoelectricError::LifecycleOutOfOrder(
                "Step 1 (Piezoelectric IDT Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(QuantumAcoustoelectricError::InvalidSpinRabiFrequency {
                rabi_khz: 0,
                min: MIN_SPIN_RABI_FREQ_KHZ,
                max: MAX_SPIN_RABI_FREQ_KHZ,
            });
        }

        if !(MIN_SPIN_RABI_FREQ_KHZ..=MAX_SPIN_RABI_FREQ_KHZ).contains(&spin_rabi_frequency_khz) {
            return Err(QuantumAcoustoelectricError::InvalidSpinRabiFrequency {
                rabi_khz: spin_rabi_frequency_khz,
                min: MIN_SPIN_RABI_FREQ_KHZ,
                max: MAX_SPIN_RABI_FREQ_KHZ,
            });
        }

        if !(MIN_SPIN_COHERENCE_US..=MAX_SPIN_COHERENCE_US).contains(&spin_coherence_us) {
            return Err(QuantumAcoustoelectricError::InvalidSpinCoherence {
                coherence_us: spin_coherence_us,
                min: MIN_SPIN_COHERENCE_US,
                max: MAX_SPIN_COHERENCE_US,
            });
        }

        if !(MIN_TRANSDUCTION_FIDELITY_PERMILLE..=MAX_TRANSDUCTION_FIDELITY_PERMILLE)
            .contains(&transduction_fidelity_permille)
        {
            return Err(QuantumAcoustoelectricError::InvalidTransductionFidelity {
                fidelity_permille: transduction_fidelity_permille,
                min: MIN_TRANSDUCTION_FIDELITY_PERMILLE,
                max: MAX_TRANSDUCTION_FIDELITY_PERMILLE,
            });
        }

        for entry in entries {
            if !(MIN_SPIN_RABI_FREQ_KHZ..=MAX_SPIN_RABI_FREQ_KHZ)
                .contains(&entry.rabi_frequency_khz)
            {
                return Err(QuantumAcoustoelectricError::InvalidSpinRabiFrequency {
                    rabi_khz: entry.rabi_frequency_khz,
                    min: MIN_SPIN_RABI_FREQ_KHZ,
                    max: MAX_SPIN_RABI_FREQ_KHZ,
                });
            }
        }

        let resonance_digest = Self::compute_spin_resonance_digest(entries);

        self.spin_resonance_digest = Some(resonance_digest);
        self.cached_spin_rabi_khz = spin_rabi_frequency_khz;
        self.cached_spin_coherence_us = spin_coherence_us;
        self.cached_transduction_fidelity_permille = transduction_fidelity_permille;
        self.stage_flags |= FLAG_ACOUSTO_SPIN_RABI_RESOLVED;

        Ok(resonance_digest)
    }

    /// Step 3: Quantum acoustoelectric bus state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_acoustoelectric_state(
        &mut self,
        next_epoch: u32,
        transducer_master: HgeiV3,
        spin_qubit_target: HgeiV3,
        start_time: Instant,
    ) -> Result<QuantumAcoustoelectricDescriptor, QuantumAcoustoelectricError> {
        if (self.stage_flags & FLAG_ACOUSTO_SPIN_RABI_RESOLVED) == 0 {
            return Err(QuantumAcoustoelectricError::LifecycleOutOfOrder(
                "Step 2 (Spin Rabi Resonance Resolution) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(
                QuantumAcoustoelectricError::NonMonotonicAcoustoelectricEpoch {
                    current: self.current_epoch,
                    next: next_epoch,
                },
            );
        }

        if transducer_master == spin_qubit_target {
            return Err(QuantumAcoustoelectricError::EndpointCollision(
                transducer_master.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_ACOUSTOELECTRIC_LATENCY_NS {
            return Err(QuantumAcoustoelectricError::ExecutionLatencyExceeded {
                latency_ns: elapsed_ns,
                limit_ns: MAX_ACOUSTOELECTRIC_LATENCY_NS,
            });
        }

        let profile =
            self.active_profile
                .ok_or(QuantumAcoustoelectricError::LifecycleOutOfOrder(
                    "Missing active acoustoelectric transducer profile",
                ))?;
        let merkle_root =
            self.transducer_merkle_root
                .ok_or(QuantumAcoustoelectricError::LifecycleOutOfOrder(
                    "Missing transducer calibration Merkle root",
                ))?;
        let resonance_digest =
            self.spin_resonance_digest
                .ok_or(QuantumAcoustoelectricError::LifecycleOutOfOrder(
                    "Missing spin resonance telemetry digest",
                ))?;

        // State root binds previous epoch, next epoch, Merkle root, resonance digest, and endpoint IDs
        let mut state_buf = Vec::with_capacity(104);
        state_buf.extend_from_slice(&self.current_epoch.to_be_bytes());
        state_buf.extend_from_slice(&next_epoch.to_be_bytes());
        state_buf.extend_from_slice(&merkle_root);
        state_buf.extend_from_slice(&resonance_digest);
        state_buf.extend_from_slice(&transducer_master.0);
        state_buf.extend_from_slice(&spin_qubit_target.0);
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = QuantumAcoustoelectricDescriptor {
            magic: QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC,
            version: QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_VERSION,
            flags: FLAG_ALL_ACOUSTOELECTRIC_STAGES,
            transducer_profile: profile,
            transducer_epoch: next_epoch,
            site_count: self.cached_site_count,
            rf_center_frequency_mhz: self.cached_rf_center_freq_mhz,
            spin_rabi_frequency_khz: self.cached_spin_rabi_khz,
            spin_coherence_us: self.cached_spin_coherence_us,
            coupling_coefficient_permille: self.cached_coupling_coeff_permille,
            transduction_fidelity_permille: self.cached_transduction_fidelity_permille,
            execution_latency_ns: elapsed_ns,
            transducer_master_node_hgei: transducer_master.0,
            spin_qubit_target_node_hgei: spin_qubit_target.0,
            transducer_calibration_merkle_root: merkle_root,
            spin_resonance_digest: resonance_digest,
            latched_post_transducer_state_root: post_state_root,
            reserved: [0u8; 8],
            mac: [0u8; 32],
        };

        let key = QuantumAcoustoelectricDescriptor::derive_mac_key(
            &desc.transducer_master_node_hgei,
            &desc.spin_qubit_target_node_hgei,
        );
        let wire = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags |= FLAG_ACOUSTOELECTRIC_STATE_LATCHED | FLAG_ACOUSTOELECTRIC_SEALED;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Convenience all-in-one execution helper for testing and automation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_acoustoelectric_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        transducer_master: HgeiV3,
        spin_qubit_target: HgeiV3,
        calibration_entries: &[AcoustoelectricTransducerCalibrationEntry],
        rf_center_frequency_mhz: u32,
        coupling_coefficient_permille: u16,
        resonance_entries: &[SpinQubitResonanceTelemetryEntry],
        spin_rabi_frequency_khz: u32,
        spin_coherence_us: u32,
        transduction_fidelity_permille: u16,
    ) -> Result<QuantumAcoustoelectricDescriptor, QuantumAcoustoelectricError> {
        let start = Instant::now();
        self.execute_step1_calibrate_piezo_idt_transduction(
            profile,
            calibration_entries,
            rf_center_frequency_mhz,
            coupling_coefficient_permille,
        )?;
        self.execute_step2_resolve_spin_rabi_resonance(
            resonance_entries,
            spin_rabi_frequency_khz,
            spin_coherence_us,
            transduction_fidelity_permille,
        )?;
        self.execute_step3_latch_acoustoelectric_state(
            next_epoch,
            transducer_master,
            spin_qubit_target,
            start,
        )
    }
}

/// Generates a deterministic test HGEI identity from a single seed byte.
pub fn make_test_acoustoelectric_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0xAA;
    bytes[1] = 0x55;
    bytes[31] = seed.wrapping_add(1);
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibration_entries(count: usize) -> Vec<AcoustoelectricTransducerCalibrationEntry> {
        (0..count)
            .map(|i| AcoustoelectricTransducerCalibrationEntry {
                site_index: i as u32,
                rf_resonance_mhz: 2_400 + ((i as u32 % 30) * 50),
                coupling_coefficient_permille: 150 + ((i as u16 % 20) * 10),
                insertion_loss_mdb: 80 + (i as u16 % 15),
                propagation_velocity_m_per_s: 3_450 + (i as u16 % 25),
                calibration_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_resonance_entries(count: usize) -> Vec<SpinQubitResonanceTelemetryEntry> {
        (0..count)
            .map(|i| SpinQubitResonanceTelemetryEntry {
                channel_index: i as u16,
                rabi_frequency_khz: 12_500 + ((i as u32 % 20) * 200),
                spin_coherence_us: 1_200 + ((i as u32 % 15) * 50),
                transduction_fidelity_permille: 950 + (i as u16 % 30),
                state_tomography_purity_permille: 980 + (i as u16 % 15),
                telemetry_digest: [(((i + 1) * 53) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage147_acoustoelectric_lifecycle_and_wire_roundtrip() {
        let master = make_test_acoustoelectric_node(0x10);
        let target = make_test_acoustoelectric_node(0x20);

        let mut engine = QuantumAcoustoelectricEngine::new(0);
        let cal_entries = sample_calibration_entries(32);
        let res_entries = sample_resonance_entries(8);

        let desc = engine
            .execute_full_acoustoelectric_lifecycle(
                PROFILE_GAAS_ALGAAS_QUANTUM_DOT,
                1,
                master,
                target,
                &cal_entries,
                2_400,
                150,
                &res_entries,
                12_500,
                1_200,
                950,
            )
            .expect("Acoustoelectric full lifecycle should succeed");

        assert_eq!(desc.magic, QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_ACOUSTOELECTRIC_STAGES);
        assert_eq!(desc.transducer_profile, PROFILE_GAAS_ALGAAS_QUANTUM_DOT);
        assert_eq!(desc.transducer_epoch, 1);
        assert_eq!(desc.site_count, 32);
        assert_eq!(desc.rf_center_frequency_mhz, 2_400);
        assert_eq!(desc.coupling_coefficient_permille, 150);
        assert_eq!(desc.spin_rabi_frequency_khz, 12_500);
        assert_eq!(desc.spin_coherence_us, 1_200);
        assert_eq!(desc.transduction_fidelity_permille, 950);
        assert!(desc.execution_latency_ns <= MAX_ACOUSTOELECTRIC_LATENCY_NS);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), QUANTUM_ACOUSTOELECTRIC_TRANSDUCER_WIRE_LEN);

        let parsed = QuantumAcoustoelectricDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage147_acoustoelectric_bounds_and_validations() {
        let master = make_test_acoustoelectric_node(0x30);
        let target = make_test_acoustoelectric_node(0x40);

        let mut engine = QuantumAcoustoelectricEngine::new(5);
        let cal_entries = sample_calibration_entries(16);
        let res_entries = sample_resonance_entries(4);

        // Out-of-bounds site count (< 16)
        let too_few_sites = sample_calibration_entries(15);
        assert!(matches!(
            engine.execute_step1_calibrate_piezo_idt_transduction(
                PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN,
                &too_few_sites,
                3_000,
                200
            ),
            Err(QuantumAcoustoelectricError::InvalidSiteCount { .. })
        ));

        // Out-of-bounds RF frequency (< 500 MHz)
        assert!(matches!(
            engine.execute_step1_calibrate_piezo_idt_transduction(
                PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN,
                &cal_entries,
                499,
                200
            ),
            Err(QuantumAcoustoelectricError::InvalidRfCenterFrequency { .. })
        ));

        // Valid Step 1
        assert!(engine
            .execute_step1_calibrate_piezo_idt_transduction(
                PROFILE_SILICON_GERMANIUM_SI_GE_VALLEY_SPIN,
                &cal_entries,
                3_000,
                200
            )
            .is_ok());

        // Out-of-bounds Rabi frequency (< 100 kHz)
        assert!(matches!(
            engine.execute_step2_resolve_spin_rabi_resonance(&res_entries, 99, 1_000, 900),
            Err(QuantumAcoustoelectricError::InvalidSpinRabiFrequency { .. })
        ));

        // Valid Step 2
        assert!(engine
            .execute_step2_resolve_spin_rabi_resonance(&res_entries, 15_000, 1_000, 900)
            .is_ok());

        // Epoch regression (candidate 5 <= current 5)
        let start = Instant::now();
        assert!(matches!(
            engine.execute_step3_latch_acoustoelectric_state(5, master, target, start),
            Err(QuantumAcoustoelectricError::NonMonotonicAcoustoelectricEpoch { .. })
        ));

        // Endpoint collision (master == target)
        assert!(matches!(
            engine.execute_step3_latch_acoustoelectric_state(6, master, master, start),
            Err(QuantumAcoustoelectricError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage147_acoustoelectric_16_point_tamper_matrix() {
        let master = make_test_acoustoelectric_node(0x50);
        let target = make_test_acoustoelectric_node(0x60);

        let mut engine = QuantumAcoustoelectricEngine::new(0);
        let cal_entries = sample_calibration_entries(16);
        let res_entries = sample_resonance_entries(4);

        let desc = engine
            .execute_full_acoustoelectric_lifecycle(
                PROFILE_DIAMOND_ZNO_PIEZO_ACOUSTIC,
                1,
                master,
                target,
                &cal_entries,
                5_000,
                300,
                &res_entries,
                25_000,
                2_500,
                980,
            )
            .expect("Lifecycle should succeed");

        let wire = desc.to_wire_bytes();

        // 16 distinct byte positions across the 240-byte wire
        let tamper_offsets = [
            0,   // Magic byte 0
            1,   // Magic byte 1
            2,   // Magic byte 2
            3,   // Magic byte 3
            4,   // Version
            5,   // Flags
            6,   // Profile MSB
            7,   // Profile LSB
            8,   // Epoch byte
            12,  // Site count
            16,  // RF freq
            20,  // Rabi freq
            28,  // Coupling coeff
            40,  // Master HGEI
            104, // Merkle root
            208, // MAC byte
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let result = QuantumAcoustoelectricDescriptor::from_wire_bytes(&tampered);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must cause deserialization failure"
            );
        }
    }
}
