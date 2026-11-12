#![forbid(unsafe_code)]
//! # Stage 141: Cavity Optomechanical Phonon-Photon Transduction & Quantum Transceiver Engine
//!
//! Master Specification Chapter 3, 125, Table 11.7 (`CONF-123`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Provides verifiable coherent microwave-to-optical quantum state transduction, laser sideband cooling
//! telemetry, acoustic phononic-crystal cavity resonance attestation, and mechanical quality factor gating
//! across distributed superconducting quantum computers, quantum repeaters, and space-to-ground optical
//! communication links. Enforces phononic crystal cavity, silica microtoroid, piezoelectric AlN nanobeam,
//! and membrane-in-the-middle profiles, mechanical resonance frequencies ($10..=10{,}000\text{ MHz}$),
//! optical pump wavelengths ($700..=1{,}650\text{ nm}$), ground-state thermal phonon occupancy bounds
//! ($1..=5{,}000\text{ milli-phonons}$), quantum transduction efficiency thresholds ($100..=1{,}000‰$ =
//! $10.0\%..=100.0\%$), strictly monotonic epoch progression, and canonical 240-byte wire descriptors
//! (`HCOP`) authenticated under domain `HYPERII-V3-CAVITY-OPTOMECHANICS-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 141 Cavity Optomechanical Transceiver Engine.
pub const DOMAIN_CAVITY_OPTOMECHANICS_STR: &str = "HYPERII-V3-CAVITY-OPTOMECHANICS-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_CAVITY_OPTOMECHANICS: &[u8] = b"HYPERII-V3-CAVITY-OPTOMECHANICS-V1";

/// 4-byte wire magic `HCOP` (`[0x48, 0x43, 0x4F, 0x50]`).
pub const CAVITY_OPTOMECHANICS_MAGIC: [u8; 4] = [0x48, 0x43, 0x4F, 0x50];

/// Canonical wire length for `CavityOptomechanicsDescriptor` (240 bytes).
pub const CAVITY_OPTOMECHANICS_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const CAVITY_OPTOMECHANICS_VERSION: u8 = 1;

/// Stage flag bit 0: Red-detuned laser sideband cooling sampled and mechanical ground state approached.
pub const FLAG_SIDEBAND_COOLING_SAMPLED: u8 = 0x01;
/// Stage flag bit 1: Microwave-to-optical coherent phonon conversion efficiency resolved.
pub const FLAG_PHONON_TRANSDUCTION_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Cavity optomechanical state and coherence metrics latched.
pub const FLAG_OPTOMECHANICAL_COHERENCE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Cavity optomechanics wire descriptor sealed and epoch progression finalized.
pub const FLAG_OPTOMECHANICAL_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_OPTOMECHANICAL_STAGES: u8 = FLAG_SIDEBAND_COOLING_SAMPLED
    | FLAG_PHONON_TRANSDUCTION_RESOLVED
    | FLAG_OPTOMECHANICAL_COHERENCE_LATCHED
    | FLAG_OPTOMECHANICAL_SEALED;

/// Profile 1: Silicon Phononic Crystal Nanobeam Cavity (Co-localized optical/mechanical defect mode).
pub const PROFILE_SILICON_PHONONIC_CRYSTAL: u16 = 1;
/// Profile 2: Silica Toroid Whispering Gallery Mode (WGM) Optomechanical Resonator.
pub const PROFILE_SILICA_TOROID_MICRORESONATOR: u16 = 2;
/// Profile 3: Piezoelectric Aluminum Nitride (AlN) Nanobeam Interdigital Transducer (IDT).
pub const PROFILE_PIEZOELECTRIC_ALN_NANOBEAM: u16 = 3;
/// Profile 4: Membrane-in-the-Middle High-Stress Si3N4 Optical Resonator.
pub const PROFILE_MEMBRANE_IN_THE_MIDDLE: u16 = 4;

/// Minimum allowable sideband cooling spectral sample points (`64`).
pub const MIN_OPTOMECHANICAL_SAMPLES: u32 = 64;
/// Maximum allowable sideband cooling spectral sample points (`65,536`).
pub const MAX_OPTOMECHANICAL_SAMPLES: u32 = 65_536;

/// Minimum mechanical phonon resonance frequency in megahertz (`10 MHz`).
pub const MIN_MECHANICAL_FREQ_MHZ: u32 = 10;
/// Maximum mechanical phonon resonance frequency in megahertz (`10,000 MHz` = `10.0 GHz`).
pub const MAX_MECHANICAL_FREQ_MHZ: u32 = 10_000;

/// Minimum optical pump laser wavelength in nanometers (`700 nm`).
pub const MIN_OPTICAL_PUMP_WAVELENGTH_NM: u32 = 700;
/// Maximum optical pump laser wavelength in nanometers (`1,650 nm` = Telecom C/L-band).
pub const MAX_OPTICAL_PUMP_WAVELENGTH_NM: u32 = 1_650;

/// Minimum thermal phonon occupancy in milli-phonons (`1 milli-phonon` = `0.001 quanta`).
pub const MIN_THERMAL_PHONON_OCCUPANCY_MILLI: u16 = 1;
/// Maximum allowable thermal phonon occupancy in milli-phonons (`5,000 milli-phonons` = `5.0 quanta`).
pub const MAX_THERMAL_PHONON_OCCUPANCY_MILLI: u16 = 5_000;

/// Minimum quantum state transduction efficiency in permille (`100‰` = `10.0%`).
pub const MIN_TRANSDUCTION_EFFICIENCY_PERMILLE: u16 = 100;
/// Maximum quantum state transduction efficiency in permille (`1,000‰` = `100.0%`).
pub const MAX_TRANSDUCTION_EFFICIENCY_PERMILLE: u16 = 1_000;

/// Minimum mechanical quality factor Qm in thousands (`100 kQ` = `10^5`).
pub const MIN_MECHANICAL_Q_FACTOR_K: u32 = 100;
/// Maximum mechanical quality factor Qm in thousands (`10,000 kQ` = `10^7`).
pub const MAX_MECHANICAL_Q_FACTOR_K: u32 = 10_000;

/// Maximum execution latency SLO for cavity optomechanics lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_OPTOMECHANICS_LATENCY_NS: u64 = 10_000_000;

/// Individual sideband cooling spectral resonance measurement entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SidebandCoolingSampleEntry {
    /// Zero-based sample index within cooling sweep.
    pub sample_index: u32,
    /// Laser detuning relative to cavity resonance in megahertz (`-10,000..=10,000 MHz`).
    pub laser_detuning_mhz: i32,
    /// Anti-Stokes scattering photon count rate in counts per second.
    pub anti_stokes_cps: u32,
    /// Intra-cavity photon number in units of $10^3$.
    pub intracavity_photons_k: u32,
    /// Estimated instantaneous phonon occupation in milli-phonons.
    pub instantaneous_phonon_milli: u16,
    /// Spectral measurement commitment digest.
    pub sample_digest: [u8; 32],
}

/// Quantum state transduction and coherent coupling telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhononTransductionTelemetryEntry {
    /// Zero-based channel identifier ($0..=63$).
    pub channel_id: u16,
    /// Optomechanical cooperativity factor in units of $10^2$ ($C = 4 g_0^2 n_{\text{cav}} / (\kappa \gamma_m)$).
    pub cooperativity_factor_c2: u32,
    /// Bidirectional photon-to-phonon conversion efficiency in permille (`100..=1,000‰`).
    pub channel_efficiency_permille: u16,
    /// Added noise quanta in milli-photons ($\le 2{,}000\text{ milli-quanta}$).
    pub added_noise_quanta_milli: u16,
    /// Mechanical resonator quality factor in thousands of Q.
    pub mechanical_q_k: u32,
    /// Channel transduction commitment digest.
    pub entry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 141 Cavity Optomechanical Transceiver Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CavityOptomechanicsDescriptor {
    /// Magic identifier bytes (`HCOP` = `[0x48, 0x43, 0x4F, 0x50]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Optomechanical architecture profile (`PROFILE_*`, 1..=4).
    pub optomechanical_profile: u16,
    /// Strictly monotonic optomechanical epoch counter ($E_{i+1} > E_i$).
    pub optomechanical_epoch: u32,
    /// Total evaluated sideband cooling spectral sample points ($64..=65{,}536$).
    pub sample_count: u32,
    /// Mechanical phonon resonance frequency in megahertz ($10..=10{,}000\text{ MHz}$).
    pub mechanical_freq_mhz: u32,
    /// Optical pump laser wavelength in nanometers ($700..=1{,}650\text{ nm}$).
    pub optical_wavelength_nm: u32,
    /// Mean thermal phonon occupancy in milli-phonons ($1..=5{,}000\text{ milli-phonons}$).
    pub thermal_phonon_occupancy_milli: u16,
    /// Quantum state transduction efficiency in permille ($100..=1{,}000‰$).
    pub transduction_efficiency_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the quantum optomechanical transceiver node.
    pub quantum_transceiver_node_hgei: [u8; 32],
    /// HGEI identity of the optical network collector or repeater node.
    pub optical_network_collector_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all sideband cooling spectral sample entries.
    pub sideband_cooling_merkle_root: [u8; 32],
    /// Digest over all phonon-photon transduction telemetry entries.
    pub phonon_transduction_digest: [u8; 32],
    /// Latched post-optomechanical state root binding previous epoch and current telemetry.
    pub latched_post_optomechanical_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for CavityOptomechanicsDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CavityOptomechanicsDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("optomechanical_profile", &self.optomechanical_profile)
            .field("optomechanical_epoch", &self.optomechanical_epoch)
            .field("sample_count", &self.sample_count)
            .field("mechanical_freq_mhz", &self.mechanical_freq_mhz)
            .field("optical_wavelength_nm", &self.optical_wavelength_nm)
            .field(
                "thermal_phonon_occupancy_milli",
                &self.thermal_phonon_occupancy_milli,
            )
            .field(
                "transduction_efficiency_permille",
                &self.transduction_efficiency_permille,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "quantum_transceiver_node_hgei",
                &format_args!("{:02X?}...", &self.quantum_transceiver_node_hgei[0..4]),
            )
            .field(
                "optical_network_collector_node_hgei",
                &format_args!(
                    "{:02X?}...",
                    &self.optical_network_collector_node_hgei[0..4]
                ),
            )
            .field(
                "sideband_cooling_merkle_root",
                &format_args!("{:02X?}...", &self.sideband_cooling_merkle_root[0..4]),
            )
            .field(
                "phonon_transduction_digest",
                &format_args!("{:02X?}...", &self.phonon_transduction_digest[0..4]),
            )
            .field(
                "latched_post_optomechanical_state_root",
                &format_args!(
                    "{:02X?}...",
                    &self.latched_post_optomechanical_state_root[0..4]
                ),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Cavity Optomechanical Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CavityOptomechanicsError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid optomechanical profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicOptomechanicalEpoch { current: u32, next: u32 },
    /// Sample count out of bounds.
    InvalidSampleCount { count: u32, min: u32, max: u32 },
    /// Mechanical frequency out of bounds.
    InvalidMechanicalFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Optical pump wavelength out of bounds.
    InvalidOpticalWavelength {
        wavelength_nm: u32,
        min: u32,
        max: u32,
    },
    /// Thermal phonon occupancy out of bounds.
    InvalidThermalPhononOccupancy {
        occupancy_milli: u16,
        min: u16,
        max: u16,
    },
    /// Transduction efficiency out of bounds.
    InvalidTransductionEfficiency {
        efficiency_permille: u16,
        min: u16,
        max: u16,
    },
    /// Mechanical quality factor out of bounds.
    InvalidMechanicalQFactor { q_k: u32, min: u32, max: u32 },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (transceiver node == collector node).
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

impl fmt::Display for CavityOptomechanicsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid cavity optomechanics magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported cavity optomechanics version: {v}")
            }
            Self::IncompleteFlags(fl) => {
                write!(f, "Incomplete cavity optomechanics flags: 0x{fl:02X}")
            }
            Self::InvalidProfile(p) => write!(f, "Invalid cavity optomechanics profile: {p}"),
            Self::NonMonotonicOptomechanicalEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic optomechanics epoch: current {current}, attempted {next}"
                )
            }
            Self::InvalidSampleCount { count, min, max } => {
                write!(
                    f,
                    "Sample count {count} outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidMechanicalFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Mechanical frequency {freq_mhz} MHz outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidOpticalWavelength {
                wavelength_nm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Optical pump wavelength {wavelength_nm} nm outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidThermalPhononOccupancy {
                occupancy_milli,
                min,
                max,
            } => {
                write!(
                    f,
                    "Thermal phonon occupancy {occupancy_milli} milli-phonons outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidTransductionEfficiency {
                efficiency_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Transduction efficiency {efficiency_permille}‰ outside permitted range [{min}..={max}]"
                )
            }
            Self::InvalidMechanicalQFactor { q_k, min, max } => {
                write!(
                    f,
                    "Mechanical Q factor {q_k} kQ outside permitted range [{min}..={max}]"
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
                    "Endpoint collision: transceiver and collector share identity {node:02X?}"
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

impl std::error::Error for CavityOptomechanicsError {}

impl CavityOptomechanicsDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(transceiver_node: &[u8; 32], collector_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(transceiver_node);
        key_material[32..64].copy_from_slice(collector_node);
        blake3_derive_key(DOMAIN_CAVITY_OPTOMECHANICS_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; CAVITY_OPTOMECHANICS_WIRE_LEN] {
        let mut out = [0u8; CAVITY_OPTOMECHANICS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.optomechanical_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.optomechanical_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.sample_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.mechanical_freq_mhz.to_be_bytes());
        out[20..24].copy_from_slice(&self.optical_wavelength_nm.to_be_bytes());
        out[24..26].copy_from_slice(&self.thermal_phonon_occupancy_milli.to_be_bytes());
        out[26..28].copy_from_slice(&self.transduction_efficiency_permille.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.quantum_transceiver_node_hgei);
        out[68..100].copy_from_slice(&self.optical_network_collector_node_hgei);
        out[100..132].copy_from_slice(&self.sideband_cooling_merkle_root);
        out[132..164].copy_from_slice(&self.phonon_transduction_digest);
        out[164..196].copy_from_slice(&self.latched_post_optomechanical_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, CavityOptomechanicsError> {
        if bytes.len() != CAVITY_OPTOMECHANICS_WIRE_LEN {
            return Err(CavityOptomechanicsError::WireLengthMismatch {
                actual: bytes.len(),
                expected: CAVITY_OPTOMECHANICS_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CAVITY_OPTOMECHANICS_MAGIC {
            return Err(CavityOptomechanicsError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != CAVITY_OPTOMECHANICS_VERSION {
            return Err(CavityOptomechanicsError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OPTOMECHANICAL_STAGES {
            return Err(CavityOptomechanicsError::IncompleteFlags(flags));
        }

        let optomechanical_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICON_PHONONIC_CRYSTAL..=PROFILE_MEMBRANE_IN_THE_MIDDLE)
            .contains(&optomechanical_profile)
        {
            return Err(CavityOptomechanicsError::InvalidProfile(
                optomechanical_profile,
            ));
        }

        let optomechanical_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sample_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OPTOMECHANICAL_SAMPLES..=MAX_OPTOMECHANICAL_SAMPLES).contains(&sample_count) {
            return Err(CavityOptomechanicsError::InvalidSampleCount {
                count: sample_count,
                min: MIN_OPTOMECHANICAL_SAMPLES,
                max: MAX_OPTOMECHANICAL_SAMPLES,
            });
        }

        let mechanical_freq_mhz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MECHANICAL_FREQ_MHZ..=MAX_MECHANICAL_FREQ_MHZ).contains(&mechanical_freq_mhz) {
            return Err(CavityOptomechanicsError::InvalidMechanicalFrequency {
                freq_mhz: mechanical_freq_mhz,
                min: MIN_MECHANICAL_FREQ_MHZ,
                max: MAX_MECHANICAL_FREQ_MHZ,
            });
        }

        let optical_wavelength_nm =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OPTICAL_PUMP_WAVELENGTH_NM..=MAX_OPTICAL_PUMP_WAVELENGTH_NM)
            .contains(&optical_wavelength_nm)
        {
            return Err(CavityOptomechanicsError::InvalidOpticalWavelength {
                wavelength_nm: optical_wavelength_nm,
                min: MIN_OPTICAL_PUMP_WAVELENGTH_NM,
                max: MAX_OPTICAL_PUMP_WAVELENGTH_NM,
            });
        }

        let thermal_phonon_occupancy_milli = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_THERMAL_PHONON_OCCUPANCY_MILLI..=MAX_THERMAL_PHONON_OCCUPANCY_MILLI)
            .contains(&thermal_phonon_occupancy_milli)
        {
            return Err(CavityOptomechanicsError::InvalidThermalPhononOccupancy {
                occupancy_milli: thermal_phonon_occupancy_milli,
                min: MIN_THERMAL_PHONON_OCCUPANCY_MILLI,
                max: MAX_THERMAL_PHONON_OCCUPANCY_MILLI,
            });
        }

        let transduction_efficiency_permille = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_TRANSDUCTION_EFFICIENCY_PERMILLE..=MAX_TRANSDUCTION_EFFICIENCY_PERMILLE)
            .contains(&transduction_efficiency_permille)
        {
            return Err(CavityOptomechanicsError::InvalidTransductionEfficiency {
                efficiency_permille: transduction_efficiency_permille,
                min: MIN_TRANSDUCTION_EFFICIENCY_PERMILLE,
                max: MAX_TRANSDUCTION_EFFICIENCY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_OPTOMECHANICS_LATENCY_NS {
            return Err(CavityOptomechanicsError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_OPTOMECHANICS_LATENCY_NS,
            });
        }

        let mut quantum_transceiver_node_hgei = [0u8; 32];
        quantum_transceiver_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut optical_network_collector_node_hgei = [0u8; 32];
        optical_network_collector_node_hgei.copy_from_slice(&bytes[68..100]);

        if quantum_transceiver_node_hgei == optical_network_collector_node_hgei {
            return Err(CavityOptomechanicsError::EndpointCollision(
                quantum_transceiver_node_hgei,
            ));
        }

        let mut sideband_cooling_merkle_root = [0u8; 32];
        sideband_cooling_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut phonon_transduction_digest = [0u8; 32];
        phonon_transduction_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_optomechanical_state_root = [0u8; 32];
        latched_post_optomechanical_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(CavityOptomechanicsError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            optomechanical_profile,
            optomechanical_epoch,
            sample_count,
            mechanical_freq_mhz,
            optical_wavelength_nm,
            thermal_phonon_occupancy_milli,
            transduction_efficiency_permille,
            execution_latency_ns,
            quantum_transceiver_node_hgei,
            optical_network_collector_node_hgei,
            sideband_cooling_merkle_root,
            phonon_transduction_digest,
            latched_post_optomechanical_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), CavityOptomechanicsError> {
        let key = Self::derive_mac_key(
            &self.quantum_transceiver_node_hgei,
            &self.optical_network_collector_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected_mac {
            Ok(())
        } else {
            Err(CavityOptomechanicsError::MacVerificationFailed)
        }
    }
}

/// Cavity Optomechanical Phonon-Photon Transceiver Engine.
#[derive(Debug, Clone)]
pub struct CavityOptomechanicsEngine {
    /// Monotonically tracked epoch counter.
    pub current_epoch: u32,
    /// Active optomechanical profile.
    pub profile: u16,
    /// Total evaluated spectral samples.
    pub sample_count: u32,
    /// Mechanical phonon resonance frequency in megahertz.
    pub mechanical_freq_mhz: u32,
    /// Optical pump laser wavelength in nanometers.
    pub optical_wavelength_nm: u32,
    /// Mean thermal phonon occupancy in milli-phonons.
    pub thermal_phonon_occupancy_milli: u16,
    /// Quantum state transduction efficiency in permille.
    pub transduction_efficiency_permille: u16,
    /// Merkle root of the sideband cooling spectrum (Step 1).
    pub cooling_merkle_root: Option<[u8; 32]>,
    /// Phonon transduction and coherence digest (Step 2).
    pub transduction_digest: Option<[u8; 32]>,
    /// Latched post-optomechanical state root (Step 3).
    pub latched_state_root: Option<[u8; 32]>,
    /// Accumulated state flags.
    pub flags: u8,
}

impl CavityOptomechanicsEngine {
    /// Creates a new cavity optomechanical transceiver engine at initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            profile: PROFILE_SILICON_PHONONIC_CRYSTAL,
            sample_count: 0,
            mechanical_freq_mhz: 5_000,
            optical_wavelength_nm: 1_550,
            thermal_phonon_occupancy_milli: 100,   // 0.100 quanta
            transduction_efficiency_permille: 500, // 50.0%
            cooling_merkle_root: None,
            transduction_digest: None,
            latched_state_root: None,
            flags: 0,
        }
    }

    /// Step 1: Sample sideband cooling spectral resonance and build pairwise Merkle root.
    pub fn execute_step1_sample_sideband_cooling(
        &mut self,
        profile: u16,
        samples: &[SidebandCoolingSampleEntry],
        mechanical_freq_mhz: u32,
        optical_wavelength_nm: u32,
    ) -> Result<[u8; 32], CavityOptomechanicsError> {
        if !(PROFILE_SILICON_PHONONIC_CRYSTAL..=PROFILE_MEMBRANE_IN_THE_MIDDLE).contains(&profile) {
            return Err(CavityOptomechanicsError::InvalidProfile(profile));
        }

        let count = samples.len() as u32;
        if !(MIN_OPTOMECHANICAL_SAMPLES..=MAX_OPTOMECHANICAL_SAMPLES).contains(&count) {
            return Err(CavityOptomechanicsError::InvalidSampleCount {
                count,
                min: MIN_OPTOMECHANICAL_SAMPLES,
                max: MAX_OPTOMECHANICAL_SAMPLES,
            });
        }

        if !(MIN_MECHANICAL_FREQ_MHZ..=MAX_MECHANICAL_FREQ_MHZ).contains(&mechanical_freq_mhz) {
            return Err(CavityOptomechanicsError::InvalidMechanicalFrequency {
                freq_mhz: mechanical_freq_mhz,
                min: MIN_MECHANICAL_FREQ_MHZ,
                max: MAX_MECHANICAL_FREQ_MHZ,
            });
        }

        if !(MIN_OPTICAL_PUMP_WAVELENGTH_NM..=MAX_OPTICAL_PUMP_WAVELENGTH_NM)
            .contains(&optical_wavelength_nm)
        {
            return Err(CavityOptomechanicsError::InvalidOpticalWavelength {
                wavelength_nm: optical_wavelength_nm,
                min: MIN_OPTICAL_PUMP_WAVELENGTH_NM,
                max: MAX_OPTICAL_PUMP_WAVELENGTH_NM,
            });
        }

        let mut sample_hashes: Vec<[u8; 32]> = Vec::with_capacity(samples.len());
        for sample in samples {
            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(&sample.sample_index.to_be_bytes());
            buf.extend_from_slice(&sample.laser_detuning_mhz.to_be_bytes());
            buf.extend_from_slice(&sample.anti_stokes_cps.to_be_bytes());
            buf.extend_from_slice(&sample.intracavity_photons_k.to_be_bytes());
            buf.extend_from_slice(&sample.instantaneous_phonon_milli.to_be_bytes());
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
        self.sample_count = count;
        self.mechanical_freq_mhz = mechanical_freq_mhz;
        self.optical_wavelength_nm = optical_wavelength_nm;
        self.cooling_merkle_root = Some(root);
        self.flags |= FLAG_SIDEBAND_COOLING_SAMPLED;
        Ok(root)
    }

    /// Step 2: Synthesize phonon-photon transduction and verify efficiency and thermal occupation.
    pub fn execute_step2_synthesize_transduction(
        &mut self,
        telemetry_entries: &[PhononTransductionTelemetryEntry],
        thermal_phonon_milli: u16,
        transduction_efficiency_permille: u16,
    ) -> Result<[u8; 32], CavityOptomechanicsError> {
        if self.flags & FLAG_SIDEBAND_COOLING_SAMPLED == 0 {
            return Err(CavityOptomechanicsError::LifecycleOutOfOrder(
                "Step 1 (sample sideband cooling) must precede Step 2",
            ));
        }

        if telemetry_entries.is_empty() {
            return Err(CavityOptomechanicsError::LifecycleOutOfOrder(
                "At least one phonon transduction telemetry entry is required",
            ));
        }

        if !(MIN_THERMAL_PHONON_OCCUPANCY_MILLI..=MAX_THERMAL_PHONON_OCCUPANCY_MILLI)
            .contains(&thermal_phonon_milli)
        {
            return Err(CavityOptomechanicsError::InvalidThermalPhononOccupancy {
                occupancy_milli: thermal_phonon_milli,
                min: MIN_THERMAL_PHONON_OCCUPANCY_MILLI,
                max: MAX_THERMAL_PHONON_OCCUPANCY_MILLI,
            });
        }

        if !(MIN_TRANSDUCTION_EFFICIENCY_PERMILLE..=MAX_TRANSDUCTION_EFFICIENCY_PERMILLE)
            .contains(&transduction_efficiency_permille)
        {
            return Err(CavityOptomechanicsError::InvalidTransductionEfficiency {
                efficiency_permille: transduction_efficiency_permille,
                min: MIN_TRANSDUCTION_EFFICIENCY_PERMILLE,
                max: MAX_TRANSDUCTION_EFFICIENCY_PERMILLE,
            });
        }

        let mut buf = Vec::with_capacity(telemetry_entries.len() * 48);
        for entry in telemetry_entries {
            if !(MIN_MECHANICAL_Q_FACTOR_K..=MAX_MECHANICAL_Q_FACTOR_K)
                .contains(&entry.mechanical_q_k)
            {
                return Err(CavityOptomechanicsError::InvalidMechanicalQFactor {
                    q_k: entry.mechanical_q_k,
                    min: MIN_MECHANICAL_Q_FACTOR_K,
                    max: MAX_MECHANICAL_Q_FACTOR_K,
                });
            }
            buf.extend_from_slice(&entry.channel_id.to_be_bytes());
            buf.extend_from_slice(&entry.cooperativity_factor_c2.to_be_bytes());
            buf.extend_from_slice(&entry.channel_efficiency_permille.to_be_bytes());
            buf.extend_from_slice(&entry.added_noise_quanta_milli.to_be_bytes());
            buf.extend_from_slice(&entry.mechanical_q_k.to_be_bytes());
            buf.extend_from_slice(&entry.entry_digest);
        }

        let digest = blake3_hash(&buf);
        self.thermal_phonon_occupancy_milli = thermal_phonon_milli;
        self.transduction_efficiency_permille = transduction_efficiency_permille;
        self.transduction_digest = Some(digest);
        self.flags |= FLAG_PHONON_TRANSDUCTION_RESOLVED | FLAG_OPTOMECHANICAL_COHERENCE_LATCHED;
        Ok(digest)
    }

    /// Step 3: Latch post-optomechanical state root, enforce monotonic epoch progression, and seal wire descriptor.
    pub fn execute_step3_latch_optomechanical_state(
        &mut self,
        next_epoch: u32,
        transceiver_node: &[u8; 32],
        collector_node: &[u8; 32],
    ) -> Result<
        (
            CavityOptomechanicsDescriptor,
            [u8; CAVITY_OPTOMECHANICS_WIRE_LEN],
        ),
        CavityOptomechanicsError,
    > {
        let t0 = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(CavityOptomechanicsError::NonMonotonicOptomechanicalEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if transceiver_node == collector_node {
            return Err(CavityOptomechanicsError::EndpointCollision(
                *transceiver_node,
            ));
        }

        let step1_root =
            self.cooling_merkle_root
                .ok_or(CavityOptomechanicsError::LifecycleOutOfOrder(
                    "Step 1 root missing",
                ))?;
        let step2_digest =
            self.transduction_digest
                .ok_or(CavityOptomechanicsError::LifecycleOutOfOrder(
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
        self.flags |= FLAG_OPTOMECHANICAL_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;

        let mut desc = CavityOptomechanicsDescriptor {
            magic: CAVITY_OPTOMECHANICS_MAGIC,
            version: CAVITY_OPTOMECHANICS_VERSION,
            flags: self.flags,
            optomechanical_profile: self.profile,
            optomechanical_epoch: next_epoch,
            sample_count: self.sample_count,
            mechanical_freq_mhz: self.mechanical_freq_mhz,
            optical_wavelength_nm: self.optical_wavelength_nm,
            thermal_phonon_occupancy_milli: self.thermal_phonon_occupancy_milli,
            transduction_efficiency_permille: self.transduction_efficiency_permille,
            execution_latency_ns: elapsed_ns,
            quantum_transceiver_node_hgei: *transceiver_node,
            optical_network_collector_node_hgei: *collector_node,
            sideband_cooling_merkle_root: step1_root,
            phonon_transduction_digest: step2_digest,
            latched_post_optomechanical_state_root: latched_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = CavityOptomechanicsDescriptor::derive_mac_key(transceiver_node, collector_node);
        let wire_pre = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire_pre[0..208]);

        let final_wire = desc.to_wire_bytes();
        Ok((desc, final_wire))
    }

    /// Full end-to-end execution of all 3 lifecycle steps.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_cavity_optomechanics(
        &mut self,
        profile: u16,
        samples: &[SidebandCoolingSampleEntry],
        telemetry_entries: &[PhononTransductionTelemetryEntry],
        mechanical_freq_mhz: u32,
        optical_wavelength_nm: u32,
        thermal_phonon_milli: u16,
        transduction_efficiency_permille: u16,
        next_epoch: u32,
        transceiver_node: &[u8; 32],
        collector_node: &[u8; 32],
    ) -> Result<
        (
            CavityOptomechanicsDescriptor,
            [u8; CAVITY_OPTOMECHANICS_WIRE_LEN],
        ),
        CavityOptomechanicsError,
    > {
        self.execute_step1_sample_sideband_cooling(
            profile,
            samples,
            mechanical_freq_mhz,
            optical_wavelength_nm,
        )?;
        self.execute_step2_synthesize_transduction(
            telemetry_entries,
            thermal_phonon_milli,
            transduction_efficiency_permille,
        )?;
        self.execute_step3_latch_optomechanical_state(next_epoch, transceiver_node, collector_node)
    }
}

/// Helper function to create deterministic test nodes.
pub fn make_test_optomechanical_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_cooling_samples(count: usize) -> Vec<SidebandCoolingSampleEntry> {
        (0..count)
            .map(|i| SidebandCoolingSampleEntry {
                sample_index: i as u32,
                laser_detuning_mhz: -5_000 + ((i as i32 % 50) * 10),
                anti_stokes_cps: 500_000 + ((i as u32 % 40) * 1_000),
                intracavity_photons_k: 100 + (i as u32 % 20),
                instantaneous_phonon_milli: 80 + (i as u16 % 10),
                sample_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn generate_test_telemetry_entries(count: usize) -> Vec<PhononTransductionTelemetryEntry> {
        (0..count)
            .map(|i| PhononTransductionTelemetryEntry {
                channel_id: i as u16,
                cooperativity_factor_c2: 1_500 + ((i as u32 % 10) * 50),
                channel_efficiency_permille: 550 + ((i as u16 % 10) * 10),
                added_noise_quanta_milli: 120 + ((i as u16 % 5) * 10),
                mechanical_q_k: 1_200 + ((i as u32 % 5) * 100),
                entry_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage141_cavity_optomechanics_lifecycle_and_wire_roundtrip() {
        let mut engine = CavityOptomechanicsEngine::new(0);
        let transceiver = make_test_optomechanical_node(0x71);
        let collector = make_test_optomechanical_node(0x82);

        let samples = generate_test_cooling_samples(64);
        let entries = generate_test_telemetry_entries(4);

        let (desc, wire) = engine
            .execute_full_cavity_optomechanics(
                PROFILE_SILICON_PHONONIC_CRYSTAL,
                &samples,
                &entries,
                5_000,
                1_550,
                90,  // 0.090 quanta ground-state
                620, // 62.0% efficiency
                1,
                &transceiver.0,
                &collector.0,
            )
            .expect("full optomechanics execution failed");

        assert_eq!(desc.magic, CAVITY_OPTOMECHANICS_MAGIC);
        assert_eq!(desc.version, CAVITY_OPTOMECHANICS_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OPTOMECHANICAL_STAGES);
        assert_eq!(
            desc.optomechanical_profile,
            PROFILE_SILICON_PHONONIC_CRYSTAL
        );
        assert_eq!(desc.optomechanical_epoch, 1);
        assert_eq!(desc.sample_count, 64);
        assert_eq!(desc.mechanical_freq_mhz, 5_000);
        assert_eq!(desc.optical_wavelength_nm, 1_550);
        assert_eq!(desc.thermal_phonon_occupancy_milli, 90);
        assert_eq!(desc.transduction_efficiency_permille, 620);
        assert_eq!(desc.quantum_transceiver_node_hgei, transceiver.0);
        assert_eq!(desc.optical_network_collector_node_hgei, collector.0);
        assert_eq!(wire.len(), CAVITY_OPTOMECHANICS_WIRE_LEN);

        let decoded =
            CavityOptomechanicsDescriptor::from_wire_bytes(&wire).expect("decoding failed");
        assert_eq!(desc, decoded);
        assert!(decoded.verify_mac().is_ok());
    }

    #[test]
    fn test_stage141_parameter_bounds_and_thermal_phonon_limits() {
        let mut engine = CavityOptomechanicsEngine::new(0);
        let transceiver = make_test_optomechanical_node(0x11);
        let collector = make_test_optomechanical_node(0x22);

        // Under min samples
        let too_few_samples = generate_test_cooling_samples(63);
        let err_count = engine.execute_step1_sample_sideband_cooling(
            PROFILE_SILICA_TOROID_MICRORESONATOR,
            &too_few_samples,
            5_000,
            1_550,
        );
        assert!(matches!(
            err_count,
            Err(CavityOptomechanicsError::InvalidSampleCount { .. })
        ));

        // Valid Step 1
        let valid_samples = generate_test_cooling_samples(64);
        engine
            .execute_step1_sample_sideband_cooling(
                PROFILE_SILICA_TOROID_MICRORESONATOR,
                &valid_samples,
                5_000,
                1_550,
            )
            .unwrap();

        // Thermal phonon occupancy over 5,000 milli-phonons
        let entries = generate_test_telemetry_entries(4);
        let err_phonon = engine.execute_step2_synthesize_transduction(
            &entries, 6_000, // 6.000 quanta > 5.000 limit
            500,
        );
        assert!(matches!(
            err_phonon,
            Err(CavityOptomechanicsError::InvalidThermalPhononOccupancy { .. })
        ));

        // Valid Step 2
        engine
            .execute_step2_synthesize_transduction(&entries, 120, 500)
            .unwrap();

        // Epoch regression test
        let err_epoch =
            engine.execute_step3_latch_optomechanical_state(0, &transceiver.0, &collector.0);
        assert!(matches!(
            err_epoch,
            Err(CavityOptomechanicsError::NonMonotonicOptomechanicalEpoch { .. })
        ));

        // Endpoint collision test
        let err_coll =
            engine.execute_step3_latch_optomechanical_state(1, &transceiver.0, &transceiver.0);
        assert!(matches!(
            err_coll,
            Err(CavityOptomechanicsError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage141_16_point_tamper_matrix() {
        let mut engine = CavityOptomechanicsEngine::new(0);
        let transceiver = make_test_optomechanical_node(0x33);
        let collector = make_test_optomechanical_node(0x44);

        let samples = generate_test_cooling_samples(64);
        let entries = generate_test_telemetry_entries(4);

        let (_desc, wire) = engine
            .execute_full_cavity_optomechanics(
                PROFILE_MEMBRANE_IN_THE_MIDDLE,
                &samples,
                &entries,
                50, // 50 MHz membrane
                1_064,
                80,
                450,
                1,
                &transceiver.0,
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
            12,  // Sample count
            16,  // Mechanical freq
            20,  // Wavelength
            24,  // Thermal phonon
            26,  // Efficiency
            36,  // Transceiver node
            68,  // Collector node
            100, // Sideband cooling Merkle root
            132, // Transduction digest
            164, // Latched state root
            208, // BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x3F;
            let res = CavityOptomechanicsDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tampering at byte offset {offset} must fail deserialization or MAC check"
            );
        }
    }
}
