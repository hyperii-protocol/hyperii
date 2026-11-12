#![forbid(unsafe_code)]
//! # Stage 149: Cavity Opto-Electro-Mechanical Coherent Transduction & Quantum Microwave-to-Optical State Converter Engine
//!
//! Master Specification Chapter 4, 129, Table 12.11 (`CONF-131`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements bidirectional coherent microwave-to-optical quantum state transduction utilizing intermediate
//! high-Q mechanical membrane resonators, integrated piezoelectric optomechanical crystals, cryogenic bulk
//! electro-optic Pockels cavities, and rare-earth doped crystal optical spin interfaces. Provides deterministic
//! microwave qubit readout conversion to telecom optical photons with high quantum cooperativity ($C_{em}, C_{om} \ge 10$),
//! sub-quanta added thermal noise ($n_{add} \le 5.00$), quantum conversion efficiency ($\eta \ge 10.0\%$),
//! strictly monotonic epoch progression, and canonical 240-byte wire descriptors (`HCOT`) authenticated
//! under domain `HYPERII-V3-CAVITY-OPTO-ELECTRO-MECHANICAL-TRANSDUCER-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 149 Cavity Opto-Electro-Mechanical Transducer Engine.
pub const DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_STR: &str =
    "HYPERII-V3-CAVITY-OPTO-ELECTRO-MECHANICAL-TRANSDUCER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER: &[u8] =
    b"HYPERII-V3-CAVITY-OPTO-ELECTRO-MECHANICAL-TRANSDUCER-V1";

/// 4-byte wire magic `HCOT` (`[0x48, 0x43, 0x4F, 0x54]`).
pub const CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC: [u8; 4] = [0x48, 0x43, 0x4F, 0x54];

/// Canonical wire length for `CavityOptoElectroMechanicalDescriptor` (240 bytes).
pub const CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_VERSION: u8 = 1;

/// Stage flag bit 0: Microwave electromechanical LC resonator and membrane mode calibrated.
pub const FLAG_ELECTROMECHANICAL_RESONATOR_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Optical cavity sideband cooling and bidirectional photon state conversion resolved.
pub const FLAG_OPTOMECHANICAL_CONVERSION_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Quantum transduction channel state latched and epoch progression verified.
pub const FLAG_TRANSDUCTION_CHANNEL_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Cavity opto-electro-mechanical transducer wire descriptor sealed.
pub const FLAG_TRANSDUCER_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_TRANSDUCER_STAGES: u8 = FLAG_ELECTROMECHANICAL_RESONATOR_CALIBRATED
    | FLAG_OPTOMECHANICAL_CONVERSION_RESOLVED
    | FLAG_TRANSDUCTION_CHANNEL_STATE_LATCHED
    | FLAG_TRANSDUCER_DESCRIPTOR_SEALED;

/// Profile 1: Aluminum Nitride on High-Q Silicon Nitride (Si3N4) Membrane Resonator.
pub const PROFILE_ALN_MEMBRANE_SILICON_NITRIDE: u16 = 1;
/// Profile 2: Lithium Niobate (LiNbO3) Nanophotonic Optomechanical Crystal.
pub const PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL: u16 = 2;
/// Profile 3: Bulk Pockels Cryogenic Whispering-Gallery Electro-Optic Resonator.
pub const PROFILE_ELECTRO_OPTIC_BULK_POCKELS: u16 = 3;
/// Profile 4: Rare-Earth Doped Crystal (Er3+:Y2SiO5) Optical Spin Interface.
pub const PROFILE_RARE_EARTH_DOPED_CRYSTAL: u16 = 4;

/// Minimum allowable evaluated transducer nodes (`16` nodes).
pub const MIN_TRANSDUCER_NODES: u32 = 16;
/// Maximum allowable evaluated transducer nodes (`4,096` nodes).
pub const MAX_TRANSDUCER_NODES: u32 = 4_096;

/// Minimum microwave resonance frequency in megahertz (`2,000 MHz` = `2.0 GHz`).
pub const MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ: u32 = 2_000;
/// Maximum microwave resonance frequency in megahertz (`18,000 MHz` = `18.0 GHz`).
pub const MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ: u32 = 18_000;

/// Minimum optical carrier wavelength in nanometers (`1,500 nm`).
pub const MIN_OPTICAL_WAVELENGTH_NM: u32 = 1_500;
/// Maximum optical carrier wavelength in nanometers (`1,600 nm`).
pub const MAX_OPTICAL_WAVELENGTH_NM: u32 = 1_600;

/// Minimum electromechanical cooperativity $C_{em}$ (`10`).
pub const MIN_ELECTROMECHANICAL_COOPERATIVITY: u32 = 10;
/// Maximum electromechanical cooperativity $C_{em}$ (`10,000`).
pub const MAX_ELECTROMECHANICAL_COOPERATIVITY: u32 = 10_000;

/// Minimum optomechanical cooperativity $C_{om}$ (`10`).
pub const MIN_OPTOMECHANICAL_COOPERATIVITY: u32 = 10;
/// Maximum optomechanical cooperativity $C_{om}$ (`10,000`).
pub const MAX_OPTOMECHANICAL_COOPERATIVITY: u32 = 10_000;

/// Minimum microwave-to-optical conversion efficiency in permille (`100` = `10.0%`).
pub const MIN_CONVERSION_EFFICIENCY_PERMILLE: u16 = 100;
/// Maximum microwave-to-optical conversion efficiency in permille (`999` = `99.9%`).
pub const MAX_CONVERSION_EFFICIENCY_PERMILLE: u16 = 999;

/// Minimum added thermal noise in centiquanta (`1` = `0.01` noise quanta).
pub const MIN_ADDED_NOISE_CENTIQUANTA: u16 = 1;
/// Maximum added thermal noise in centiquanta (`500` = `5.00` noise quanta).
pub const MAX_ADDED_NOISE_CENTIQUANTA: u16 = 500;

/// Maximum execution latency SLO for transducer lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_TRANSDUCER_LATENCY_NS: u64 = 10_000_000;

/// Individual opto-electro-mechanical transducer node calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransducerNodeCalibrationEntry {
    /// Zero-based node index within transducer mesh array ($0..=4{,}095$).
    pub node_index: u32,
    /// Local microwave LC resonance frequency in megahertz ($2{,}000..=18{,}000\text{ MHz}$).
    pub microwave_frequency_mhz: u32,
    /// Mechanical membrane resonance frequency in kilohertz ($100..=50{,}000\text{ kHz}$).
    pub mechanical_resonance_khz: u32,
    /// Electromechanical coupling rate $g_{em}/2\pi$ in kilohertz ($1..=5{,}000\text{ kHz}$).
    pub electromechanical_coupling_khz: u32,
    /// Local electromechanical cooperativity $C_{em}$ ($10..=10{,}000$).
    pub electromechanical_cooperativity: u32,
    /// Node-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry reading from laser sideband cooling and quantum state conversion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpticalConversionTelemetryEntry {
    /// Zero-based sample or channel index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Optical laser sideband detuning in kilohertz (negative red-detuned, e.g. $-50{,}000..=0$).
    pub optical_detuning_khz: i32,
    /// Optomechanical coupling rate $g_{om}/2\pi$ in kilohertz ($1..=5{,}000\text{ kHz}$).
    pub optomechanical_coupling_khz: u32,
    /// Optomechanical cooperativity $C_{om}$ ($10..=10{,}000$).
    pub optomechanical_cooperativity: u32,
    /// Measured state conversion efficiency in permille ($100..=999\text{ \textperthousand}$).
    pub conversion_efficiency_permille: u16,
    /// Added thermal noise in centiquanta ($1..=500\text{ centiquanta}$).
    pub added_noise_centiquanta: u16,
}

/// Canonical 240-byte wire descriptor for Stage 149 Cavity Opto-Electro-Mechanical Transducer.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CavityOptoElectroMechanicalDescriptor {
    /// Magic identifier bytes (`HCOT` = `[0x48, 0x43, 0x4F, 0x54]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Transducer architecture profile (`PROFILE_*`, 1..=4).
    pub transducer_profile: u16,
    /// Strictly monotonic transducer epoch counter ($E_{i+1} > E_i$).
    pub transducer_epoch: u32,
    /// Total evaluated transducer mesh nodes ($16..=4{,}096$).
    pub node_count: u32,
    /// Microwave center carrier frequency in megahertz ($2{,}000..=18{,}000\text{ MHz}$).
    pub microwave_frequency_mhz: u32,
    /// Optical carrier laser wavelength in nanometers ($1{,}500..=1{,}600\text{ nm}$).
    pub optical_wavelength_nm: u32,
    /// Electromechanical quantum cooperativity $C_{em}$ ($10..=10{,}000$).
    pub electromechanical_cooperativity: u32,
    /// Optomechanical quantum cooperativity $C_{om}$ ($10..=10{,}000$).
    pub optomechanical_cooperativity: u32,
    /// Microwave-to-optical conversion efficiency in permille ($100..=999\text{ \textperthousand}$).
    pub conversion_efficiency_permille: u16,
    /// Added thermal noise in centiquanta ($1..=500\text{ centiquanta}$).
    pub added_noise_centiquanta: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the microwave superconducting circuit source node.
    pub microwave_source_node_hgei: [u8; 32],
    /// HGEI identity of the optical telecom photonic destination node.
    pub optical_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all transducer node calibration entries.
    pub transducer_nodes_merkle_root: [u8; 32],
    /// Digest over all optical conversion telemetry entries.
    pub optical_conversion_digest: [u8; 32],
    /// Latched post-transduction state root binding previous epoch and current telemetry.
    pub latched_post_transduction_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 4],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for CavityOptoElectroMechanicalDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CavityOptoElectroMechanicalDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("transducer_profile", &self.transducer_profile)
            .field("transducer_epoch", &self.transducer_epoch)
            .field("node_count", &self.node_count)
            .field("microwave_frequency_mhz", &self.microwave_frequency_mhz)
            .field("optical_wavelength_nm", &self.optical_wavelength_nm)
            .field(
                "electromechanical_cooperativity",
                &self.electromechanical_cooperativity,
            )
            .field(
                "optomechanical_cooperativity",
                &self.optomechanical_cooperativity,
            )
            .field(
                "conversion_efficiency_permille",
                &self.conversion_efficiency_permille,
            )
            .field("added_noise_centiquanta", &self.added_noise_centiquanta)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "microwave_source_node_hgei",
                &format_args!("{:02x?}...", &self.microwave_source_node_hgei[..8]),
            )
            .field(
                "optical_target_node_hgei",
                &format_args!("{:02x?}...", &self.optical_target_node_hgei[..8]),
            )
            .field(
                "transducer_nodes_merkle_root",
                &format_args!("{:02x?}...", &self.transducer_nodes_merkle_root[..8]),
            )
            .field(
                "optical_conversion_digest",
                &format_args!("{:02x?}...", &self.optical_conversion_digest[..8]),
            )
            .field(
                "latched_post_transduction_state_root",
                &format_args!(
                    "{:02x?}...",
                    &self.latched_post_transduction_state_root[..8]
                ),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 149 Cavity Opto-Electro-Mechanical Transducer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CavityOptoElectroMechanicalError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HCOT`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Transducer architecture profile is invalid.
    InvalidProfile(u16),
    /// Evaluated node count outside permitted bounds ($16..=4{,}096$).
    InvalidNodeCount { count: u32, min: u32, max: u32 },
    /// Microwave resonance frequency outside permitted bounds ($2{,}000..=18{,}000\text{ MHz}$).
    InvalidMicrowaveFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Optical wavelength outside permitted bounds ($1{,}500..=1{,}600\text{ nm}$).
    InvalidOpticalWavelength {
        wavelength_nm: u32,
        min: u32,
        max: u32,
    },
    /// Electromechanical cooperativity outside permitted bounds ($10..=10{,}000$).
    InvalidElectromechanicalCooperativity { coop: u32, min: u32, max: u32 },
    /// Optomechanical cooperativity outside permitted bounds ($10..=10{,}000$).
    InvalidOptomechanicalCooperativity { coop: u32, min: u32, max: u32 },
    /// Conversion efficiency outside permitted bounds ($100..=999\text{ \textperthousand}$).
    InvalidConversionEfficiency {
        eff_permille: u16,
        min: u16,
        max: u16,
    },
    /// Added thermal noise outside permitted bounds ($1..=500\text{ centiquanta}$).
    InvalidAddedNoise {
        noise_centiquanta: u16,
        min: u16,
        max: u16,
    },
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

impl fmt::Display for CavityOptoElectroMechanicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Transducer wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic(m) => write!(f, "Invalid transducer magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported transducer version: {v}"),
            Self::InvalidProfile(p) => write!(f, "Invalid transducer profile: {p}"),
            Self::InvalidNodeCount { count, min, max } => {
                write!(
                    f,
                    "Node count {count} outside permitted range [{min}, {max}]"
                )
            }
            Self::InvalidMicrowaveFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Microwave frequency {freq_mhz} MHz outside range [{min}, {max}] MHz"
                )
            }
            Self::InvalidOpticalWavelength {
                wavelength_nm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Optical wavelength {wavelength_nm} nm outside range [{min}, {max}] nm"
                )
            }
            Self::InvalidElectromechanicalCooperativity { coop, min, max } => {
                write!(
                    f,
                    "Electromechanical cooperativity {coop} outside range [{min}, {max}]"
                )
            }
            Self::InvalidOptomechanicalCooperativity { coop, min, max } => {
                write!(
                    f,
                    "Optomechanical cooperativity {coop} outside range [{min}, {max}]"
                )
            }
            Self::InvalidConversionEfficiency {
                eff_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Conversion efficiency {eff_permille} permille outside range [{min}, {max}]"
                )
            }
            Self::InvalidAddedNoise {
                noise_centiquanta,
                min,
                max,
            } => {
                write!(f, "Added thermal noise {noise_centiquanta} centiquanta outside range [{min}, {max}]")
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
                    "Transducer latency {latency_ns} ns exceeded budget {budget_ns} ns"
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

impl std::error::Error for CavityOptoElectroMechanicalError {}

impl CavityOptoElectroMechanicalDescriptor {
    /// Serializes descriptor to canonical 240-byte wire layout.
    pub fn to_bytes(&self) -> [u8; CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN] {
        let mut buf = [0u8; CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.transducer_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.transducer_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.node_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.microwave_frequency_mhz.to_be_bytes());
        buf[20..24].copy_from_slice(&self.optical_wavelength_nm.to_be_bytes());
        buf[24..28].copy_from_slice(&self.electromechanical_cooperativity.to_be_bytes());
        buf[28..32].copy_from_slice(&self.optomechanical_cooperativity.to_be_bytes());
        buf[32..34].copy_from_slice(&self.conversion_efficiency_permille.to_be_bytes());
        buf[34..36].copy_from_slice(&self.added_noise_centiquanta.to_be_bytes());
        buf[36..44].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[44..76].copy_from_slice(&self.microwave_source_node_hgei);
        buf[76..108].copy_from_slice(&self.optical_target_node_hgei);
        buf[108..140].copy_from_slice(&self.transducer_nodes_merkle_root);
        buf[140..172].copy_from_slice(&self.optical_conversion_digest);
        buf[172..204].copy_from_slice(&self.latched_post_transduction_state_root);
        buf[204..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, CavityOptoElectroMechanicalError> {
        if bytes.len() != CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN {
            return Err(CavityOptoElectroMechanicalError::WireLengthMismatch {
                expected: CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC {
            return Err(CavityOptoElectroMechanicalError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_VERSION {
            return Err(CavityOptoElectroMechanicalError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        let transducer_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&transducer_profile) {
            return Err(CavityOptoElectroMechanicalError::InvalidProfile(
                transducer_profile,
            ));
        }

        let transducer_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let node_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TRANSDUCER_NODES..=MAX_TRANSDUCER_NODES).contains(&node_count) {
            return Err(CavityOptoElectroMechanicalError::InvalidNodeCount {
                count: node_count,
                min: MIN_TRANSDUCER_NODES,
                max: MAX_TRANSDUCER_NODES,
            });
        }

        let microwave_frequency_mhz =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ..=MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ)
            .contains(&microwave_frequency_mhz)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidMicrowaveFrequency {
                    freq_mhz: microwave_frequency_mhz,
                    min: MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ,
                    max: MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ,
                },
            );
        }

        let optical_wavelength_nm =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OPTICAL_WAVELENGTH_NM..=MAX_OPTICAL_WAVELENGTH_NM).contains(&optical_wavelength_nm)
        {
            return Err(CavityOptoElectroMechanicalError::InvalidOpticalWavelength {
                wavelength_nm: optical_wavelength_nm,
                min: MIN_OPTICAL_WAVELENGTH_NM,
                max: MAX_OPTICAL_WAVELENGTH_NM,
            });
        }

        let electromechanical_cooperativity =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ELECTROMECHANICAL_COOPERATIVITY..=MAX_ELECTROMECHANICAL_COOPERATIVITY)
            .contains(&electromechanical_cooperativity)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidElectromechanicalCooperativity {
                    coop: electromechanical_cooperativity,
                    min: MIN_ELECTROMECHANICAL_COOPERATIVITY,
                    max: MAX_ELECTROMECHANICAL_COOPERATIVITY,
                },
            );
        }

        let optomechanical_cooperativity =
            u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OPTOMECHANICAL_COOPERATIVITY..=MAX_OPTOMECHANICAL_COOPERATIVITY)
            .contains(&optomechanical_cooperativity)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidOptomechanicalCooperativity {
                    coop: optomechanical_cooperativity,
                    min: MIN_OPTOMECHANICAL_COOPERATIVITY,
                    max: MAX_OPTOMECHANICAL_COOPERATIVITY,
                },
            );
        }

        let conversion_efficiency_permille = u16::from_be_bytes([bytes[32], bytes[33]]);
        if !(MIN_CONVERSION_EFFICIENCY_PERMILLE..=MAX_CONVERSION_EFFICIENCY_PERMILLE)
            .contains(&conversion_efficiency_permille)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidConversionEfficiency {
                    eff_permille: conversion_efficiency_permille,
                    min: MIN_CONVERSION_EFFICIENCY_PERMILLE,
                    max: MAX_CONVERSION_EFFICIENCY_PERMILLE,
                },
            );
        }

        let added_noise_centiquanta = u16::from_be_bytes([bytes[34], bytes[35]]);
        if !(MIN_ADDED_NOISE_CENTIQUANTA..=MAX_ADDED_NOISE_CENTIQUANTA)
            .contains(&added_noise_centiquanta)
        {
            return Err(CavityOptoElectroMechanicalError::InvalidAddedNoise {
                noise_centiquanta: added_noise_centiquanta,
                min: MIN_ADDED_NOISE_CENTIQUANTA,
                max: MAX_ADDED_NOISE_CENTIQUANTA,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[36], bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
        ]);
        if execution_latency_ns > MAX_TRANSDUCER_LATENCY_NS {
            return Err(CavityOptoElectroMechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_TRANSDUCER_LATENCY_NS,
            });
        }

        let mut microwave_source_node_hgei = [0u8; 32];
        microwave_source_node_hgei.copy_from_slice(&bytes[44..76]);

        let mut optical_target_node_hgei = [0u8; 32];
        optical_target_node_hgei.copy_from_slice(&bytes[76..108]);

        if microwave_source_node_hgei == optical_target_node_hgei {
            return Err(CavityOptoElectroMechanicalError::EndpointCollision(
                microwave_source_node_hgei,
            ));
        }

        let mut transducer_nodes_merkle_root = [0u8; 32];
        transducer_nodes_merkle_root.copy_from_slice(&bytes[108..140]);

        let mut optical_conversion_digest = [0u8; 32];
        optical_conversion_digest.copy_from_slice(&bytes[140..172]);

        let mut latched_post_transduction_state_root = [0u8; 32];
        latched_post_transduction_state_root.copy_from_slice(&bytes[172..204]);

        let mut reserved = [0u8; 4];
        reserved.copy_from_slice(&bytes[204..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(CavityOptoElectroMechanicalError::MacVerificationFailure);
        }

        Ok(Self {
            magic,
            version,
            flags,
            transducer_profile,
            transducer_epoch,
            node_count,
            microwave_frequency_mhz,
            optical_wavelength_nm,
            electromechanical_cooperativity,
            optomechanical_cooperativity,
            conversion_efficiency_permille,
            added_noise_centiquanta,
            execution_latency_ns,
            microwave_source_node_hgei,
            optical_target_node_hgei,
            transducer_nodes_merkle_root,
            optical_conversion_digest,
            latched_post_transduction_state_root,
            reserved,
            mac,
        })
    }
}

/// Stage 149 Cavity Opto-Electro-Mechanical Quantum Transducer Engine.
pub struct CavityOptoElectroMechanicalEngine {
    mac_key: [u8; 32],
}

impl CavityOptoElectroMechanicalEngine {
    /// Creates a new transducer engine with a derived key.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let derived = blake3_derive_key(
            DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_STR,
            seed_key,
        );
        Self { mac_key: derived }
    }

    /// Accessor for the derived keyed MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Characterize microwave electromechanical LC resonator and mechanical membrane mode.
    pub fn execute_step1_characterize_electromechanical_resonator(
        &self,
        profile: u16,
        microwave_freq_mhz: u32,
        entries: &[TransducerNodeCalibrationEntry],
    ) -> Result<([u8; 32], u32), CavityOptoElectroMechanicalError> {
        if !(1..=4).contains(&profile) {
            return Err(CavityOptoElectroMechanicalError::InvalidProfile(profile));
        }
        if !(MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ..=MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ)
            .contains(&microwave_freq_mhz)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidMicrowaveFrequency {
                    freq_mhz: microwave_freq_mhz,
                    min: MIN_TRANSDUCER_MICROWAVE_FREQ_MHZ,
                    max: MAX_TRANSDUCER_MICROWAVE_FREQ_MHZ,
                },
            );
        }
        let count = entries.len() as u32;
        if !(MIN_TRANSDUCER_NODES..=MAX_TRANSDUCER_NODES).contains(&count) {
            return Err(CavityOptoElectroMechanicalError::InvalidNodeCount {
                count,
                min: MIN_TRANSDUCER_NODES,
                max: MAX_TRANSDUCER_NODES,
            });
        }

        let merkle_root = Self::compute_transducer_nodes_merkle_root(entries);
        let mean_coop = (entries
            .iter()
            .map(|e| e.electromechanical_cooperativity as u64)
            .sum::<u64>()
            / count as u64) as u32;

        if !(MIN_ELECTROMECHANICAL_COOPERATIVITY..=MAX_ELECTROMECHANICAL_COOPERATIVITY)
            .contains(&mean_coop)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidElectromechanicalCooperativity {
                    coop: mean_coop,
                    min: MIN_ELECTROMECHANICAL_COOPERATIVITY,
                    max: MAX_ELECTROMECHANICAL_COOPERATIVITY,
                },
            );
        }

        Ok((merkle_root, mean_coop))
    }

    /// Step 2: Drive optical cavity sideband cooling and bidirectional microwave-to-optical conversion.
    pub fn execute_step2_drive_laser_sideband_cooling_and_conversion(
        &self,
        optical_wavelength_nm: u32,
        readings: &[OpticalConversionTelemetryEntry],
    ) -> Result<([u8; 32], u32, u16, u16), CavityOptoElectroMechanicalError> {
        if !(MIN_OPTICAL_WAVELENGTH_NM..=MAX_OPTICAL_WAVELENGTH_NM).contains(&optical_wavelength_nm)
        {
            return Err(CavityOptoElectroMechanicalError::InvalidOpticalWavelength {
                wavelength_nm: optical_wavelength_nm,
                min: MIN_OPTICAL_WAVELENGTH_NM,
                max: MAX_OPTICAL_WAVELENGTH_NM,
            });
        }
        if readings.is_empty() {
            return Err(CavityOptoElectroMechanicalError::InvalidNodeCount {
                count: 0,
                min: MIN_TRANSDUCER_NODES,
                max: MAX_TRANSDUCER_NODES,
            });
        }

        let mean_om_coop = (readings
            .iter()
            .map(|r| r.optomechanical_cooperativity as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_OPTOMECHANICAL_COOPERATIVITY..=MAX_OPTOMECHANICAL_COOPERATIVITY)
            .contains(&mean_om_coop)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidOptomechanicalCooperativity {
                    coop: mean_om_coop,
                    min: MIN_OPTOMECHANICAL_COOPERATIVITY,
                    max: MAX_OPTOMECHANICAL_COOPERATIVITY,
                },
            );
        }

        let mean_eff = (readings
            .iter()
            .map(|r| r.conversion_efficiency_permille as u32)
            .sum::<u32>()
            / readings.len() as u32) as u16;

        if !(MIN_CONVERSION_EFFICIENCY_PERMILLE..=MAX_CONVERSION_EFFICIENCY_PERMILLE)
            .contains(&mean_eff)
        {
            return Err(
                CavityOptoElectroMechanicalError::InvalidConversionEfficiency {
                    eff_permille: mean_eff,
                    min: MIN_CONVERSION_EFFICIENCY_PERMILLE,
                    max: MAX_CONVERSION_EFFICIENCY_PERMILLE,
                },
            );
        }

        let mean_noise = (readings
            .iter()
            .map(|r| r.added_noise_centiquanta as u32)
            .sum::<u32>()
            / readings.len() as u32) as u16;

        if !(MIN_ADDED_NOISE_CENTIQUANTA..=MAX_ADDED_NOISE_CENTIQUANTA).contains(&mean_noise) {
            return Err(CavityOptoElectroMechanicalError::InvalidAddedNoise {
                noise_centiquanta: mean_noise,
                min: MIN_ADDED_NOISE_CENTIQUANTA,
                max: MAX_ADDED_NOISE_CENTIQUANTA,
            });
        }

        let conversion_digest = Self::compute_optical_conversion_digest(readings);
        Ok((conversion_digest, mean_om_coop, mean_eff, mean_noise))
    }

    /// Step 3: Verify quantum transduction channel state, advance epoch, and latch wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_quantum_transduction_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        microwave_freq_mhz: u32,
        optical_wavelength_nm: u32,
        em_coop: u32,
        om_coop: u32,
        eff_permille: u16,
        noise_centiquanta: u16,
        node_count: u32,
        source_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        conversion_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        elapsed_start: Instant,
    ) -> Result<CavityOptoElectroMechanicalDescriptor, CavityOptoElectroMechanicalError> {
        if new_epoch <= previous_epoch {
            return Err(CavityOptoElectroMechanicalError::NonMonotonicEpoch {
                previous: previous_epoch,
                next: new_epoch,
            });
        }
        if source_hgei.0 == target_hgei.0 {
            return Err(CavityOptoElectroMechanicalError::EndpointCollision(
                source_hgei.0,
            ));
        }

        let latched_post_transduction_state_root =
            Self::compute_latched_post_transduction_state_root(
                previous_state_root,
                merkle_root,
                conversion_digest,
                new_epoch,
                em_coop,
                om_coop,
                eff_permille,
            );

        let execution_latency_ns = elapsed_start.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_TRANSDUCER_LATENCY_NS {
            return Err(CavityOptoElectroMechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_TRANSDUCER_LATENCY_NS,
            });
        }

        let mut desc = CavityOptoElectroMechanicalDescriptor {
            magic: CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC,
            version: CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_VERSION,
            flags: FLAG_ALL_TRANSDUCER_STAGES,
            transducer_profile: profile,
            transducer_epoch: new_epoch,
            node_count,
            microwave_frequency_mhz: microwave_freq_mhz,
            optical_wavelength_nm,
            electromechanical_cooperativity: em_coop,
            optomechanical_cooperativity: om_coop,
            conversion_efficiency_permille: eff_permille,
            added_noise_centiquanta: noise_centiquanta,
            execution_latency_ns,
            microwave_source_node_hgei: source_hgei.0,
            optical_target_node_hgei: target_hgei.0,
            transducer_nodes_merkle_root: *merkle_root,
            optical_conversion_digest: *conversion_digest,
            latched_post_transduction_state_root,
            reserved: [0u8; 4],
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step transduction execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_transducer_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        microwave_freq_mhz: u32,
        optical_wavelength_nm: u32,
        calibrations: &[TransducerNodeCalibrationEntry],
        readings: &[OpticalConversionTelemetryEntry],
        source_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<CavityOptoElectroMechanicalDescriptor, CavityOptoElectroMechanicalError> {
        let start = Instant::now();
        let (merkle_root, em_coop) = self.execute_step1_characterize_electromechanical_resonator(
            profile,
            microwave_freq_mhz,
            calibrations,
        )?;
        let (conversion_digest, om_coop, eff, noise) = self
            .execute_step2_drive_laser_sideband_cooling_and_conversion(
                optical_wavelength_nm,
                readings,
            )?;
        self.execute_step3_verify_quantum_transduction_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            microwave_freq_mhz,
            optical_wavelength_nm,
            em_coop,
            om_coop,
            eff,
            noise,
            calibrations.len() as u32,
            source_hgei,
            target_hgei,
            &merkle_root,
            &conversion_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over transducer node calibration entries.
    pub fn compute_transducer_nodes_merkle_root(
        entries: &[TransducerNodeCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }
        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(52);
                buf.extend_from_slice(&e.node_index.to_be_bytes());
                buf.extend_from_slice(&e.microwave_frequency_mhz.to_be_bytes());
                buf.extend_from_slice(&e.mechanical_resonance_khz.to_be_bytes());
                buf.extend_from_slice(&e.electromechanical_coupling_khz.to_be_bytes());
                buf.extend_from_slice(&e.electromechanical_cooperativity.to_be_bytes());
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

    /// Computes cryptographic digest over optical conversion telemetry entries.
    pub fn compute_optical_conversion_digest(
        readings: &[OpticalConversionTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(readings.len() * 20);
        for r in readings {
            buf.extend_from_slice(&r.sample_index.to_be_bytes());
            buf.extend_from_slice(&r.optical_detuning_khz.to_be_bytes());
            buf.extend_from_slice(&r.optomechanical_coupling_khz.to_be_bytes());
            buf.extend_from_slice(&r.optomechanical_cooperativity.to_be_bytes());
            buf.extend_from_slice(&r.conversion_efficiency_permille.to_be_bytes());
            buf.extend_from_slice(&r.added_noise_centiquanta.to_be_bytes());
        }
        blake3_hash(&buf)
    }

    /// Computes post-transduction state root binding previous epoch and current telemetry.
    pub fn compute_latched_post_transduction_state_root(
        previous_state_root: &[u8; 32],
        merkle_root: &[u8; 32],
        conversion_digest: &[u8; 32],
        epoch: u32,
        em_coop: u32,
        om_coop: u32,
        eff_permille: u16,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(110);
        buf.extend_from_slice(DOMAIN_CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER);
        buf.extend_from_slice(previous_state_root);
        buf.extend_from_slice(merkle_root);
        buf.extend_from_slice(conversion_digest);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&em_coop.to_be_bytes());
        buf.extend_from_slice(&om_coop.to_be_bytes());
        buf.extend_from_slice(&eff_permille.to_be_bytes());
        blake3_hash(&buf)
    }
}

/// Generates a deterministic test HGEI identity for Stage 149 transducer verification.
pub fn make_test_transducer_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0x48; // 'H'
    bytes[1] = 0x43; // 'C'
    bytes[2] = 0x4F; // 'O'
    bytes[3] = 0x54; // 'T'
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<TransducerNodeCalibrationEntry> {
        (0..count)
            .map(|i| TransducerNodeCalibrationEntry {
                node_index: i as u32,
                microwave_frequency_mhz: 5_850 + (i as u32 % 50),
                mechanical_resonance_khz: 12_500 + (i as u32 % 100),
                electromechanical_coupling_khz: 250 + (i as u32 % 20),
                electromechanical_cooperativity: 120 + (i as u32 % 10),
                calibration_digest: blake3_hash(format!("node-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<OpticalConversionTelemetryEntry> {
        (0..count)
            .map(|i| OpticalConversionTelemetryEntry {
                sample_index: i as u32,
                optical_detuning_khz: -12_500,
                optomechanical_coupling_khz: 320 + (i as u32 % 15),
                optomechanical_cooperativity: 150 + (i as u32 % 10),
                conversion_efficiency_permille: 840 + (i as u16 % 10),
                added_noise_centiquanta: 25 + (i as u16 % 5),
            })
            .collect()
    }

    #[test]
    fn test_stage149_lifecycle_and_wire_roundtrip() {
        let seed = [0x55u8; 32];
        let engine = CavityOptoElectroMechanicalEngine::new(&seed);

        let source_hgei = make_test_transducer_node(0x11);
        let target_hgei = make_test_transducer_node(0x12);

        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xAAu8; 32];

        let desc = engine
            .execute_full_transducer_lifecycle(
                0,
                1,
                PROFILE_ALN_MEMBRANE_SILICON_NITRIDE,
                5_850,
                1_550,
                &cals,
                &readings,
                &source_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, CAVITY_OPTO_ELECTRO_MECHANICAL_TRANSDUCER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_TRANSDUCER_STAGES);
        assert_eq!(desc.node_count, 32);
        assert_eq!(desc.microwave_frequency_mhz, 5_850);
        assert_eq!(desc.optical_wavelength_nm, 1_550);
        assert!(desc.electromechanical_cooperativity >= MIN_ELECTROMECHANICAL_COOPERATIVITY);
        assert!(desc.optomechanical_cooperativity >= MIN_OPTOMECHANICAL_COOPERATIVITY);
        assert!(desc.conversion_efficiency_permille >= MIN_CONVERSION_EFFICIENCY_PERMILLE);
        assert!(desc.added_noise_centiquanta <= MAX_ADDED_NOISE_CENTIQUANTA);
        assert!(desc.execution_latency_ns <= MAX_TRANSDUCER_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = CavityOptoElectroMechanicalDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage149_bounds_and_validations() {
        let seed = [0x77u8; 32];
        let engine = CavityOptoElectroMechanicalEngine::new(&seed);
        let source_hgei = make_test_transducer_node(0x21);
        let target_hgei = make_test_transducer_node(0x22);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xBBu8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_transducer_lifecycle(
            5,
            5,
            PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL,
            6_000,
            1_550,
            &cals,
            &readings,
            &source_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(CavityOptoElectroMechanicalError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_transducer_lifecycle(
            0,
            1,
            PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL,
            6_000,
            1_550,
            &cals,
            &readings,
            &source_hgei,
            &source_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(CavityOptoElectroMechanicalError::EndpointCollision(_))
        ));

        // Invalid frequency bounds
        let err = engine.execute_full_transducer_lifecycle(
            0,
            1,
            PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL,
            1_000, // < 2,000 MHz
            1_550,
            &cals,
            &readings,
            &source_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(CavityOptoElectroMechanicalError::InvalidMicrowaveFrequency { .. })
        ));

        // Invalid optical wavelength bounds
        let err = engine.execute_full_transducer_lifecycle(
            0,
            1,
            PROFILE_PIEZO_OPTOMECHANICAL_CRYSTAL,
            6_000,
            1_650, // > 1,600 nm
            &cals,
            &readings,
            &source_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(CavityOptoElectroMechanicalError::InvalidOpticalWavelength { .. })
        ));
    }

    #[test]
    fn test_stage149_16_point_tamper_matrix() {
        let seed = [0x99u8; 32];
        let engine = CavityOptoElectroMechanicalEngine::new(&seed);
        let source_hgei = make_test_transducer_node(0x31);
        let target_hgei = make_test_transducer_node(0x32);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xCCu8; 32];

        let desc = engine
            .execute_full_transducer_lifecycle(
                0,
                1,
                PROFILE_ELECTRO_OPTIC_BULK_POCKELS,
                8_000,
                1_550,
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
            7,   // Transducer profile byte
            10,  // Epoch byte
            14,  // Node count byte
            18,  // Microwave frequency byte
            22,  // Optical wavelength byte
            26,  // Electromechanical cooperativity byte
            30,  // Optomechanical cooperativity byte
            33,  // Conversion efficiency byte
            35,  // Added noise byte
            50,  // Source HGEI identity byte
            80,  // Target HGEI identity byte
            120, // Transducer nodes Merkle root byte
            230, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result =
                CavityOptoElectroMechanicalDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
