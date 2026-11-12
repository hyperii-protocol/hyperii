#![forbid(unsafe_code)]
//! # Stage 152: Superconducting Fluxonium Qubit Quantum Telemetry & Low-Frequency Phase-Coherent Mesh Engine
//!
//! Master Specification Chapter 4, 132, Table 12.14 (`CONF-134`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements low-frequency protected superconducting fluxonium circuits, superinductance arrays, half-flux
//! quantum sweet-spot operation ($\Phi_{ext} \approx \Phi_0/2$), millisecond-scale energy relaxation ($T_1$),
//! and high-fidelity dispersive microwave readout across distributed cryogenic quantum mesh processors,
//! long-coherence quantum memories, and quantum telemetry routing backbones. Enforces Josephson junction
//! array ($\text{JJA}$), disordered superconductor niobium nitride ($\text{NbN}$), 3D cavity fluxonium,
//! and protected zero-pi qubit circuit profiles, evaluated register sites ($16..=4{,}096$), transition
//! frequencies ($10..=2{,}000\text{ MHz}$), superinductances ($100..=2{,}000\text{ nH}$), external flux biases
//! ($400..=600\text{ milliflux}$), relaxation lifetimes ($10..=5{,}000\text{ }\mu\text{s}$), dephasing coherence times
//! ($5..=2{,}500\text{ }\mu\text{s}$), single-qubit gate fidelities ($990..=999\text{ \textperthousand}$), strictly
//! monotonic epoch progression, and canonical 240-byte wire descriptors (`HFLX`) authenticated under
//! domain `HYPERII-V3-SUPERCONDUCTING-FLUXONIUM-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 152 Superconducting Fluxonium Mesh Engine.
pub const DOMAIN_SUPERCONDUCTING_FLUXONIUM_STR: &str =
    "HYPERII-V3-SUPERCONDUCTING-FLUXONIUM-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_SUPERCONDUCTING_FLUXONIUM: &[u8] = b"HYPERII-V3-SUPERCONDUCTING-FLUXONIUM-MESH-V1";

/// 4-byte wire magic `HFLX` (`[0x48, 0x46, 0x4C, 0x58]`).
pub const SUPERCONDUCTING_FLUXONIUM_MAGIC: [u8; 4] = [0x48, 0x46, 0x4C, 0x58];

/// Canonical wire length for `SuperconductingFluxoniumDescriptor` (240 bytes).
pub const SUPERCONDUCTING_FLUXONIUM_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const SUPERCONDUCTING_FLUXONIUM_VERSION: u8 = 1;

/// Stage flag bit 0: Fluxonium superinductance and half-flux sweet spot biased.
pub const FLAG_FLUXONIUM_ARRAY_BIASED: u8 = 0x01;
/// Stage flag bit 1: Dispersive microwave readout and phase coherence resolved.
pub const FLAG_DISPERSIVE_READOUT_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Superconducting fluxonium mesh state latched and epoch progression verified.
pub const FLAG_FLUXONIUM_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Superconducting fluxonium wire descriptor sealed.
pub const FLAG_FLUXONIUM_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_FLUXONIUM_STAGES: u8 = FLAG_FLUXONIUM_ARRAY_BIASED
    | FLAG_DISPERSIVE_READOUT_RESOLVED
    | FLAG_FLUXONIUM_STATE_LATCHED
    | FLAG_FLUXONIUM_DESCRIPTOR_SEALED;

/// Profile 1: Josephson Junction Array (JJA) Granular Aluminum Superinductance Fluxonium.
pub const PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM: u16 = 1;
/// Profile 2: Disordered Superconductor Niobium Nitride (NbN) Kinetic Inductance Fluxonium.
pub const PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N: u16 = 2;
/// Profile 3: 3D High-Q Superconducting Microwave Cavity Coupled Fluxonium.
pub const PROFILE_BLOUNT_INDUCTOR_3D_CAVITY: u16 = 3;
/// Profile 4: Protected Zero-Pi Dispersive Qubit Circuit Interface.
pub const PROFILE_PROTECTED_0_PI_QUBIT_CIRCUIT: u16 = 4;

/// Minimum allowable evaluated fluxonium register sites (`16` sites).
pub const MIN_FLUXONIUM_SITES: u32 = 16;
/// Maximum allowable evaluated fluxonium register sites (`4,096` sites).
pub const MAX_FLUXONIUM_SITES: u32 = 4_096;

/// Minimum qubit sweet-spot transition frequency in megahertz (`10 MHz`).
pub const MIN_FLUXONIUM_FREQ_MHZ: u32 = 10;
/// Maximum qubit sweet-spot transition frequency in megahertz (`2,000 MHz` = `2.0 GHz`).
pub const MAX_FLUXONIUM_FREQ_MHZ: u32 = 2_000;

/// Minimum superinductance in nanohenries (`100 nH`).
pub const MIN_SUPERINDUCTANCE_NH: u32 = 100;
/// Maximum superinductance in nanohenries (`2,000 nH`).
pub const MAX_SUPERINDUCTANCE_NH: u32 = 2_000;

/// Minimum external flux bias in milliflux ($\Phi_0/1000$) (`400` = $0.400\Phi_0$).
pub const MIN_EXTERNAL_FLUX_MILLIFLUX: u32 = 400;
/// Maximum external flux bias in milliflux ($\Phi_0/1000$) (`600` = $0.600\Phi_0$).
pub const MAX_EXTERNAL_FLUX_MILLIFLUX: u32 = 600;

/// Minimum energy relaxation time $T_1$ in microseconds (`10 us`).
pub const MIN_FLUXONIUM_T1_US: u32 = 10;
/// Maximum energy relaxation time $T_1$ in microseconds (`5,000 us` = `5.0 ms`).
pub const MAX_FLUXONIUM_T1_US: u32 = 5_000;

/// Minimum dephasing coherence time $T_2^*$ in microseconds (`5 us`).
pub const MIN_FLUXONIUM_T2_US: u32 = 5;
/// Maximum dephasing coherence time $T_2^*$ in microseconds (`2,500 us` = `2.5 ms`).
pub const MAX_FLUXONIUM_T2_US: u32 = 2_500;

/// Minimum single-qubit gate fidelity in permille (`990` = `99.0%`).
pub const MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE: u32 = 990;
/// Maximum single-qubit gate fidelity in permille (`999` = `99.9%`).
pub const MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE: u32 = 999;

/// Maximum execution latency SLO for fluxonium lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_FLUXONIUM_LATENCY_NS: u64 = 10_000_000;

/// Individual superconducting fluxonium qubit register calibration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxoniumRegisterCalibrationEntry {
    /// Zero-based qubit register site index ($0..=4{,}095$).
    pub site_index: u32,
    /// Sweet-spot 0-1 transition frequency in megahertz ($10..=2{,}000\text{ MHz}$).
    pub qubit_frequency_mhz: u32,
    /// Superinductance in nanohenries ($100..=2{,}000\text{ nH}$).
    pub superinductance_nh: u32,
    /// Applied external magnetic flux bias in milliflux ($400..=600\text{ milliflux}$).
    pub external_flux_milliflux: u32,
    /// Dispersive shift $\chi/2\pi$ in kilohertz ($10..=5{,}000\text{ kHz}$).
    pub dispersive_shift_khz: u32,
    /// Register-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from dispersive readout and quantum coherence tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FluxoniumCoherenceTelemetryEntry {
    /// Zero-based telemetry sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Energy relaxation time $T_1$ in microseconds ($10..=5{,}000\text{ }\mu\text{s}$).
    pub relaxation_time_t1_us: u32,
    /// Dephasing coherence time $T_2^*$ in microseconds ($5..=2{,}500\text{ }\mu\text{s}$).
    pub coherence_time_t2_us: u32,
    /// Single-qubit randomized benchmarking gate fidelity in permille ($990..=999\text{ \textperthousand}$).
    pub gate_fidelity_permille: u32,
    /// Readout assignment fidelity in permille ($950..=1{,}000\text{ \textperthousand}$).
    pub readout_fidelity_permille: u16,
    /// Dispersive cavity drive photon number ($1..=100\text{ photons}$).
    pub cavity_photon_number: u16,
}

/// Canonical 240-byte wire descriptor for Stage 152 Superconducting Fluxonium Mesh Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SuperconductingFluxoniumDescriptor {
    /// Magic identifier bytes (`HFLX` = `[0x48, 0x46, 0x4C, 0x58]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Fluxonium circuit profile (`PROFILE_*`, 1..=4).
    pub fluxonium_profile: u16,
    /// Strictly monotonic fluxonium epoch counter ($E_{i+1} > E_i$).
    pub fluxonium_epoch: u32,
    /// Total evaluated fluxonium register sites ($16..=4{,}096$).
    pub site_count: u32,
    /// Sweet-spot 0-1 transition frequency in megahertz ($10..=2{,}000\text{ MHz}$).
    pub qubit_frequency_mhz: u32,
    /// Superinductance in nanohenries ($100..=2{,}000\text{ nH}$).
    pub superinductance_nh: u32,
    /// External magnetic flux bias in milliflux ($400..=600\text{ milliflux}$).
    pub external_flux_milliflux: u32,
    /// Energy relaxation time $T_1$ in microseconds ($10..=5{,}000\text{ }\mu\text{s}$).
    pub relaxation_time_t1_us: u32,
    /// Dephasing coherence time $T_2^*$ in microseconds ($5..=2{,}500\text{ }\mu\text{s}$).
    pub coherence_time_t2_us: u32,
    /// Single-qubit randomized benchmarking gate fidelity in permille ($990..=999\text{ \textperthousand}$).
    pub gate_fidelity_permille: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the master superconducting fluxonium node.
    pub fluxonium_master_node_hgei: [u8; 32],
    /// HGEI identity of the target telemetry register node.
    pub telemetry_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all fluxonium register calibration records.
    pub fluxonium_registers_merkle_root: [u8; 32],
    /// Digest over all dispersive coherence telemetry entries.
    pub coherence_telemetry_digest: [u8; 32],
    /// Latched post-fluxonium state root binding previous epoch and current telemetry.
    pub latched_post_fluxonium_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for SuperconductingFluxoniumDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuperconductingFluxoniumDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("fluxonium_profile", &self.fluxonium_profile)
            .field("fluxonium_epoch", &self.fluxonium_epoch)
            .field("site_count", &self.site_count)
            .field("qubit_frequency_mhz", &self.qubit_frequency_mhz)
            .field("superinductance_nh", &self.superinductance_nh)
            .field("external_flux_milliflux", &self.external_flux_milliflux)
            .field("relaxation_time_t1_us", &self.relaxation_time_t1_us)
            .field("coherence_time_t2_us", &self.coherence_time_t2_us)
            .field("gate_fidelity_permille", &self.gate_fidelity_permille)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "fluxonium_master_node_hgei",
                &format_args!("{:02x?}...", &self.fluxonium_master_node_hgei[..8]),
            )
            .field(
                "telemetry_target_node_hgei",
                &format_args!("{:02x?}...", &self.telemetry_target_node_hgei[..8]),
            )
            .field(
                "fluxonium_registers_merkle_root",
                &format_args!("{:02x?}...", &self.fluxonium_registers_merkle_root[..8]),
            )
            .field(
                "coherence_telemetry_digest",
                &format_args!("{:02x?}...", &self.coherence_telemetry_digest[..8]),
            )
            .field(
                "latched_post_fluxonium_state_root",
                &format_args!("{:02x?}...", &self.latched_post_fluxonium_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 152 Superconducting Fluxonium operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuperconductingFluxoniumError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HFLX`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Fluxonium circuit profile is invalid.
    InvalidProfile(u16),
    /// Evaluated register site count outside permitted bounds ($16..=4{,}096$).
    InvalidSiteCount { count: u32, min: u32, max: u32 },
    /// Transition frequency outside permitted bounds ($10..=2{,}000\text{ MHz}$).
    InvalidFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Superinductance outside permitted bounds ($100..=2{,}000\text{ nH}$).
    InvalidSuperinductance { ind_nh: u32, min: u32, max: u32 },
    /// External flux bias outside permitted bounds ($400..=600\text{ milliflux}$).
    InvalidExternalFlux { flux: u32, min: u32, max: u32 },
    /// Energy relaxation time $T_1$ outside permitted bounds ($10..=5{,}000\text{ }\mu\text{s}$).
    InvalidT1 { t1_us: u32, min: u32, max: u32 },
    /// Dephasing coherence time $T_2^*$ outside permitted bounds ($5..=2{,}500\text{ }\mu\text{s}$).
    InvalidT2 { t2_us: u32, min: u32, max: u32 },
    /// Gate fidelity outside permitted bounds ($990..=999\text{ \textperthousand}$).
    InvalidGateFidelity { fidelity: u32, min: u32, max: u32 },
    /// Strictly monotonic epoch progression violated.
    NonMonotonicEpoch { previous: u32, next: u32 },
    /// Endpoint collision: master node equals target node.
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

impl fmt::Display for SuperconductingFluxoniumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Fluxonium wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic(m) => write!(f, "Invalid fluxonium magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported fluxonium version: {v}"),
            Self::InvalidProfile(p) => write!(f, "Invalid fluxonium profile: {p}"),
            Self::InvalidSiteCount { count, min, max } => {
                write!(
                    f,
                    "Fluxonium site count {count} outside permitted range [{min}, {max}]"
                )
            }
            Self::InvalidFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Fluxonium frequency {freq_mhz} MHz outside range [{min}, {max}] MHz"
                )
            }
            Self::InvalidSuperinductance { ind_nh, min, max } => {
                write!(
                    f,
                    "Superinductance {ind_nh} nH outside range [{min}, {max}] nH"
                )
            }
            Self::InvalidExternalFlux { flux, min, max } => {
                write!(
                    f,
                    "External flux bias {flux} milliflux outside range [{min}, {max}] milliflux"
                )
            }
            Self::InvalidT1 { t1_us, min, max } => {
                write!(
                    f,
                    "T1 relaxation time {t1_us} us outside range [{min}, {max}] us"
                )
            }
            Self::InvalidT2 { t2_us, min, max } => {
                write!(
                    f,
                    "T2 dephasing time {t2_us} us outside range [{min}, {max}] us"
                )
            }
            Self::InvalidGateFidelity { fidelity, min, max } => {
                write!(
                    f,
                    "Gate fidelity {fidelity} permille outside range [{min}, {max}] permille"
                )
            }
            Self::NonMonotonicEpoch { previous, next } => {
                write!(f, "Non-monotonic epoch progression: {next} <= {previous}")
            }
            Self::EndpointCollision(node) => {
                write!(
                    f,
                    "Endpoint collision: master and target share identity {node:02x?}"
                )
            }
            Self::MacVerificationFailure => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LatencyBudgetExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Fluxonium latency {latency_ns} ns exceeded budget {budget_ns} ns"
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

impl std::error::Error for SuperconductingFluxoniumError {}

impl SuperconductingFluxoniumDescriptor {
    /// Serializes descriptor to canonical 240-byte wire layout.
    pub fn to_bytes(&self) -> [u8; SUPERCONDUCTING_FLUXONIUM_WIRE_LEN] {
        let mut buf = [0u8; SUPERCONDUCTING_FLUXONIUM_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.fluxonium_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.fluxonium_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.site_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.qubit_frequency_mhz.to_be_bytes());
        buf[20..24].copy_from_slice(&self.superinductance_nh.to_be_bytes());
        buf[24..28].copy_from_slice(&self.external_flux_milliflux.to_be_bytes());
        buf[28..32].copy_from_slice(&self.relaxation_time_t1_us.to_be_bytes());
        buf[32..36].copy_from_slice(&self.coherence_time_t2_us.to_be_bytes());
        buf[36..40].copy_from_slice(&self.gate_fidelity_permille.to_be_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[48..80].copy_from_slice(&self.fluxonium_master_node_hgei);
        buf[80..112].copy_from_slice(&self.telemetry_target_node_hgei);
        buf[112..144].copy_from_slice(&self.fluxonium_registers_merkle_root);
        buf[144..176].copy_from_slice(&self.coherence_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_fluxonium_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, SuperconductingFluxoniumError> {
        if bytes.len() != SUPERCONDUCTING_FLUXONIUM_WIRE_LEN {
            return Err(SuperconductingFluxoniumError::WireLengthMismatch {
                expected: SUPERCONDUCTING_FLUXONIUM_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SUPERCONDUCTING_FLUXONIUM_MAGIC {
            return Err(SuperconductingFluxoniumError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SUPERCONDUCTING_FLUXONIUM_VERSION {
            return Err(SuperconductingFluxoniumError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let fluxonium_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&fluxonium_profile) {
            return Err(SuperconductingFluxoniumError::InvalidProfile(
                fluxonium_profile,
            ));
        }

        let fluxonium_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let site_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_FLUXONIUM_SITES..=MAX_FLUXONIUM_SITES).contains(&site_count) {
            return Err(SuperconductingFluxoniumError::InvalidSiteCount {
                count: site_count,
                min: MIN_FLUXONIUM_SITES,
                max: MAX_FLUXONIUM_SITES,
            });
        }

        let qubit_frequency_mhz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_FLUXONIUM_FREQ_MHZ..=MAX_FLUXONIUM_FREQ_MHZ).contains(&qubit_frequency_mhz) {
            return Err(SuperconductingFluxoniumError::InvalidFrequency {
                freq_mhz: qubit_frequency_mhz,
                min: MIN_FLUXONIUM_FREQ_MHZ,
                max: MAX_FLUXONIUM_FREQ_MHZ,
            });
        }

        let superinductance_nh = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SUPERINDUCTANCE_NH..=MAX_SUPERINDUCTANCE_NH).contains(&superinductance_nh) {
            return Err(SuperconductingFluxoniumError::InvalidSuperinductance {
                ind_nh: superinductance_nh,
                min: MIN_SUPERINDUCTANCE_NH,
                max: MAX_SUPERINDUCTANCE_NH,
            });
        }

        let external_flux_milliflux =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_EXTERNAL_FLUX_MILLIFLUX..=MAX_EXTERNAL_FLUX_MILLIFLUX)
            .contains(&external_flux_milliflux)
        {
            return Err(SuperconductingFluxoniumError::InvalidExternalFlux {
                flux: external_flux_milliflux,
                min: MIN_EXTERNAL_FLUX_MILLIFLUX,
                max: MAX_EXTERNAL_FLUX_MILLIFLUX,
            });
        }

        let relaxation_time_t1_us =
            u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_FLUXONIUM_T1_US..=MAX_FLUXONIUM_T1_US).contains(&relaxation_time_t1_us) {
            return Err(SuperconductingFluxoniumError::InvalidT1 {
                t1_us: relaxation_time_t1_us,
                min: MIN_FLUXONIUM_T1_US,
                max: MAX_FLUXONIUM_T1_US,
            });
        }

        let coherence_time_t2_us = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_FLUXONIUM_T2_US..=MAX_FLUXONIUM_T2_US).contains(&coherence_time_t2_us) {
            return Err(SuperconductingFluxoniumError::InvalidT2 {
                t2_us: coherence_time_t2_us,
                min: MIN_FLUXONIUM_T2_US,
                max: MAX_FLUXONIUM_T2_US,
            });
        }

        let gate_fidelity_permille =
            u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE..=MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE)
            .contains(&gate_fidelity_permille)
        {
            return Err(SuperconductingFluxoniumError::InvalidGateFidelity {
                fidelity: gate_fidelity_permille,
                min: MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE,
                max: MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_FLUXONIUM_LATENCY_NS {
            return Err(SuperconductingFluxoniumError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_FLUXONIUM_LATENCY_NS,
            });
        }

        let mut fluxonium_master_node_hgei = [0u8; 32];
        fluxonium_master_node_hgei.copy_from_slice(&bytes[48..80]);

        let mut telemetry_target_node_hgei = [0u8; 32];
        telemetry_target_node_hgei.copy_from_slice(&bytes[80..112]);

        if fluxonium_master_node_hgei == telemetry_target_node_hgei {
            return Err(SuperconductingFluxoniumError::EndpointCollision(
                fluxonium_master_node_hgei,
            ));
        }

        let mut fluxonium_registers_merkle_root = [0u8; 32];
        fluxonium_registers_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut coherence_telemetry_digest = [0u8; 32];
        coherence_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_fluxonium_state_root = [0u8; 32];
        latched_post_fluxonium_state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(SuperconductingFluxoniumError::MacVerificationFailure);
        }

        Ok(Self {
            magic,
            version,
            flags,
            fluxonium_profile,
            fluxonium_epoch,
            site_count,
            qubit_frequency_mhz,
            superinductance_nh,
            external_flux_milliflux,
            relaxation_time_t1_us,
            coherence_time_t2_us,
            gate_fidelity_permille,
            execution_latency_ns,
            fluxonium_master_node_hgei,
            telemetry_target_node_hgei,
            fluxonium_registers_merkle_root,
            coherence_telemetry_digest,
            latched_post_fluxonium_state_root,
            mac,
        })
    }
}

/// Stage 152 Superconducting Fluxonium Engine.
pub struct SuperconductingFluxoniumEngine {
    mac_key: [u8; 32],
}

impl SuperconductingFluxoniumEngine {
    /// Creates a new fluxonium engine with a derived key.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let derived = blake3_derive_key(DOMAIN_SUPERCONDUCTING_FLUXONIUM_STR, seed_key);
        Self { mac_key: derived }
    }

    /// Accessor for the derived keyed MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Characterize superinductance array and bias qubit to sweet-spot flux.
    pub fn execute_step1_bias_superconducting_fluxonium_array(
        &self,
        profile: u16,
        superinductance_nh: u32,
        external_flux: u32,
        entries: &[FluxoniumRegisterCalibrationEntry],
    ) -> Result<([u8; 32], u32), SuperconductingFluxoniumError> {
        if !(1..=4).contains(&profile) {
            return Err(SuperconductingFluxoniumError::InvalidProfile(profile));
        }
        if !(MIN_SUPERINDUCTANCE_NH..=MAX_SUPERINDUCTANCE_NH).contains(&superinductance_nh) {
            return Err(SuperconductingFluxoniumError::InvalidSuperinductance {
                ind_nh: superinductance_nh,
                min: MIN_SUPERINDUCTANCE_NH,
                max: MAX_SUPERINDUCTANCE_NH,
            });
        }
        if !(MIN_EXTERNAL_FLUX_MILLIFLUX..=MAX_EXTERNAL_FLUX_MILLIFLUX).contains(&external_flux) {
            return Err(SuperconductingFluxoniumError::InvalidExternalFlux {
                flux: external_flux,
                min: MIN_EXTERNAL_FLUX_MILLIFLUX,
                max: MAX_EXTERNAL_FLUX_MILLIFLUX,
            });
        }
        let count = entries.len() as u32;
        if !(MIN_FLUXONIUM_SITES..=MAX_FLUXONIUM_SITES).contains(&count) {
            return Err(SuperconductingFluxoniumError::InvalidSiteCount {
                count,
                min: MIN_FLUXONIUM_SITES,
                max: MAX_FLUXONIUM_SITES,
            });
        }

        let merkle_root = Self::compute_fluxonium_registers_merkle_root(entries);

        let mean_freq = (entries
            .iter()
            .map(|e| e.qubit_frequency_mhz as u64)
            .sum::<u64>()
            / count as u64) as u32;

        if !(MIN_FLUXONIUM_FREQ_MHZ..=MAX_FLUXONIUM_FREQ_MHZ).contains(&mean_freq) {
            return Err(SuperconductingFluxoniumError::InvalidFrequency {
                freq_mhz: mean_freq,
                min: MIN_FLUXONIUM_FREQ_MHZ,
                max: MAX_FLUXONIUM_FREQ_MHZ,
            });
        }

        Ok((merkle_root, mean_freq))
    }

    /// Step 2: Drive dispersive microwave readout and measure quantum phase coherence.
    pub fn execute_step2_drive_dispersive_readout_and_coherence_latch(
        &self,
        readings: &[FluxoniumCoherenceTelemetryEntry],
    ) -> Result<([u8; 32], u32, u32, u32), SuperconductingFluxoniumError> {
        if readings.is_empty() {
            return Err(SuperconductingFluxoniumError::InvalidSiteCount {
                count: 0,
                min: MIN_FLUXONIUM_SITES,
                max: MAX_FLUXONIUM_SITES,
            });
        }

        let mean_t1 = (readings
            .iter()
            .map(|r| r.relaxation_time_t1_us as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_FLUXONIUM_T1_US..=MAX_FLUXONIUM_T1_US).contains(&mean_t1) {
            return Err(SuperconductingFluxoniumError::InvalidT1 {
                t1_us: mean_t1,
                min: MIN_FLUXONIUM_T1_US,
                max: MAX_FLUXONIUM_T1_US,
            });
        }

        let mean_t2 = (readings
            .iter()
            .map(|r| r.coherence_time_t2_us as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_FLUXONIUM_T2_US..=MAX_FLUXONIUM_T2_US).contains(&mean_t2) {
            return Err(SuperconductingFluxoniumError::InvalidT2 {
                t2_us: mean_t2,
                min: MIN_FLUXONIUM_T2_US,
                max: MAX_FLUXONIUM_T2_US,
            });
        }

        let mean_fidelity = (readings
            .iter()
            .map(|r| r.gate_fidelity_permille as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE..=MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE)
            .contains(&mean_fidelity)
        {
            return Err(SuperconductingFluxoniumError::InvalidGateFidelity {
                fidelity: mean_fidelity,
                min: MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE,
                max: MAX_FLUXONIUM_GATE_FIDELITY_PERMILLE,
            });
        }

        let telemetry_digest = Self::compute_coherence_telemetry_digest(readings);
        Ok((telemetry_digest, mean_t1, mean_t2, mean_fidelity))
    }

    /// Step 3: Verify fluxonium mesh state, advance epoch, and latch wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_fluxonium_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        qubit_freq_mhz: u32,
        superinductance_nh: u32,
        external_flux: u32,
        t1_us: u32,
        t2_us: u32,
        gate_fidelity: u32,
        site_count: u32,
        master_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        elapsed_start: Instant,
    ) -> Result<SuperconductingFluxoniumDescriptor, SuperconductingFluxoniumError> {
        if new_epoch <= previous_epoch {
            return Err(SuperconductingFluxoniumError::NonMonotonicEpoch {
                previous: previous_epoch,
                next: new_epoch,
            });
        }
        if master_hgei.0 == target_hgei.0 {
            return Err(SuperconductingFluxoniumError::EndpointCollision(
                master_hgei.0,
            ));
        }

        let latched_post_fluxonium_state_root = Self::compute_latched_post_fluxonium_state_root(
            previous_state_root,
            merkle_root,
            telemetry_digest,
            new_epoch,
            qubit_freq_mhz,
            superinductance_nh,
            gate_fidelity,
        );

        let execution_latency_ns = elapsed_start.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_FLUXONIUM_LATENCY_NS {
            return Err(SuperconductingFluxoniumError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_FLUXONIUM_LATENCY_NS,
            });
        }

        let mut desc = SuperconductingFluxoniumDescriptor {
            magic: SUPERCONDUCTING_FLUXONIUM_MAGIC,
            version: SUPERCONDUCTING_FLUXONIUM_VERSION,
            flags: FLAG_ALL_FLUXONIUM_STAGES,
            fluxonium_profile: profile,
            fluxonium_epoch: new_epoch,
            site_count,
            qubit_frequency_mhz: qubit_freq_mhz,
            superinductance_nh,
            external_flux_milliflux: external_flux,
            relaxation_time_t1_us: t1_us,
            coherence_time_t2_us: t2_us,
            gate_fidelity_permille: gate_fidelity,
            execution_latency_ns,
            fluxonium_master_node_hgei: master_hgei.0,
            telemetry_target_node_hgei: target_hgei.0,
            fluxonium_registers_merkle_root: *merkle_root,
            coherence_telemetry_digest: *telemetry_digest,
            latched_post_fluxonium_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step fluxonium execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_fluxonium_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        superinductance_nh: u32,
        external_flux: u32,
        calibrations: &[FluxoniumRegisterCalibrationEntry],
        readings: &[FluxoniumCoherenceTelemetryEntry],
        master_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<SuperconductingFluxoniumDescriptor, SuperconductingFluxoniumError> {
        let start = Instant::now();
        let (merkle_root, freq) = self.execute_step1_bias_superconducting_fluxonium_array(
            profile,
            superinductance_nh,
            external_flux,
            calibrations,
        )?;
        let (telemetry_digest, t1, t2, fidelity) =
            self.execute_step2_drive_dispersive_readout_and_coherence_latch(readings)?;
        self.execute_step3_verify_fluxonium_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            freq,
            superinductance_nh,
            external_flux,
            t1,
            t2,
            fidelity,
            calibrations.len() as u32,
            master_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over fluxonium register calibration entries.
    pub fn compute_fluxonium_registers_merkle_root(
        entries: &[FluxoniumRegisterCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }
        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(52);
                buf.extend_from_slice(&e.site_index.to_be_bytes());
                buf.extend_from_slice(&e.qubit_frequency_mhz.to_be_bytes());
                buf.extend_from_slice(&e.superinductance_nh.to_be_bytes());
                buf.extend_from_slice(&e.external_flux_milliflux.to_be_bytes());
                buf.extend_from_slice(&e.dispersive_shift_khz.to_be_bytes());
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

    /// Computes cryptographic digest over coherence telemetry entries.
    pub fn compute_coherence_telemetry_digest(
        readings: &[FluxoniumCoherenceTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(readings.len() * 20);
        for r in readings {
            buf.extend_from_slice(&r.sample_index.to_be_bytes());
            buf.extend_from_slice(&r.relaxation_time_t1_us.to_be_bytes());
            buf.extend_from_slice(&r.coherence_time_t2_us.to_be_bytes());
            buf.extend_from_slice(&r.gate_fidelity_permille.to_be_bytes());
            buf.extend_from_slice(&r.readout_fidelity_permille.to_be_bytes());
            buf.extend_from_slice(&r.cavity_photon_number.to_be_bytes());
        }
        blake3_hash(&buf)
    }

    /// Computes post-fluxonium state root binding previous epoch and current telemetry.
    pub fn compute_latched_post_fluxonium_state_root(
        previous_state_root: &[u8; 32],
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        epoch: u32,
        qubit_freq_mhz: u32,
        superinductance_nh: u32,
        gate_fidelity: u32,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(110);
        buf.extend_from_slice(DOMAIN_SUPERCONDUCTING_FLUXONIUM);
        buf.extend_from_slice(previous_state_root);
        buf.extend_from_slice(merkle_root);
        buf.extend_from_slice(telemetry_digest);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&qubit_freq_mhz.to_be_bytes());
        buf.extend_from_slice(&superinductance_nh.to_be_bytes());
        buf.extend_from_slice(&gate_fidelity.to_be_bytes());
        blake3_hash(&buf)
    }
}

/// Generates a deterministic test HGEI identity for Stage 152 fluxonium verification.
pub fn make_test_fluxonium_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0x48; // 'H'
    bytes[1] = 0x46; // 'F'
    bytes[2] = 0x4C; // 'L'
    bytes[3] = 0x58; // 'X'
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<FluxoniumRegisterCalibrationEntry> {
        (0..count)
            .map(|i| FluxoniumRegisterCalibrationEntry {
                site_index: i as u32,
                qubit_frequency_mhz: 500 + ((i as u32 % 20) * 10),
                superinductance_nh: 450 + ((i as u32 % 30) * 5),
                external_flux_milliflux: 498 + (i as u32 % 5),
                dispersive_shift_khz: 350 + ((i as u32 % 10) * 15),
                calibration_digest: blake3_hash(format!("fluxonium-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<FluxoniumCoherenceTelemetryEntry> {
        (0..count)
            .map(|i| FluxoniumCoherenceTelemetryEntry {
                sample_index: i as u32,
                relaxation_time_t1_us: 1_200 + ((i as u32 % 20) * 25),
                coherence_time_t2_us: 650 + ((i as u32 % 15) * 10),
                gate_fidelity_permille: 996 + (i as u32 % 3),
                readout_fidelity_permille: 985 + (i as u16 % 10),
                cavity_photon_number: 12 + (i as u16 % 4),
            })
            .collect()
    }

    #[test]
    fn test_stage152_lifecycle_and_wire_roundtrip() {
        let seed = [0x58u8; 32];
        let engine = SuperconductingFluxoniumEngine::new(&seed);

        let master_hgei = make_test_fluxonium_node(0x10);
        let target_hgei = make_test_fluxonium_node(0x20);

        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xA6u8; 32];

        let desc = engine
            .execute_full_fluxonium_lifecycle(
                0,
                1,
                PROFILE_JOSEPHSON_JUNCTION_ARRAY_FLUXONIUM,
                500,
                500,
                &cals,
                &readings,
                &master_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_FLUXONIUM_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_FLUXONIUM_STAGES);
        assert_eq!(desc.site_count, 32);
        assert_eq!(desc.superinductance_nh, 500);
        assert_eq!(desc.external_flux_milliflux, 500);
        assert!(desc.qubit_frequency_mhz >= MIN_FLUXONIUM_FREQ_MHZ);
        assert!(desc.relaxation_time_t1_us >= MIN_FLUXONIUM_T1_US);
        assert!(desc.coherence_time_t2_us >= MIN_FLUXONIUM_T2_US);
        assert!(desc.gate_fidelity_permille >= MIN_FLUXONIUM_GATE_FIDELITY_PERMILLE);
        assert!(desc.execution_latency_ns <= MAX_FLUXONIUM_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = SuperconductingFluxoniumDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage152_bounds_and_validations() {
        let seed = [0x79u8; 32];
        let engine = SuperconductingFluxoniumEngine::new(&seed);
        let master_hgei = make_test_fluxonium_node(0x30);
        let target_hgei = make_test_fluxonium_node(0x40);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xB6u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_fluxonium_lifecycle(
            5,
            5,
            PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
            500,
            500,
            &cals,
            &readings,
            &master_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(SuperconductingFluxoniumError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_fluxonium_lifecycle(
            0,
            1,
            PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
            500,
            500,
            &cals,
            &readings,
            &master_hgei,
            &master_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(SuperconductingFluxoniumError::EndpointCollision(_))
        ));

        // Invalid external flux bias
        let err = engine.execute_full_fluxonium_lifecycle(
            0,
            1,
            PROFILE_DISORDERED_SUPERCONDUCTOR_NB_N,
            500,
            300, // < 400 milliflux
            &cals,
            &readings,
            &master_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(SuperconductingFluxoniumError::InvalidExternalFlux { .. })
        ));
    }

    #[test]
    fn test_stage152_16_point_tamper_matrix() {
        let seed = [0x9Cu8; 32];
        let engine = SuperconductingFluxoniumEngine::new(&seed);
        let master_hgei = make_test_fluxonium_node(0x50);
        let target_hgei = make_test_fluxonium_node(0x60);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xC6u8; 32];

        let desc = engine
            .execute_full_fluxonium_lifecycle(
                0,
                1,
                PROFILE_BLOUNT_INDUCTOR_3D_CAVITY,
                600,
                500,
                &cals,
                &readings,
                &master_hgei,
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
            7,   // Fluxonium profile byte
            10,  // Epoch byte
            14,  // Site count byte
            18,  // Frequency byte
            22,  // Superinductance byte
            26,  // External flux byte
            30,  // T1 byte
            34,  // T2 byte
            38,  // Gate fidelity byte
            52,  // Master HGEI identity byte
            84,  // Target HGEI identity byte
            124, // Registers Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result =
                SuperconductingFluxoniumDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
