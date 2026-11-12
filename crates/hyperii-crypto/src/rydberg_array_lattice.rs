#![forbid(unsafe_code)]
//! # Stage 143: Neutral Atom Rydberg Array Coherent State Excitation & Optical Trap Lattice Engine
//!
//! Master Specification Chapter 3, 126, Table 11.8 (`CONF-125`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements coherent excitation of neutral atom Rydberg arrays in dynamically reconfigurable
//! optical tweezer lattices, multi-qubit Rydberg blockade interaction validation, two-photon and
//! single-photon transition telemetry, and high-fidelity quantum state preparation and measurement (SPAM)
//! gating across distributed quantum processors, analog quantum simulators, and neutral-atom clock networks.
//! Enforces rubidium-87, cesium-133, strontium-88, and ytterbium-171 architecture profiles, trap site
//! counts ($16..=4{,}096$), principal quantum numbers ($n = 30..=120$), Rabi excitation frequencies
//! ($100..=50{,}000\text{ kHz}$), Rydberg blockade radii ($10..=200\text{ tenth-microns}$ = $1.0..=20.0\text{ }\mu\text{m}$),
//! SPAM fidelities ($9{,}000..=10{,}000\text{ bps}$ = $90.00\%..=100.00\%$), optical trap lifetimes
//! ($100..=10{,}000\text{ ms}$), strictly monotonic epoch progression, and canonical 240-byte wire
//! descriptors (`HRYD`) authenticated under domain `HYPERII-V3-RYDBERG-ARRAY-LATTICE-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 143 Rydberg Array Lattice Engine.
pub const DOMAIN_RYDBERG_ARRAY_LATTICE_STR: &str = "HYPERII-V3-RYDBERG-ARRAY-LATTICE-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_RYDBERG_ARRAY_LATTICE: &[u8] = b"HYPERII-V3-RYDBERG-ARRAY-LATTICE-V1";

/// 4-byte wire magic `HRYD` (`[0x48, 0x52, 0x59, 0x44]`).
pub const RYDBERG_ARRAY_LATTICE_MAGIC: [u8; 4] = [0x48, 0x52, 0x59, 0x44];

/// Canonical wire length for `RydbergArrayLatticeDescriptor` (240 bytes).
pub const RYDBERG_ARRAY_LATTICE_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const RYDBERG_ARRAY_LATTICE_VERSION: u8 = 1;

/// Stage flag bit 0: Optical tweezer array trap depths and site occupancies calibrated.
pub const FLAG_OPTICAL_TRAP_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Coherent ground-to-Rydberg Rabi oscillations and blockade radius resolved.
pub const FLAG_RYDBERG_EXCITATION_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Multi-qubit coherent state fidelity and SPAM error metrics latched.
pub const FLAG_RYDBERG_COHERENCE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Rydberg array lattice wire descriptor sealed and epoch progression finalized.
pub const FLAG_RYDBERG_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_RYDBERG_STAGES: u8 = FLAG_OPTICAL_TRAP_CALIBRATED
    | FLAG_RYDBERG_EXCITATION_RESOLVED
    | FLAG_RYDBERG_COHERENCE_LATCHED
    | FLAG_RYDBERG_SEALED;

/// Profile 1: Rubidium-87 ($^{87}\text{Rb}$) Optical Tweezer SLM Array (Dual-photon 780 nm + 480 nm to $|nD_{3/2}\rangle$).
pub const PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER: u16 = 1;
/// Profile 2: Cesium-133 ($^{133}\text{Cs}$) Optical Lattice Array (Single-photon UV 319 nm to $|nP_{3/2}\rangle$).
pub const PROFILE_CESIUM_133_OPTICAL_LATTICE: u16 = 2;
/// Profile 3: Strontium-88 ($^{88}\text{Sr}$) Alkaline-Earth Divalent Clock Qubit Array ($^1S_0 \to {}^3P_0$ clock + Rydberg).
pub const PROFILE_STRONTIUM_88_ALKALINE_EARTH: u16 = 3;
/// Profile 4: Ytterbium-171 ($^{171}\text{Yb}$) Nuclear Spin-1/2 Qubit Array (Sub-microkelvin optical tweezers).
pub const PROFILE_YTTERBIUM_171_NUCLEAR_SPIN: u16 = 4;

/// Minimum allowable optical trap site count (`16` sites).
pub const MIN_OPTICAL_TRAP_SITES: u32 = 16;
/// Maximum allowable optical trap site count (`4,096` sites).
pub const MAX_OPTICAL_TRAP_SITES: u32 = 4_096;

/// Minimum principal quantum number n (`30`).
pub const MIN_PRINCIPAL_QUANTUM_N: u16 = 30;
/// Maximum principal quantum number n (`120`).
pub const MAX_PRINCIPAL_QUANTUM_N: u16 = 120;

/// Minimum Rabi excitation frequency in kilohertz (`100 kHz` = `0.1 MHz`).
pub const MIN_RABI_FREQUENCY_KHZ: u32 = 100;
/// Maximum Rabi excitation frequency in kilohertz (`50,000 kHz` = `50.0 MHz`).
pub const MAX_RABI_FREQUENCY_KHZ: u32 = 50_000;

/// Minimum Rydberg blockade radius in tenth-microns (`10` = `1.0 um`).
pub const MIN_BLOCKADE_RADIUS_TENTH_MICRONS: u16 = 10;
/// Maximum Rydberg blockade radius in tenth-microns (`200` = `20.0 um`).
pub const MAX_BLOCKADE_RADIUS_TENTH_MICRONS: u16 = 200;

/// Minimum SPAM fidelity in basis points (`9,000 bps` = `90.00%`).
pub const MIN_SPAM_FIDELITY_BPS: u16 = 9_000;
/// Maximum SPAM fidelity in basis points (`10,000 bps` = `100.00%`).
pub const MAX_SPAM_FIDELITY_BPS: u16 = 10_000;

/// Minimum optical trap lifetime in milliseconds (`100 ms`).
pub const MIN_OPTICAL_TRAP_LIFETIME_MS: u32 = 100;
/// Maximum optical trap lifetime in milliseconds (`10,000 ms` = `10.0 s`).
pub const MAX_OPTICAL_TRAP_LIFETIME_MS: u32 = 10_000;

/// Maximum execution latency SLO for Rydberg array lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_RYDBERG_LATENCY_NS: u64 = 10_000_000;

/// Individual optical tweezer trap site calibration and atom loading measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpticalTrapCalibrationEntry {
    /// Zero-based trap site index within spatial light modulator lattice.
    pub site_index: u32,
    /// Optical trap potential depth in microkelvin ($100..=5{,}000\text{ }\mu\text{K}$).
    pub trap_depth_microkelvin: u32,
    /// Optical tweezer $1/e^2$ beam waist radius in nanometers ($400..=2{,}000\text{ nm}$).
    pub trap_waist_nanometers: u16,
    /// Single-atom loading occupancy in permille ($0..=1{,}000‰$).
    pub atom_occupancy_permille: u16,
    /// Background gas collision atom loss rate in parts-per-million per second.
    pub atom_loss_rate_ppm: u32,
    /// Trap calibration measurement commitment digest.
    pub site_digest: [u8; 32],
}

/// Coherent Rydberg excitation pulse and blockade interaction telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RydbergExcitationTelemetryEntry {
    /// Zero-based excitation pulse sequence index ($0..=63$).
    pub pulse_index: u16,
    /// Coherent ground-to-Rydberg Rabi frequency in kilohertz ($100..=50{,}000\text{ kHz}$).
    pub rabi_frequency_khz: u32,
    /// Laser detuning relative to Rydberg atomic resonance in kilohertz ($-20{,}000..=20{,}000\text{ kHz}$).
    pub laser_detuning_khz: i32,
    /// Nearest-neighbor blockade radius in tenth-microns ($10..=200$ = $1.0..=20.0\text{ }\mu\text{m}$).
    pub blockade_radius_tenth_microns: u16,
    /// State preparation and measurement (SPAM) fidelity in basis points ($9{,}000..=10{,}000\text{ bps}$).
    pub spam_fidelity_bps: u16,
    /// Rydberg excitation pulse commitment digest.
    pub pulse_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 143 Rydberg Array Lattice Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RydbergArrayLatticeDescriptor {
    /// Magic identifier bytes (`HRYD` = `[0x48, 0x52, 0x59, 0x44]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Rydberg array architecture profile (`PROFILE_*`, 1..=4).
    pub array_profile: u16,
    /// Strictly monotonic array epoch counter ($E_{i+1} > E_i$).
    pub array_epoch: u32,
    /// Total optical trap lattice sites calibrated ($16..=4{,}096$).
    pub trap_site_count: u32,
    /// Coherent ground-to-Rydberg Rabi frequency in kilohertz ($100..=50{,}000\text{ kHz}$).
    pub rabi_frequency_khz: u32,
    /// Optical trap lifetime in milliseconds ($100..=10{,}000\text{ ms}$).
    pub optical_trap_lifetime_ms: u32,
    /// Principal quantum number n ($30..=120$).
    pub principal_quantum_n: u16,
    /// Rydberg blockade interaction radius in tenth-microns ($10..=200$).
    pub blockade_radius_tenth_microns: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the neutral atom controller / laser manipulation station.
    pub atom_controller_node_hgei: [u8; 32],
    /// HGEI identity of the quantum observer / readout detector station.
    pub quantum_observer_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all optical trap site calibration entries.
    pub optical_trap_merkle_root: [u8; 32],
    /// Digest over all coherent Rydberg excitation telemetry entries.
    pub rydberg_excitation_digest: [u8; 32],
    /// Latched post-Rydberg state root binding previous epoch and current excitation.
    pub latched_post_rydberg_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for RydbergArrayLatticeDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RydbergArrayLatticeDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("array_profile", &self.array_profile)
            .field("array_epoch", &self.array_epoch)
            .field("trap_site_count", &self.trap_site_count)
            .field("rabi_frequency_khz", &self.rabi_frequency_khz)
            .field("optical_trap_lifetime_ms", &self.optical_trap_lifetime_ms)
            .field("principal_quantum_n", &self.principal_quantum_n)
            .field(
                "blockade_radius_tenth_microns",
                &self.blockade_radius_tenth_microns,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "atom_controller_node_hgei",
                &format_args!("{:02X?}...", &self.atom_controller_node_hgei[0..4]),
            )
            .field(
                "quantum_observer_node_hgei",
                &format_args!("{:02X?}...", &self.quantum_observer_node_hgei[0..4]),
            )
            .field(
                "optical_trap_merkle_root",
                &format_args!("{:02X?}...", &self.optical_trap_merkle_root[0..4]),
            )
            .field(
                "rydberg_excitation_digest",
                &format_args!("{:02X?}...", &self.rydberg_excitation_digest[0..4]),
            )
            .field(
                "latched_post_rydberg_state_root",
                &format_args!("{:02X?}...", &self.latched_post_rydberg_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Rydberg Array Lattice Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RydbergArrayLatticeError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid Rydberg array architecture profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicRydbergEpoch { current: u32, next: u32 },
    /// Optical trap site count out of bounds.
    InvalidTrapSiteCount { count: u32, min: u32, max: u32 },
    /// Principal quantum number n out of bounds.
    InvalidPrincipalQuantumN { n: u16, min: u16, max: u16 },
    /// Rabi excitation frequency out of bounds.
    InvalidRabiFrequency { freq_khz: u32, min: u32, max: u32 },
    /// Blockade radius out of bounds.
    InvalidBlockadeRadius {
        radius_tenth_microns: u16,
        min: u16,
        max: u16,
    },
    /// SPAM fidelity out of bounds.
    InvalidSpamFidelity {
        fidelity_bps: u16,
        min: u16,
        max: u16,
    },
    /// Optical trap lifetime out of bounds.
    InvalidOpticalTrapLifetime {
        lifetime_ms: u32,
        min: u32,
        max: u32,
    },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (atom controller node == quantum observer node).
    EndpointCollision([u8; 32]),
    /// Wire serialization buffer length mismatch.
    WireLengthMismatch { actual: usize, expected: usize },
    /// Non-zero reserved padding bytes detected in wire buffer.
    NonZeroReservedBytes,
    /// BLAKE3 keyed MAC verification failure.
    MacVerificationFailed,
    /// Lifecycle step executed out of order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for RydbergArrayLatticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(
                f,
                "Invalid Rydberg magic: {:02X?}, expected 'HRYD'",
                m
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "Unsupported Rydberg version: {v}, expected {RYDBERG_ARRAY_LATTICE_VERSION}"
            ),
            Self::IncompleteFlags(fl) => write!(
                f,
                "Incomplete lifecycle flags: 0x{fl:02X}, expected 0x{FLAG_ALL_RYDBERG_STAGES:02X}"
            ),
            Self::InvalidProfile(p) => write!(
                f,
                "Invalid Rydberg array profile: {p}, valid: {PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER}..={PROFILE_YTTERBIUM_171_NUCLEAR_SPIN}"
            ),
            Self::NonMonotonicRydbergEpoch { current, next } => write!(
                f,
                "Non-monotonic Rydberg epoch regression: current={current}, next={next}"
            ),
            Self::InvalidTrapSiteCount { count, min, max } => write!(
                f,
                "Optical trap site count {count} out of bounds [{min}..={max}]"
            ),
            Self::InvalidPrincipalQuantumN { n, min, max } => write!(
                f,
                "Principal quantum number n={n} out of bounds [{min}..={max}]"
            ),
            Self::InvalidRabiFrequency { freq_khz, min, max } => write!(
                f,
                "Rabi frequency {freq_khz} kHz out of bounds [{min}..={max} kHz]"
            ),
            Self::InvalidBlockadeRadius {
                radius_tenth_microns,
                min,
                max,
            } => write!(
                f,
                "Rydberg blockade radius {radius_tenth_microns} tenth-microns out of bounds [{min}..={max}]"
            ),
            Self::InvalidSpamFidelity {
                fidelity_bps,
                min,
                max,
            } => write!(
                f,
                "SPAM fidelity {fidelity_bps} bps out of bounds [{min}..={max} bps]"
            ),
            Self::InvalidOpticalTrapLifetime {
                lifetime_ms,
                min,
                max,
            } => write!(
                f,
                "Optical trap lifetime {lifetime_ms} ms out of bounds [{min}..={max} ms]"
            ),
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => write!(
                f,
                "Execution latency {latency_ns} ns exceeded SLO budget {limit_ns} ns"
            ),
            Self::EndpointCollision(hgei) => write!(
                f,
                "Endpoint collision: controller and observer nodes are identical: {:02X?}",
                hgei
            ),
            Self::WireLengthMismatch { actual, expected } => write!(
                f,
                "Wire length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::NonZeroReservedBytes => write!(f, "Reserved padding bytes must be all zero"),
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload corrupted")
            }
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle step out of order: {msg}"),
        }
    }
}

impl std::error::Error for RydbergArrayLatticeError {}

impl RydbergArrayLatticeDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(controller_node: &[u8; 32], observer_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(controller_node);
        key_material[32..64].copy_from_slice(observer_node);
        blake3_derive_key(DOMAIN_RYDBERG_ARRAY_LATTICE_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; RYDBERG_ARRAY_LATTICE_WIRE_LEN] {
        let mut out = [0u8; RYDBERG_ARRAY_LATTICE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.array_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.array_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.trap_site_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.rabi_frequency_khz.to_be_bytes());
        out[20..24].copy_from_slice(&self.optical_trap_lifetime_ms.to_be_bytes());
        out[24..26].copy_from_slice(&self.principal_quantum_n.to_be_bytes());
        out[26..28].copy_from_slice(&self.blockade_radius_tenth_microns.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.atom_controller_node_hgei);
        out[68..100].copy_from_slice(&self.quantum_observer_node_hgei);
        out[100..132].copy_from_slice(&self.optical_trap_merkle_root);
        out[132..164].copy_from_slice(&self.rydberg_excitation_digest);
        out[164..196].copy_from_slice(&self.latched_post_rydberg_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RydbergArrayLatticeError> {
        if bytes.len() != RYDBERG_ARRAY_LATTICE_WIRE_LEN {
            return Err(RydbergArrayLatticeError::WireLengthMismatch {
                actual: bytes.len(),
                expected: RYDBERG_ARRAY_LATTICE_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != RYDBERG_ARRAY_LATTICE_MAGIC {
            return Err(RydbergArrayLatticeError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != RYDBERG_ARRAY_LATTICE_VERSION {
            return Err(RydbergArrayLatticeError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_RYDBERG_STAGES {
            return Err(RydbergArrayLatticeError::IncompleteFlags(flags));
        }

        let array_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER..=PROFILE_YTTERBIUM_171_NUCLEAR_SPIN)
            .contains(&array_profile)
        {
            return Err(RydbergArrayLatticeError::InvalidProfile(array_profile));
        }

        let array_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let trap_site_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OPTICAL_TRAP_SITES..=MAX_OPTICAL_TRAP_SITES).contains(&trap_site_count) {
            return Err(RydbergArrayLatticeError::InvalidTrapSiteCount {
                count: trap_site_count,
                min: MIN_OPTICAL_TRAP_SITES,
                max: MAX_OPTICAL_TRAP_SITES,
            });
        }

        let rabi_frequency_khz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_RABI_FREQUENCY_KHZ..=MAX_RABI_FREQUENCY_KHZ).contains(&rabi_frequency_khz) {
            return Err(RydbergArrayLatticeError::InvalidRabiFrequency {
                freq_khz: rabi_frequency_khz,
                min: MIN_RABI_FREQUENCY_KHZ,
                max: MAX_RABI_FREQUENCY_KHZ,
            });
        }

        let optical_trap_lifetime_ms =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OPTICAL_TRAP_LIFETIME_MS..=MAX_OPTICAL_TRAP_LIFETIME_MS)
            .contains(&optical_trap_lifetime_ms)
        {
            return Err(RydbergArrayLatticeError::InvalidOpticalTrapLifetime {
                lifetime_ms: optical_trap_lifetime_ms,
                min: MIN_OPTICAL_TRAP_LIFETIME_MS,
                max: MAX_OPTICAL_TRAP_LIFETIME_MS,
            });
        }

        let principal_quantum_n = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_PRINCIPAL_QUANTUM_N..=MAX_PRINCIPAL_QUANTUM_N).contains(&principal_quantum_n) {
            return Err(RydbergArrayLatticeError::InvalidPrincipalQuantumN {
                n: principal_quantum_n,
                min: MIN_PRINCIPAL_QUANTUM_N,
                max: MAX_PRINCIPAL_QUANTUM_N,
            });
        }

        let blockade_radius_tenth_microns = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_BLOCKADE_RADIUS_TENTH_MICRONS..=MAX_BLOCKADE_RADIUS_TENTH_MICRONS)
            .contains(&blockade_radius_tenth_microns)
        {
            return Err(RydbergArrayLatticeError::InvalidBlockadeRadius {
                radius_tenth_microns: blockade_radius_tenth_microns,
                min: MIN_BLOCKADE_RADIUS_TENTH_MICRONS,
                max: MAX_BLOCKADE_RADIUS_TENTH_MICRONS,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_RYDBERG_LATENCY_NS {
            return Err(RydbergArrayLatticeError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_RYDBERG_LATENCY_NS,
            });
        }

        let mut atom_controller_node_hgei = [0u8; 32];
        atom_controller_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut quantum_observer_node_hgei = [0u8; 32];
        quantum_observer_node_hgei.copy_from_slice(&bytes[68..100]);

        if atom_controller_node_hgei == quantum_observer_node_hgei {
            return Err(RydbergArrayLatticeError::EndpointCollision(
                atom_controller_node_hgei,
            ));
        }

        let mut optical_trap_merkle_root = [0u8; 32];
        optical_trap_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut rydberg_excitation_digest = [0u8; 32];
        rydberg_excitation_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_rydberg_state_root = [0u8; 32];
        latched_post_rydberg_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(RydbergArrayLatticeError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(&atom_controller_node_hgei, &quantum_observer_node_hgei);
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(RydbergArrayLatticeError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            array_profile,
            array_epoch,
            trap_site_count,
            rabi_frequency_khz,
            optical_trap_lifetime_ms,
            principal_quantum_n,
            blockade_radius_tenth_microns,
            execution_latency_ns,
            atom_controller_node_hgei,
            quantum_observer_node_hgei,
            optical_trap_merkle_root,
            rydberg_excitation_digest,
            latched_post_rydberg_state_root,
            reserved,
            mac,
        })
    }

    /// Verifies the cryptographic BLAKE3 keyed MAC of this descriptor.
    pub fn verify_mac(&self) -> Result<(), RydbergArrayLatticeError> {
        let key = Self::derive_mac_key(
            &self.atom_controller_node_hgei,
            &self.quantum_observer_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected {
            Ok(())
        } else {
            Err(RydbergArrayLatticeError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 143 Rydberg Array Lattice Engine.
pub struct RydbergArrayLatticeEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    optical_trap_merkle_root: Option<[u8; 32]>,
    cached_trap_sites: u32,
    cached_trap_lifetime_ms: u32,
    rydberg_excitation_digest: Option<[u8; 32]>,
    cached_rabi_freq_khz: u32,
    cached_principal_n: u16,
    cached_blockade_radius: u16,
    latched_descriptor: Option<RydbergArrayLatticeDescriptor>,
}

impl RydbergArrayLatticeEngine {
    /// Constructs a new engine initialized at the specified epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            optical_trap_merkle_root: None,
            cached_trap_sites: 0,
            cached_trap_lifetime_ms: 0,
            rydberg_excitation_digest: None,
            cached_rabi_freq_khz: 0,
            cached_principal_n: 0,
            cached_blockade_radius: 0,
            latched_descriptor: None,
        }
    }

    /// Current monotonic array epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Current lifecycle stage flags bitmask.
    pub fn stage_flags(&self) -> u8 {
        self.stage_flags
    }

    /// Most recently latched wire descriptor.
    pub fn latched_descriptor(&self) -> Option<&RydbergArrayLatticeDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes a binary pairwise Merkle tree root over trap calibration entries.
    pub fn compute_trap_calibration_merkle_root(
        entries: &[OpticalTrapCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|entry| {
                let mut buf = Vec::with_capacity(48);
                buf.extend_from_slice(&entry.site_index.to_be_bytes());
                buf.extend_from_slice(&entry.trap_depth_microkelvin.to_be_bytes());
                buf.extend_from_slice(&entry.trap_waist_nanometers.to_be_bytes());
                buf.extend_from_slice(&entry.atom_occupancy_permille.to_be_bytes());
                buf.extend_from_slice(&entry.atom_loss_rate_ppm.to_be_bytes());
                buf.extend_from_slice(&entry.site_digest);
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

    /// Computes a BLAKE3 commitment digest over excitation telemetry entries.
    pub fn compute_rydberg_excitation_digest(
        entries: &[RydbergExcitationTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 46);
        for entry in entries {
            buf.extend_from_slice(&entry.pulse_index.to_be_bytes());
            buf.extend_from_slice(&entry.rabi_frequency_khz.to_be_bytes());
            buf.extend_from_slice(&entry.laser_detuning_khz.to_be_bytes());
            buf.extend_from_slice(&entry.blockade_radius_tenth_microns.to_be_bytes());
            buf.extend_from_slice(&entry.spam_fidelity_bps.to_be_bytes());
            buf.extend_from_slice(&entry.pulse_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Optical tweezer trap potential calibration and loading verification.
    pub fn execute_step1_calibrate_optical_traps(
        &mut self,
        profile: u16,
        entries: &[OpticalTrapCalibrationEntry],
        optical_trap_lifetime_ms: u32,
    ) -> Result<[u8; 32], RydbergArrayLatticeError> {
        if !(PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER..=PROFILE_YTTERBIUM_171_NUCLEAR_SPIN)
            .contains(&profile)
        {
            return Err(RydbergArrayLatticeError::InvalidProfile(profile));
        }

        let site_count = entries.len() as u32;
        if !(MIN_OPTICAL_TRAP_SITES..=MAX_OPTICAL_TRAP_SITES).contains(&site_count) {
            return Err(RydbergArrayLatticeError::InvalidTrapSiteCount {
                count: site_count,
                min: MIN_OPTICAL_TRAP_SITES,
                max: MAX_OPTICAL_TRAP_SITES,
            });
        }

        if !(MIN_OPTICAL_TRAP_LIFETIME_MS..=MAX_OPTICAL_TRAP_LIFETIME_MS)
            .contains(&optical_trap_lifetime_ms)
        {
            return Err(RydbergArrayLatticeError::InvalidOpticalTrapLifetime {
                lifetime_ms: optical_trap_lifetime_ms,
                min: MIN_OPTICAL_TRAP_LIFETIME_MS,
                max: MAX_OPTICAL_TRAP_LIFETIME_MS,
            });
        }

        let merkle_root = Self::compute_trap_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.optical_trap_merkle_root = Some(merkle_root);
        self.cached_trap_sites = site_count;
        self.cached_trap_lifetime_ms = optical_trap_lifetime_ms;
        self.stage_flags |= FLAG_OPTICAL_TRAP_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Coherent ground-to-Rydberg excitation pulse sequence and blockade measurement.
    pub fn execute_step2_measure_rydberg_excitation(
        &mut self,
        entries: &[RydbergExcitationTelemetryEntry],
        principal_quantum_n: u16,
        rabi_frequency_khz: u32,
        blockade_radius_tenth_microns: u16,
    ) -> Result<[u8; 32], RydbergArrayLatticeError> {
        if (self.stage_flags & FLAG_OPTICAL_TRAP_CALIBRATED) == 0 {
            return Err(RydbergArrayLatticeError::LifecycleOutOfOrder(
                "Step 1 (Optical Trap Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(RydbergArrayLatticeError::InvalidSpamFidelity {
                fidelity_bps: 0,
                min: MIN_SPAM_FIDELITY_BPS,
                max: MAX_SPAM_FIDELITY_BPS,
            });
        }

        if !(MIN_PRINCIPAL_QUANTUM_N..=MAX_PRINCIPAL_QUANTUM_N).contains(&principal_quantum_n) {
            return Err(RydbergArrayLatticeError::InvalidPrincipalQuantumN {
                n: principal_quantum_n,
                min: MIN_PRINCIPAL_QUANTUM_N,
                max: MAX_PRINCIPAL_QUANTUM_N,
            });
        }

        if !(MIN_RABI_FREQUENCY_KHZ..=MAX_RABI_FREQUENCY_KHZ).contains(&rabi_frequency_khz) {
            return Err(RydbergArrayLatticeError::InvalidRabiFrequency {
                freq_khz: rabi_frequency_khz,
                min: MIN_RABI_FREQUENCY_KHZ,
                max: MAX_RABI_FREQUENCY_KHZ,
            });
        }

        if !(MIN_BLOCKADE_RADIUS_TENTH_MICRONS..=MAX_BLOCKADE_RADIUS_TENTH_MICRONS)
            .contains(&blockade_radius_tenth_microns)
        {
            return Err(RydbergArrayLatticeError::InvalidBlockadeRadius {
                radius_tenth_microns: blockade_radius_tenth_microns,
                min: MIN_BLOCKADE_RADIUS_TENTH_MICRONS,
                max: MAX_BLOCKADE_RADIUS_TENTH_MICRONS,
            });
        }

        for entry in entries {
            if !(MIN_SPAM_FIDELITY_BPS..=MAX_SPAM_FIDELITY_BPS).contains(&entry.spam_fidelity_bps) {
                return Err(RydbergArrayLatticeError::InvalidSpamFidelity {
                    fidelity_bps: entry.spam_fidelity_bps,
                    min: MIN_SPAM_FIDELITY_BPS,
                    max: MAX_SPAM_FIDELITY_BPS,
                });
            }
        }

        let excitation_digest = Self::compute_rydberg_excitation_digest(entries);

        self.rydberg_excitation_digest = Some(excitation_digest);
        self.cached_principal_n = principal_quantum_n;
        self.cached_rabi_freq_khz = rabi_frequency_khz;
        self.cached_blockade_radius = blockade_radius_tenth_microns;
        self.stage_flags |= FLAG_RYDBERG_EXCITATION_RESOLVED;

        Ok(excitation_digest)
    }

    /// Step 3: Multi-qubit coherent state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_coherent_state(
        &mut self,
        next_epoch: u32,
        atom_controller: HgeiV3,
        quantum_observer: HgeiV3,
        start_time: Instant,
    ) -> Result<RydbergArrayLatticeDescriptor, RydbergArrayLatticeError> {
        if (self.stage_flags & FLAG_RYDBERG_EXCITATION_RESOLVED) == 0 {
            return Err(RydbergArrayLatticeError::LifecycleOutOfOrder(
                "Step 2 (Rydberg Excitation Measurement) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(RydbergArrayLatticeError::NonMonotonicRydbergEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if atom_controller == quantum_observer {
            return Err(RydbergArrayLatticeError::EndpointCollision(
                atom_controller.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_RYDBERG_LATENCY_NS {
            return Err(RydbergArrayLatticeError::ExecutionLatencyExceeded {
                latency_ns: elapsed_ns,
                limit_ns: MAX_RYDBERG_LATENCY_NS,
            });
        }

        let profile = self
            .active_profile
            .ok_or(RydbergArrayLatticeError::LifecycleOutOfOrder(
                "Missing active Rydberg array profile",
            ))?;
        let trap_root =
            self.optical_trap_merkle_root
                .ok_or(RydbergArrayLatticeError::LifecycleOutOfOrder(
                    "Missing optical trap Merkle root",
                ))?;
        let rydberg_digest =
            self.rydberg_excitation_digest
                .ok_or(RydbergArrayLatticeError::LifecycleOutOfOrder(
                    "Missing Rydberg excitation digest",
                ))?;

        // Latched post-Rydberg state root: binding previous epoch, trap Merkle root, and excitation digest.
        let mut state_buf = [0u8; 72];
        state_buf[0..4].copy_from_slice(&self.current_epoch.to_be_bytes());
        state_buf[4..8].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[8..40].copy_from_slice(&trap_root);
        state_buf[40..72].copy_from_slice(&rydberg_digest);
        let post_state_root = blake3_hash(&state_buf);

        let final_flags = FLAG_ALL_RYDBERG_STAGES;

        let mut desc = RydbergArrayLatticeDescriptor {
            magic: RYDBERG_ARRAY_LATTICE_MAGIC,
            version: RYDBERG_ARRAY_LATTICE_VERSION,
            flags: final_flags,
            array_profile: profile,
            array_epoch: next_epoch,
            trap_site_count: self.cached_trap_sites,
            rabi_frequency_khz: self.cached_rabi_freq_khz,
            optical_trap_lifetime_ms: self.cached_trap_lifetime_ms,
            principal_quantum_n: self.cached_principal_n,
            blockade_radius_tenth_microns: self.cached_blockade_radius,
            execution_latency_ns: elapsed_ns,
            atom_controller_node_hgei: atom_controller.0,
            quantum_observer_node_hgei: quantum_observer.0,
            optical_trap_merkle_root: trap_root,
            rydberg_excitation_digest: rydberg_digest,
            latched_post_rydberg_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key =
            RydbergArrayLatticeDescriptor::derive_mac_key(&atom_controller.0, &quantum_observer.0);
        let serialized = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &serialized[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags = final_flags;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Executes the full 3-step lifecycle in a single unified operation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_rydberg_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        atom_controller: HgeiV3,
        quantum_observer: HgeiV3,
        trap_entries: &[OpticalTrapCalibrationEntry],
        optical_trap_lifetime_ms: u32,
        excitation_entries: &[RydbergExcitationTelemetryEntry],
        principal_quantum_n: u16,
        rabi_frequency_khz: u32,
        blockade_radius_tenth_microns: u16,
    ) -> Result<RydbergArrayLatticeDescriptor, RydbergArrayLatticeError> {
        let start = Instant::now();
        self.execute_step1_calibrate_optical_traps(
            profile,
            trap_entries,
            optical_trap_lifetime_ms,
        )?;
        self.execute_step2_measure_rydberg_excitation(
            excitation_entries,
            principal_quantum_n,
            rabi_frequency_khz,
            blockade_radius_tenth_microns,
        )?;
        self.execute_step3_latch_coherent_state(
            next_epoch,
            atom_controller,
            quantum_observer,
            start,
        )
    }
}

/// Constructs a deterministic test HGEI node identity for Rydberg array tests.
pub fn make_test_rydberg_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_trap_entries(count: usize) -> Vec<OpticalTrapCalibrationEntry> {
        (0..count)
            .map(|i| OpticalTrapCalibrationEntry {
                site_index: i as u32,
                trap_depth_microkelvin: 1_200 + ((i as u32 % 50) * 10),
                trap_waist_nanometers: 850 + (i as u16 % 10),
                atom_occupancy_permille: 950 + (i as u16 % 50),
                atom_loss_rate_ppm: 100 + (i as u32 % 20),
                site_digest: [(((i + 1) * 19) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_excitation_entries(count: usize) -> Vec<RydbergExcitationTelemetryEntry> {
        (0..count)
            .map(|i| RydbergExcitationTelemetryEntry {
                pulse_index: i as u16,
                rabi_frequency_khz: 5_000 + ((i as u32 % 10) * 100),
                laser_detuning_khz: -500 + ((i as i32 % 20) * 50),
                blockade_radius_tenth_microns: 45 + (i as u16 % 10),
                spam_fidelity_bps: 9_920 + (i as u16 % 50),
                pulse_digest: [(((i + 1) * 23) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage143_rydberg_array_lifecycle_and_wire_roundtrip() {
        let mut engine = RydbergArrayLatticeEngine::new(0);
        let controller = HgeiV3([0xAAu8; 32]);
        let observer = HgeiV3([0xBBu8; 32]);

        let trap_entries = sample_trap_entries(64);
        let excitation_entries = sample_excitation_entries(8);

        let desc = engine
            .execute_full_rydberg_lifecycle(
                PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER,
                1,
                controller,
                observer,
                &trap_entries,
                1_500,
                &excitation_entries,
                70,
                5_000,
                45,
            )
            .expect("Rydberg full lifecycle should succeed");

        assert_eq!(desc.magic, RYDBERG_ARRAY_LATTICE_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_RYDBERG_STAGES);
        assert_eq!(desc.array_profile, PROFILE_RUBIDIUM_87_OPTICAL_TWEEZER);
        assert_eq!(desc.array_epoch, 1);
        assert_eq!(desc.trap_site_count, 64);
        assert_eq!(desc.optical_trap_lifetime_ms, 1_500);
        assert_eq!(desc.principal_quantum_n, 70);
        assert_eq!(desc.rabi_frequency_khz, 5_000);
        assert_eq!(desc.blockade_radius_tenth_microns, 45);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), RYDBERG_ARRAY_LATTICE_WIRE_LEN);

        let parsed = RydbergArrayLatticeDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage143_rydberg_array_bounds_and_validations() {
        let mut engine = RydbergArrayLatticeEngine::new(5);
        let controller = HgeiV3([0x11u8; 32]);
        let observer = HgeiV3([0x22u8; 32]);

        // Trap sites count underflow
        let trap_entries_too_few = sample_trap_entries(8);
        let err = engine.execute_step1_calibrate_optical_traps(
            PROFILE_CESIUM_133_OPTICAL_LATTICE,
            &trap_entries_too_few,
            1_000,
        );
        assert!(matches!(
            err,
            Err(RydbergArrayLatticeError::InvalidTrapSiteCount { .. })
        ));

        // Invalid profile
        let trap_entries_ok = sample_trap_entries(32);
        let err = engine.execute_step1_calibrate_optical_traps(999, &trap_entries_ok, 1_000);
        assert!(matches!(
            err,
            Err(RydbergArrayLatticeError::InvalidProfile(999))
        ));

        // Step 1 success
        engine
            .execute_step1_calibrate_optical_traps(
                PROFILE_STRONTIUM_88_ALKALINE_EARTH,
                &trap_entries_ok,
                1_000,
            )
            .expect("Step 1 should pass");

        // Invalid principal quantum number
        let excitation_entries = sample_excitation_entries(4);
        let err = engine.execute_step2_measure_rydberg_excitation(
            &excitation_entries,
            20, // min is 30
            2_000,
            50,
        );
        assert!(matches!(
            err,
            Err(RydbergArrayLatticeError::InvalidPrincipalQuantumN { .. })
        ));

        // Step 2 success
        engine
            .execute_step2_measure_rydberg_excitation(&excitation_entries, 60, 2_000, 50)
            .expect("Step 2 should pass");

        // Non-monotonic epoch regression (5 <= 5)
        let err =
            engine.execute_step3_latch_coherent_state(5, controller, observer, Instant::now());
        assert!(matches!(
            err,
            Err(RydbergArrayLatticeError::NonMonotonicRydbergEpoch { .. })
        ));

        // Endpoint collision
        let err =
            engine.execute_step3_latch_coherent_state(6, controller, controller, Instant::now());
        assert!(matches!(
            err,
            Err(RydbergArrayLatticeError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage143_rydberg_array_16_point_tamper_matrix() {
        let mut engine = RydbergArrayLatticeEngine::new(0);
        let controller = HgeiV3([0x33u8; 32]);
        let observer = HgeiV3([0x44u8; 32]);

        let trap_entries = sample_trap_entries(32);
        let excitation_entries = sample_excitation_entries(4);

        let desc = engine
            .execute_full_rydberg_lifecycle(
                PROFILE_YTTERBIUM_171_NUCLEAR_SPIN,
                1,
                controller,
                observer,
                &trap_entries,
                2_000,
                &excitation_entries,
                80,
                10_000,
                60,
            )
            .expect("Valid lifecycle");

        let canonical_wire = desc.to_wire_bytes();

        // 16 distinct tamper points covering magic, version, flags, profile, epoch, metrics, hashes, reserved and MAC
        let tamper_indices = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            6,   // Profile MSB
            8,   // Epoch byte
            12,  // Trap site count
            16,  // Rabi frequency
            20,  // Trap lifetime
            24,  // Principal quantum n
            26,  // Blockade radius
            36,  // Atom controller HGEI byte
            68,  // Quantum observer HGEI byte
            100, // Merkle root byte
            132, // Rydberg digest byte
            196, // Reserved padding byte
            208, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0xA5;
            let result = RydbergArrayLatticeDescriptor::from_wire_bytes(&corrupted);
            assert!(
                result.is_err(),
                "Tamper at byte offset {idx} was not rejected"
            );
        }
    }
}
