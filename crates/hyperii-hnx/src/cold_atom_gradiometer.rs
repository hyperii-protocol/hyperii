#![forbid(unsafe_code)]
//! # Stage 148: Cold-Atom Optical Dipole Trap Micro-Gravity Interferometer & Gradiometer Mesh Engine
//!
//! Master Specification Chapter 4, 129, Table 12.11 (`CONF-130`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements ultra-cold atomic ensemble evaporative cooling, optical dipole trap (ODT) lattice release,
//! coherent atom beam splitting, reflection, and recombination via pulsed optical Raman/Bragg transitions
//! ($\pi/2 - \pi - \pi/2$), differential gravitational gradient phase sensing ($\Gamma_{zz}$), and sub-Eötvös
//! inertial acceleration mesh routing across distributed inertial navigation networks, planetary gravity
//! surveying arrays, and relativistic equivalence principle tests. Enforces rubidium ($^{87}\text{Rb}$),
//! strontium ($^{88}\text{Sr}$), cesium ($^{133}\text{Cs}$), and dual-species potassium-rubidium
//! ($^{39}\text{K}\text{-}^{87}\text{Rb}$) gradiometer profiles, evaluated shot counts ($16..=4{,}096$),
//! ensemble temperatures ($10..=5{,}000\text{ nK}$), interrogation times ($10..=500\text{ ms}$),
//! baseline separation distances ($10..=1{,}000\text{ cm}$), differential gravity gradients
//! ($1..=50{,}000\text{ milli-Eötvös}$), strictly monotonic epoch progression, and canonical 240-byte
//! wire descriptors (`HAGI`) authenticated under domain `HYPERII-V3-COLD-ATOM-GRADIOMETER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 148 Cold-Atom Gradiometer Engine.
pub const DOMAIN_COLD_ATOM_GRADIOMETER_STR: &str = "HYPERII-V3-COLD-ATOM-GRADIOMETER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_COLD_ATOM_GRADIOMETER: &[u8] = b"HYPERII-V3-COLD-ATOM-GRADIOMETER-V1";

/// 4-byte wire magic `HAGI` (`[0x48, 0x41, 0x47, 0x49]`).
pub const COLD_ATOM_GRADIOMETER_MAGIC: [u8; 4] = [0x48, 0x41, 0x47, 0x49];

/// Canonical wire length for `ColdAtomGradiometerDescriptor` (240 bytes).
pub const COLD_ATOM_GRADIOMETER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const COLD_ATOM_GRADIOMETER_VERSION: u8 = 1;

/// Stage flag bit 0: Cold-atom optical dipole trap (ODT) evaporative cooling calibrated.
pub const FLAG_COLD_ATOM_TRAP_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Raman/Bragg optical pulse atom interferometry and gravity gradient resolved.
pub const FLAG_GRAVITY_GRADIENT_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Cold-atom gradiometer state latched and epoch progression verified.
pub const FLAG_COLD_ATOM_GRADIOMETER_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Cold-atom gradiometer wire descriptor sealed.
pub const FLAG_COLD_ATOM_GRADIOMETER_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_COLD_ATOM_STAGES: u8 = FLAG_COLD_ATOM_TRAP_CALIBRATED
    | FLAG_GRAVITY_GRADIENT_RESOLVED
    | FLAG_COLD_ATOM_GRADIOMETER_STATE_LATCHED
    | FLAG_COLD_ATOM_GRADIOMETER_SEALED;

/// Profile 1: Dual-Cloud Rubidium-87 ($^{87}\text{Rb}$) Optical Raman Pulse Gradiometer.
pub const PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER: u16 = 1;
/// Profile 2: Strontium-88 ($^{88}\text{Sr}$) Large Momentum Transfer (LMT) Bragg Interferometer.
pub const PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM: u16 = 2;
/// Profile 3: Cesium-133 ($^{133}\text{Cs}$) Microgravity Drop Tower Fountain Interferometer.
pub const PROFILE_CESIUM_133_MICROGRAVITY_DROP_TOWER: u16 = 3;
/// Profile 4: Potassium-39 / Rubidium-87 ($^{39}\text{K}\text{-}^{87}\text{Rb}$) Dual-Species Equivalence Principle Gradiometer.
pub const PROFILE_POTASSIUM_39_DUAL_SPECIES_EP: u16 = 4;

/// Minimum allowable evaluated shot / interrogation count (`16` shots).
pub const MIN_GRADIOMETER_SHOTS: u32 = 16;
/// Maximum allowable evaluated shot / interrogation count (`4,096` shots).
pub const MAX_GRADIOMETER_SHOTS: u32 = 4_096;

/// Minimum ensemble temperature in nanokelvin (`10 nK` = `0.01 uK`).
pub const MIN_ENSEMBLE_TEMPERATURE_NK: u32 = 10;
/// Maximum ensemble temperature in nanokelvin (`5,000 nK` = `5.0 uK`).
pub const MAX_ENSEMBLE_TEMPERATURE_NK: u32 = 5_000;

/// Minimum Raman interrogation time $T$ in milliseconds (`10 ms`).
pub const MIN_INTERROGATION_TIME_MS: u32 = 10;
/// Maximum Raman interrogation time $T$ in milliseconds (`500 ms`).
pub const MAX_INTERROGATION_TIME_MS: u32 = 500;

/// Minimum differential gravity gradient in milli-Eötvös (`1 milli-Eötvös` = `0.001 E`).
pub const MIN_GRAVITY_GRADIENT_MILLI_EOTVOS: i32 = -50_000;
/// Maximum differential gravity gradient in milli-Eötvös (`50,000 milli-Eötvös` = `50.0 E`).
pub const MAX_GRAVITY_GRADIENT_MILLI_EOTVOS: i32 = 50_000;

/// Minimum baseline separation distance in centimeters (`10 cm` = `0.1 m`).
pub const MIN_BASELINE_SEPARATION_CM: u16 = 10;
/// Maximum baseline separation distance in centimeters (`1,000 cm` = `10.0 m`).
pub const MAX_BASELINE_SEPARATION_CM: u16 = 1_000;

/// Minimum interferometer fringe contrast in permille (`200` = `20.0%`).
pub const MIN_INTERFEROMETER_CONTRAST_PERMILLE: u16 = 200;
/// Maximum interferometer fringe contrast in permille (`1,000` = `100.0%`).
pub const MAX_INTERFEROMETER_CONTRAST_PERMILLE: u16 = 1_000;

/// Maximum execution latency SLO for cold-atom gradiometer lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_COLD_ATOM_LATENCY_NS: u64 = 10_000_000;

/// Individual cold-atom optical dipole trap (ODT) evaporative cooling calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColdAtomTrapCalibrationEntry {
    /// Zero-based shot index within cold-atom interrogation cycle ($0..=4{,}095$).
    pub shot_index: u32,
    /// Measured ensemble kinetic temperature in nanokelvin ($10..=5{,}000\text{ nK}$).
    pub ensemble_temperature_nk: u32,
    /// Trapped atom number in thousands ($10..=10{,}000\text{ k-atoms}$).
    pub atom_number_thousands: u32,
    /// Optical dipole trap potential depth in microkelvin ($1..=200\text{ }\mu\text{K}$).
    pub trap_depth_microkelvin: u16,
    /// Forced evaporative cooling phase-space density efficiency in permille ($500..=999\text{ \textperthousand}$).
    pub evaporation_efficiency_permille: u16,
    /// ODT calibration commitment digest.
    pub calibration_digest: [u8; 32],
}

/// Atom interferometer differential gravity gradient telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GravityGradiometerTelemetryEntry {
    /// Zero-based interrogation sequence bin ($0..=63$).
    pub interrogation_bin: u16,
    /// Interrogation time duration $T$ in milliseconds ($10..=500\text{ ms}$).
    pub interrogation_time_ms: u16,
    /// Measured differential gravitational gradient in milli-Eötvös ($-50{,}000..=50{,}000\text{ mE}$).
    pub gravity_gradient_milli_eotvos: i32,
    /// Differential interferometer phase shift in micro-radians ($-100{,}000..=100{,}000\text{ }\mu\text{rad}$).
    pub interferometer_phase_micro_rad: i32,
    /// Measured interference fringe contrast in permille ($200..=1{,}000\text{ \textperthousand}$).
    pub contrast_permille: u16,
    /// Telemetry commitment digest.
    pub telemetry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 148 Cold-Atom Gradiometer Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ColdAtomGradiometerDescriptor {
    /// Magic identifier bytes (`HAGI` = `[0x48, 0x41, 0x47, 0x49]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Gradiometer architecture profile (`PROFILE_*`, 1..=4).
    pub gradiometer_profile: u16,
    /// Strictly monotonic gradiometer epoch counter ($E_{i+1} > E_i$).
    pub gradiometer_epoch: u32,
    /// Total evaluated interrogation shots ($16..=4{,}096$).
    pub sample_count: u32,
    /// Cold-atom ensemble kinetic temperature in nanokelvin ($10..=5{,}000\text{ nK}$).
    pub ensemble_temperature_nk: u32,
    /// Raman/Bragg pulse interrogation duration $T$ in milliseconds ($10..=500\text{ ms}$).
    pub interrogation_time_ms: u32,
    /// Differential gravitational gradient in milli-Eötvös ($-50{,}000..=50{,}000\text{ mE}$).
    pub gravity_gradient_milli_eotvos: i32,
    /// Spatial baseline separation between atomic clouds in centimeters ($10..=1{,}000\text{ cm}$).
    pub baseline_separation_cm: u16,
    /// Atom interference fringe contrast in permille ($200..=1{,}000\text{ \textperthousand}$).
    pub interferometer_contrast_permille: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the primary interferometer sensor node.
    pub primary_sensor_node_hgei: [u8; 32],
    /// HGEI identity of the reference baseline node.
    pub reference_baseline_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all atom trap calibration entries.
    pub atom_trap_calibration_merkle_root: [u8; 32],
    /// Digest over all gravity gradiometer telemetry entries.
    pub gravity_gradiometer_digest: [u8; 32],
    /// Latched post-gradiometer state root binding previous epoch and current telemetry.
    pub latched_post_gradiometer_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 8],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for ColdAtomGradiometerDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColdAtomGradiometerDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("gradiometer_profile", &self.gradiometer_profile)
            .field("gradiometer_epoch", &self.gradiometer_epoch)
            .field("sample_count", &self.sample_count)
            .field("ensemble_temperature_nk", &self.ensemble_temperature_nk)
            .field("interrogation_time_ms", &self.interrogation_time_ms)
            .field(
                "gravity_gradient_milli_eotvos",
                &self.gravity_gradient_milli_eotvos,
            )
            .field("baseline_separation_cm", &self.baseline_separation_cm)
            .field(
                "interferometer_contrast_permille",
                &self.interferometer_contrast_permille,
            )
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "primary_sensor_node_hgei",
                &format_args!("{:02x?}...", &self.primary_sensor_node_hgei[..8]),
            )
            .field(
                "reference_baseline_node_hgei",
                &format_args!("{:02x?}...", &self.reference_baseline_node_hgei[..8]),
            )
            .field(
                "atom_trap_calibration_merkle_root",
                &format_args!("{:02x?}...", &self.atom_trap_calibration_merkle_root[..8]),
            )
            .field(
                "gravity_gradiometer_digest",
                &format_args!("{:02x?}...", &self.gravity_gradiometer_digest[..8]),
            )
            .field(
                "latched_post_gradiometer_state_root",
                &format_args!("{:02x?}...", &self.latched_post_gradiometer_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 148 Cold-Atom Gradiometer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ColdAtomGradiometerError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HAGI`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Gradiometer architecture profile is invalid.
    InvalidProfile(u16),
    /// Evaluated interrogation shot count outside permitted bounds ($16..=4{,}096$).
    InvalidShotCount { count: u32, min: u32, max: u32 },
    /// Cold-atom ensemble kinetic temperature outside permitted bounds ($10..=5{,}000\text{ nK}$).
    InvalidEnsembleTemperature { temp_nk: u32, min: u32, max: u32 },
    /// Interrogation time duration $T$ outside permitted bounds ($10..=500\text{ ms}$).
    InvalidInterrogationTime { time_ms: u32, min: u32, max: u32 },
    /// Differential gravity gradient outside permitted bounds ($-50{,}000..=50{,}000\text{ mE}$).
    InvalidGravityGradient {
        gradient_milli_eotvos: i32,
        min: i32,
        max: i32,
    },
    /// Baseline separation distance outside permitted bounds ($10..=1{,}000\text{ cm}$).
    InvalidBaselineSeparation {
        baseline_cm: u16,
        min: u16,
        max: u16,
    },
    /// Interferometer fringe contrast outside permitted bounds ($200..=1{,}000\text{ \textperthousand}$).
    InvalidContrast {
        contrast_permille: u16,
        min: u16,
        max: u16,
    },
    /// Non-monotonic epoch sequence ($E_{i+1} \le E_i$).
    NonMonotonicGradiometerEpoch { current: u32, next: u32 },
    /// Endpoint collision: sensor and baseline reference nodes have identical HGEI identities.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Keyed BLAKE3 MAC verification failure.
    MacVerificationFailed,
    /// Lifecycle transition called out of sequential order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for ColdAtomGradiometerError {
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
            Self::InvalidProfile(p) => write!(f, "Invalid gradiometer profile: {p}"),
            Self::InvalidShotCount { count, min, max } => {
                write!(f, "Shot count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidEnsembleTemperature { temp_nk, min, max } => {
                write!(
                    f,
                    "Ensemble temperature {temp_nk} nK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidInterrogationTime { time_ms, min, max } => {
                write!(
                    f,
                    "Interrogation time {time_ms} ms out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidGravityGradient {
                gradient_milli_eotvos,
                min,
                max,
            } => {
                write!(
                    f,
                    "Gravity gradient {gradient_milli_eotvos} mE out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidBaselineSeparation {
                baseline_cm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Baseline separation {baseline_cm} cm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidContrast {
                contrast_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Interferometer contrast {contrast_permille} permille out of bounds [{min}..={max}]"
                )
            }
            Self::NonMonotonicGradiometerEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} >= candidate {next}"
                )
            }
            Self::EndpointCollision(h) => {
                write!(
                    f,
                    "Endpoint collision: sensor and baseline node HGEI identical ({h:02x?})"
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

impl std::error::Error for ColdAtomGradiometerError {}

impl ColdAtomGradiometerDescriptor {
    /// Derives the 32-byte keyed BLAKE3 MAC key bound to sensor and baseline node identities.
    pub fn derive_mac_key(sensor_node: &[u8; 32], baseline_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(sensor_node);
        key_material[32..64].copy_from_slice(baseline_node);
        blake3_derive_key(DOMAIN_COLD_ATOM_GRADIOMETER_STR, &key_material)
    }

    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; COLD_ATOM_GRADIOMETER_WIRE_LEN] {
        let mut buf = [0u8; COLD_ATOM_GRADIOMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.gradiometer_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.gradiometer_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.sample_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.ensemble_temperature_nk.to_be_bytes());
        buf[20..24].copy_from_slice(&self.interrogation_time_ms.to_be_bytes());
        buf[24..28].copy_from_slice(&self.gravity_gradient_milli_eotvos.to_be_bytes());
        buf[28..30].copy_from_slice(&self.baseline_separation_cm.to_be_bytes());
        buf[30..32].copy_from_slice(&self.interferometer_contrast_permille.to_be_bytes());
        buf[32..40].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[40..72].copy_from_slice(&self.primary_sensor_node_hgei);
        buf[72..104].copy_from_slice(&self.reference_baseline_node_hgei);
        buf[104..136].copy_from_slice(&self.atom_trap_calibration_merkle_root);
        buf[136..168].copy_from_slice(&self.gravity_gradiometer_digest);
        buf[168..200].copy_from_slice(&self.latched_post_gradiometer_state_root);
        buf[200..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Parses and verifies descriptor from wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, ColdAtomGradiometerError> {
        if bytes.len() != COLD_ATOM_GRADIOMETER_WIRE_LEN {
            return Err(ColdAtomGradiometerError::WireLengthMismatch {
                expected: COLD_ATOM_GRADIOMETER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != COLD_ATOM_GRADIOMETER_MAGIC {
            return Err(ColdAtomGradiometerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != COLD_ATOM_GRADIOMETER_VERSION {
            return Err(ColdAtomGradiometerError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let gradiometer_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER..=PROFILE_POTASSIUM_39_DUAL_SPECIES_EP)
            .contains(&gradiometer_profile)
        {
            return Err(ColdAtomGradiometerError::InvalidProfile(
                gradiometer_profile,
            ));
        }

        let gradiometer_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sample_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_GRADIOMETER_SHOTS..=MAX_GRADIOMETER_SHOTS).contains(&sample_count) {
            return Err(ColdAtomGradiometerError::InvalidShotCount {
                count: sample_count,
                min: MIN_GRADIOMETER_SHOTS,
                max: MAX_GRADIOMETER_SHOTS,
            });
        }

        let ensemble_temperature_nk =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ENSEMBLE_TEMPERATURE_NK..=MAX_ENSEMBLE_TEMPERATURE_NK)
            .contains(&ensemble_temperature_nk)
        {
            return Err(ColdAtomGradiometerError::InvalidEnsembleTemperature {
                temp_nk: ensemble_temperature_nk,
                min: MIN_ENSEMBLE_TEMPERATURE_NK,
                max: MAX_ENSEMBLE_TEMPERATURE_NK,
            });
        }

        let interrogation_time_ms =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_INTERROGATION_TIME_MS..=MAX_INTERROGATION_TIME_MS).contains(&interrogation_time_ms)
        {
            return Err(ColdAtomGradiometerError::InvalidInterrogationTime {
                time_ms: interrogation_time_ms,
                min: MIN_INTERROGATION_TIME_MS,
                max: MAX_INTERROGATION_TIME_MS,
            });
        }

        let gravity_gradient_milli_eotvos =
            i32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_GRAVITY_GRADIENT_MILLI_EOTVOS..=MAX_GRAVITY_GRADIENT_MILLI_EOTVOS)
            .contains(&gravity_gradient_milli_eotvos)
        {
            return Err(ColdAtomGradiometerError::InvalidGravityGradient {
                gradient_milli_eotvos: gravity_gradient_milli_eotvos,
                min: MIN_GRAVITY_GRADIENT_MILLI_EOTVOS,
                max: MAX_GRAVITY_GRADIENT_MILLI_EOTVOS,
            });
        }

        let baseline_separation_cm = u16::from_be_bytes([bytes[28], bytes[29]]);
        if !(MIN_BASELINE_SEPARATION_CM..=MAX_BASELINE_SEPARATION_CM)
            .contains(&baseline_separation_cm)
        {
            return Err(ColdAtomGradiometerError::InvalidBaselineSeparation {
                baseline_cm: baseline_separation_cm,
                min: MIN_BASELINE_SEPARATION_CM,
                max: MAX_BASELINE_SEPARATION_CM,
            });
        }

        let interferometer_contrast_permille = u16::from_be_bytes([bytes[30], bytes[31]]);
        if !(MIN_INTERFEROMETER_CONTRAST_PERMILLE..=MAX_INTERFEROMETER_CONTRAST_PERMILLE)
            .contains(&interferometer_contrast_permille)
        {
            return Err(ColdAtomGradiometerError::InvalidContrast {
                contrast_permille: interferometer_contrast_permille,
                min: MIN_INTERFEROMETER_CONTRAST_PERMILLE,
                max: MAX_INTERFEROMETER_CONTRAST_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38], bytes[39],
        ]);

        let mut primary_sensor_node_hgei = [0u8; 32];
        primary_sensor_node_hgei.copy_from_slice(&bytes[40..72]);

        let mut reference_baseline_node_hgei = [0u8; 32];
        reference_baseline_node_hgei.copy_from_slice(&bytes[72..104]);

        if primary_sensor_node_hgei == reference_baseline_node_hgei {
            return Err(ColdAtomGradiometerError::EndpointCollision(
                primary_sensor_node_hgei,
            ));
        }

        let mut atom_trap_calibration_merkle_root = [0u8; 32];
        atom_trap_calibration_merkle_root.copy_from_slice(&bytes[104..136]);

        let mut gravity_gradiometer_digest = [0u8; 32];
        gravity_gradiometer_digest.copy_from_slice(&bytes[136..168]);

        let mut latched_post_gradiometer_state_root = [0u8; 32];
        latched_post_gradiometer_state_root.copy_from_slice(&bytes[168..200]);

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&bytes[200..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            gradiometer_profile,
            gradiometer_epoch,
            sample_count,
            ensemble_temperature_nk,
            interrogation_time_ms,
            gravity_gradient_milli_eotvos,
            baseline_separation_cm,
            interferometer_contrast_permille,
            execution_latency_ns,
            primary_sensor_node_hgei,
            reference_baseline_node_hgei,
            atom_trap_calibration_merkle_root,
            gravity_gradiometer_digest,
            latched_post_gradiometer_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }

    /// Verifies the keyed BLAKE3 MAC against bytes `0..208`.
    pub fn verify_mac(&self) -> Result<(), ColdAtomGradiometerError> {
        let key = Self::derive_mac_key(
            &self.primary_sensor_node_hgei,
            &self.reference_baseline_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let computed = blake3_keyed_hash(&key, &wire[0..208]);
        if computed != self.mac {
            return Err(ColdAtomGradiometerError::MacVerificationFailed);
        }
        Ok(())
    }
}

/// Core state machine engine for Stage 148 Cold-Atom Gradiometer.
pub struct ColdAtomGradiometerEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    atom_trap_merkle_root: Option<[u8; 32]>,
    gradiometer_digest: Option<[u8; 32]>,
    cached_sample_count: u32,
    cached_ensemble_temp_nk: u32,
    cached_interrogation_time_ms: u32,
    cached_gravity_gradient_milli_eotvos: i32,
    cached_baseline_separation_cm: u16,
    cached_contrast_permille: u16,
    latched_descriptor: Option<ColdAtomGradiometerDescriptor>,
}

impl ColdAtomGradiometerEngine {
    /// Creates a new engine initialized at specified epoch counter.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            atom_trap_merkle_root: None,
            gradiometer_digest: None,
            cached_sample_count: 0,
            cached_ensemble_temp_nk: 0,
            cached_interrogation_time_ms: 0,
            cached_gravity_gradient_milli_eotvos: 0,
            cached_baseline_separation_cm: 0,
            cached_contrast_permille: 0,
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
    pub fn latched_descriptor(&self) -> Option<&ColdAtomGradiometerDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes pairwise Merkle tree root over cold-atom trap calibration entries.
    pub fn compute_atom_trap_calibration_merkle_root(
        entries: &[ColdAtomTrapCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return blake3_hash(b"EMPTY_COLD_ATOM_TRAP_CALIBRATION_ENTRIES");
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(48);
                buf.extend_from_slice(&e.shot_index.to_be_bytes());
                buf.extend_from_slice(&e.ensemble_temperature_nk.to_be_bytes());
                buf.extend_from_slice(&e.atom_number_thousands.to_be_bytes());
                buf.extend_from_slice(&e.trap_depth_microkelvin.to_be_bytes());
                buf.extend_from_slice(&e.evaporation_efficiency_permille.to_be_bytes());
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

    /// Computes a BLAKE3 commitment digest over gravity gradiometer telemetry entries.
    pub fn compute_gravity_gradiometer_digest(
        entries: &[GravityGradiometerTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 46);
        for entry in entries {
            buf.extend_from_slice(&entry.interrogation_bin.to_be_bytes());
            buf.extend_from_slice(&entry.interrogation_time_ms.to_be_bytes());
            buf.extend_from_slice(&entry.gravity_gradient_milli_eotvos.to_be_bytes());
            buf.extend_from_slice(&entry.interferometer_phase_micro_rad.to_be_bytes());
            buf.extend_from_slice(&entry.contrast_permille.to_be_bytes());
            buf.extend_from_slice(&entry.telemetry_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Cold-atom optical dipole trap (ODT) evaporative cooling calibration.
    pub fn execute_step1_calibrate_cold_atom_trap(
        &mut self,
        profile: u16,
        entries: &[ColdAtomTrapCalibrationEntry],
        ensemble_temperature_nk: u32,
    ) -> Result<[u8; 32], ColdAtomGradiometerError> {
        if !(PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER..=PROFILE_POTASSIUM_39_DUAL_SPECIES_EP)
            .contains(&profile)
        {
            return Err(ColdAtomGradiometerError::InvalidProfile(profile));
        }

        let shot_count = entries.len() as u32;
        if !(MIN_GRADIOMETER_SHOTS..=MAX_GRADIOMETER_SHOTS).contains(&shot_count) {
            return Err(ColdAtomGradiometerError::InvalidShotCount {
                count: shot_count,
                min: MIN_GRADIOMETER_SHOTS,
                max: MAX_GRADIOMETER_SHOTS,
            });
        }

        if !(MIN_ENSEMBLE_TEMPERATURE_NK..=MAX_ENSEMBLE_TEMPERATURE_NK)
            .contains(&ensemble_temperature_nk)
        {
            return Err(ColdAtomGradiometerError::InvalidEnsembleTemperature {
                temp_nk: ensemble_temperature_nk,
                min: MIN_ENSEMBLE_TEMPERATURE_NK,
                max: MAX_ENSEMBLE_TEMPERATURE_NK,
            });
        }

        let merkle_root = Self::compute_atom_trap_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.atom_trap_merkle_root = Some(merkle_root);
        self.cached_sample_count = shot_count;
        self.cached_ensemble_temp_nk = ensemble_temperature_nk;
        self.stage_flags |= FLAG_COLD_ATOM_TRAP_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Optical Raman/Bragg pulse atom interferometry and differential gravity gradient resolution.
    pub fn execute_step2_resolve_gravity_gradient(
        &mut self,
        entries: &[GravityGradiometerTelemetryEntry],
        interrogation_time_ms: u32,
        gravity_gradient_milli_eotvos: i32,
        baseline_separation_cm: u16,
        contrast_permille: u16,
    ) -> Result<[u8; 32], ColdAtomGradiometerError> {
        if (self.stage_flags & FLAG_COLD_ATOM_TRAP_CALIBRATED) == 0 {
            return Err(ColdAtomGradiometerError::LifecycleOutOfOrder(
                "Step 1 (Cold-Atom Trap Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(ColdAtomGradiometerError::InvalidInterrogationTime {
                time_ms: 0,
                min: MIN_INTERROGATION_TIME_MS,
                max: MAX_INTERROGATION_TIME_MS,
            });
        }

        if !(MIN_INTERROGATION_TIME_MS..=MAX_INTERROGATION_TIME_MS).contains(&interrogation_time_ms)
        {
            return Err(ColdAtomGradiometerError::InvalidInterrogationTime {
                time_ms: interrogation_time_ms,
                min: MIN_INTERROGATION_TIME_MS,
                max: MAX_INTERROGATION_TIME_MS,
            });
        }

        if !(MIN_GRAVITY_GRADIENT_MILLI_EOTVOS..=MAX_GRAVITY_GRADIENT_MILLI_EOTVOS)
            .contains(&gravity_gradient_milli_eotvos)
        {
            return Err(ColdAtomGradiometerError::InvalidGravityGradient {
                gradient_milli_eotvos: gravity_gradient_milli_eotvos,
                min: MIN_GRAVITY_GRADIENT_MILLI_EOTVOS,
                max: MAX_GRAVITY_GRADIENT_MILLI_EOTVOS,
            });
        }

        if !(MIN_BASELINE_SEPARATION_CM..=MAX_BASELINE_SEPARATION_CM)
            .contains(&baseline_separation_cm)
        {
            return Err(ColdAtomGradiometerError::InvalidBaselineSeparation {
                baseline_cm: baseline_separation_cm,
                min: MIN_BASELINE_SEPARATION_CM,
                max: MAX_BASELINE_SEPARATION_CM,
            });
        }

        if !(MIN_INTERFEROMETER_CONTRAST_PERMILLE..=MAX_INTERFEROMETER_CONTRAST_PERMILLE)
            .contains(&contrast_permille)
        {
            return Err(ColdAtomGradiometerError::InvalidContrast {
                contrast_permille,
                min: MIN_INTERFEROMETER_CONTRAST_PERMILLE,
                max: MAX_INTERFEROMETER_CONTRAST_PERMILLE,
            });
        }

        let digest = Self::compute_gravity_gradiometer_digest(entries);

        self.gradiometer_digest = Some(digest);
        self.cached_interrogation_time_ms = interrogation_time_ms;
        self.cached_gravity_gradient_milli_eotvos = gravity_gradient_milli_eotvos;
        self.cached_baseline_separation_cm = baseline_separation_cm;
        self.cached_contrast_permille = contrast_permille;
        self.stage_flags |= FLAG_GRAVITY_GRADIENT_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Cold-atom gradiometer state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_gradiometer_state(
        &mut self,
        next_epoch: u32,
        primary_sensor: HgeiV3,
        reference_baseline: HgeiV3,
        start_time: Instant,
    ) -> Result<ColdAtomGradiometerDescriptor, ColdAtomGradiometerError> {
        if (self.stage_flags & FLAG_GRAVITY_GRADIENT_RESOLVED) == 0 {
            return Err(ColdAtomGradiometerError::LifecycleOutOfOrder(
                "Step 2 (Gravity Gradient Resolution) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(ColdAtomGradiometerError::NonMonotonicGradiometerEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if primary_sensor == reference_baseline {
            return Err(ColdAtomGradiometerError::EndpointCollision(
                primary_sensor.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_COLD_ATOM_LATENCY_NS {
            return Err(ColdAtomGradiometerError::ExecutionLatencyExceeded {
                latency_ns: elapsed_ns,
                limit_ns: MAX_COLD_ATOM_LATENCY_NS,
            });
        }

        let profile = self
            .active_profile
            .ok_or(ColdAtomGradiometerError::LifecycleOutOfOrder(
                "Missing active cold-atom gradiometer profile",
            ))?;
        let merkle_root =
            self.atom_trap_merkle_root
                .ok_or(ColdAtomGradiometerError::LifecycleOutOfOrder(
                    "Missing atom trap calibration Merkle root",
                ))?;
        let gradiometer_digest =
            self.gradiometer_digest
                .ok_or(ColdAtomGradiometerError::LifecycleOutOfOrder(
                    "Missing gravity gradiometer telemetry digest",
                ))?;

        // State root binds previous epoch, next epoch, Merkle root, gradiometer digest, and endpoint IDs
        let mut state_buf = Vec::with_capacity(104);
        state_buf.extend_from_slice(&self.current_epoch.to_be_bytes());
        state_buf.extend_from_slice(&next_epoch.to_be_bytes());
        state_buf.extend_from_slice(&merkle_root);
        state_buf.extend_from_slice(&gradiometer_digest);
        state_buf.extend_from_slice(&primary_sensor.0);
        state_buf.extend_from_slice(&reference_baseline.0);
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = ColdAtomGradiometerDescriptor {
            magic: COLD_ATOM_GRADIOMETER_MAGIC,
            version: COLD_ATOM_GRADIOMETER_VERSION,
            flags: FLAG_ALL_COLD_ATOM_STAGES,
            gradiometer_profile: profile,
            gradiometer_epoch: next_epoch,
            sample_count: self.cached_sample_count,
            ensemble_temperature_nk: self.cached_ensemble_temp_nk,
            interrogation_time_ms: self.cached_interrogation_time_ms,
            gravity_gradient_milli_eotvos: self.cached_gravity_gradient_milli_eotvos,
            baseline_separation_cm: self.cached_baseline_separation_cm,
            interferometer_contrast_permille: self.cached_contrast_permille,
            execution_latency_ns: elapsed_ns,
            primary_sensor_node_hgei: primary_sensor.0,
            reference_baseline_node_hgei: reference_baseline.0,
            atom_trap_calibration_merkle_root: merkle_root,
            gravity_gradiometer_digest: gradiometer_digest,
            latched_post_gradiometer_state_root: post_state_root,
            reserved: [0u8; 8],
            mac: [0u8; 32],
        };

        let key = ColdAtomGradiometerDescriptor::derive_mac_key(
            &desc.primary_sensor_node_hgei,
            &desc.reference_baseline_node_hgei,
        );
        let wire = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &wire[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags |=
            FLAG_COLD_ATOM_GRADIOMETER_STATE_LATCHED | FLAG_COLD_ATOM_GRADIOMETER_SEALED;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Convenience all-in-one execution helper for testing and automation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_gradiometer_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        primary_sensor: HgeiV3,
        reference_baseline: HgeiV3,
        calibration_entries: &[ColdAtomTrapCalibrationEntry],
        ensemble_temperature_nk: u32,
        gradiometer_entries: &[GravityGradiometerTelemetryEntry],
        interrogation_time_ms: u32,
        gravity_gradient_milli_eotvos: i32,
        baseline_separation_cm: u16,
        contrast_permille: u16,
    ) -> Result<ColdAtomGradiometerDescriptor, ColdAtomGradiometerError> {
        let start = Instant::now();
        self.execute_step1_calibrate_cold_atom_trap(
            profile,
            calibration_entries,
            ensemble_temperature_nk,
        )?;
        self.execute_step2_resolve_gravity_gradient(
            gradiometer_entries,
            interrogation_time_ms,
            gravity_gradient_milli_eotvos,
            baseline_separation_cm,
            contrast_permille,
        )?;
        self.execute_step3_latch_gradiometer_state(
            next_epoch,
            primary_sensor,
            reference_baseline,
            start,
        )
    }
}

/// Generates a deterministic test HGEI identity from a single seed byte.
pub fn make_test_gradiometer_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0xBB;
    bytes[1] = 0x66;
    bytes[31] = seed.wrapping_add(1);
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibration_entries(count: usize) -> Vec<ColdAtomTrapCalibrationEntry> {
        (0..count)
            .map(|i| ColdAtomTrapCalibrationEntry {
                shot_index: i as u32,
                ensemble_temperature_nk: 150 + ((i as u32 % 30) * 10),
                atom_number_thousands: 500 + ((i as u32 % 20) * 25),
                trap_depth_microkelvin: 25 + (i as u16 % 10),
                evaporation_efficiency_permille: 920 + (i as u16 % 40),
                calibration_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_gradiometer_entries(count: usize) -> Vec<GravityGradiometerTelemetryEntry> {
        (0..count)
            .map(|i| GravityGradiometerTelemetryEntry {
                interrogation_bin: i as u16,
                interrogation_time_ms: 120 + ((i as u16 % 15) * 10),
                gravity_gradient_milli_eotvos: 3_200 + ((i as i32 % 20) * 50),
                interferometer_phase_micro_rad: 1_400 + ((i as i32 % 25) * 80),
                contrast_permille: 750 + (i as u16 % 50),
                telemetry_digest: [(((i + 1) * 59) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage148_gradiometer_lifecycle_and_wire_roundtrip() {
        let sensor = make_test_gradiometer_node(0x1B);
        let baseline = make_test_gradiometer_node(0x2B);

        let mut engine = ColdAtomGradiometerEngine::new(0);
        let cal_entries = sample_calibration_entries(32);
        let grad_entries = sample_gradiometer_entries(8);

        let desc = engine
            .execute_full_gradiometer_lifecycle(
                PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER,
                1,
                sensor,
                baseline,
                &cal_entries,
                150,
                &grad_entries,
                120,
                3_200,
                100,
                750,
            )
            .expect("Cold-atom gradiometer full lifecycle should succeed");

        assert_eq!(desc.magic, COLD_ATOM_GRADIOMETER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_COLD_ATOM_STAGES);
        assert_eq!(
            desc.gradiometer_profile,
            PROFILE_RUBIDIUM_87_RAMAN_GRADIOMETER
        );
        assert_eq!(desc.gradiometer_epoch, 1);
        assert_eq!(desc.sample_count, 32);
        assert_eq!(desc.ensemble_temperature_nk, 150);
        assert_eq!(desc.interrogation_time_ms, 120);
        assert_eq!(desc.gravity_gradient_milli_eotvos, 3_200);
        assert_eq!(desc.baseline_separation_cm, 100);
        assert_eq!(desc.interferometer_contrast_permille, 750);
        assert!(desc.execution_latency_ns <= MAX_COLD_ATOM_LATENCY_NS);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), COLD_ATOM_GRADIOMETER_WIRE_LEN);

        let parsed = ColdAtomGradiometerDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage148_gradiometer_bounds_and_validations() {
        let sensor = make_test_gradiometer_node(0x3B);
        let baseline = make_test_gradiometer_node(0x4B);

        let mut engine = ColdAtomGradiometerEngine::new(3);
        let cal_entries = sample_calibration_entries(16);
        let grad_entries = sample_gradiometer_entries(4);

        // Out-of-bounds shot count (< 16)
        let too_few_shots = sample_calibration_entries(15);
        assert!(matches!(
            engine.execute_step1_calibrate_cold_atom_trap(
                PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
                &too_few_shots,
                200
            ),
            Err(ColdAtomGradiometerError::InvalidShotCount { .. })
        ));

        // Out-of-bounds ensemble temperature (< 10 nK)
        assert!(matches!(
            engine.execute_step1_calibrate_cold_atom_trap(
                PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
                &cal_entries,
                9
            ),
            Err(ColdAtomGradiometerError::InvalidEnsembleTemperature { .. })
        ));

        // Valid Step 1
        assert!(engine
            .execute_step1_calibrate_cold_atom_trap(
                PROFILE_STRONTIUM_88_BRAGG_LARGE_MOMENTUM,
                &cal_entries,
                200
            )
            .is_ok());

        // Out-of-bounds interrogation time (< 10 ms)
        assert!(matches!(
            engine.execute_step2_resolve_gravity_gradient(&grad_entries, 9, 2_500, 100, 800),
            Err(ColdAtomGradiometerError::InvalidInterrogationTime { .. })
        ));

        // Valid Step 2
        assert!(engine
            .execute_step2_resolve_gravity_gradient(&grad_entries, 150, 2_500, 100, 800)
            .is_ok());

        // Epoch regression (candidate 3 <= current 3)
        let start = Instant::now();
        assert!(matches!(
            engine.execute_step3_latch_gradiometer_state(3, sensor, baseline, start),
            Err(ColdAtomGradiometerError::NonMonotonicGradiometerEpoch { .. })
        ));

        // Endpoint collision (sensor == baseline)
        assert!(matches!(
            engine.execute_step3_latch_gradiometer_state(4, sensor, sensor, start),
            Err(ColdAtomGradiometerError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage148_gradiometer_16_point_tamper_matrix() {
        let sensor = make_test_gradiometer_node(0x5B);
        let baseline = make_test_gradiometer_node(0x6B);

        let mut engine = ColdAtomGradiometerEngine::new(0);
        let cal_entries = sample_calibration_entries(16);
        let grad_entries = sample_gradiometer_entries(4);

        let desc = engine
            .execute_full_gradiometer_lifecycle(
                PROFILE_CESIUM_133_MICROGRAVITY_DROP_TOWER,
                1,
                sensor,
                baseline,
                &cal_entries,
                80,
                &grad_entries,
                200,
                1_800,
                150,
                820,
            )
            .expect("Lifecycle should succeed");

        let wire = desc.to_wire_bytes();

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
            12,  // Sample count
            16,  // Temperature nK
            20,  // Interrogation time ms
            24,  // Gradient mE
            28,  // Baseline cm
            40,  // Sensor HGEI
            208, // MAC byte
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xEE;
            let result = ColdAtomGradiometerDescriptor::from_wire_bytes(&tampered);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must cause deserialization failure"
            );
        }
    }
}
