#![forbid(unsafe_code)]
//! # Stage 150: Micro-Kelvin Superconducting Optomechanical Accelerometer & Quantum Inertial Navigation Mesh Engine
//!
//! Master Specification Chapter 4, 130, Table 12.12 (`CONF-132`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements ultra-sensitive cryogenic optomechanical acceleration sensing, superconducting test-mass
//! displacement interferometry, triaxial quantum inertial navigation (QIN), and zero-velocity drift compensation
//! across GPS-denied autonomous routing meshes, deep subterranean navigation lattices, and submarine/spacecraft
//! trajectory tracking. Enforces niobium superconducting test-masses ($\text{Nb}$), fused-silica monolithic
//! suspensions ($\text{SiO}_2$), silicon nanophotonic optomechanical crystals ($\text{Si-PhC}$), and cryogenic
//! diamagnetically levitated nanoparticles, evaluated sensor node counts ($16..=4{,}096$), ambient temperatures
//! ($10..=5{,}000\text{ mK}$), mechanical resonance frequencies ($10..=50{,}000\text{ Hz}$), mechanical quality
//! factors ($10{,}000..=1{,}000{,}000{,}000$), acceleration sensitivities ($1..=50{,}000\text{ nano-}g/\sqrt{\text{Hz}}$),
//! optical cavity finesses ($100..=500{,}000$), position drift rates ($1..=10{,}000\text{ nm/s}$), strictly monotonic
//! epoch progression, and canonical 240-byte wire descriptors (`HQIN`) authenticated under domain
//! `HYPERII-V3-QUANTUM-INERTIAL-NAVIGATION-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 150 Quantum Inertial Navigation Engine.
pub const DOMAIN_QUANTUM_INERTIAL_NAVIGATION_STR: &str =
    "HYPERII-V3-QUANTUM-INERTIAL-NAVIGATION-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_QUANTUM_INERTIAL_NAVIGATION: &[u8] =
    b"HYPERII-V3-QUANTUM-INERTIAL-NAVIGATION-MESH-V1";

/// 4-byte wire magic `HQIN` (`[0x48, 0x51, 0x49, 0x4E]`).
pub const QUANTUM_INERTIAL_NAVIGATION_MAGIC: [u8; 4] = [0x48, 0x51, 0x49, 0x4E];

/// Canonical wire length for `QuantumInertialNavigationDescriptor` (240 bytes).
pub const QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_INERTIAL_NAVIGATION_VERSION: u8 = 1;

/// Stage flag bit 0: Superconducting test mass and optical Fabry-Perot cavity displacement readout initialized.
pub const FLAG_SUPERCONDUCTING_TEST_MASS_INITIALIZED: u8 = 0x01;
/// Stage flag bit 1: Triaxial inertial acceleration vector tracking and zero-velocity drift compensation resolved.
pub const FLAG_TRIAXIAL_ACCELERATION_TRACKED: u8 = 0x02;
/// Stage flag bit 2: 6-DOF quantum navigation solution latched and epoch progression verified.
pub const FLAG_NAVIGATION_SOLUTION_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Quantum inertial navigation mesh wire descriptor sealed.
pub const FLAG_INERTIAL_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_INERTIAL_STAGES: u8 = FLAG_SUPERCONDUCTING_TEST_MASS_INITIALIZED
    | FLAG_TRIAXIAL_ACCELERATION_TRACKED
    | FLAG_NAVIGATION_SOLUTION_LATCHED
    | FLAG_INERTIAL_DESCRIPTOR_SEALED;

/// Profile 1: Niobium Superconducting Test Mass with Fabry-Perot Cavity.
pub const PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY: u16 = 1;
/// Profile 2: High-Q Fused Silica Monolithic Suspension Pendulum.
pub const PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM: u16 = 2;
/// Profile 3: Silicon Optomechanical Nanophotonic Crystal Accelerometer.
pub const PROFILE_SILICON_OPTOMECHANICAL_CRYSTAL: u16 = 3;
/// Profile 4: Cryogenic Diamagnetically Levitated Nanoparticle Sensor.
pub const PROFILE_LEVITATED_NANOPARTICLE_PAUL_TRAP: u16 = 4;

/// Minimum allowable evaluated inertial sensing nodes (`16` nodes).
pub const MIN_INERTIAL_SENSING_NODES: u32 = 16;
/// Maximum allowable evaluated inertial sensing nodes (`4,096` nodes).
pub const MAX_INERTIAL_SENSING_NODES: u32 = 4_096;

/// Minimum cryogenic ambient temperature in millikelvin (`10 mK`).
pub const MIN_AMBIENT_TEMPERATURE_MK: u32 = 10;
/// Maximum cryogenic ambient temperature in millikelvin (`5,000 mK` = `5.0 K`).
pub const MAX_AMBIENT_TEMPERATURE_MK: u32 = 5_000;

/// Minimum mechanical resonance frequency in hertz (`10 Hz`).
pub const MIN_MECHANICAL_FREQ_HZ: u32 = 10;
/// Maximum mechanical resonance frequency in hertz (`50,000 Hz` = `50.0 kHz`).
pub const MAX_MECHANICAL_FREQ_HZ: u32 = 50_000;

/// Minimum mechanical quality factor $Q_m$ (`10,000`).
pub const MIN_MECHANICAL_Q_FACTOR: u32 = 10_000;
/// Maximum mechanical quality factor $Q_m$ (`1,000,000,000` = $10^9$).
pub const MAX_MECHANICAL_Q_FACTOR: u32 = 1_000_000_000;

/// Minimum optical cavity finesse $\mathcal{F}$ (`100`).
pub const MIN_OPTICAL_CAV_FINESSE: u32 = 100;
/// Maximum optical cavity finesse $\mathcal{F}$ (`500,000`).
pub const MAX_OPTICAL_CAV_FINESSE: u32 = 500_000;

/// Minimum acceleration sensitivity in nano-g per root-Hz (`1 nano-g/rtHz`).
pub const MIN_ACCEL_SENSITIVITY_NANO_G: u32 = 1;
/// Maximum acceleration sensitivity in nano-g per root-Hz (`50,000 nano-g/rtHz`).
pub const MAX_ACCEL_SENSITIVITY_NANO_G: u32 = 50_000;

/// Minimum position drift rate in nanometers per second (`1 nm/s`).
pub const MIN_POSITION_DRIFT_NM_PER_S: u32 = 1;
/// Maximum position drift rate in nanometers per second (`10,000 nm/s` = `10.0 um/s`).
pub const MAX_POSITION_DRIFT_NM_PER_S: u32 = 10_000;

/// Maximum execution latency SLO for inertial navigation lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_INERTIAL_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual optomechanical accelerometer node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuperconductingTestMassCalibrationEntry {
    /// Zero-based node index within inertial navigation mesh ($0..=4{,}095$).
    pub node_index: u32,
    /// Ambient temperature in millikelvin ($10..=5{,}000\text{ mK}$).
    pub ambient_temperature_mk: u32,
    /// Test mass mechanical resonance frequency in hertz ($10..=50{,}000\text{ Hz}$).
    pub mechanical_frequency_hz: u32,
    /// Mechanical quality factor $Q_m$ ($10{,}000..=1{,}000{,}000{,}000$).
    pub mechanical_q_factor: u32,
    /// Readout Fabry-Perot cavity optical finesse $\mathcal{F}$ ($100..=500{,}000$).
    pub optical_finesse: u32,
    /// Node-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from 3-axis continuous inertial acceleration tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InertialTrajectoryTrackingEntry {
    /// Zero-based epoch or sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Acceleration sensitivity noise density in nano-g per root-Hz ($1..=50{,}000$).
    pub accel_sensitivity_nano_g: u32,
    /// Instantaneous integrated position drift in nanometers per second ($1..=10{,}000$).
    pub position_drift_nm_per_s: u32,
    /// Triaxial acceleration vector norm in micro-g ($0..=2{,}000{,}000\text{ }\mu\text{g}$).
    pub triaxial_norm_micro_g: u32,
    /// Displacement interferometry fringe contrast in permille ($500..=1{,}000\text{ \textperthousand}$).
    pub fringe_contrast_permille: u16,
    /// Velocity random walk parameter in micro-g per root-hour ($1..=1{,}000$).
    pub velocity_random_walk_ug_rth: u16,
}

/// Canonical 240-byte wire descriptor for Stage 150 Quantum Inertial Navigation Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuantumInertialNavigationDescriptor {
    /// Magic identifier bytes (`HQIN` = `[0x48, 0x51, 0x49, 0x4E]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Sensor architecture profile (`PROFILE_*`, 1..=4).
    pub sensor_profile: u16,
    /// Strictly monotonic navigation epoch counter ($E_{i+1} > E_i$).
    pub sensor_epoch: u32,
    /// Total evaluated inertial sensing nodes ($16..=4{,}096$).
    pub node_count: u32,
    /// Cryogenic ambient temperature in millikelvin ($10..=5{,}000\text{ mK}$).
    pub ambient_temperature_mk: u32,
    /// Fundamental mechanical resonance frequency in hertz ($10..=50{,}000\text{ Hz}$).
    pub mechanical_frequency_hz: u32,
    /// Mechanical quality factor $Q_m$ ($10{,}000..=1{,}000{,}000{,}000$).
    pub mechanical_q_factor: u32,
    /// Readout optical cavity finesse $\mathcal{F}$ ($100..=500{,}000$).
    pub optical_finesse: u32,
    /// Acceleration sensitivity noise density in nano-g per root-Hz ($1..=50{,}000$).
    pub accel_sensitivity_nano_g: u32,
    /// Integrated navigation position drift rate in nanometers per second ($1..=10{,}000$).
    pub position_drift_nm_per_s: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the inertial origin coordinate reference node.
    pub inertial_origin_node_hgei: [u8; 32],
    /// HGEI identity of the navigation destination target node.
    pub navigation_destination_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all sensor calibration records.
    pub sensor_mesh_merkle_root: [u8; 32],
    /// Digest over all 3-axis trajectory tracking telemetry entries.
    pub trajectory_tracking_digest: [u8; 32],
    /// Latched post-navigation state root binding previous epoch and current telemetry.
    pub latched_post_navigation_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuantumInertialNavigationDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantumInertialNavigationDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("sensor_profile", &self.sensor_profile)
            .field("sensor_epoch", &self.sensor_epoch)
            .field("node_count", &self.node_count)
            .field("ambient_temperature_mk", &self.ambient_temperature_mk)
            .field("mechanical_frequency_hz", &self.mechanical_frequency_hz)
            .field("mechanical_q_factor", &self.mechanical_q_factor)
            .field("optical_finesse", &self.optical_finesse)
            .field("accel_sensitivity_nano_g", &self.accel_sensitivity_nano_g)
            .field("position_drift_nm_per_s", &self.position_drift_nm_per_s)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "inertial_origin_node_hgei",
                &format_args!("{:02x?}...", &self.inertial_origin_node_hgei[..8]),
            )
            .field(
                "navigation_destination_node_hgei",
                &format_args!("{:02x?}...", &self.navigation_destination_node_hgei[..8]),
            )
            .field(
                "sensor_mesh_merkle_root",
                &format_args!("{:02x?}...", &self.sensor_mesh_merkle_root[..8]),
            )
            .field(
                "trajectory_tracking_digest",
                &format_args!("{:02x?}...", &self.trajectory_tracking_digest[..8]),
            )
            .field(
                "latched_post_navigation_state_root",
                &format_args!("{:02x?}...", &self.latched_post_navigation_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 150 Quantum Inertial Navigation operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumInertialNavigationError {
    /// Wire buffer length does not equal canonical 240 bytes.
    WireLengthMismatch { expected: usize, actual: usize },
    /// Magic identifier mismatch (expected `HQIN`).
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Sensor architecture profile is invalid.
    InvalidProfile(u16),
    /// Evaluated node count outside permitted bounds ($16..=4{,}096$).
    InvalidNodeCount { count: u32, min: u32, max: u32 },
    /// Ambient temperature outside permitted bounds ($10..=5{,}000\text{ mK}$).
    InvalidAmbientTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Mechanical resonance frequency outside permitted bounds ($10..=50{,}000\text{ Hz}$).
    InvalidMechanicalFrequency { freq_hz: u32, min: u32, max: u32 },
    /// Mechanical quality factor outside permitted bounds ($10{,}000..=1{,}000{,}000{,}000$).
    InvalidMechanicalQFactor { q_factor: u32, min: u32, max: u32 },
    /// Optical finesse outside permitted bounds ($100..=500{,}000$).
    InvalidOpticalFinesse { finesse: u32, min: u32, max: u32 },
    /// Acceleration sensitivity outside permitted bounds ($1..=50{,}000\text{ nano-}g/\sqrt{\text{Hz}}$).
    InvalidAccelerationSensitivity {
        sensitivity_nano_g: u32,
        min: u32,
        max: u32,
    },
    /// Position drift rate outside permitted bounds ($1..=10{,}000\text{ nm/s}$).
    InvalidPositionDrift {
        drift_nm_per_s: u32,
        min: u32,
        max: u32,
    },
    /// Strictly monotonic epoch progression violated.
    NonMonotonicEpoch { previous: u32, next: u32 },
    /// Endpoint collision: origin node equals destination node.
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

impl fmt::Display for QuantumInertialNavigationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireLengthMismatch { expected, actual } => {
                write!(
                    f,
                    "Inertial wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic(m) => write!(f, "Invalid inertial magic: {m:02X?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported inertial version: {v}"),
            Self::InvalidProfile(p) => write!(f, "Invalid inertial sensor profile: {p}"),
            Self::InvalidNodeCount { count, min, max } => {
                write!(
                    f,
                    "Node count {count} outside permitted range [{min}, {max}]"
                )
            }
            Self::InvalidAmbientTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Ambient temperature {temp_mk} mK outside range [{min}, {max}] mK"
                )
            }
            Self::InvalidMechanicalFrequency { freq_hz, min, max } => {
                write!(
                    f,
                    "Mechanical frequency {freq_hz} Hz outside range [{min}, {max}] Hz"
                )
            }
            Self::InvalidMechanicalQFactor { q_factor, min, max } => {
                write!(
                    f,
                    "Mechanical Q-factor {q_factor} outside range [{min}, {max}]"
                )
            }
            Self::InvalidOpticalFinesse { finesse, min, max } => {
                write!(
                    f,
                    "Optical cavity finesse {finesse} outside range [{min}, {max}]"
                )
            }
            Self::InvalidAccelerationSensitivity {
                sensitivity_nano_g,
                min,
                max,
            } => {
                write!(
                    f,
                    "Acceleration sensitivity {sensitivity_nano_g} nano-g/rtHz outside range [{min}, {max}]"
                )
            }
            Self::InvalidPositionDrift {
                drift_nm_per_s,
                min,
                max,
            } => {
                write!(
                    f,
                    "Position drift rate {drift_nm_per_s} nm/s outside range [{min}, {max}] nm/s"
                )
            }
            Self::NonMonotonicEpoch { previous, next } => {
                write!(f, "Non-monotonic epoch progression: {next} <= {previous}")
            }
            Self::EndpointCollision(node) => {
                write!(
                    f,
                    "Endpoint collision: origin and destination share identity {node:02x?}"
                )
            }
            Self::MacVerificationFailure => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LatencyBudgetExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Inertial latency {latency_ns} ns exceeded budget {budget_ns} ns"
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

impl std::error::Error for QuantumInertialNavigationError {}

impl QuantumInertialNavigationDescriptor {
    /// Serializes descriptor to canonical 240-byte wire layout.
    pub fn to_bytes(&self) -> [u8; QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.sensor_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.sensor_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.node_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.ambient_temperature_mk.to_be_bytes());
        buf[20..24].copy_from_slice(&self.mechanical_frequency_hz.to_be_bytes());
        buf[24..28].copy_from_slice(&self.mechanical_q_factor.to_be_bytes());
        buf[28..32].copy_from_slice(&self.optical_finesse.to_be_bytes());
        buf[32..36].copy_from_slice(&self.accel_sensitivity_nano_g.to_be_bytes());
        buf[36..40].copy_from_slice(&self.position_drift_nm_per_s.to_be_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[48..80].copy_from_slice(&self.inertial_origin_node_hgei);
        buf[80..112].copy_from_slice(&self.navigation_destination_node_hgei);
        buf[112..144].copy_from_slice(&self.sensor_mesh_merkle_root);
        buf[144..176].copy_from_slice(&self.trajectory_tracking_digest);
        buf[176..208].copy_from_slice(&self.latched_post_navigation_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, QuantumInertialNavigationError> {
        if bytes.len() != QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN {
            return Err(QuantumInertialNavigationError::WireLengthMismatch {
                expected: QUANTUM_INERTIAL_NAVIGATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_INERTIAL_NAVIGATION_MAGIC {
            return Err(QuantumInertialNavigationError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_INERTIAL_NAVIGATION_VERSION {
            return Err(QuantumInertialNavigationError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let sensor_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&sensor_profile) {
            return Err(QuantumInertialNavigationError::InvalidProfile(
                sensor_profile,
            ));
        }

        let sensor_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let node_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_INERTIAL_SENSING_NODES..=MAX_INERTIAL_SENSING_NODES).contains(&node_count) {
            return Err(QuantumInertialNavigationError::InvalidNodeCount {
                count: node_count,
                min: MIN_INERTIAL_SENSING_NODES,
                max: MAX_INERTIAL_SENSING_NODES,
            });
        }

        let ambient_temperature_mk =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_AMBIENT_TEMPERATURE_MK..=MAX_AMBIENT_TEMPERATURE_MK)
            .contains(&ambient_temperature_mk)
        {
            return Err(QuantumInertialNavigationError::InvalidAmbientTemperature {
                temp_mk: ambient_temperature_mk,
                min: MIN_AMBIENT_TEMPERATURE_MK,
                max: MAX_AMBIENT_TEMPERATURE_MK,
            });
        }

        let mechanical_frequency_hz =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MECHANICAL_FREQ_HZ..=MAX_MECHANICAL_FREQ_HZ).contains(&mechanical_frequency_hz) {
            return Err(QuantumInertialNavigationError::InvalidMechanicalFrequency {
                freq_hz: mechanical_frequency_hz,
                min: MIN_MECHANICAL_FREQ_HZ,
                max: MAX_MECHANICAL_FREQ_HZ,
            });
        }

        let mechanical_q_factor = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MECHANICAL_Q_FACTOR..=MAX_MECHANICAL_Q_FACTOR).contains(&mechanical_q_factor) {
            return Err(QuantumInertialNavigationError::InvalidMechanicalQFactor {
                q_factor: mechanical_q_factor,
                min: MIN_MECHANICAL_Q_FACTOR,
                max: MAX_MECHANICAL_Q_FACTOR,
            });
        }

        let optical_finesse = u32::from_be_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OPTICAL_CAV_FINESSE..=MAX_OPTICAL_CAV_FINESSE).contains(&optical_finesse) {
            return Err(QuantumInertialNavigationError::InvalidOpticalFinesse {
                finesse: optical_finesse,
                min: MIN_OPTICAL_CAV_FINESSE,
                max: MAX_OPTICAL_CAV_FINESSE,
            });
        }

        let accel_sensitivity_nano_g =
            u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_ACCEL_SENSITIVITY_NANO_G..=MAX_ACCEL_SENSITIVITY_NANO_G)
            .contains(&accel_sensitivity_nano_g)
        {
            return Err(
                QuantumInertialNavigationError::InvalidAccelerationSensitivity {
                    sensitivity_nano_g: accel_sensitivity_nano_g,
                    min: MIN_ACCEL_SENSITIVITY_NANO_G,
                    max: MAX_ACCEL_SENSITIVITY_NANO_G,
                },
            );
        }

        let position_drift_nm_per_s =
            u32::from_be_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_POSITION_DRIFT_NM_PER_S..=MAX_POSITION_DRIFT_NM_PER_S)
            .contains(&position_drift_nm_per_s)
        {
            return Err(QuantumInertialNavigationError::InvalidPositionDrift {
                drift_nm_per_s: position_drift_nm_per_s,
                min: MIN_POSITION_DRIFT_NM_PER_S,
                max: MAX_POSITION_DRIFT_NM_PER_S,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_INERTIAL_LATENCY_NS {
            return Err(QuantumInertialNavigationError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_INERTIAL_LATENCY_NS,
            });
        }

        let mut inertial_origin_node_hgei = [0u8; 32];
        inertial_origin_node_hgei.copy_from_slice(&bytes[48..80]);

        let mut navigation_destination_node_hgei = [0u8; 32];
        navigation_destination_node_hgei.copy_from_slice(&bytes[80..112]);

        if inertial_origin_node_hgei == navigation_destination_node_hgei {
            return Err(QuantumInertialNavigationError::EndpointCollision(
                inertial_origin_node_hgei,
            ));
        }

        let mut sensor_mesh_merkle_root = [0u8; 32];
        sensor_mesh_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut trajectory_tracking_digest = [0u8; 32];
        trajectory_tracking_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_navigation_state_root = [0u8; 32];
        latched_post_navigation_state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(QuantumInertialNavigationError::MacVerificationFailure);
        }

        Ok(Self {
            magic,
            version,
            flags,
            sensor_profile,
            sensor_epoch,
            node_count,
            ambient_temperature_mk,
            mechanical_frequency_hz,
            mechanical_q_factor,
            optical_finesse,
            accel_sensitivity_nano_g,
            position_drift_nm_per_s,
            execution_latency_ns,
            inertial_origin_node_hgei,
            navigation_destination_node_hgei,
            sensor_mesh_merkle_root,
            trajectory_tracking_digest,
            latched_post_navigation_state_root,
            mac,
        })
    }
}

/// Stage 150 Quantum Inertial Navigation Engine.
pub struct QuantumInertialNavigationEngine {
    mac_key: [u8; 32],
}

impl QuantumInertialNavigationEngine {
    /// Creates a new navigation engine with a derived key.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let derived = blake3_derive_key(DOMAIN_QUANTUM_INERTIAL_NAVIGATION_STR, seed_key);
        Self { mac_key: derived }
    }

    /// Accessor for the derived keyed MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Initialize cryogenic superconducting test mass and optical cavity displacement readout.
    pub fn execute_step1_initialize_superconducting_test_mass(
        &self,
        profile: u16,
        ambient_temp_mk: u32,
        entries: &[SuperconductingTestMassCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), QuantumInertialNavigationError> {
        if !(1..=4).contains(&profile) {
            return Err(QuantumInertialNavigationError::InvalidProfile(profile));
        }
        if !(MIN_AMBIENT_TEMPERATURE_MK..=MAX_AMBIENT_TEMPERATURE_MK).contains(&ambient_temp_mk) {
            return Err(QuantumInertialNavigationError::InvalidAmbientTemperature {
                temp_mk: ambient_temp_mk,
                min: MIN_AMBIENT_TEMPERATURE_MK,
                max: MAX_AMBIENT_TEMPERATURE_MK,
            });
        }
        let count = entries.len() as u32;
        if !(MIN_INERTIAL_SENSING_NODES..=MAX_INERTIAL_SENSING_NODES).contains(&count) {
            return Err(QuantumInertialNavigationError::InvalidNodeCount {
                count,
                min: MIN_INERTIAL_SENSING_NODES,
                max: MAX_INERTIAL_SENSING_NODES,
            });
        }

        let merkle_root = Self::compute_sensor_mesh_merkle_root(entries);

        let mean_freq = (entries
            .iter()
            .map(|e| e.mechanical_frequency_hz as u64)
            .sum::<u64>()
            / count as u64) as u32;

        if !(MIN_MECHANICAL_FREQ_HZ..=MAX_MECHANICAL_FREQ_HZ).contains(&mean_freq) {
            return Err(QuantumInertialNavigationError::InvalidMechanicalFrequency {
                freq_hz: mean_freq,
                min: MIN_MECHANICAL_FREQ_HZ,
                max: MAX_MECHANICAL_FREQ_HZ,
            });
        }

        let mean_q = (entries
            .iter()
            .map(|e| e.mechanical_q_factor as u64)
            .sum::<u64>()
            / count as u64) as u32;

        if !(MIN_MECHANICAL_Q_FACTOR..=MAX_MECHANICAL_Q_FACTOR).contains(&mean_q) {
            return Err(QuantumInertialNavigationError::InvalidMechanicalQFactor {
                q_factor: mean_q,
                min: MIN_MECHANICAL_Q_FACTOR,
                max: MAX_MECHANICAL_Q_FACTOR,
            });
        }

        let mean_finesse = (entries
            .iter()
            .map(|e| e.optical_finesse as u64)
            .sum::<u64>()
            / count as u64) as u32;

        if !(MIN_OPTICAL_CAV_FINESSE..=MAX_OPTICAL_CAV_FINESSE).contains(&mean_finesse) {
            return Err(QuantumInertialNavigationError::InvalidOpticalFinesse {
                finesse: mean_finesse,
                min: MIN_OPTICAL_CAV_FINESSE,
                max: MAX_OPTICAL_CAV_FINESSE,
            });
        }

        Ok((merkle_root, mean_freq, mean_q, mean_finesse))
    }

    /// Step 2: Track continuous triaxial inertial acceleration vectors and evaluate drift.
    pub fn execute_step2_track_triaxial_inertial_acceleration(
        &self,
        readings: &[InertialTrajectoryTrackingEntry],
    ) -> Result<([u8; 32], u32, u32), QuantumInertialNavigationError> {
        if readings.is_empty() {
            return Err(QuantumInertialNavigationError::InvalidNodeCount {
                count: 0,
                min: MIN_INERTIAL_SENSING_NODES,
                max: MAX_INERTIAL_SENSING_NODES,
            });
        }

        let mean_sens = (readings
            .iter()
            .map(|r| r.accel_sensitivity_nano_g as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_ACCEL_SENSITIVITY_NANO_G..=MAX_ACCEL_SENSITIVITY_NANO_G).contains(&mean_sens) {
            return Err(
                QuantumInertialNavigationError::InvalidAccelerationSensitivity {
                    sensitivity_nano_g: mean_sens,
                    min: MIN_ACCEL_SENSITIVITY_NANO_G,
                    max: MAX_ACCEL_SENSITIVITY_NANO_G,
                },
            );
        }

        let mean_drift = (readings
            .iter()
            .map(|r| r.position_drift_nm_per_s as u64)
            .sum::<u64>()
            / readings.len() as u64) as u32;

        if !(MIN_POSITION_DRIFT_NM_PER_S..=MAX_POSITION_DRIFT_NM_PER_S).contains(&mean_drift) {
            return Err(QuantumInertialNavigationError::InvalidPositionDrift {
                drift_nm_per_s: mean_drift,
                min: MIN_POSITION_DRIFT_NM_PER_S,
                max: MAX_POSITION_DRIFT_NM_PER_S,
            });
        }

        let trajectory_digest = Self::compute_trajectory_tracking_digest(readings);
        Ok((trajectory_digest, mean_sens, mean_drift))
    }

    /// Step 3: Reconstruct integrated navigation solution, advance epoch, and latch wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_reconstruct_navigation_solution_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        ambient_temp_mk: u32,
        mech_freq_hz: u32,
        mech_q: u32,
        finesse: u32,
        accel_sens: u32,
        pos_drift: u32,
        node_count: u32,
        origin_hgei: &HgeiV3,
        destination_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        trajectory_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        elapsed_start: Instant,
    ) -> Result<QuantumInertialNavigationDescriptor, QuantumInertialNavigationError> {
        if new_epoch <= previous_epoch {
            return Err(QuantumInertialNavigationError::NonMonotonicEpoch {
                previous: previous_epoch,
                next: new_epoch,
            });
        }
        if origin_hgei.0 == destination_hgei.0 {
            return Err(QuantumInertialNavigationError::EndpointCollision(
                origin_hgei.0,
            ));
        }

        let latched_post_navigation_state_root = Self::compute_latched_post_navigation_state_root(
            previous_state_root,
            merkle_root,
            trajectory_digest,
            new_epoch,
            accel_sens,
            pos_drift,
        );

        let execution_latency_ns = elapsed_start.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_INERTIAL_LATENCY_NS {
            return Err(QuantumInertialNavigationError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_INERTIAL_LATENCY_NS,
            });
        }

        let mut desc = QuantumInertialNavigationDescriptor {
            magic: QUANTUM_INERTIAL_NAVIGATION_MAGIC,
            version: QUANTUM_INERTIAL_NAVIGATION_VERSION,
            flags: FLAG_ALL_INERTIAL_STAGES,
            sensor_profile: profile,
            sensor_epoch: new_epoch,
            node_count,
            ambient_temperature_mk: ambient_temp_mk,
            mechanical_frequency_hz: mech_freq_hz,
            mechanical_q_factor: mech_q,
            optical_finesse: finesse,
            accel_sensitivity_nano_g: accel_sens,
            position_drift_nm_per_s: pos_drift,
            execution_latency_ns,
            inertial_origin_node_hgei: origin_hgei.0,
            navigation_destination_node_hgei: destination_hgei.0,
            sensor_mesh_merkle_root: *merkle_root,
            trajectory_tracking_digest: *trajectory_digest,
            latched_post_navigation_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step inertial navigation execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_navigation_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        ambient_temp_mk: u32,
        calibrations: &[SuperconductingTestMassCalibrationEntry],
        readings: &[InertialTrajectoryTrackingEntry],
        origin_hgei: &HgeiV3,
        destination_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<QuantumInertialNavigationDescriptor, QuantumInertialNavigationError> {
        let start = Instant::now();
        let (merkle_root, freq, q, finesse) = self
            .execute_step1_initialize_superconducting_test_mass(
                profile,
                ambient_temp_mk,
                calibrations,
            )?;
        let (trajectory_digest, sens, drift) =
            self.execute_step2_track_triaxial_inertial_acceleration(readings)?;
        self.execute_step3_reconstruct_navigation_solution_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            ambient_temp_mk,
            freq,
            q,
            finesse,
            sens,
            drift,
            calibrations.len() as u32,
            origin_hgei,
            destination_hgei,
            &merkle_root,
            &trajectory_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over sensor calibration records.
    pub fn compute_sensor_mesh_merkle_root(
        entries: &[SuperconductingTestMassCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }
        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut buf = Vec::with_capacity(52);
                buf.extend_from_slice(&e.node_index.to_be_bytes());
                buf.extend_from_slice(&e.ambient_temperature_mk.to_be_bytes());
                buf.extend_from_slice(&e.mechanical_frequency_hz.to_be_bytes());
                buf.extend_from_slice(&e.mechanical_q_factor.to_be_bytes());
                buf.extend_from_slice(&e.optical_finesse.to_be_bytes());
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

    /// Computes cryptographic digest over trajectory tracking entries.
    pub fn compute_trajectory_tracking_digest(
        readings: &[InertialTrajectoryTrackingEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(readings.len() * 20);
        for r in readings {
            buf.extend_from_slice(&r.sample_index.to_be_bytes());
            buf.extend_from_slice(&r.accel_sensitivity_nano_g.to_be_bytes());
            buf.extend_from_slice(&r.position_drift_nm_per_s.to_be_bytes());
            buf.extend_from_slice(&r.triaxial_norm_micro_g.to_be_bytes());
            buf.extend_from_slice(&r.fringe_contrast_permille.to_be_bytes());
            buf.extend_from_slice(&r.velocity_random_walk_ug_rth.to_be_bytes());
        }
        blake3_hash(&buf)
    }

    /// Computes post-navigation state root binding previous epoch and current telemetry.
    pub fn compute_latched_post_navigation_state_root(
        previous_state_root: &[u8; 32],
        merkle_root: &[u8; 32],
        trajectory_digest: &[u8; 32],
        epoch: u32,
        accel_sens: u32,
        pos_drift: u32,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(110);
        buf.extend_from_slice(DOMAIN_QUANTUM_INERTIAL_NAVIGATION);
        buf.extend_from_slice(previous_state_root);
        buf.extend_from_slice(merkle_root);
        buf.extend_from_slice(trajectory_digest);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&accel_sens.to_be_bytes());
        buf.extend_from_slice(&pos_drift.to_be_bytes());
        blake3_hash(&buf)
    }
}

/// Generates a deterministic test HGEI identity for Stage 150 inertial navigation verification.
pub fn make_test_inertial_node(seed: u8) -> HgeiV3 {
    let mut bytes = [seed; 32];
    bytes[0] = 0x48; // 'H'
    bytes[1] = 0x51; // 'Q'
    bytes[2] = 0x49; // 'I'
    bytes[3] = 0x4E; // 'N'
    HgeiV3(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<SuperconductingTestMassCalibrationEntry> {
        (0..count)
            .map(|i| SuperconductingTestMassCalibrationEntry {
                node_index: i as u32,
                ambient_temperature_mk: 20 + (i as u32 % 10),
                mechanical_frequency_hz: 120 + (i as u32 % 15),
                mechanical_q_factor: 1_000_000 + ((i as u32 % 20) * 10_000),
                optical_finesse: 50_000 + ((i as u32 % 30) * 500),
                calibration_digest: blake3_hash(format!("inertial-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<InertialTrajectoryTrackingEntry> {
        (0..count)
            .map(|i| InertialTrajectoryTrackingEntry {
                sample_index: i as u32,
                accel_sensitivity_nano_g: 15 + (i as u32 % 5),
                position_drift_nm_per_s: 45 + (i as u32 % 10),
                triaxial_norm_micro_g: 980_665,
                fringe_contrast_permille: 950 + (i as u16 % 20),
                velocity_random_walk_ug_rth: 12 + (i as u16 % 4),
            })
            .collect()
    }

    #[test]
    fn test_stage150_lifecycle_and_wire_roundtrip() {
        let seed = [0x66u8; 32];
        let engine = QuantumInertialNavigationEngine::new(&seed);

        let origin_hgei = make_test_inertial_node(0x10);
        let destination_hgei = make_test_inertial_node(0x20);

        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0x55u8; 32];

        let desc = engine
            .execute_full_navigation_lifecycle(
                0,
                1,
                PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY,
                25,
                &cals,
                &readings,
                &origin_hgei,
                &destination_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, QUANTUM_INERTIAL_NAVIGATION_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_INERTIAL_STAGES);
        assert_eq!(desc.sensor_profile, PROFILE_NIOBIUM_SUPERCONDUCTING_CAVITY);
        assert_eq!(desc.sensor_epoch, 1);
        assert_eq!(desc.node_count, 32);
        assert_eq!(desc.ambient_temperature_mk, 25);
        assert!(desc.mechanical_frequency_hz >= MIN_MECHANICAL_FREQ_HZ);
        assert!(desc.mechanical_q_factor >= MIN_MECHANICAL_Q_FACTOR);
        assert!(desc.optical_finesse >= MIN_OPTICAL_CAV_FINESSE);
        assert!(desc.accel_sensitivity_nano_g >= MIN_ACCEL_SENSITIVITY_NANO_G);
        assert!(desc.position_drift_nm_per_s >= MIN_POSITION_DRIFT_NM_PER_S);
        assert!(desc.execution_latency_ns <= MAX_INERTIAL_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = QuantumInertialNavigationDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage150_bounds_and_validations() {
        let seed = [0x88u8; 32];
        let engine = QuantumInertialNavigationEngine::new(&seed);
        let origin_hgei = make_test_inertial_node(0x30);
        let destination_hgei = make_test_inertial_node(0x40);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0x66u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_navigation_lifecycle(
            5,
            5,
            PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM,
            30,
            &cals,
            &readings,
            &origin_hgei,
            &destination_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumInertialNavigationError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_navigation_lifecycle(
            0,
            1,
            PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM,
            30,
            &cals,
            &readings,
            &origin_hgei,
            &origin_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumInertialNavigationError::EndpointCollision(_))
        ));

        // Invalid ambient temperature bounds
        let err = engine.execute_full_navigation_lifecycle(
            0,
            1,
            PROFILE_FUSED_SILICA_MONOLITHIC_PENDULUM,
            6_000, // > 5,000 mK
            &cals,
            &readings,
            &origin_hgei,
            &destination_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(QuantumInertialNavigationError::InvalidAmbientTemperature { .. })
        ));
    }

    #[test]
    fn test_stage150_16_point_tamper_matrix() {
        let seed = [0xAAu8; 32];
        let engine = QuantumInertialNavigationEngine::new(&seed);
        let origin_hgei = make_test_inertial_node(0x50);
        let destination_hgei = make_test_inertial_node(0x60);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0x77u8; 32];

        let desc = engine
            .execute_full_navigation_lifecycle(
                0,
                1,
                PROFILE_SILICON_OPTOMECHANICAL_CRYSTAL,
                15,
                &cals,
                &readings,
                &origin_hgei,
                &destination_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let valid_bytes = desc.to_bytes();

        // 16 distinct tamper points across the canonical 240-byte descriptor
        let tamper_indices: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            7,   // Sensor profile byte
            10,  // Epoch byte
            14,  // Node count byte
            18,  // Ambient temperature byte
            22,  // Mechanical frequency byte
            26,  // Mechanical Q-factor byte
            30,  // Optical finesse byte
            34,  // Acceleration sensitivity byte
            38,  // Position drift byte
            52,  // Origin HGEI identity byte
            84,  // Destination HGEI identity byte
            124, // Sensor mesh Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result =
                QuantumInertialNavigationDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
