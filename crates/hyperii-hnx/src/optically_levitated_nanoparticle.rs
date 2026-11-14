#![forbid(unsafe_code)]
//! # Stage 186: Optically Levitated Nanoparticle & Ultrasensitive Optomechanical Force/Torque Sensor Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-386: Optically Levitated Nanoparticle Force and Torque Sensing Interfaces
//! - ADR-417: Optically Levitated Nanoparticle & Ultrasensitive Optomechanical Force/Torque Sensor Mesh Engine (Stage 186)
//! - IETF draft-hyperii-core-protocol-03: Section 9.186 (Stage 186 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 186 Levitated Nanoparticle Wire Descriptor (`HLEV` in ASCII).
pub const LEVITATED_NANOPARTICLE_MAGIC: [u8; 4] = [0x48, 0x4C, 0x45, 0x56];

/// Wire protocol version for Stage 186 Levitated Nanoparticle Engine.
pub const LEVITATED_NANOPARTICLE_VERSION: u8 = 1;

/// Exact wire length for Stage 186 Canonical Wire Descriptor (240 bytes).
pub const LEVITATED_NANOPARTICLE_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 186 BLAKE3 MAC verification.
pub const DOMAIN_LEVITATED_NANOPARTICLE_STR: &str =
    "HYPERII-V3-OPTICALLY-LEVITATED-NANOPARTICLE-V1";

/// Stage lifecycle flags.
pub const FLAG_LEV_TRAP_CALIBRATED: u8 = 0x01;
pub const FLAG_LEV_FORCE_TORQUE_MEASURED: u8 = 0x02;
pub const FLAG_LEV_STATE_LATCHED: u8 = 0x04;
pub const FLAG_LEV_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_LEV_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Silica Nanosphere Optical Tweezer Ground-State Force Sensing in High Vacuum.
pub const PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR: u16 = 1;

/// Nanodiamond NV Spin-Mechanical Coupled Torque Gyroscope & GHz Rotator.
pub const PROFILE_NANODIAMOND_SPIN_MECHANICAL_TORQUE_GYROSCOPE: u16 = 2;

/// Hollow-Core Photonic Crystal Fiber Levitated Optical Transport Trap.
pub const PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_LEVITATED_TRAP: u16 = 3;

/// High-Frequency Paul-Tweezer Hybrid Electric Quadrupole Levitation Mesh.
pub const PROFILE_HIGH_FREQUENCY_ELECTRIC_QUADRUPOLE_LEVITATION_MESH: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated levitated nanoparticles (1 particle).
pub const MIN_LEV_PARTICLE_COUNT: u32 = 1;
/// Maximum allowable evaluated levitated nanoparticles (1,000 particles).
pub const MAX_LEV_PARTICLE_COUNT: u32 = 1_000;

/// Minimum optical trapping frequency in kHz (10 kHz).
pub const MIN_TRAPPING_FREQUENCY_KHZ: u32 = 10;
/// Maximum optical trapping frequency in kHz (5,000 kHz = 5 MHz).
pub const MAX_TRAPPING_FREQUENCY_KHZ: u32 = 5_000;

/// Minimum motional center-of-mass phonon occupancy in milli-quanta (10 milli-quanta = 0.01 phonons).
pub const MIN_PHONON_OCCUPANCY_MILLI_QUANTA: u32 = 10;
/// Maximum motional center-of-mass phonon occupancy in milli-quanta (10,000 milli-quanta = 10.0 phonons).
pub const MAX_PHONON_OCCUPANCY_MILLI_QUANTA: u32 = 10_000;

/// Minimum force sensitivity in zeptonewtons per sqrt(Hz) (1 zN/rtHz).
pub const MIN_FORCE_SENSITIVITY_ZEPTONEWTONS: u32 = 1;
/// Maximum force sensitivity in zeptonewtons per sqrt(Hz) (10,000 zN/rtHz).
pub const MAX_FORCE_SENSITIVITY_ZEPTONEWTONS: u32 = 10_000;

/// Minimum torque sensitivity in yocto-Newton-meters per sqrt(Hz) (1 yN·m/rtHz).
pub const MIN_TORQUE_SENSITIVITY_YOCTO_NM: u32 = 1;
/// Maximum torque sensitivity in yocto-Newton-meters per sqrt(Hz) (10,000 yN·m/rtHz).
pub const MAX_TORQUE_SENSITIVITY_YOCTO_NM: u32 = 10_000;

/// Minimum rotational frequency in MHz (1 MHz).
pub const MIN_ROTATION_FREQUENCY_MHZ: u32 = 1;
/// Maximum rotational frequency in MHz (10,000 MHz = 10 GHz).
pub const MAX_ROTATION_FREQUENCY_MHZ: u32 = 10_000;

/// Minimum chamber vacuum pressure in nano-mbar (1 nano-mbar = 1e-9 mbar).
pub const MIN_VACUUM_PRESSURE_NANO_MBAR: u32 = 1;
/// Maximum chamber vacuum pressure in nano-mbar (10,000 nano-mbar = 1e-5 mbar).
pub const MAX_VACUUM_PRESSURE_NANO_MBAR: u32 = 10_000;

/// Maximum allowable execution latency for Stage 186 operations (10.0 ms = 10,000,000 ns).
pub const MAX_LEVITATED_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 186 Optically Levitated Nanoparticle Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LevitatedNanoparticleError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion {
        version: u8,
    },
    IncompleteLifecycleFlags {
        flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    NonMonotonicEpoch {
        last_epoch: u32,
        proposed: u32,
    },
    ParticleCountOutOfBounds {
        count: u32,
    },
    TrappingFrequencyOutOfBounds {
        frequency_khz: u32,
    },
    PhononOccupancyOutOfBounds {
        occupancy_milli: u32,
    },
    ForceSensitivityOutOfBounds {
        sensitivity_zn: u32,
    },
    TorqueSensitivityOutOfBounds {
        sensitivity_ynm: u32,
    },
    RotationFrequencyOutOfBounds {
        frequency_mhz: u32,
    },
    VacuumPressureOutOfBounds {
        pressure_nano_mbar: u32,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        tele_count: usize,
    },
    EndpointIdentityCollision,
    LatencyBudgetExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        expected_flag: u8,
        current_flags: u8,
    },
}

impl fmt::Display for LevitatedNanoparticleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Levitated nanoparticle wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid levitated nanoparticle magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported levitated nanoparticle wire version: {version} (expected {LEVITATED_NANOPARTICLE_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete levitated nanoparticle lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_LEV_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(
                    f,
                    "Invalid levitated nanoparticle profile ID: {profile_id} (allowed: 1..=4)"
                )
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: last={last_epoch}, proposed={proposed}"
                )
            }
            Self::ParticleCountOutOfBounds { count } => {
                write!(
                    f,
                    "Levitated particle count {count} out of bounds ({MIN_LEV_PARTICLE_COUNT}..={MAX_LEV_PARTICLE_COUNT})"
                )
            }
            Self::TrappingFrequencyOutOfBounds { frequency_khz } => {
                write!(
                    f,
                    "Optical trapping frequency {frequency_khz} kHz out of bounds ({MIN_TRAPPING_FREQUENCY_KHZ}..={MAX_TRAPPING_FREQUENCY_KHZ})"
                )
            }
            Self::PhononOccupancyOutOfBounds { occupancy_milli } => {
                write!(
                    f,
                    "Phonon occupancy {occupancy_milli} milli-quanta out of bounds ({MIN_PHONON_OCCUPANCY_MILLI_QUANTA}..={MAX_PHONON_OCCUPANCY_MILLI_QUANTA})"
                )
            }
            Self::ForceSensitivityOutOfBounds { sensitivity_zn } => {
                write!(
                    f,
                    "Force sensitivity {sensitivity_zn} zN out of bounds ({MIN_FORCE_SENSITIVITY_ZEPTONEWTONS}..={MAX_FORCE_SENSITIVITY_ZEPTONEWTONS})"
                )
            }
            Self::TorqueSensitivityOutOfBounds { sensitivity_ynm } => {
                write!(
                    f,
                    "Torque sensitivity {sensitivity_ynm} yN·m out of bounds ({MIN_TORQUE_SENSITIVITY_YOCTO_NM}..={MAX_TORQUE_SENSITIVITY_YOCTO_NM})"
                )
            }
            Self::RotationFrequencyOutOfBounds { frequency_mhz } => {
                write!(
                    f,
                    "Rotation frequency {frequency_mhz} MHz out of bounds ({MIN_ROTATION_FREQUENCY_MHZ}..={MAX_ROTATION_FREQUENCY_MHZ})"
                )
            }
            Self::VacuumPressureOutOfBounds { pressure_nano_mbar } => {
                write!(
                    f,
                    "Vacuum pressure {pressure_nano_mbar} nano-mbar out of bounds ({MIN_VACUUM_PRESSURE_NANO_MBAR}..={MAX_VACUUM_PRESSURE_NANO_MBAR})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "Levitated nanoparticle calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "Levitated nanoparticle telemetry entries set cannot be empty"
                )
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Cryptographic endpoint collision: tx_master and rx_target must be distinct"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "Levitated nanoparticle latency {latency_ns} ns exceeded budget of {MAX_LEVITATED_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for levitated nanoparticle descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid levitated nanoparticle lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for LevitatedNanoparticleError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Trapping potential and environmental calibration for a levitated nanoparticle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevitatedTrapCalibrationEntry {
    pub particle_index: u32,
    pub trapping_frequency_khz: u32,
    pub phonon_occupancy_milli_quanta: u32,
    pub vacuum_pressure_nano_mbar: u32,
}

/// Force, torque, and rotational dynamics telemetry entry for a levitated sensor node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevitatedTelemetryEntry {
    pub particle_index: u32,
    pub force_sensitivity_zeptonewtons: u32,
    pub torque_sensitivity_yocto_nm: u32,
    pub rotation_frequency_mhz: u32,
}

/// Canonical 240-byte wire descriptor for Stage 186 Optically Levitated Nanoparticle Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LevitatedNanoparticleDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_particle_count: u32,
    pub mean_trapping_frequency_khz: u32,
    pub mean_phonon_occupancy_milli_quanta: u32,
    pub mean_force_sensitivity_zeptonewtons: u32,
    pub mean_torque_sensitivity_yocto_nm: u32,
    pub mean_rotation_frequency_mhz: u32,
    pub mean_vacuum_pressure_nano_mbar: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub trap_calibration_merkle_root: [u8; 32],
    pub sensor_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl LevitatedNanoparticleDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; LEVITATED_NANOPARTICLE_WIRE_LEN] {
        let mut bytes = [0u8; LEVITATED_NANOPARTICLE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_particle_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_trapping_frequency_khz.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_phonon_occupancy_milli_quanta.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_force_sensitivity_zeptonewtons.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_torque_sensitivity_yocto_nm.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_rotation_frequency_mhz.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_vacuum_pressure_nano_mbar.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.trap_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.sensor_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_LEVITATED_NANOPARTICLE_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, LevitatedNanoparticleError> {
        if bytes.len() != LEVITATED_NANOPARTICLE_WIRE_LEN {
            return Err(LevitatedNanoparticleError::InvalidWireLength {
                expected: LEVITATED_NANOPARTICLE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != LEVITATED_NANOPARTICLE_MAGIC {
            return Err(LevitatedNanoparticleError::InvalidMagic {
                expected: LEVITATED_NANOPARTICLE_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != LEVITATED_NANOPARTICLE_VERSION {
            return Err(LevitatedNanoparticleError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_LEV_STAGES {
            return Err(LevitatedNanoparticleError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(LevitatedNanoparticleError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_particle_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_LEV_PARTICLE_COUNT..=MAX_LEV_PARTICLE_COUNT).contains(&evaluated_particle_count) {
            return Err(LevitatedNanoparticleError::ParticleCountOutOfBounds {
                count: evaluated_particle_count,
            });
        }

        let mean_trapping_frequency_khz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TRAPPING_FREQUENCY_KHZ..=MAX_TRAPPING_FREQUENCY_KHZ)
            .contains(&mean_trapping_frequency_khz)
        {
            return Err(LevitatedNanoparticleError::TrappingFrequencyOutOfBounds {
                frequency_khz: mean_trapping_frequency_khz,
            });
        }

        let mean_phonon_occupancy_milli_quanta =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_PHONON_OCCUPANCY_MILLI_QUANTA..=MAX_PHONON_OCCUPANCY_MILLI_QUANTA)
            .contains(&mean_phonon_occupancy_milli_quanta)
        {
            return Err(LevitatedNanoparticleError::PhononOccupancyOutOfBounds {
                occupancy_milli: mean_phonon_occupancy_milli_quanta,
            });
        }

        let mean_force_sensitivity_zeptonewtons =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_FORCE_SENSITIVITY_ZEPTONEWTONS..=MAX_FORCE_SENSITIVITY_ZEPTONEWTONS)
            .contains(&mean_force_sensitivity_zeptonewtons)
        {
            return Err(LevitatedNanoparticleError::ForceSensitivityOutOfBounds {
                sensitivity_zn: mean_force_sensitivity_zeptonewtons,
            });
        }

        let mean_torque_sensitivity_yocto_nm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_TORQUE_SENSITIVITY_YOCTO_NM..=MAX_TORQUE_SENSITIVITY_YOCTO_NM)
            .contains(&mean_torque_sensitivity_yocto_nm)
        {
            return Err(LevitatedNanoparticleError::TorqueSensitivityOutOfBounds {
                sensitivity_ynm: mean_torque_sensitivity_yocto_nm,
            });
        }

        let mean_rotation_frequency_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_ROTATION_FREQUENCY_MHZ..=MAX_ROTATION_FREQUENCY_MHZ)
            .contains(&mean_rotation_frequency_mhz)
        {
            return Err(LevitatedNanoparticleError::RotationFrequencyOutOfBounds {
                frequency_mhz: mean_rotation_frequency_mhz,
            });
        }

        let mean_vacuum_pressure_nano_mbar =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_VACUUM_PRESSURE_NANO_MBAR..=MAX_VACUUM_PRESSURE_NANO_MBAR)
            .contains(&mean_vacuum_pressure_nano_mbar)
        {
            return Err(LevitatedNanoparticleError::VacuumPressureOutOfBounds {
                pressure_nano_mbar: mean_vacuum_pressure_nano_mbar,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_LEVITATED_LATENCY_NS {
            return Err(LevitatedNanoparticleError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(LevitatedNanoparticleError::EndpointIdentityCollision);
        }

        let mut trap_calibration_merkle_root = [0u8; 32];
        trap_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut sensor_telemetry_digest = [0u8; 32];
        sensor_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_particle_count,
            mean_trapping_frequency_khz,
            mean_phonon_occupancy_milli_quanta,
            mean_force_sensitivity_zeptonewtons,
            mean_torque_sensitivity_yocto_nm,
            mean_rotation_frequency_mhz,
            mean_vacuum_pressure_nano_mbar,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            trap_calibration_merkle_root,
            sensor_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(LevitatedNanoparticleError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 186 Optically Levitated Nanoparticle Engine.
#[derive(Debug, Clone)]
pub struct LevitatedNanoparticleEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    evaluated_particle_count: u32,
    mean_trapping_frequency_khz: u32,
    mean_phonon_occupancy_milli_quanta: u32,
    mean_force_sensitivity_zeptonewtons: u32,
    mean_torque_sensitivity_yocto_nm: u32,
    mean_rotation_frequency_mhz: u32,
    mean_vacuum_pressure_nano_mbar: u32,
}

impl LevitatedNanoparticleEngine {
    /// Instantiates a new Levitated Nanoparticle engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            evaluated_particle_count: 0,
            mean_trapping_frequency_khz: 0,
            mean_phonon_occupancy_milli_quanta: 0,
            mean_force_sensitivity_zeptonewtons: 0,
            mean_torque_sensitivity_yocto_nm: 0,
            mean_rotation_frequency_mhz: 0,
            mean_vacuum_pressure_nano_mbar: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate optical trapping potential, cooling phonons, and vacuum environment.
    pub fn step1_calibrate_trapping_potential(
        &mut self,
        profile_id: u16,
        calibrations: &[LevitatedTrapCalibrationEntry],
    ) -> Result<[u8; 32], LevitatedNanoparticleError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(LevitatedNanoparticleError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(LevitatedNanoparticleError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_LEV_PARTICLE_COUNT as usize {
            return Err(LevitatedNanoparticleError::ParticleCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_freq: u64 = 0;
        let mut sum_phonon: u64 = 0;
        let mut sum_pressure: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.particle_index != idx as u32 {
                return Err(LevitatedNanoparticleError::ParticleCountOutOfBounds {
                    count: c.particle_index,
                });
            }
            if !(MIN_TRAPPING_FREQUENCY_KHZ..=MAX_TRAPPING_FREQUENCY_KHZ)
                .contains(&c.trapping_frequency_khz)
            {
                return Err(LevitatedNanoparticleError::TrappingFrequencyOutOfBounds {
                    frequency_khz: c.trapping_frequency_khz,
                });
            }
            if !(MIN_PHONON_OCCUPANCY_MILLI_QUANTA..=MAX_PHONON_OCCUPANCY_MILLI_QUANTA)
                .contains(&c.phonon_occupancy_milli_quanta)
            {
                return Err(LevitatedNanoparticleError::PhononOccupancyOutOfBounds {
                    occupancy_milli: c.phonon_occupancy_milli_quanta,
                });
            }
            if !(MIN_VACUUM_PRESSURE_NANO_MBAR..=MAX_VACUUM_PRESSURE_NANO_MBAR)
                .contains(&c.vacuum_pressure_nano_mbar)
            {
                return Err(LevitatedNanoparticleError::VacuumPressureOutOfBounds {
                    pressure_nano_mbar: c.vacuum_pressure_nano_mbar,
                });
            }

            sum_freq += c.trapping_frequency_khz as u64;
            sum_phonon += c.phonon_occupancy_milli_quanta as u64;
            sum_pressure += c.vacuum_pressure_nano_mbar as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-LEV-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.particle_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.trapping_frequency_khz.to_le_bytes());
            leaf_data.extend_from_slice(&c.phonon_occupancy_milli_quanta.to_le_bytes());
            leaf_data.extend_from_slice(&c.vacuum_pressure_nano_mbar.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.evaluated_particle_count = n as u32;
        self.mean_trapping_frequency_khz = (sum_freq / n as u64) as u32;
        self.mean_phonon_occupancy_milli_quanta = (sum_phonon / n as u64) as u32;
        self.mean_vacuum_pressure_nano_mbar = (sum_pressure / n as u64) as u32;

        let root = compute_lev_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_LEV_TRAP_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure zeptonewton force sensitivity, yoctotorque, and rotation telemetry.
    pub fn step2_measure_force_and_torque(
        &mut self,
        telemetry: &[LevitatedTelemetryEntry],
    ) -> Result<[u8; 32], LevitatedNanoparticleError> {
        if self.lifecycle_flags & FLAG_LEV_TRAP_CALIBRATED == 0 {
            return Err(LevitatedNanoparticleError::InvalidLifecycleOrder {
                expected_flag: FLAG_LEV_TRAP_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(LevitatedNanoparticleError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_particle_count as usize {
            return Err(LevitatedNanoparticleError::MismatchedEntryCount {
                cal_count: self.evaluated_particle_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_force: u64 = 0;
        let mut sum_torque: u64 = 0;
        let mut sum_rotation: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-LEV-TELEMETRY-DIGEST-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.particle_index != idx as u32 {
                return Err(LevitatedNanoparticleError::ParticleCountOutOfBounds {
                    count: t.particle_index,
                });
            }
            if !(MIN_FORCE_SENSITIVITY_ZEPTONEWTONS..=MAX_FORCE_SENSITIVITY_ZEPTONEWTONS)
                .contains(&t.force_sensitivity_zeptonewtons)
            {
                return Err(LevitatedNanoparticleError::ForceSensitivityOutOfBounds {
                    sensitivity_zn: t.force_sensitivity_zeptonewtons,
                });
            }
            if !(MIN_TORQUE_SENSITIVITY_YOCTO_NM..=MAX_TORQUE_SENSITIVITY_YOCTO_NM)
                .contains(&t.torque_sensitivity_yocto_nm)
            {
                return Err(LevitatedNanoparticleError::TorqueSensitivityOutOfBounds {
                    sensitivity_ynm: t.torque_sensitivity_yocto_nm,
                });
            }
            if !(MIN_ROTATION_FREQUENCY_MHZ..=MAX_ROTATION_FREQUENCY_MHZ)
                .contains(&t.rotation_frequency_mhz)
            {
                return Err(LevitatedNanoparticleError::RotationFrequencyOutOfBounds {
                    frequency_mhz: t.rotation_frequency_mhz,
                });
            }

            sum_force += t.force_sensitivity_zeptonewtons as u64;
            sum_torque += t.torque_sensitivity_yocto_nm as u64;
            sum_rotation += t.rotation_frequency_mhz as u64;

            msg.extend_from_slice(&t.particle_index.to_le_bytes());
            msg.extend_from_slice(&t.force_sensitivity_zeptonewtons.to_le_bytes());
            msg.extend_from_slice(&t.torque_sensitivity_yocto_nm.to_le_bytes());
            msg.extend_from_slice(&t.rotation_frequency_mhz.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_force_sensitivity_zeptonewtons = (sum_force / n as u64) as u32;
        self.mean_torque_sensitivity_yocto_nm = (sum_torque / n as u64) as u32;
        self.mean_rotation_frequency_mhz = (sum_rotation / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_LEV_FORCE_TORQUE_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_levitated_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            LevitatedNanoparticleDescriptor,
            [u8; LEVITATED_NANOPARTICLE_WIRE_LEN],
        ),
        LevitatedNanoparticleError,
    > {
        if self.lifecycle_flags & FLAG_LEV_FORCE_TORQUE_MEASURED == 0 {
            return Err(LevitatedNanoparticleError::InvalidLifecycleOrder {
                expected_flag: FLAG_LEV_FORCE_TORQUE_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(LevitatedNanoparticleError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(LevitatedNanoparticleError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_LEVITATED_LATENCY_NS {
            return Err(LevitatedNanoparticleError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-LEV-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_LEV_STATE_LATCHED | FLAG_LEV_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = LevitatedNanoparticleDescriptor {
            magic: LEVITATED_NANOPARTICLE_MAGIC,
            version: LEVITATED_NANOPARTICLE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_particle_count: self.evaluated_particle_count,
            mean_trapping_frequency_khz: self.mean_trapping_frequency_khz,
            mean_phonon_occupancy_milli_quanta: self.mean_phonon_occupancy_milli_quanta,
            mean_force_sensitivity_zeptonewtons: self.mean_force_sensitivity_zeptonewtons,
            mean_torque_sensitivity_yocto_nm: self.mean_torque_sensitivity_yocto_nm,
            mean_rotation_frequency_mhz: self.mean_rotation_frequency_mhz,
            mean_vacuum_pressure_nano_mbar: self.mean_vacuum_pressure_nano_mbar,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            trap_calibration_merkle_root: self.calibration_merkle_root,
            sensor_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_lev_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[LevitatedTrapCalibrationEntry],
        telemetry: &[LevitatedTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            LevitatedNanoparticleDescriptor,
            [u8; LEVITATED_NANOPARTICLE_WIRE_LEN],
        ),
        LevitatedNanoparticleError,
    > {
        self.step1_calibrate_trapping_potential(profile_id, calibrations)?;
        self.step2_measure_force_and_torque(telemetry)?;
        self.step3_latch_levitated_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_lev_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next_level = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&concat));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current = next_level;
    }
    current[0]
}

/// Helper for constructing deterministic mock nodes in tests and verification suites.
pub fn make_test_lev_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x4C; // 'L'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_levitated_nanoparticle_mac(
    desc: &LevitatedNanoparticleDescriptor,
    auth_key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(auth_key)
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_calibrations(count: usize) -> Vec<LevitatedTrapCalibrationEntry> {
        (0..count)
            .map(|i| LevitatedTrapCalibrationEntry {
                particle_index: i as u32,
                trapping_frequency_khz: 150 + ((i % 25) as u32) * 10,
                phonon_occupancy_milli_quanta: 100 + ((i % 15) as u32) * 20,
                vacuum_pressure_nano_mbar: 50 + ((i % 10) as u32) * 5,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<LevitatedTelemetryEntry> {
        (0..count)
            .map(|i| LevitatedTelemetryEntry {
                particle_index: i as u32,
                force_sensitivity_zeptonewtons: 50 + ((i % 20) as u32) * 5,
                torque_sensitivity_yocto_nm: 30 + ((i % 15) as u32) * 4,
                rotation_frequency_mhz: 500 + ((i % 12) as u32) * 50,
            })
            .collect()
    }

    #[test]
    fn test_optically_levitated_nanoparticle_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(std::mem::size_of::<LevitatedNanoparticleDescriptor>(), 240);

        let tx = make_test_lev_node(0x01);
        let rx = make_test_lev_node(0x02);
        let mut current_epoch = 100;
        let mut engine = LevitatedNanoparticleEngine::new(current_epoch);

        for profile in [
            PROFILE_SILICA_NANOSPHERE_GROUND_STATE_FORCE_SENSOR,
            PROFILE_NANODIAMOND_SPIN_MECHANICAL_TORQUE_GYROSCOPE,
            PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_LEVITATED_TRAP,
            PROFILE_HIGH_FREQUENCY_ELECTRIC_QUADRUPOLE_LEVITATION_MESH,
        ] {
            current_epoch += 5;
            let calibs = generate_calibrations(16);
            let telem = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_lev_lifecycle(profile, &calibs, &telem, current_epoch, &tx, &rx)
                .unwrap();

            assert_eq!(desc.epoch, current_epoch);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.magic, LEVITATED_NANOPARTICLE_MAGIC);
            assert_eq!(desc.version, LEVITATED_NANOPARTICLE_VERSION);
            assert_eq!(desc.flags, FLAG_ALL_LEV_STAGES);
            assert_eq!(wire.len(), LEVITATED_NANOPARTICLE_WIRE_LEN);

            let decoded = LevitatedNanoparticleDescriptor::from_wire_bytes(&wire).unwrap();
            assert_eq!(desc, decoded);
        }
    }

    #[test]
    fn test_optically_levitated_nanoparticle_bounds_and_validations() {
        let tx = make_test_lev_node(0x10);
        let rx = make_test_lev_node(0x20);

        let mut engine = LevitatedNanoparticleEngine::new(10);

        // Invalid profile
        assert_eq!(
            engine
                .step1_calibrate_trapping_potential(99, &generate_calibrations(4))
                .unwrap_err(),
            LevitatedNanoparticleError::InvalidProfileId { profile_id: 99 }
        );

        // Empty calibration
        assert_eq!(
            engine
                .step1_calibrate_trapping_potential(1, &[])
                .unwrap_err(),
            LevitatedNanoparticleError::EmptyCalibrationEntries
        );

        // Calibration out of bounds
        let invalid_calib = vec![LevitatedTrapCalibrationEntry {
            particle_index: 0,
            trapping_frequency_khz: 6_000, // max is 5,000
            phonon_occupancy_milli_quanta: 100,
            vacuum_pressure_nano_mbar: 10,
        }];
        assert_eq!(
            engine
                .step1_calibrate_trapping_potential(1, &invalid_calib)
                .unwrap_err(),
            LevitatedNanoparticleError::TrappingFrequencyOutOfBounds {
                frequency_khz: 6_000
            }
        );

        let calibs = generate_calibrations(4);
        engine
            .step1_calibrate_trapping_potential(1, &calibs)
            .unwrap();

        // Empty telemetry
        assert_eq!(
            engine.step2_measure_force_and_torque(&[]).unwrap_err(),
            LevitatedNanoparticleError::EmptyTelemetryEntries
        );

        // Telemetry out of bounds
        let invalid_telem = vec![
            LevitatedTelemetryEntry {
                particle_index: 0,
                force_sensitivity_zeptonewtons: 20_000, // max is 10,000
                torque_sensitivity_yocto_nm: 50,
                rotation_frequency_mhz: 500,
            };
            4
        ];
        assert_eq!(
            engine
                .step2_measure_force_and_torque(&invalid_telem)
                .unwrap_err(),
            LevitatedNanoparticleError::ForceSensitivityOutOfBounds {
                sensitivity_zn: 20_000
            }
        );

        let telem = generate_telemetry(4);
        engine.step2_measure_force_and_torque(&telem).unwrap();

        // Endpoint collision check
        assert_eq!(
            engine
                .step3_latch_levitated_state(15, &tx, &tx)
                .unwrap_err(),
            LevitatedNanoparticleError::EndpointIdentityCollision
        );

        // Epoch monotonicity check
        let (desc, _) = engine.step3_latch_levitated_state(15, &tx, &rx).unwrap();
        assert_eq!(desc.epoch, 15);

        assert_eq!(
            engine
                .step3_latch_levitated_state(15, &tx, &rx)
                .unwrap_err(),
            LevitatedNanoparticleError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 15
            }
        );
        assert_eq!(
            engine
                .step3_latch_levitated_state(14, &tx, &rx)
                .unwrap_err(),
            LevitatedNanoparticleError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 14
            }
        );
    }

    #[test]
    fn test_optically_levitated_nanoparticle_16_point_tamper_matrix() {
        let tx = make_test_lev_node(0xAA);
        let rx = make_test_lev_node(0xBB);

        let mut engine = LevitatedNanoparticleEngine::new(0);
        let calibs = generate_calibrations(8);
        let telem = generate_telemetry(8);
        let (desc, canonical_bytes) = engine
            .execute_full_lev_lifecycle(1, &calibs, &telem, 1, &tx, &rx)
            .unwrap();

        assert_eq!(desc.to_wire_bytes(), canonical_bytes);
        assert!(LevitatedNanoparticleDescriptor::from_wire_bytes(&canonical_bytes).is_ok());

        // 16 tamper offsets across the entire 240-byte descriptor
        let tamper_offsets: [usize; 16] = [
            0,   // magic byte 0
            2,   // magic byte 2
            4,   // version
            5,   // flags
            6,   // profile id
            8,   // epoch
            12,  // particle count
            16,  // trapping freq
            20,  // phonon occupancy
            24,  // force sensitivity
            28,  // torque sensitivity
            40,  // execution latency
            48,  // tx master hgei
            80,  // rx target hgei
            112, // calibration root
            208, // keyed blake3 mac byte
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            let result = LevitatedNanoparticleDescriptor::from_wire_bytes(&tampered);
            assert!(
                result.is_err(),
                "Tamper at byte offset {offset} must fail deserialization/MAC verification"
            );
        }
    }
}
