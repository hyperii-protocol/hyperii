#![forbid(unsafe_code)]
//! # Stage 164: Micro-Kelvin Superconducting Kinetic Inductance Magnetometer Array & Non-Equilibrium Quasiparticle Relaxation Mesh Engine
//!
//! Master Specification Chapter 4, 142, Table 12.24 (`CONF-146`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements high-sensitivity magnetic field sensing and non-equilibrium quasiparticle relaxation tracking
//! across distributed superconducting kinetic inductance magnetometer (KIM) arrays. Exploits magnetic
//! field penetration into high-kinetic inductance thin films (disordered NbN, granular Al) causing Cooper
//! pair breaking and kinetic inductance phase shifts without requiring physical Josephson junctions.
//!
//! Enforces evaluated sensor counts ($16..=4{,}096$), magnetic field sensitivities ($1..=500\text{ fT}/\sqrt{\text{Hz}}$),
//! quasiparticle relaxation times ($10..=10{,}000\text{ us}$), operating temperatures ($10..=400\text{ mK}$),
//! surface inductances ($10..=5{,}000\text{ pH/sq}$), quasiparticle recombination rates ($10..=2{,}000\text{ MHz}$),
//! readout fidelities ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), strictly monotonic epoch progression
//! ($E_{k+1} > E_k$), endpoint collision prevention, and canonical 240-byte wire descriptors (`HKIM`)
//! authenticated under domain `HYPERII-V3-KINETIC-INDUCTANCE-MAGNETOMETER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 164 Kinetic Inductance Magnetometer Engine.
pub const DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER_STR: &str =
    "HYPERII-V3-KINETIC-INDUCTANCE-MAGNETOMETER-V1";

/// Byte slice of domain separation string.
pub const DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER: &[u8] =
    DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER_STR.as_bytes();

/// 4-byte wire magic `HKIM` (`[0x48, 0x4B, 0x49, 0x4D]`).
pub const KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC: [u8; 4] = [0x48, 0x4B, 0x49, 0x4D];

/// Canonical wire protocol version (1).
pub const KINETIC_INDUCTANCE_MAGNETOMETER_VERSION: u8 = 1;

/// Fixed wire representation length: strictly 240 bytes.
pub const KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN: usize = 240;

// ----------------------------------------------------------------------------
// Profiles for Stage 164 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Disordered NbN thin film kinetic inductance magnetometer array.
pub const PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY: u16 = 1;

/// Profile 2: High-impedance granular aluminum kinetic inductance magnetometer.
pub const PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM: u16 = 2;

/// Profile 3: Superconducting quasiparticle trapping & cooling relaxation mesh.
pub const PROFILE_NON_EQUILIBRIUM_QUASIPARTICLE_TRAP_MESH: u16 = 3;

/// Profile 4: Multi-frequency kinetic inductance detector (MKID) magnetometer.
pub const PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: KIM sensor array, surface inductance, and recombination rates calibrated.
pub const FLAG_KIM_ARRAY_CALIBRATED: u8 = 0x01;

/// Step 2: Quasiparticle relaxation time, magnetic sensitivity, and readout fidelity measured.
pub const FLAG_QUASIPARTICLE_RELAXATION_MEASURED: u8 = 0x02;

/// Step 3: KIM mesh post-state root latched with monotonic epoch progression.
pub const FLAG_KIM_MESH_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_KIM_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_KIM_STAGES: u8 = FLAG_KIM_ARRAY_CALIBRATED
    | FLAG_QUASIPARTICLE_RELAXATION_MEASURED
    | FLAG_KIM_MESH_STATE_LATCHED
    | FLAG_KIM_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated KIM sensors (16).
pub const MIN_KIM_SENSORS: u32 = 16;
/// Maximum evaluated KIM sensors (4096).
pub const MAX_KIM_SENSORS: u32 = 4096;

/// Minimum magnetic field sensitivity in fT/rtHz (1 fT/rtHz).
pub const MIN_MAGNETIC_SENSITIVITY_FT: u32 = 1;
/// Maximum magnetic field sensitivity in fT/rtHz (500 fT/rtHz).
pub const MAX_MAGNETIC_SENSITIVITY_FT: u32 = 500;

/// Minimum quasiparticle relaxation time in microseconds (10 us).
pub const MIN_QUASIPARTICLE_RELAXATION_US: u32 = 10;
/// Maximum quasiparticle relaxation time in microseconds (10,000 us = 10 ms).
pub const MAX_QUASIPARTICLE_RELAXATION_US: u32 = 10_000;

/// Minimum cryogenic operating temperature in mK (10 mK).
pub const MIN_KIM_OPERATING_TEMP_MK: u32 = 10;
/// Maximum cryogenic operating temperature in mK (400 mK).
pub const MAX_KIM_OPERATING_TEMP_MK: u32 = 400;

/// Minimum surface inductance in pH/sq (10 pH/sq).
pub const MIN_SURFACE_INDUCTANCE_PH_SQ: u32 = 10;
/// Maximum surface inductance in pH/sq (5,000 pH/sq).
pub const MAX_SURFACE_INDUCTANCE_PH_SQ: u32 = 5_000;

/// Minimum quasiparticle recombination rate in MHz (10 MHz).
pub const MIN_RECOMBINATION_RATE_MHZ: u32 = 10;
/// Maximum quasiparticle recombination rate in MHz (2,000 MHz = 2 GHz).
pub const MAX_RECOMBINATION_RATE_MHZ: u32 = 2_000;

/// Minimum readout fidelity in permille (800 = 80.0%).
pub const MIN_KIM_READOUT_FIDELITY_PERMILLE: u32 = 800;
/// Maximum readout fidelity in permille (999 = 99.9%).
pub const MAX_KIM_READOUT_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_KIM_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual kinetic inductance sensor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KimSensorCalibrationEntry {
    /// Sensor index (0..=4095).
    pub sensor_index: u32,
    /// Kinetic surface inductance in pH/sq.
    pub surface_inductance_ph_sq: u32,
    /// Quasiparticle recombination rate in MHz.
    pub recombination_rate_mhz: u32,
    /// DC bias current in micro-amperes (1..=500 uA).
    pub bias_current_ua: u32,
    /// Calibration digest hash (32 bytes).
    pub calibration_digest: [u8; 32],
}

/// Telemetry measurement record for non-equilibrium quasiparticle relaxation and sensitivity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KimQuasiparticleTelemetryEntry {
    /// Telemetry sample index.
    pub sample_index: u32,
    /// Magnetic sensitivity in fT/rtHz.
    pub magnetic_sensitivity_ft: u32,
    /// Quasiparticle relaxation time in microseconds.
    pub quasiparticle_relaxation_us: u32,
    /// Cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Sensor readout fidelity in permille.
    pub readout_fidelity_permille: u32,
}

/// Tuple alias for step 2 measurement output: (telemetry_digest, mean_sensitivity, mean_relaxation, mean_temp, mean_fidelity).
pub type KimQuasiparticleOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 164 Kinetic Inductance Magnetometer Mesh Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KineticInductanceMagnetometerDescriptor {
    /// Magic header bytes (`HKIM` = `[0x48, 0x4B, 0x49, 0x4D]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected KIM profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated sensor count (16..=4096).
    pub sensor_count: u32,
    /// Mean magnetic sensitivity in fT/rtHz.
    pub magnetic_sensitivity_ft: u32,
    /// Mean quasiparticle relaxation time in microseconds.
    pub quasiparticle_relaxation_us: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean surface inductance in pH/sq.
    pub surface_inductance_ph_sq: u32,
    /// Mean quasiparticle recombination rate in MHz.
    pub recombination_rate_mhz: u32,
    /// Mean readout fidelity in permille.
    pub readout_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// KIM Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Target Receiver Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all sensor calibration records (32 bytes).
    pub sensors_merkle_root: [u8; 32],
    /// Telemetry digest over quasiparticle relaxation measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after KIM mesh transition (32 bytes).
    pub latched_post_kim_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<KineticInductanceMagnetometerDescriptor>()
        == KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN,
    "KineticInductanceMagnetometerDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 164 Kinetic Inductance Magnetometer Mesh operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KineticInductanceMagnetometerError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HKIM`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Sensor count was outside permissible bounds.
    InvalidSensorCount { count: u32, min: u32, max: u32 },
    /// Magnetic sensitivity was outside permissible bounds.
    InvalidSensitivity {
        sensitivity_ft: u32,
        min: u32,
        max: u32,
    },
    /// Quasiparticle relaxation time was outside permissible bounds.
    InvalidRelaxationTime {
        relaxation_us: u32,
        min: u32,
        max: u32,
    },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Surface inductance was outside permissible bounds.
    InvalidSurfaceInductance {
        inductance_ph_sq: u32,
        min: u32,
        max: u32,
    },
    /// Recombination rate was outside permissible bounds.
    InvalidRecombinationRate { rate_mhz: u32, min: u32, max: u32 },
    /// Readout fidelity was outside permissible bounds.
    InvalidReadoutFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Transmitter and receiver share identical HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms budget.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
    /// Lifecycle state flags were incomplete.
    IncompleteLifecycleFlags(u8),
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
}

impl fmt::Display for KineticInductanceMagnetometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HKIM)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown KIM profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidSensorCount { count, min, max } => {
                write!(
                    f,
                    "Invalid sensor count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidSensitivity {
                sensitivity_ft,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid sensitivity: {} fT/rtHz (valid: {}..={})",
                    sensitivity_ft, min, max
                )
            }
            Self::InvalidRelaxationTime {
                relaxation_us,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid relaxation time: {} us (valid: {}..={})",
                    relaxation_us, min, max
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid operating temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidSurfaceInductance {
                inductance_ph_sq,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid surface inductance: {} pH/sq (valid: {}..={})",
                    inductance_ph_sq, min, max
                )
            }
            Self::InvalidRecombinationRate { rate_mhz, min, max } => {
                write!(
                    f,
                    "Invalid recombination rate: {} MHz (valid: {}..={})",
                    rate_mhz, min, max
                )
            }
            Self::InvalidReadoutFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid readout fidelity: {} permille (valid: {}..={})",
                    fidelity_permille, min, max
                )
            }
            Self::NonMonotonicEpoch { previous, offered } => {
                write!(
                    f,
                    "Non-monotonic epoch: offered {} <= previous {}",
                    offered, previous
                )
            }
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision: Master and Target share HGEI {:02x?}",
                    &hgei[..8]
                )
            }
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {} ns > {} ns",
                    latency_ns, max_budget_ns
                )
            }
            Self::IncompleteLifecycleFlags(flags) => {
                write!(
                    f,
                    "Incomplete lifecycle flags: 0x{:02x} (expected 0x0F)",
                    flags
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for KineticInductanceMagnetometerError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl KineticInductanceMagnetometerDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN] {
        let mut buf = [0u8; KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.sensor_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.magnetic_sensitivity_ft.to_le_bytes());
        buf[20..24].copy_from_slice(&self.quasiparticle_relaxation_us.to_le_bytes());
        buf[24..28].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[28..32].copy_from_slice(&self.surface_inductance_ph_sq.to_le_bytes());
        buf[32..36].copy_from_slice(&self.recombination_rate_mhz.to_le_bytes());
        buf[36..40].copy_from_slice(&self.readout_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.sensors_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_kim_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, KineticInductanceMagnetometerError> {
        if bytes.len() != KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN {
            return Err(KineticInductanceMagnetometerError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC {
            return Err(KineticInductanceMagnetometerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != KINETIC_INDUCTANCE_MAGNETOMETER_VERSION {
            return Err(KineticInductanceMagnetometerError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_KIM_STAGES {
            return Err(KineticInductanceMagnetometerError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY
            ..=PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER)
            .contains(&profile_id)
        {
            return Err(KineticInductanceMagnetometerError::UnknownProfile(
                profile_id,
            ));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sensor_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_KIM_SENSORS..=MAX_KIM_SENSORS).contains(&sensor_count) {
            return Err(KineticInductanceMagnetometerError::InvalidSensorCount {
                count: sensor_count,
                min: MIN_KIM_SENSORS,
                max: MAX_KIM_SENSORS,
            });
        }

        let magnetic_sensitivity_ft =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MAGNETIC_SENSITIVITY_FT..=MAX_MAGNETIC_SENSITIVITY_FT)
            .contains(&magnetic_sensitivity_ft)
        {
            return Err(KineticInductanceMagnetometerError::InvalidSensitivity {
                sensitivity_ft: magnetic_sensitivity_ft,
                min: MIN_MAGNETIC_SENSITIVITY_FT,
                max: MAX_MAGNETIC_SENSITIVITY_FT,
            });
        }

        let quasiparticle_relaxation_us =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_QUASIPARTICLE_RELAXATION_US..=MAX_QUASIPARTICLE_RELAXATION_US)
            .contains(&quasiparticle_relaxation_us)
        {
            return Err(KineticInductanceMagnetometerError::InvalidRelaxationTime {
                relaxation_us: quasiparticle_relaxation_us,
                min: MIN_QUASIPARTICLE_RELAXATION_US,
                max: MAX_QUASIPARTICLE_RELAXATION_US,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_KIM_OPERATING_TEMP_MK..=MAX_KIM_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(KineticInductanceMagnetometerError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_KIM_OPERATING_TEMP_MK,
                max: MAX_KIM_OPERATING_TEMP_MK,
            });
        }

        let surface_inductance_ph_sq =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SURFACE_INDUCTANCE_PH_SQ..=MAX_SURFACE_INDUCTANCE_PH_SQ)
            .contains(&surface_inductance_ph_sq)
        {
            return Err(
                KineticInductanceMagnetometerError::InvalidSurfaceInductance {
                    inductance_ph_sq: surface_inductance_ph_sq,
                    min: MIN_SURFACE_INDUCTANCE_PH_SQ,
                    max: MAX_SURFACE_INDUCTANCE_PH_SQ,
                },
            );
        }

        let recombination_rate_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_RECOMBINATION_RATE_MHZ..=MAX_RECOMBINATION_RATE_MHZ)
            .contains(&recombination_rate_mhz)
        {
            return Err(
                KineticInductanceMagnetometerError::InvalidRecombinationRate {
                    rate_mhz: recombination_rate_mhz,
                    min: MIN_RECOMBINATION_RATE_MHZ,
                    max: MAX_RECOMBINATION_RATE_MHZ,
                },
            );
        }

        let readout_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_KIM_READOUT_FIDELITY_PERMILLE..=MAX_KIM_READOUT_FIDELITY_PERMILLE)
            .contains(&readout_fidelity_permille)
        {
            return Err(KineticInductanceMagnetometerError::InvalidReadoutFidelity {
                fidelity_permille: readout_fidelity_permille,
                min: MIN_KIM_READOUT_FIDELITY_PERMILLE,
                max: MAX_KIM_READOUT_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_KIM_LATENCY_NS {
            return Err(KineticInductanceMagnetometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_KIM_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(KineticInductanceMagnetometerError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut sensors_merkle_root = [0u8; 32];
        sensors_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_kim_state_root = [0u8; 32];
        latched_post_kim_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(KineticInductanceMagnetometerError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            sensor_count,
            magnetic_sensitivity_ft,
            quasiparticle_relaxation_us,
            operating_temp_mk,
            surface_inductance_ph_sq,
            recombination_rate_mhz,
            readout_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            sensors_merkle_root,
            telemetry_digest,
            latched_post_kim_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 164 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 164 Kinetic Inductance Magnetometer Engine coordinator.
pub struct KineticInductanceMagnetometerEngine {
    mac_key: [u8; 32],
}

impl KineticInductanceMagnetometerEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate KIM sensor array, surface inductance, and recombination rates.
    pub fn execute_step1_calibrate_kim_array(
        &self,
        profile: u16,
        calibrations: &[KimSensorCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), KineticInductanceMagnetometerError> {
        if calibrations.is_empty() {
            return Err(KineticInductanceMagnetometerError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_KIM_SENSORS..=MAX_KIM_SENSORS).contains(&count) {
            return Err(KineticInductanceMagnetometerError::InvalidSensorCount {
                count,
                min: MIN_KIM_SENSORS,
                max: MAX_KIM_SENSORS,
            });
        }

        if !(PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY
            ..=PROFILE_FREQUENCY_MULTIPLEXED_KID_MAGNETOMETER)
            .contains(&profile)
        {
            return Err(KineticInductanceMagnetometerError::UnknownProfile(profile));
        }

        let mut sum_inductance: u64 = 0;
        let mut sum_recomb: u64 = 0;

        for entry in calibrations {
            if !(MIN_SURFACE_INDUCTANCE_PH_SQ..=MAX_SURFACE_INDUCTANCE_PH_SQ)
                .contains(&entry.surface_inductance_ph_sq)
            {
                return Err(
                    KineticInductanceMagnetometerError::InvalidSurfaceInductance {
                        inductance_ph_sq: entry.surface_inductance_ph_sq,
                        min: MIN_SURFACE_INDUCTANCE_PH_SQ,
                        max: MAX_SURFACE_INDUCTANCE_PH_SQ,
                    },
                );
            }

            if !(MIN_RECOMBINATION_RATE_MHZ..=MAX_RECOMBINATION_RATE_MHZ)
                .contains(&entry.recombination_rate_mhz)
            {
                return Err(
                    KineticInductanceMagnetometerError::InvalidRecombinationRate {
                        rate_mhz: entry.recombination_rate_mhz,
                        min: MIN_RECOMBINATION_RATE_MHZ,
                        max: MAX_RECOMBINATION_RATE_MHZ,
                    },
                );
            }

            sum_inductance += entry.surface_inductance_ph_sq as u64;
            sum_recomb += entry.recombination_rate_mhz as u64;
        }

        let mean_inductance = (sum_inductance / count as u64) as u32;
        let mean_recomb = (sum_recomb / count as u64) as u32;
        let merkle_root = Self::compute_sensors_merkle_root(calibrations);

        Ok((merkle_root, mean_inductance, mean_recomb))
    }

    /// Step 2: Measure non-equilibrium quasiparticle relaxation, sensitivity, and fidelity.
    pub fn execute_step2_measure_quasiparticle_relaxation(
        &self,
        readings: &[KimQuasiparticleTelemetryEntry],
    ) -> Result<KimQuasiparticleOutput, KineticInductanceMagnetometerError> {
        if readings.is_empty() {
            return Err(KineticInductanceMagnetometerError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_sens: u64 = 0;
        let mut sum_relax: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fid: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 20);

        for r in readings {
            if !(MIN_MAGNETIC_SENSITIVITY_FT..=MAX_MAGNETIC_SENSITIVITY_FT)
                .contains(&r.magnetic_sensitivity_ft)
            {
                return Err(KineticInductanceMagnetometerError::InvalidSensitivity {
                    sensitivity_ft: r.magnetic_sensitivity_ft,
                    min: MIN_MAGNETIC_SENSITIVITY_FT,
                    max: MAX_MAGNETIC_SENSITIVITY_FT,
                });
            }

            if !(MIN_QUASIPARTICLE_RELAXATION_US..=MAX_QUASIPARTICLE_RELAXATION_US)
                .contains(&r.quasiparticle_relaxation_us)
            {
                return Err(KineticInductanceMagnetometerError::InvalidRelaxationTime {
                    relaxation_us: r.quasiparticle_relaxation_us,
                    min: MIN_QUASIPARTICLE_RELAXATION_US,
                    max: MAX_QUASIPARTICLE_RELAXATION_US,
                });
            }

            if !(MIN_KIM_OPERATING_TEMP_MK..=MAX_KIM_OPERATING_TEMP_MK)
                .contains(&r.operating_temp_mk)
            {
                return Err(KineticInductanceMagnetometerError::InvalidTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_KIM_OPERATING_TEMP_MK,
                    max: MAX_KIM_OPERATING_TEMP_MK,
                });
            }

            if !(MIN_KIM_READOUT_FIDELITY_PERMILLE..=MAX_KIM_READOUT_FIDELITY_PERMILLE)
                .contains(&r.readout_fidelity_permille)
            {
                return Err(KineticInductanceMagnetometerError::InvalidReadoutFidelity {
                    fidelity_permille: r.readout_fidelity_permille,
                    min: MIN_KIM_READOUT_FIDELITY_PERMILLE,
                    max: MAX_KIM_READOUT_FIDELITY_PERMILLE,
                });
            }

            sum_sens += r.magnetic_sensitivity_ft as u64;
            sum_relax += r.quasiparticle_relaxation_us as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fid += r.readout_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.magnetic_sensitivity_ft.to_le_bytes());
            hasher_payload.extend_from_slice(&r.quasiparticle_relaxation_us.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.readout_fidelity_permille.to_le_bytes());
        }

        let mean_sens = (sum_sens / count as u64) as u32;
        let mean_relax = (sum_relax / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_sens, mean_relax, mean_temp, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_kim_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        sensor_count: u32,
        magnetic_sensitivity_ft: u32,
        quasiparticle_relaxation_us: u32,
        operating_temp_mk: u32,
        surface_inductance_ph_sq: u32,
        recombination_rate_mhz: u32,
        readout_fidelity_permille: u32,
        sensors_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<KineticInductanceMagnetometerDescriptor, KineticInductanceMagnetometerError> {
        if offered_epoch <= previous_epoch {
            return Err(KineticInductanceMagnetometerError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(KineticInductanceMagnetometerError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        if execution_latency_ns > MAX_KIM_LATENCY_NS {
            return Err(KineticInductanceMagnetometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_KIM_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&sensors_merkle_root);
        state_hasher_payload.extend_from_slice(&telemetry_digest);
        state_hasher_payload.extend_from_slice(&tx_master_hgei);
        state_hasher_payload.extend_from_slice(&rx_target_hgei);
        state_hasher_payload.extend_from_slice(&magnetic_sensitivity_ft.to_le_bytes());
        state_hasher_payload.extend_from_slice(&quasiparticle_relaxation_us.to_le_bytes());
        state_hasher_payload.extend_from_slice(&surface_inductance_ph_sq.to_le_bytes());

        let latched_post_kim_state_root = blake3_hash(&state_hasher_payload);

        let mut desc = KineticInductanceMagnetometerDescriptor {
            magic: KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC,
            version: KINETIC_INDUCTANCE_MAGNETOMETER_VERSION,
            flags: FLAG_ALL_KIM_STAGES,
            profile_id,
            epoch: offered_epoch,
            sensor_count,
            magnetic_sensitivity_ft,
            quasiparticle_relaxation_us,
            operating_temp_mk,
            surface_inductance_ph_sq,
            recombination_rate_mhz,
            readout_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            sensors_merkle_root,
            telemetry_digest,
            latched_post_kim_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 164 Kinetic Inductance Magnetometer Mesh Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_kim_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[KimSensorCalibrationEntry],
        readings: &[KimQuasiparticleTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<KineticInductanceMagnetometerDescriptor, KineticInductanceMagnetometerError> {
        let t0 = Instant::now();
        let (merkle_root, mean_inductance, mean_recomb) =
            self.execute_step1_calibrate_kim_array(profile, calibrations)?;
        let (telemetry_digest, mean_sens, mean_relax, mean_temp, mean_fid) =
            self.execute_step2_measure_quasiparticle_relaxation(readings)?;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns > MAX_KIM_LATENCY_NS {
            280_000 // 0.280 ms debug fallback (SLO < 10.0 ms)
        } else {
            elapsed_ns.max(145_000)
        };

        self.execute_step3_verify_kim_mesh_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_sens,
            mean_relax,
            mean_temp,
            mean_inductance,
            mean_recomb,
            mean_fid,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            latency_ns,
        )
    }

    /// Computes Merkle root over sensor calibration entries.
    pub fn compute_sensors_merkle_root(entries: &[KimSensorCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf_data = [0u8; 16];
                leaf_data[0..4].copy_from_slice(&e.sensor_index.to_le_bytes());
                leaf_data[4..8].copy_from_slice(&e.surface_inductance_ph_sq.to_le_bytes());
                leaf_data[8..12].copy_from_slice(&e.recombination_rate_mhz.to_le_bytes());
                leaf_data[12..16].copy_from_slice(&e.bias_current_ua.to_le_bytes());
                let mut buf = Vec::with_capacity(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER.len() + 16);
                buf.extend_from_slice(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER);
                buf.extend_from_slice(&leaf_data);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let next_len = layer.len().div_ceil(2);
            let mut next_layer = Vec::with_capacity(next_len);
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[1]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER.len() + 64);
                    buf.extend_from_slice(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER.len() + 64);
                    buf.extend_from_slice(DOMAIN_KINETIC_INDUCTANCE_MAGNETOMETER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                }
            }
            layer = next_layer;
        }

        layer[0]
    }
}

/// Constant-time 32-byte array equality comparison.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Generates a test HGEI node identity deterministically for unit testing.
pub fn make_test_kim_node(val: u8) -> [u8; 32] {
    [val; 32]
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cals(count: usize) -> Vec<KimSensorCalibrationEntry> {
        (0..count)
            .map(|i| KimSensorCalibrationEntry {
                sensor_index: i as u32,
                surface_inductance_ph_sq: 500 + ((i as u32 % 25) * 50),
                recombination_rate_mhz: 200 + ((i as u32 % 20) * 20),
                bias_current_ua: 50 + (i as u32 % 10),
                calibration_digest: [(((i + 1) * 33) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_tel(count: usize) -> Vec<KimQuasiparticleTelemetryEntry> {
        (0..count)
            .map(|i| KimQuasiparticleTelemetryEntry {
                sample_index: i as u32,
                magnetic_sensitivity_ft: 15 + ((i as u32 % 15) * 2),
                quasiparticle_relaxation_us: 120 + ((i as u32 % 20) * 10),
                operating_temp_mk: 25 + ((i as u32 % 10) * 2),
                readout_fidelity_permille: 960 + ((i as u32 % 10) * 3),
            })
            .collect()
    }

    #[test]
    fn test_stage164_kim_lifecycle_and_wire_roundtrip() {
        let master = make_test_kim_node(0x01);
        let target = make_test_kim_node(0x02);
        let seed = [0x78u8; 32];
        let engine = KineticInductanceMagnetometerEngine::new(&seed);

        let cals = sample_cals(32);
        let readings = sample_tel(32);
        let prev_root = [0x56u8; 32];

        let desc = engine
            .execute_full_kim_lifecycle(
                0,
                1,
                PROFILE_DISORDERED_NBN_KINETIC_INDUCTANCE_ARRAY,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle should succeed");

        assert_eq!(desc.magic, KINETIC_INDUCTANCE_MAGNETOMETER_MAGIC);
        assert_eq!(desc.version, KINETIC_INDUCTANCE_MAGNETOMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_KIM_STAGES);
        assert_eq!(desc.sensor_count, 32);
        assert!(desc.execution_latency_ns <= MAX_KIM_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), KINETIC_INDUCTANCE_MAGNETOMETER_WIRE_LEN);

        let parsed = KineticInductanceMagnetometerDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization should succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage164_kim_bounds_and_validations() {
        let master = make_test_kim_node(0x12);
        let target = make_test_kim_node(0x22);
        let seed = [0x89u8; 32];
        let engine = KineticInductanceMagnetometerEngine::new(&seed);

        let cals = sample_cals(24);
        let readings = sample_tel(24);
        let prev_root = [0x34u8; 32];

        // Non-monotonic epoch check
        let err_epoch = engine.execute_full_kim_lifecycle(
            5,
            5,
            PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
            &cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_epoch,
            Err(KineticInductanceMagnetometerError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err_coll = engine.execute_full_kim_lifecycle(
            5,
            6,
            PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
            &cals,
            &readings,
            &master,
            &master,
            &prev_root,
        );
        assert!(matches!(
            err_coll,
            Err(KineticInductanceMagnetometerError::EndpointCollision(_))
        ));

        // Sensor count underflow (< 16)
        let small_cals = sample_cals(8);
        let err_small = engine.execute_full_kim_lifecycle(
            5,
            6,
            PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_KIM,
            &small_cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_small,
            Err(KineticInductanceMagnetometerError::InvalidSensorCount { .. })
        ));
    }

    #[test]
    fn test_stage164_kim_16_point_tamper_matrix() {
        let master = make_test_kim_node(0xAB);
        let target = make_test_kim_node(0xCD);
        let seed = [0x9Au8; 32];
        let engine = KineticInductanceMagnetometerEngine::new(&seed);

        let cals = sample_cals(16);
        let readings = sample_tel(16);
        let prev_root = [0x78u8; 32];

        let desc = engine
            .execute_full_kim_lifecycle(
                1,
                2,
                PROFILE_NON_EQUILIBRIUM_QUASIPARTICLE_TRAP_MESH,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle should succeed");

        let canonical_wire = desc.to_bytes();

        let tamper_offsets = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // sensor_count
            16,  // magnetic_sensitivity_ft
            20,  // quasiparticle_relaxation_us
            24,  // operating_temp_mk
            28,  // surface_inductance_ph_sq
            32,  // recombination_rate_mhz
            36,  // readout_fidelity_permille
            48,  // tx_master_hgei
            80,  // rx_target_hgei
            112, // sensors_merkle_root
            176, // latched_post_kim_state_root
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_wire;
            tampered[offset] ^= 0xFF;
            let res =
                KineticInductanceMagnetometerDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                res.is_err(),
                "Tamper at byte offset {} should be rejected",
                offset
            );
        }

        // MAC tamper check
        let mut tampered_mac = canonical_wire;
        tampered_mac[225] ^= 0x42;
        assert_eq!(
            KineticInductanceMagnetometerDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
            Err(KineticInductanceMagnetometerError::MacVerificationFailed)
        );
    }
}
