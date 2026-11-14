#![forbid(unsafe_code)]
//! # Stage 181: Spin-Exchange Relaxation-Free (SERF) Atomic Magnetometer & Sub-Femtotesla Biomagnetic Quantum Shielding Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-381: Spin-Exchange Relaxation-Free Atomic Magnetometry Interfaces
//! - ADR-412: Spin-Exchange Relaxation-Free (SERF) Atomic Magnetometer & Sub-Femtotesla Biomagnetic Quantum Shielding Mesh Engine (Stage 181)
//! - IETF draft-hyperii-core-protocol-03: Section 9.181 (Stage 181 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 181 SERF Atomic Magnetometer Wire Descriptor (`HSRF` in ASCII).
pub const SERF_MAGNETOMETER_MAGIC: [u8; 4] = [0x48, 0x53, 0x52, 0x46];

/// Wire protocol version for Stage 181 SERF Atomic Magnetometer Engine.
pub const SERF_MAGNETOMETER_VERSION: u8 = 1;

/// Exact wire length for Stage 181 Canonical Wire Descriptor (240 bytes).
pub const SERF_MAGNETOMETER_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_SERF_MAGNETOMETER_STR: &str = "HYPERII-V3-SERF-MAGNETOMETER-V1";

/// Alias for BLAKE3 domain separation context.
pub const SERF_MAGNETOMETER_MAC_DOMAIN_CTX: &str = DOMAIN_SERF_MAGNETOMETER_STR;

// ----------------------------------------------------------------------------
// SERF Atomic Magnetometer Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Potassium-39 (K-39) Ultra-High-Sensitivity Sub-Femtotesla SERF Array.
pub const PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF: u16 = 1;

/// Profile 2: Rubidium-87 (Rb-87) Multi-Channel Biomagnetic MEG Shielded Mesh.
pub const PROFILE_RUBIDIUM_87_MULTI_CHANNEL_BIOMAGNETIC_SERF: u16 = 2;

/// Profile 3: Cesium-133 (Cs-133) High-Bandwidth Geomagnetic Gradient Sensor.
pub const PROFILE_CESIUM_133_HIGH_BANDWIDTH_SERF_MAGNETOMETER: u16 = 3;

/// Profile 4: Hybrid Potassium-Rubidium (K-Rb) Spin-Exchange Dual-Species Cell.
pub const PROFILE_HYBRID_POTASSIUM_RUBIDIUM_SPIN_EXCHANGE_CELL: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Alkali vapor cells, cell temperature, T2 relaxation, and optical pumping calibrated.
pub const FLAG_SERF_CELLS_CALIBRATED: u8 = 0x01;

/// Step 2: Magnetic sensitivity, residual bias field, and Faraday rotation angle measured.
pub const FLAG_SERF_MAGNETOMETRY_MEASURED: u8 = 0x02;

/// Step 3: SERF magnetometer post-state root latched with monotonic epoch progression.
pub const FLAG_SERF_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_SERF_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_SERF_STAGES: u8 = FLAG_SERF_CELLS_CALIBRATED
    | FLAG_SERF_MAGNETOMETRY_MEASURED
    | FLAG_SERF_STATE_LATCHED
    | FLAG_SERF_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated alkali vapor cells / sensor channels (1).
pub const MIN_SERF_VAPOR_CELLS: u32 = 1;
/// Maximum evaluated alkali vapor cells / sensor channels (4,096).
pub const MAX_SERF_VAPOR_CELLS: u32 = 4_096;

/// Minimum alkali vapor cell heating temperature in Celsius (100 °C).
pub const MIN_CELL_TEMPERATURE_CELSIUS: u32 = 100;
/// Maximum alkali vapor cell heating temperature in Celsius (250 °C).
pub const MAX_CELL_TEMPERATURE_CELSIUS: u32 = 250;

/// Minimum magnetic field noise sensitivity in fT/√Hz (1 fT/√Hz).
pub const MIN_MAGNETIC_SENSITIVITY_FT_RT_HZ: u32 = 1;
/// Maximum magnetic field noise sensitivity in fT/√Hz (1,000 fT/√Hz = 1 pT/√Hz).
pub const MAX_MAGNETIC_SENSITIVITY_FT_RT_HZ: u32 = 1_000;

/// Minimum residual magnetic bias field in pT (1 pT).
pub const MIN_RESIDUAL_BIAS_FIELD_PT: u32 = 1;
/// Maximum residual magnetic bias field in pT (50,000 pT = 50 nT).
pub const MAX_RESIDUAL_BIAS_FIELD_PT: u32 = 50_000;

/// Minimum transverse spin relaxation time T2 in ms (10 ms).
pub const MIN_TRANSVERSE_RELAXATION_T2_MS: u32 = 10;
/// Maximum transverse spin relaxation time T2 in ms (5,000 ms = 5.0 s).
pub const MAX_TRANSVERSE_RELAXATION_T2_MS: u32 = 5_000;

/// Minimum optical pumping circular polarization in permille (800 ‰ = 80.0%).
pub const MIN_PUMPING_POLARIZATION_PERMILLE: u32 = 800;
/// Maximum optical pumping circular polarization in permille (1,000 ‰ = 100.0%).
pub const MAX_PUMPING_POLARIZATION_PERMILLE: u32 = 1_000;

/// Minimum probe beam Faraday optical rotation angle in µrad (10 µrad).
pub const MIN_OPTICAL_ROTATION_URAD: u32 = 10;
/// Maximum probe beam Faraday optical rotation angle in µrad (100,000 µrad = 100 mrad).
pub const MAX_OPTICAL_ROTATION_URAD: u32 = 100_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_SERF_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual alkali vapor cell channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerfCellCalibrationEntry {
    /// Sensor channel / cell index (0..=4095).
    pub cell_index: u32,
    /// Cell operating temperature in Celsius (100..=250 °C).
    pub cell_temperature_celsius: u32,
    /// Measured transverse spin relaxation time T2 in ms (10..=5,000 ms).
    pub transverse_relaxation_t2_ms: u32,
    /// Optical pumping circular polarization degree in permille (800..=1,000 ‰).
    pub pumping_polarization_permille: u32,
}

/// Telemetry measurement record for SERF magnetic sensing and optical rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerfTelemetryEntry {
    /// Sensor channel / cell index.
    pub cell_index: u32,
    /// Magnetic sensitivity spectral density in fT/√Hz (1..=1,000 fT/√Hz).
    pub magnetic_sensitivity_ft_rt_hz: u32,
    /// Residual uncompensated bias magnetic field in pT (1..=50,000 pT).
    pub residual_bias_field_pt: u32,
    /// Faraday optical rotation angle in µrad (10..=100,000 µrad).
    pub optical_rotation_angle_urad: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_sensitivity, mean_bias_field, mean_rotation_angle).
pub type SerfTelemetryOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 181 SERF Atomic Magnetometer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SerfMagnetometerDescriptor {
    /// Magic header bytes (`HSRF` = `[0x48, 0x53, 0x52, 0x46]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected SERF magnetometer profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated alkali vapor cell count (1..=4,096).
    pub vapor_cell_count: u32,
    /// Mean vapor cell heating temperature in Celsius.
    pub cell_temperature_celsius: u32,
    /// Mean magnetic field sensitivity in fT/√Hz.
    pub magnetic_sensitivity_ft_rt_hz: u32,
    /// Mean residual bias field in pT.
    pub residual_bias_field_pt: u32,
    /// Mean transverse spin relaxation time T2 in ms.
    pub transverse_relaxation_t2_ms: u32,
    /// Mean optical pumping polarization in permille.
    pub pumping_polarization_permille: u32,
    /// Mean probe beam Faraday optical rotation angle in µrad.
    pub optical_rotation_angle_urad: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all cell calibration records (32 bytes).
    pub serf_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over SERF magnetic measurements and optical rotation (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after SERF magnetic attestation (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

impl SerfMagnetometerDescriptor {
    /// Serializes this descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; SERF_MAGNETOMETER_WIRE_LEN] {
        let mut buf = [0u8; SERF_MAGNETOMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.vapor_cell_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.cell_temperature_celsius.to_le_bytes());
        buf[20..24].copy_from_slice(&self.magnetic_sensitivity_ft_rt_hz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.residual_bias_field_pt.to_le_bytes());
        buf[28..32].copy_from_slice(&self.transverse_relaxation_t2_ms.to_le_bytes());
        buf[32..36].copy_from_slice(&self.pumping_polarization_permille.to_le_bytes());
        buf[36..40].copy_from_slice(&self.optical_rotation_angle_urad.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.serf_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Computes the keyed BLAKE3 MAC over bytes 0..208 using the provided auth key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(auth_key, &wire[0..208])
    }

    /// Deserializes and validates a 240-byte canonical wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SerfMagnetometerError> {
        if bytes.len() != SERF_MAGNETOMETER_WIRE_LEN {
            return Err(SerfMagnetometerError::InvalidWireLength {
                expected: SERF_MAGNETOMETER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SERF_MAGNETOMETER_MAGIC {
            return Err(SerfMagnetometerError::InvalidMagic {
                expected: SERF_MAGNETOMETER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SERF_MAGNETOMETER_VERSION {
            return Err(SerfMagnetometerError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SERF_STAGES {
            return Err(SerfMagnetometerError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SerfMagnetometerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let vapor_cell_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SERF_VAPOR_CELLS..=MAX_SERF_VAPOR_CELLS).contains(&vapor_cell_count) {
            return Err(SerfMagnetometerError::CellCountOutOfBounds {
                count: vapor_cell_count,
            });
        }

        let cell_temperature_celsius =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CELL_TEMPERATURE_CELSIUS..=MAX_CELL_TEMPERATURE_CELSIUS)
            .contains(&cell_temperature_celsius)
        {
            return Err(SerfMagnetometerError::CellTemperatureOutOfBounds {
                temp_c: cell_temperature_celsius,
            });
        }

        let magnetic_sensitivity_ft_rt_hz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MAGNETIC_SENSITIVITY_FT_RT_HZ..=MAX_MAGNETIC_SENSITIVITY_FT_RT_HZ)
            .contains(&magnetic_sensitivity_ft_rt_hz)
        {
            return Err(SerfMagnetometerError::MagneticSensitivityOutOfBounds {
                sensitivity: magnetic_sensitivity_ft_rt_hz,
            });
        }

        let residual_bias_field_pt =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RESIDUAL_BIAS_FIELD_PT..=MAX_RESIDUAL_BIAS_FIELD_PT)
            .contains(&residual_bias_field_pt)
        {
            return Err(SerfMagnetometerError::ResidualBiasFieldOutOfBounds {
                bias_pt: residual_bias_field_pt,
            });
        }

        let transverse_relaxation_t2_ms =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_TRANSVERSE_RELAXATION_T2_MS..=MAX_TRANSVERSE_RELAXATION_T2_MS)
            .contains(&transverse_relaxation_t2_ms)
        {
            return Err(SerfMagnetometerError::RelaxationT2OutOfBounds {
                t2_ms: transverse_relaxation_t2_ms,
            });
        }

        let pumping_polarization_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_PUMPING_POLARIZATION_PERMILLE..=MAX_PUMPING_POLARIZATION_PERMILLE)
            .contains(&pumping_polarization_permille)
        {
            return Err(SerfMagnetometerError::PumpingPolarizationOutOfBounds {
                polarization: pumping_polarization_permille,
            });
        }

        let optical_rotation_angle_urad =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OPTICAL_ROTATION_URAD..=MAX_OPTICAL_ROTATION_URAD)
            .contains(&optical_rotation_angle_urad)
        {
            return Err(SerfMagnetometerError::OpticalRotationOutOfBounds {
                rotation_urad: optical_rotation_angle_urad,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SERF_LATENCY_NS {
            return Err(SerfMagnetometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SerfMagnetometerError::EndpointIdentityCollision);
        }

        let mut serf_calibration_merkle_root = [0u8; 32];
        serf_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            vapor_cell_count,
            cell_temperature_celsius,
            magnetic_sensitivity_ft_rt_hz,
            residual_bias_field_pt,
            transverse_relaxation_t2_ms,
            pumping_polarization_permille,
            optical_rotation_angle_urad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            serf_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SerfMagnetometerError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 181 ERROR DEFINITIONS
// ============================================================================

/// Error conditions encountered during Stage 181 SERF Atomic Magnetometer execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerfMagnetometerError {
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
    CellCountOutOfBounds {
        count: u32,
    },
    CellTemperatureOutOfBounds {
        temp_c: u32,
    },
    MagneticSensitivityOutOfBounds {
        sensitivity: u32,
    },
    ResidualBiasFieldOutOfBounds {
        bias_pt: u32,
    },
    RelaxationT2OutOfBounds {
        t2_ms: u32,
    },
    PumpingPolarizationOutOfBounds {
        polarization: u32,
    },
    OpticalRotationOutOfBounds {
        rotation_urad: u32,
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

impl fmt::Display for SerfMagnetometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid magic header: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SERF version: {version}")
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(f, "Incomplete lifecycle flags: {flags:#04x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SERF profile ID: {profile_id}")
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
            Self::CellCountOutOfBounds { count } => {
                write!(f, "Vapor cell count out of bounds: {count}")
            }
            Self::CellTemperatureOutOfBounds { temp_c } => {
                write!(f, "Cell temperature out of bounds: {temp_c} °C")
            }
            Self::MagneticSensitivityOutOfBounds { sensitivity } => {
                write!(
                    f,
                    "Magnetic sensitivity out of bounds: {sensitivity} fT/√Hz"
                )
            }
            Self::ResidualBiasFieldOutOfBounds { bias_pt } => {
                write!(f, "Residual bias field out of bounds: {bias_pt} pT")
            }
            Self::RelaxationT2OutOfBounds { t2_ms } => {
                write!(f, "Transverse relaxation T2 out of bounds: {t2_ms} ms")
            }
            Self::PumpingPolarizationOutOfBounds { polarization } => {
                write!(
                    f,
                    "Optical pumping polarization out of bounds: {polarization} ‰"
                )
            }
            Self::OpticalRotationOutOfBounds { rotation_urad } => {
                write!(
                    f,
                    "Faraday optical rotation out of bounds: {rotation_urad} µrad"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Calibration entries vector cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Telemetry entries vector cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Entry count mismatch: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Transmitter and receiver HGEI identities must be disjoint"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "Latency budget exceeded: {latency_ns} ns > {MAX_SERF_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload tampered")
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid lifecycle order: expected flag {expected_flag:#04x}, current={current_flags:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for SerfMagnetometerError {}

// ============================================================================
// STAGE 181 ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 181 SERF Atomic Magnetometer Engine.
#[derive(Debug)]
pub struct SerfMagnetometerEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    vapor_cell_count: u32,
    mean_temp_c: u32,
    mean_t2_ms: u32,
    mean_pumping_polarization: u32,
    mean_sensitivity_ft_rt_hz: u32,
    mean_residual_bias_pt: u32,
    mean_optical_rotation_urad: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl SerfMagnetometerEngine {
    /// Creates a new engine initialized at the specified baseline epoch.
    pub fn new(baseline_epoch: u32) -> Self {
        Self {
            current_epoch: baseline_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            vapor_cell_count: 0,
            mean_temp_c: 0,
            mean_t2_ms: 0,
            mean_pumping_polarization: 0,
            mean_sensitivity_ft_rt_hz: 0,
            mean_residual_bias_pt: 0,
            mean_optical_rotation_urad: 0,
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets an explicit authentication key override for test reproducibility.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate vapor cells, temperature, relaxation T2, and optical pumping.
    pub fn step1_calibrate_cells(
        &mut self,
        profile_id: u16,
        calibrations: &[SerfCellCalibrationEntry],
    ) -> Result<[u8; 32], SerfMagnetometerError> {
        self.start_time = Instant::now();

        if !(1..=4).contains(&profile_id) {
            return Err(SerfMagnetometerError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(SerfMagnetometerError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_SERF_VAPOR_CELLS as usize {
            return Err(SerfMagnetometerError::CellCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_temp: u64 = 0;
        let mut sum_t2: u64 = 0;
        let mut sum_pol: u64 = 0;

        for (idx, entry) in calibrations.iter().enumerate() {
            if entry.cell_index != idx as u32 {
                return Err(SerfMagnetometerError::CellCountOutOfBounds {
                    count: entry.cell_index,
                });
            }
            if !(MIN_CELL_TEMPERATURE_CELSIUS..=MAX_CELL_TEMPERATURE_CELSIUS)
                .contains(&entry.cell_temperature_celsius)
            {
                return Err(SerfMagnetometerError::CellTemperatureOutOfBounds {
                    temp_c: entry.cell_temperature_celsius,
                });
            }
            if !(MIN_TRANSVERSE_RELAXATION_T2_MS..=MAX_TRANSVERSE_RELAXATION_T2_MS)
                .contains(&entry.transverse_relaxation_t2_ms)
            {
                return Err(SerfMagnetometerError::RelaxationT2OutOfBounds {
                    t2_ms: entry.transverse_relaxation_t2_ms,
                });
            }
            if !(MIN_PUMPING_POLARIZATION_PERMILLE..=MAX_PUMPING_POLARIZATION_PERMILLE)
                .contains(&entry.pumping_polarization_permille)
            {
                return Err(SerfMagnetometerError::PumpingPolarizationOutOfBounds {
                    polarization: entry.pumping_polarization_permille,
                });
            }

            sum_temp += entry.cell_temperature_celsius as u64;
            sum_t2 += entry.transverse_relaxation_t2_ms as u64;
            sum_pol += entry.pumping_polarization_permille as u64;
        }

        let n = calibrations.len() as u64;
        self.profile_id = profile_id;
        self.vapor_cell_count = calibrations.len() as u32;
        self.mean_temp_c = (sum_temp / n) as u32;
        self.mean_t2_ms = (sum_t2 / n) as u32;
        self.mean_pumping_polarization = (sum_pol / n) as u32;

        let root = compute_serf_calibration_merkle_root(calibrations);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_SERF_CELLS_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure SERF magnetic sensitivity, residual bias field, and Faraday optical rotation.
    pub fn step2_measure_magnetic_telemetry(
        &mut self,
        telemetry: &[SerfTelemetryEntry],
    ) -> Result<SerfTelemetryOutput, SerfMagnetometerError> {
        if self.lifecycle_flags & FLAG_SERF_CELLS_CALIBRATED == 0 {
            return Err(SerfMagnetometerError::InvalidLifecycleOrder {
                expected_flag: FLAG_SERF_CELLS_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SerfMagnetometerError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.vapor_cell_count as usize {
            return Err(SerfMagnetometerError::MismatchedEntryCount {
                cal_count: self.vapor_cell_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_sens: u64 = 0;
        let mut sum_bias: u64 = 0;
        let mut sum_rot: u64 = 0;

        for (idx, entry) in telemetry.iter().enumerate() {
            if entry.cell_index != idx as u32 {
                return Err(SerfMagnetometerError::CellCountOutOfBounds {
                    count: entry.cell_index,
                });
            }
            if !(MIN_MAGNETIC_SENSITIVITY_FT_RT_HZ..=MAX_MAGNETIC_SENSITIVITY_FT_RT_HZ)
                .contains(&entry.magnetic_sensitivity_ft_rt_hz)
            {
                return Err(SerfMagnetometerError::MagneticSensitivityOutOfBounds {
                    sensitivity: entry.magnetic_sensitivity_ft_rt_hz,
                });
            }
            if !(MIN_RESIDUAL_BIAS_FIELD_PT..=MAX_RESIDUAL_BIAS_FIELD_PT)
                .contains(&entry.residual_bias_field_pt)
            {
                return Err(SerfMagnetometerError::ResidualBiasFieldOutOfBounds {
                    bias_pt: entry.residual_bias_field_pt,
                });
            }
            if !(MIN_OPTICAL_ROTATION_URAD..=MAX_OPTICAL_ROTATION_URAD)
                .contains(&entry.optical_rotation_angle_urad)
            {
                return Err(SerfMagnetometerError::OpticalRotationOutOfBounds {
                    rotation_urad: entry.optical_rotation_angle_urad,
                });
            }

            sum_sens += entry.magnetic_sensitivity_ft_rt_hz as u64;
            sum_bias += entry.residual_bias_field_pt as u64;
            sum_rot += entry.optical_rotation_angle_urad as u64;
        }

        let n = telemetry.len() as u64;
        let mean_sens = (sum_sens / n) as u32;
        let mean_bias = (sum_bias / n) as u32;
        let mean_rot = (sum_rot / n) as u32;

        self.mean_sensitivity_ft_rt_hz = mean_sens;
        self.mean_residual_bias_pt = mean_bias;
        self.mean_optical_rotation_urad = mean_rot;

        let digest = compute_serf_telemetry_digest(telemetry);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SERF_MAGNETOMETRY_MEASURED;

        Ok((digest, mean_sens, mean_bias, mean_rot))
    }

    /// Step 3: Latch SERF magnetometer state, monotonic epoch, and seal 240-byte descriptor.
    pub fn step3_latch_serf_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SerfMagnetometerDescriptor, [u8; SERF_MAGNETOMETER_WIRE_LEN]), SerfMagnetometerError>
    {
        if self.lifecycle_flags & FLAG_SERF_MAGNETOMETRY_MEASURED == 0 {
            return Err(SerfMagnetometerError::InvalidLifecycleOrder {
                expected_flag: FLAG_SERF_MAGNETOMETRY_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(SerfMagnetometerError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(SerfMagnetometerError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_SERF_LATENCY_NS {
            return Err(SerfMagnetometerError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        // Post-state root synthesis
        let mut state_input = Vec::with_capacity(160);
        state_input.extend_from_slice(&self.calibration_merkle_root);
        state_input.extend_from_slice(&self.telemetry_digest);
        state_input.extend_from_slice(&target_epoch.to_le_bytes());
        state_input.extend_from_slice(tx_master);
        state_input.extend_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&state_input);

        self.lifecycle_flags |= FLAG_SERF_STATE_LATCHED | FLAG_SERF_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        // Assembly of descriptor slice (0..208)
        let mut wire = [0u8; SERF_MAGNETOMETER_WIRE_LEN];
        wire[0..4].copy_from_slice(&SERF_MAGNETOMETER_MAGIC);
        wire[4] = SERF_MAGNETOMETER_VERSION;
        wire[5] = self.lifecycle_flags;
        wire[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        wire[8..12].copy_from_slice(&target_epoch.to_le_bytes());
        wire[12..16].copy_from_slice(&self.vapor_cell_count.to_le_bytes());
        wire[16..20].copy_from_slice(&self.mean_temp_c.to_le_bytes());
        wire[20..24].copy_from_slice(&self.mean_sensitivity_ft_rt_hz.to_le_bytes());
        wire[24..28].copy_from_slice(&self.mean_residual_bias_pt.to_le_bytes());
        wire[28..32].copy_from_slice(&self.mean_t2_ms.to_le_bytes());
        wire[32..36].copy_from_slice(&self.mean_pumping_polarization.to_le_bytes());
        wire[36..40].copy_from_slice(&self.mean_optical_rotation_urad.to_le_bytes());
        wire[40..48].copy_from_slice(&elapsed_ns.to_le_bytes());
        wire[48..80].copy_from_slice(tx_master);
        wire[80..112].copy_from_slice(rx_target);
        wire[112..144].copy_from_slice(&self.calibration_merkle_root);
        wire[144..176].copy_from_slice(&self.telemetry_digest);
        wire[176..208].copy_from_slice(&latched_post_state_root);

        let mut descriptor = SerfMagnetometerDescriptor {
            magic: SERF_MAGNETOMETER_MAGIC,
            version: SERF_MAGNETOMETER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            vapor_cell_count: self.vapor_cell_count,
            cell_temperature_celsius: self.mean_temp_c,
            magnetic_sensitivity_ft_rt_hz: self.mean_sensitivity_ft_rt_hz,
            residual_bias_field_pt: self.mean_residual_bias_pt,
            transverse_relaxation_t2_ms: self.mean_t2_ms,
            pumping_polarization_permille: self.mean_pumping_polarization,
            optical_rotation_angle_urad: self.mean_optical_rotation_urad,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            serf_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = descriptor.compute_mac(&self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_serf_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[SerfCellCalibrationEntry],
        telemetry: &[SerfTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SerfMagnetometerDescriptor, [u8; SERF_MAGNETOMETER_WIRE_LEN]), SerfMagnetometerError>
    {
        self.step1_calibrate_cells(profile_id, calibrations)?;
        self.step2_measure_magnetic_telemetry(telemetry)?;
        self.step3_latch_serf_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// HELPER FUNCTIONS & MERKLE COMPUTATION
// ============================================================================

/// Computes the cryptographic Merkle root over all SERF cell calibration entries.
pub fn compute_serf_calibration_merkle_root(entries: &[SerfCellCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.cell_index.to_le_bytes());
            buf[4..8].copy_from_slice(&e.cell_temperature_celsius.to_le_bytes());
            buf[8..12].copy_from_slice(&e.transverse_relaxation_t2_ms.to_le_bytes());
            buf[12..16].copy_from_slice(&e.pumping_polarization_permille.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&combined));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current_hashes = next_level;
    }
    current_hashes[0]
}

/// Computes the cryptographic digest over all SERF telemetry entries.
pub fn compute_serf_telemetry_digest(entries: &[SerfTelemetryEntry]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(entries.len() * 16);
    for e in entries {
        payload.extend_from_slice(&e.cell_index.to_le_bytes());
        payload.extend_from_slice(&e.magnetic_sensitivity_ft_rt_hz.to_le_bytes());
        payload.extend_from_slice(&e.residual_bias_field_pt.to_le_bytes());
        payload.extend_from_slice(&e.optical_rotation_angle_urad.to_le_bytes());
    }
    blake3_hash(&payload)
}

/// Helper generating deterministic node test HGEI identity keys.
pub fn make_test_serf_node(seed: u8) -> [u8; 32] {
    let mut key = [seed; 32];
    key[0] = seed ^ 0xA5;
    key[31] = seed ^ 0x5A;
    key
}

/// Computes the keyed BLAKE3 MAC over bytes 0..208 for a SERF descriptor.
pub fn compute_serf_magnetometer_mac(
    desc: &SerfMagnetometerDescriptor,
    key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(key)
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_serf_magnetometer_full_lifecycle_and_wire_roundtrip() {
        let origin = make_test_serf_node(0x11);
        let dest = make_test_serf_node(0x22);
        let mut engine = SerfMagnetometerEngine::new(0);

        let mut cals = Vec::new();
        let mut telemetry = Vec::new();

        for i in 0..16 {
            cals.push(SerfCellCalibrationEntry {
                cell_index: i,
                cell_temperature_celsius: 180 + (i % 20),
                transverse_relaxation_t2_ms: 100 + (i % 50) * 10,
                pumping_polarization_permille: 950 + (i % 5) * 10,
            });
            telemetry.push(SerfTelemetryEntry {
                cell_index: i,
                magnetic_sensitivity_ft_rt_hz: 5 + (i % 10),
                residual_bias_field_pt: 100 + (i % 50) * 10,
                optical_rotation_angle_urad: 1_000 + (i % 20) * 50,
            });
        }

        let (desc, wire) = engine
            .execute_full_serf_lifecycle(
                PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
                &cals,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("SERF lifecycle failed");

        assert_eq!(desc.magic, SERF_MAGNETOMETER_MAGIC);
        assert_eq!(desc.version, SERF_MAGNETOMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SERF_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.vapor_cell_count, 16);
        assert_eq!(desc.tx_master_hgei, origin);
        assert_eq!(desc.rx_target_hgei, dest);
        assert!(desc.execution_latency_ns <= MAX_SERF_LATENCY_NS);

        let decoded = SerfMagnetometerDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_serf_magnetometer_bounds_and_validations() {
        let origin = make_test_serf_node(0x33);
        let dest = make_test_serf_node(0x44);
        let mut engine = SerfMagnetometerEngine::new(10);

        // 1. Invalid profile ID
        let res = engine.step1_calibrate_cells(99, &[]);
        assert!(matches!(
            res,
            Err(SerfMagnetometerError::InvalidProfileId { .. })
        ));

        // 2. Empty calibration entries
        let res =
            engine.step1_calibrate_cells(PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF, &[]);
        assert!(matches!(
            res,
            Err(SerfMagnetometerError::EmptyCalibrationEntries)
        ));

        // 3. Temperature out of bounds
        let bad_cal = vec![SerfCellCalibrationEntry {
            cell_index: 0,
            cell_temperature_celsius: 50, // < MIN_CELL_TEMPERATURE_CELSIUS (100)
            transverse_relaxation_t2_ms: 100,
            pumping_polarization_permille: 900,
        }];
        let res = engine
            .step1_calibrate_cells(PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF, &bad_cal);
        assert!(matches!(
            res,
            Err(SerfMagnetometerError::CellTemperatureOutOfBounds { .. })
        ));

        // 4. Non-monotonic epoch progression
        let valid_cal = vec![SerfCellCalibrationEntry {
            cell_index: 0,
            cell_temperature_celsius: 180,
            transverse_relaxation_t2_ms: 100,
            pumping_polarization_permille: 900,
        }];
        let valid_telemetry = vec![SerfTelemetryEntry {
            cell_index: 0,
            magnetic_sensitivity_ft_rt_hz: 5,
            residual_bias_field_pt: 100,
            optical_rotation_angle_urad: 1_000,
        }];
        engine
            .step1_calibrate_cells(PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF, &valid_cal)
            .unwrap();
        engine
            .step2_measure_magnetic_telemetry(&valid_telemetry)
            .unwrap();

        let epoch_res = engine.step3_latch_serf_state(10, &origin, &dest); // proposed <= last (10 <= 10)
        assert!(matches!(
            epoch_res,
            Err(SerfMagnetometerError::NonMonotonicEpoch { .. })
        ));

        // 5. Endpoint identity collision
        let collision_res = engine.step3_latch_serf_state(11, &origin, &origin);
        assert!(matches!(
            collision_res,
            Err(SerfMagnetometerError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_serf_magnetometer_16_point_tamper_matrix() {
        let origin = make_test_serf_node(0x55);
        let dest = make_test_serf_node(0x66);
        let mut engine = SerfMagnetometerEngine::new(0);

        let cal = vec![SerfCellCalibrationEntry {
            cell_index: 0,
            cell_temperature_celsius: 180,
            transverse_relaxation_t2_ms: 200,
            pumping_polarization_permille: 950,
        }];
        let telemetry = vec![SerfTelemetryEntry {
            cell_index: 0,
            magnetic_sensitivity_ft_rt_hz: 2,
            residual_bias_field_pt: 50,
            optical_rotation_angle_urad: 2_000,
        }];

        let (_desc, wire) = engine
            .execute_full_serf_lifecycle(
                PROFILE_POTASSIUM_39_ULTRA_HIGH_SENSITIVITY_SERF,
                &cal,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("Lifecycle failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = SerfMagnetometerDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
