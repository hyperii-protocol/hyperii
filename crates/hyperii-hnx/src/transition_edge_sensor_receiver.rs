#![forbid(unsafe_code)]
//! # Stage 170: Cryogenic Sub-Kelvin Transition-Edge Sensor (TES) Microcalorimeter & Photon-Number-Resolving Quantum Receiver Mesh Engine
//!
//! Master Specification Chapter 3, 154, Table 13.5 (`CONF-152`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).
//!
//! Provides verifiable cryogenic superconducting transition-edge sensor (TES) microcalorimetry,
//! ultra-high energy resolution spectroscopy, and photon-number-resolving (PNR) quantum detection across
//! sub-Kelvin quantum network receiver meshes. Enforces Tungsten (W), Titanium/Gold (Ti/Au) proximity
//! bilayer, Molybdenum/Copper (Mo/Cu) microcalorimeter, and frequency-multiplexed SQUID array profiles,
//! critical transition temperature ($T_c \in 10..=2{,}000\text{ mK}$), constant voltage bias ($1..=10{,}000\text{ \mu A}$),
//! energy resolution ($\Delta E_{FWHM} \in 1..=5{,}000\text{ centi-eV}$ = $0.01..=50.00\text{ eV}$),
//! thermal recovery time constant ($1..=10{,}000\text{ \mu s}$), operating bath temperatures ($5..=1{,}500\text{ mK}$),
//! strictly monotonic epoch progression, and canonical 240-byte wire descriptors (`HTES`) authenticated under
//! domain `HYPERII-V3-TRANSITION-EDGE-SENSOR-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 170 Transition-Edge Sensor Receiver.
pub const DOMAIN_TRANSITION_EDGE_SENSOR_STR: &str = "HYPERII-V3-TRANSITION-EDGE-SENSOR-V1";

/// Domain separation byte slice.
pub const DOMAIN_TRANSITION_EDGE_SENSOR: &[u8] = b"HYPERII-V3-TRANSITION-EDGE-SENSOR-V1";

/// 4-byte wire magic header bytes `HTES` (`[0x48, 0x54, 0x45, 0x53]`).
pub const TRANSITION_EDGE_SENSOR_MAGIC: [u8; 4] = [0x48, 0x54, 0x45, 0x53];

/// Canonical wire length for `TransitionEdgeSensorDescriptor` (240 bytes).
pub const TRANSITION_EDGE_SENSOR_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const TRANSITION_EDGE_SENSOR_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Tungsten (W) Optical Single-Photon Transition-Edge Sensor.
pub const PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES: u16 = 1;

/// Profile 2: Titanium/Gold (Ti/Au) Proximity Bilayer Quantum Calorimeter.
pub const PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES: u16 = 2;

/// Profile 3: Molybdenum/Copper (Mo/Cu) High-Energy Microcalorimeter.
pub const PROFILE_MOLYBDENUM_COPPER_BIPOLAR_MICROCALORIMETER_TES: u16 = 3;

/// Profile 4: Frequency-Multiplexed SQUID Readout TES Focal Plane Array.
pub const PROFILE_FREQUENCY_MULTIPLEXED_SQUID_TES_FOCAL_PLANE_ARRAY: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: TES channels, transition temperature Tc, and bias currents calibrated.
pub const FLAG_TES_CHANNELS_CALIBRATED: u8 = 0x01;

/// Step 2: Energy resolution, thermal time constant, and PNR fidelity measured.
pub const FLAG_TES_ENERGY_RESOLUTION_MEASURED: u8 = 0x02;

/// Step 3: TES post-state root latched with monotonic epoch progression.
pub const FLAG_TES_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_TES_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_TES_STAGES: u8 = FLAG_TES_CHANNELS_CALIBRATED
    | FLAG_TES_ENERGY_RESOLUTION_MEASURED
    | FLAG_TES_STATE_LATCHED
    | FLAG_TES_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated detector channels (1).
pub const MIN_TES_SENSOR_CHANNELS: u32 = 1;
/// Maximum evaluated detector channels (4096).
pub const MAX_TES_SENSOR_CHANNELS: u32 = 4096;

/// Minimum transition temperature in mK (10 mK).
pub const MIN_TES_TRANSITION_TEMP_MK: u32 = 10;
/// Maximum transition temperature in mK (2,000 mK = 2.0 K).
pub const MAX_TES_TRANSITION_TEMP_MK: u32 = 2_000;

/// Minimum detector bias current in µA (1 µA).
pub const MIN_TES_BIAS_CURRENT_UA: u32 = 1;
/// Maximum detector bias current in µA (10,000 µA = 10 mA).
pub const MAX_TES_BIAS_CURRENT_UA: u32 = 10_000;

/// Minimum energy resolution in centi-eV (1 = 0.01 eV).
pub const MIN_TES_ENERGY_RESOLUTION_CENTI_EV: u32 = 1;
/// Maximum energy resolution in centi-eV (5,000 = 50.00 eV).
pub const MAX_TES_ENERGY_RESOLUTION_CENTI_EV: u32 = 5_000;

/// Minimum thermal recovery time constant in µs (1 µs).
pub const MIN_TES_TIME_CONSTANT_US: u32 = 1;
/// Maximum thermal recovery time constant in µs (10,000 µs = 10 ms).
pub const MAX_TES_TIME_CONSTANT_US: u32 = 10_000;

/// Minimum bath operating temperature in mK (5 mK).
pub const MIN_TES_OPERATING_TEMP_MK: u32 = 5;
/// Maximum bath operating temperature in mK (1,500 mK = 1.5 K).
pub const MAX_TES_OPERATING_TEMP_MK: u32 = 1_500;

/// Minimum photon-number-resolving (PNR) fidelity in permille (800 = 80.0%).
pub const MIN_TES_PNR_FIDELITY_PERMILLE: u32 = 800;
/// Maximum photon-number-resolving (PNR) fidelity in permille (999 = 99.9%).
pub const MAX_TES_PNR_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_TES_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual TES detector channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TesChannelCalibrationEntry {
    /// Channel index (0..=4095).
    pub channel_index: u32,
    /// Critical transition temperature Tc in mK.
    pub transition_temp_mk: u32,
    /// Constant voltage/current bias in µA.
    pub bias_current_ua: u32,
    /// Normal-state resistance in milli-ohms.
    pub normal_resistance_mohm: u32,
}

/// Telemetry measurement record for energy resolution and PNR fidelity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TesResolutionTelemetryEntry {
    /// Channel index.
    pub channel_index: u32,
    /// Energy resolution FWHM in centi-eV.
    pub energy_resolution_centi_ev: u32,
    /// Thermal recovery time constant in µs.
    pub time_constant_us: u32,
    /// Cryogenic bath operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Photon-number-resolving quantum fidelity in permille.
    pub pnr_fidelity_permille: u32,
}

/// Output of step 2 resolution measurement: (telemetry_digest, mean_fwhm, mean_tau, mean_temp, mean_fidelity).
pub type TesResolutionOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 170 Transition-Edge Sensor Receiver Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionEdgeSensorDescriptor {
    /// Magic header bytes (`HTES` = `[0x48, 0x54, 0x45, 0x53]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected TES profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated detector channel count (1..=4096).
    pub sensor_channels: u32,
    /// Mean critical transition temperature Tc in mK.
    pub transition_temp_mk: u32,
    /// Mean bias current in µA.
    pub bias_current_ua: u32,
    /// Mean energy resolution FWHM in centi-eV.
    pub energy_resolution_centi_ev: u32,
    /// Mean thermal recovery time constant in µs.
    pub time_constant_us: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean PNR quantum fidelity in permille.
    pub pnr_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all channel calibration records (32 bytes).
    pub tes_merkle_root: [u8; 32],
    /// Telemetry digest over energy resolution measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after TES transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<TransitionEdgeSensorDescriptor>() == TRANSITION_EDGE_SENSOR_WIRE_LEN,
    "TransitionEdgeSensorDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 170 Transition-Edge Sensor operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionEdgeSensorError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HTES`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Sensor channel count was outside permissible bounds.
    InvalidSensorChannels { count: u32, min: u32, max: u32 },
    /// Transition temperature was outside permissible bounds.
    InvalidTransitionTemp { temp_mk: u32, min: u32, max: u32 },
    /// Bias current was outside permissible bounds.
    InvalidBiasCurrent { current_ua: u32, min: u32, max: u32 },
    /// Energy resolution was outside permissible bounds.
    InvalidEnergyResolution {
        fwhm_centi_ev: u32,
        min: u32,
        max: u32,
    },
    /// Time constant was outside permissible bounds.
    InvalidTimeConstant { tau_us: u32, min: u32, max: u32 },
    /// Operating bath temperature was outside permissible bounds.
    InvalidOperatingTemp { temp_mk: u32, min: u32, max: u32 },
    /// PNR fidelity was outside permissible bounds.
    InvalidPnrFidelity {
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

impl fmt::Display for TransitionEdgeSensorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HTES)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown TES profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidSensorChannels { count, min, max } => {
                write!(
                    f,
                    "Invalid sensor channel count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidTransitionTemp { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid transition temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidBiasCurrent {
                current_ua,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid bias current: {} µA (valid: {}..={})",
                    current_ua, min, max
                )
            }
            Self::InvalidEnergyResolution {
                fwhm_centi_ev,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid energy resolution: {} centi-eV (valid: {}..={})",
                    fwhm_centi_ev, min, max
                )
            }
            Self::InvalidTimeConstant { tau_us, min, max } => {
                write!(
                    f,
                    "Invalid time constant: {} µs (valid: {}..={})",
                    tau_us, min, max
                )
            }
            Self::InvalidOperatingTemp { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid operating temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidPnrFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid PNR fidelity: {} permille (valid: {}..={})",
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
                    "Endpoint collision: Tx and Rx share HGEI {:02x?}",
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

impl std::error::Error for TransitionEdgeSensorError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl TransitionEdgeSensorDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; TRANSITION_EDGE_SENSOR_WIRE_LEN] {
        let mut buf = [0u8; TRANSITION_EDGE_SENSOR_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.sensor_channels.to_le_bytes());
        buf[16..20].copy_from_slice(&self.transition_temp_mk.to_le_bytes());
        buf[20..24].copy_from_slice(&self.bias_current_ua.to_le_bytes());
        buf[24..28].copy_from_slice(&self.energy_resolution_centi_ev.to_le_bytes());
        buf[28..32].copy_from_slice(&self.time_constant_us.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.pnr_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.tes_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and strictly validates descriptor from 240-byte wire representation.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, TransitionEdgeSensorError> {
        if bytes.len() != TRANSITION_EDGE_SENSOR_WIRE_LEN {
            return Err(TransitionEdgeSensorError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != TRANSITION_EDGE_SENSOR_MAGIC {
            return Err(TransitionEdgeSensorError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != TRANSITION_EDGE_SENSOR_VERSION {
            return Err(TransitionEdgeSensorError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_TES_STAGES != FLAG_ALL_TES_STAGES {
            return Err(TransitionEdgeSensorError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(TransitionEdgeSensorError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sensor_channels = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TES_SENSOR_CHANNELS..=MAX_TES_SENSOR_CHANNELS).contains(&sensor_channels) {
            return Err(TransitionEdgeSensorError::InvalidSensorChannels {
                count: sensor_channels,
                min: MIN_TES_SENSOR_CHANNELS,
                max: MAX_TES_SENSOR_CHANNELS,
            });
        }

        let transition_temp_mk = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TES_TRANSITION_TEMP_MK..=MAX_TES_TRANSITION_TEMP_MK).contains(&transition_temp_mk)
        {
            return Err(TransitionEdgeSensorError::InvalidTransitionTemp {
                temp_mk: transition_temp_mk,
                min: MIN_TES_TRANSITION_TEMP_MK,
                max: MAX_TES_TRANSITION_TEMP_MK,
            });
        }

        let bias_current_ua = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_TES_BIAS_CURRENT_UA..=MAX_TES_BIAS_CURRENT_UA).contains(&bias_current_ua) {
            return Err(TransitionEdgeSensorError::InvalidBiasCurrent {
                current_ua: bias_current_ua,
                min: MIN_TES_BIAS_CURRENT_UA,
                max: MAX_TES_BIAS_CURRENT_UA,
            });
        }

        let energy_resolution_centi_ev =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_TES_ENERGY_RESOLUTION_CENTI_EV..=MAX_TES_ENERGY_RESOLUTION_CENTI_EV)
            .contains(&energy_resolution_centi_ev)
        {
            return Err(TransitionEdgeSensorError::InvalidEnergyResolution {
                fwhm_centi_ev: energy_resolution_centi_ev,
                min: MIN_TES_ENERGY_RESOLUTION_CENTI_EV,
                max: MAX_TES_ENERGY_RESOLUTION_CENTI_EV,
            });
        }

        let time_constant_us = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_TES_TIME_CONSTANT_US..=MAX_TES_TIME_CONSTANT_US).contains(&time_constant_us) {
            return Err(TransitionEdgeSensorError::InvalidTimeConstant {
                tau_us: time_constant_us,
                min: MIN_TES_TIME_CONSTANT_US,
                max: MAX_TES_TIME_CONSTANT_US,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_TES_OPERATING_TEMP_MK..=MAX_TES_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(TransitionEdgeSensorError::InvalidOperatingTemp {
                temp_mk: operating_temp_mk,
                min: MIN_TES_OPERATING_TEMP_MK,
                max: MAX_TES_OPERATING_TEMP_MK,
            });
        }

        let pnr_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_TES_PNR_FIDELITY_PERMILLE..=MAX_TES_PNR_FIDELITY_PERMILLE)
            .contains(&pnr_fidelity_permille)
        {
            return Err(TransitionEdgeSensorError::InvalidPnrFidelity {
                fidelity_permille: pnr_fidelity_permille,
                min: MIN_TES_PNR_FIDELITY_PERMILLE,
                max: MAX_TES_PNR_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_TES_LATENCY_NS {
            return Err(TransitionEdgeSensorError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_TES_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(TransitionEdgeSensorError::EndpointCollision(tx_master_hgei));
        }

        let mut tes_merkle_root = [0u8; 32];
        tes_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(TransitionEdgeSensorError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            sensor_channels,
            transition_temp_mk,
            bias_current_ua,
            energy_resolution_centi_ev,
            time_constant_us,
            operating_temp_mk,
            pnr_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tes_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 170 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 170 Transition-Edge Sensor Receiver Engine coordinator.
pub struct TransitionEdgeSensorEngine {
    mac_key: [u8; 32],
}

impl TransitionEdgeSensorEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_TRANSITION_EDGE_SENSOR_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate TES detector channels, critical transition temperatures, and bias currents.
    pub fn execute_step1_calibrate_tes_channels(
        &self,
        profile_id: u16,
        calibrations: &[TesChannelCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), TransitionEdgeSensorError> {
        if !(1..=4).contains(&profile_id) {
            return Err(TransitionEdgeSensorError::UnknownProfile(profile_id));
        }
        if calibrations.is_empty() {
            return Err(TransitionEdgeSensorError::EmptyCalibrationEntries);
        }
        let channel_count = calibrations.len() as u32;
        if !(MIN_TES_SENSOR_CHANNELS..=MAX_TES_SENSOR_CHANNELS).contains(&channel_count) {
            return Err(TransitionEdgeSensorError::InvalidSensorChannels {
                count: channel_count,
                min: MIN_TES_SENSOR_CHANNELS,
                max: MAX_TES_SENSOR_CHANNELS,
            });
        }

        let mut sum_tc = 0u64;
        let mut sum_bias = 0u64;

        for entry in calibrations {
            if !(MIN_TES_TRANSITION_TEMP_MK..=MAX_TES_TRANSITION_TEMP_MK)
                .contains(&entry.transition_temp_mk)
            {
                return Err(TransitionEdgeSensorError::InvalidTransitionTemp {
                    temp_mk: entry.transition_temp_mk,
                    min: MIN_TES_TRANSITION_TEMP_MK,
                    max: MAX_TES_TRANSITION_TEMP_MK,
                });
            }
            if !(MIN_TES_BIAS_CURRENT_UA..=MAX_TES_BIAS_CURRENT_UA).contains(&entry.bias_current_ua)
            {
                return Err(TransitionEdgeSensorError::InvalidBiasCurrent {
                    current_ua: entry.bias_current_ua,
                    min: MIN_TES_BIAS_CURRENT_UA,
                    max: MAX_TES_BIAS_CURRENT_UA,
                });
            }

            sum_tc += entry.transition_temp_mk as u64;
            sum_bias += entry.bias_current_ua as u64;
        }

        let mean_tc = (sum_tc / channel_count as u64) as u32;
        let mean_bias = (sum_bias / channel_count as u64) as u32;

        let merkle_root = compute_calibration_merkle_root(calibrations);

        Ok((merkle_root, channel_count, mean_tc, mean_bias))
    }

    /// Step 2: Measure energy resolution, thermal time constant, operating temperature, and PNR fidelity.
    pub fn execute_step2_measure_energy_resolution_and_pnr(
        &self,
        telemetry: &[TesResolutionTelemetryEntry],
    ) -> Result<TesResolutionOutput, TransitionEdgeSensorError> {
        if telemetry.is_empty() {
            return Err(TransitionEdgeSensorError::EmptyTelemetryEntries);
        }

        let mut sum_fwhm = 0u64;
        let mut sum_tau = 0u64;
        let mut sum_temp = 0u64;
        let mut sum_fidelity = 0u64;
        let count = telemetry.len() as u64;

        for reading in telemetry {
            if !(MIN_TES_ENERGY_RESOLUTION_CENTI_EV..=MAX_TES_ENERGY_RESOLUTION_CENTI_EV)
                .contains(&reading.energy_resolution_centi_ev)
            {
                return Err(TransitionEdgeSensorError::InvalidEnergyResolution {
                    fwhm_centi_ev: reading.energy_resolution_centi_ev,
                    min: MIN_TES_ENERGY_RESOLUTION_CENTI_EV,
                    max: MAX_TES_ENERGY_RESOLUTION_CENTI_EV,
                });
            }
            if !(MIN_TES_TIME_CONSTANT_US..=MAX_TES_TIME_CONSTANT_US)
                .contains(&reading.time_constant_us)
            {
                return Err(TransitionEdgeSensorError::InvalidTimeConstant {
                    tau_us: reading.time_constant_us,
                    min: MIN_TES_TIME_CONSTANT_US,
                    max: MAX_TES_TIME_CONSTANT_US,
                });
            }
            if !(MIN_TES_OPERATING_TEMP_MK..=MAX_TES_OPERATING_TEMP_MK)
                .contains(&reading.operating_temp_mk)
            {
                return Err(TransitionEdgeSensorError::InvalidOperatingTemp {
                    temp_mk: reading.operating_temp_mk,
                    min: MIN_TES_OPERATING_TEMP_MK,
                    max: MAX_TES_OPERATING_TEMP_MK,
                });
            }
            if !(MIN_TES_PNR_FIDELITY_PERMILLE..=MAX_TES_PNR_FIDELITY_PERMILLE)
                .contains(&reading.pnr_fidelity_permille)
            {
                return Err(TransitionEdgeSensorError::InvalidPnrFidelity {
                    fidelity_permille: reading.pnr_fidelity_permille,
                    min: MIN_TES_PNR_FIDELITY_PERMILLE,
                    max: MAX_TES_PNR_FIDELITY_PERMILLE,
                });
            }

            sum_fwhm += reading.energy_resolution_centi_ev as u64;
            sum_tau += reading.time_constant_us as u64;
            sum_temp += reading.operating_temp_mk as u64;
            sum_fidelity += reading.pnr_fidelity_permille as u64;
        }

        let mean_fwhm = (sum_fwhm / count) as u32;
        let mean_tau = (sum_tau / count) as u32;
        let mean_temp = (sum_temp / count) as u32;
        let mean_fidelity = (sum_fidelity / count) as u32;

        let telemetry_digest = compute_telemetry_digest(telemetry);

        Ok((
            telemetry_digest,
            mean_fwhm,
            mean_tau,
            mean_temp,
            mean_fidelity,
        ))
    }

    /// Step 3: Latch post-state root, verify monotonic epoch progression, and seal canonical 240-byte wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_tes_state(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        sensor_channels: u32,
        transition_temp_mk: u32,
        bias_current_ua: u32,
        energy_resolution_centi_ev: u32,
        time_constant_us: u32,
        operating_temp_mk: u32,
        pnr_fidelity_permille: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        tes_merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        execution_latency_ns: u64,
    ) -> Result<TransitionEdgeSensorDescriptor, TransitionEdgeSensorError> {
        if offered_epoch <= previous_epoch {
            return Err(TransitionEdgeSensorError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(TransitionEdgeSensorError::EndpointCollision(*tx_master));
        }
        if execution_latency_ns > MAX_TES_LATENCY_NS {
            return Err(TransitionEdgeSensorError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_TES_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 196];
        state_buf[0..32].copy_from_slice(DOMAIN_TRANSITION_EDGE_SENSOR.split_at(32).0);
        state_buf[32..64].copy_from_slice(previous_state_root);
        state_buf[64..96].copy_from_slice(tes_merkle_root);
        state_buf[96..128].copy_from_slice(telemetry_digest);
        state_buf[128..132].copy_from_slice(&offered_epoch.to_le_bytes());
        state_buf[132..164].copy_from_slice(tx_master);
        state_buf[164..196].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&state_buf);

        let mut desc = TransitionEdgeSensorDescriptor {
            magic: TRANSITION_EDGE_SENSOR_MAGIC,
            version: TRANSITION_EDGE_SENSOR_VERSION,
            flags: FLAG_ALL_TES_STAGES,
            profile_id,
            epoch: offered_epoch,
            sensor_channels,
            transition_temp_mk,
            bias_current_ua,
            energy_resolution_centi_ev,
            time_constant_us,
            operating_temp_mk,
            pnr_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            tes_merkle_root: *tes_merkle_root,
            telemetry_digest: *telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_wire = desc.to_bytes();
        let mac = blake3_keyed_hash(&self.mac_key, &raw_wire[0..208]);
        desc.keyed_blake3_mac = mac;

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 170 Transition-Edge Sensor Receiver Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_tes_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        calibrations: &[TesChannelCalibrationEntry],
        telemetry: &[TesResolutionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<TransitionEdgeSensorDescriptor, TransitionEdgeSensorError> {
        let t0 = Instant::now();

        let (merkle_root, channels, mean_tc, mean_bias) =
            self.execute_step1_calibrate_tes_channels(profile_id, calibrations)?;

        let (telem_digest, mean_fwhm, mean_tau, mean_temp, mean_fidelity) =
            self.execute_step2_measure_energy_resolution_and_pnr(telemetry)?;

        let latency_ns = t0.elapsed().as_nanos() as u64;

        self.execute_step3_latch_tes_state(
            previous_epoch,
            offered_epoch,
            profile_id,
            channels,
            mean_tc,
            mean_bias,
            mean_fwhm,
            mean_tau,
            mean_temp,
            mean_fidelity,
            tx_master,
            rx_target,
            &merkle_root,
            &telem_digest,
            previous_state_root,
            latency_ns,
        )
    }
}

// ============================================================================
// INTERNAL CRYPTOGRAPHIC HELPERS
// ============================================================================

fn compute_calibration_merkle_root(entries: &[TesChannelCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 20];
            leaf_buf[0..4].copy_from_slice(&entry.channel_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.transition_temp_mk.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.bias_current_ua.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.normal_resistance_mohm.to_le_bytes());
            leaf_buf[16..20].copy_from_slice(&[0x54, 0x45, 0x53, 0x01]);
            blake3_hash(&leaf_buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut parent_buf = [0u8; 64];
                parent_buf[0..32].copy_from_slice(&chunk[0]);
                parent_buf[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&parent_buf));
            } else {
                let mut parent_buf = [0u8; 64];
                parent_buf[0..32].copy_from_slice(&chunk[0]);
                parent_buf[32..64].copy_from_slice(&chunk[0]);
                next_level.push(blake3_hash(&parent_buf));
            }
        }
        current_hashes = next_level;
    }

    current_hashes[0]
}

fn compute_telemetry_digest(telemetry: &[TesResolutionTelemetryEntry]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(telemetry.len() * 20);
    for item in telemetry {
        buf.extend_from_slice(&item.channel_index.to_le_bytes());
        buf.extend_from_slice(&item.energy_resolution_centi_ev.to_le_bytes());
        buf.extend_from_slice(&item.time_constant_us.to_le_bytes());
        buf.extend_from_slice(&item.operating_temp_mk.to_le_bytes());
        buf.extend_from_slice(&item.pnr_fidelity_permille.to_le_bytes());
    }
    blake3_hash(&buf)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_tes_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xBB;
    node[1] = 0x54; // 'T'
    node[2] = 0x45; // 'E'
    node[3] = 0x53; // 'S'
    node
}

// ============================================================================
// UNIT TESTS (3 in-file tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<TesChannelCalibrationEntry> {
        (0..count)
            .map(|i| TesChannelCalibrationEntry {
                channel_index: i as u32,
                transition_temp_mk: 110 + ((i as u32 % 10) * 5),
                bias_current_ua: 250 + ((i as u32 % 20) * 10),
                normal_resistance_mohm: 450 + ((i as u32 % 15) * 20),
            })
            .collect()
    }

    fn sample_telemetry(count: usize) -> Vec<TesResolutionTelemetryEntry> {
        (0..count)
            .map(|i| TesResolutionTelemetryEntry {
                channel_index: i as u32,
                energy_resolution_centi_ev: 15 + ((i as u32 % 10) * 2),
                time_constant_us: 45 + ((i as u32 % 15) * 5),
                operating_temp_mk: 25 + (i as u32 % 5),
                pnr_fidelity_permille: 960 + (i as u32 % 15),
            })
            .collect()
    }

    #[test]
    fn test_stage170_tes_lifecycle_and_wire_roundtrip() {
        let seed = [0x9Au8; 32];
        let engine = TransitionEdgeSensorEngine::new(&seed);
        let master = make_test_tes_node(0x15);
        let target = make_test_tes_node(0x26);
        let prev_root = [0x37u8; 32];

        let cals = sample_calibrations(16);
        let readings = sample_telemetry(16);

        let desc = engine
            .execute_full_tes_lifecycle(
                0,
                1,
                PROFILE_TUNGSTEN_W_OPTICAL_SINGLE_PHOTON_TES,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, TRANSITION_EDGE_SENSOR_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.flags, FLAG_ALL_TES_STAGES);
        assert_eq!(desc.sensor_channels, 16);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), TRANSITION_EDGE_SENSOR_WIRE_LEN);

        let decoded = TransitionEdgeSensorDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Decoding must succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage170_tes_bounds_and_validations() {
        let seed = [0x9Bu8; 32];
        let engine = TransitionEdgeSensorEngine::new(&seed);
        let master = make_test_tes_node(0x48);
        let target = make_test_tes_node(0x59);
        let prev_root = [0x6Au8; 32];

        let cals = sample_calibrations(8);
        let readings = sample_telemetry(8);

        // Non-monotonic epoch rejection
        let err_epoch = engine.execute_full_tes_lifecycle(
            3,
            2,
            PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES,
            &cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_epoch,
            Err(TransitionEdgeSensorError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err_collision = engine.execute_full_tes_lifecycle(
            0,
            1,
            PROFILE_TITANIUM_GOLD_PROXIMITY_BILAYER_TES,
            &cals,
            &readings,
            &master,
            &master,
            &prev_root,
        );
        assert!(matches!(
            err_collision,
            Err(TransitionEdgeSensorError::EndpointCollision(_))
        ));

        // Invalid profile rejection
        let err_prof = engine
            .execute_full_tes_lifecycle(0, 1, 99, &cals, &readings, &master, &target, &prev_root);
        assert!(matches!(
            err_prof,
            Err(TransitionEdgeSensorError::UnknownProfile(99))
        ));
    }

    #[test]
    fn test_stage170_tes_16_point_tamper_matrix() {
        let seed = [0x9Cu8; 32];
        let engine = TransitionEdgeSensorEngine::new(&seed);
        let master = make_test_tes_node(0x7B);
        let target = make_test_tes_node(0x8C);
        let prev_root = [0x9Du8; 32];

        let cals = sample_calibrations(12);
        let readings = sample_telemetry(12);

        let desc = engine
            .execute_full_tes_lifecycle(
                0,
                1,
                PROFILE_MOLYBDENUM_COPPER_BIPOLAR_MICROCALORIMETER_TES,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        let wire = desc.to_bytes();

        let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 208];
        assert_eq!(tamper_offsets.len(), 16);

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;
            let res = TransitionEdgeSensorDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                res.is_err(),
                "Tamper at byte offset {} must be rejected",
                offset
            );
        }
    }
}
