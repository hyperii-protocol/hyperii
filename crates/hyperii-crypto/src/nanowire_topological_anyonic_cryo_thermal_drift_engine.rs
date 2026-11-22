#![forbid(unsafe_code)]
//! # Stage 269: Cryogenic Superconducting Nanowire Topological Anyonic Autonomous Cryo-Thermal Drift Calibration & Active Decoherence Suppression Engine (`SNAR`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-500: Cryogenic Superconducting Nanowire Topological Anyonic Autonomous Cryo-Thermal Drift Calibration & Active Decoherence Suppression Engine (Stage 269)
//!
//! Conformance: CONF-251 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 269 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'R' (0x53, 0x4E, 0x41, 0x52).
pub const SNAR_CRYO_THERMAL_DRIFT_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x52];

/// Canonical wire length: strictly 240 bytes.
pub const SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAR_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAR-CRYO-THERMAL-DRIFT-V1";

// ============================================================================
// STAGE 269 PROFILES
// ============================================================================

/// Profile 1: Autonomous Thermal Drift Compensation Engine.
pub const PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION: u16 = 1;

/// Profile 2: Active Phonon Decoherence Suppression Engine.
pub const PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION: u16 = 2;

/// Profile 3: Dilution Refrigerator Thermal Stabilization Engine.
pub const PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION: u16 = 3;

/// Profile 4: Continuous-Variable Topological Noise Rejection Engine.
pub const PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION: u16 = 4;

// ============================================================================
// STAGE 269 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAR_THERMAL_DRIFT_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAR_THERMAL_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAR_STAGES: u8 = FLAG_SNAR_THERMAL_DRIFT_INITIALIZED
    | FLAG_SNAR_THERMAL_TELEMETRY_RESOLVED
    | FLAG_SNAR_STATE_LATCHED
    | FLAG_SNAR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 269 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAR_THERMAL_SENSORS: u32 = 1;
pub const MAX_SNAR_THERMAL_SENSORS: u32 = 1024;
pub const MIN_SNAR_DRIFT_RATE_PICO_K_PER_S: u32 = 1;
pub const MAX_SNAR_DRIFT_RATE_PICO_K_PER_S: u32 = 50_000; // 50 nK/s
pub const MIN_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAR_COMPENSATION_GAIN_PERMILLE: u32 = 750; // 75.0%
pub const MAX_SNAR_COMPENSATION_GAIN_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAR_STABILITY_WINDOW_US: u32 = 10;
pub const MAX_SNAR_STABILITY_WINDOW_US: u32 = 100_000;
pub const MIN_SNAR_PHONON_DAMPING_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAR_PHONON_DAMPING_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V: u32 = 1;
pub const MAX_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V: u32 = 10_000;
pub const MAX_SNAR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single cryogenic thermal drift calibration node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnarThermalCalibrationEntry {
    pub sensor_id: u32,
    pub drift_compensation_gain_permille: u32,
    pub cryo_stability_window_us: u32,
    pub phonon_backaction_damping_permille: u32,
}

/// Telemetry entry for thermal drift rate, decoherence suppression, and noise spectral density.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnarThermalTelemetryEntry {
    pub sensor_id: u32,
    pub thermal_drift_rate_pico_k_per_s: u32,
    pub decoherence_suppression_permille: u32,
    pub thermal_noise_spectral_density_nano_v: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnarDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_thermal_sensors_count: u32,
    pub mean_thermal_drift_rate_pico_k_per_s: u32,
    pub mean_decoherence_suppression_permille: u32,
    pub mean_drift_compensation_gain_permille: u32,
    pub mean_cryo_stability_window_us: u32,
    pub mean_phonon_backaction_damping_permille: u32,
    pub mean_thermal_noise_spectral_density_nano_v: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub thermal_calibration_merkle_root: [u8; 32],
    pub drift_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnarDescriptor>() == SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN);

impl SnarDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN] {
        let mut out = [0u8; SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_thermal_sensors_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_thermal_drift_rate_pico_k_per_s.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_decoherence_suppression_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_drift_compensation_gain_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryo_stability_window_us.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_phonon_backaction_damping_permille.to_le_bytes());
        out[36..40].copy_from_slice(
            &self
                .mean_thermal_noise_spectral_density_nano_v
                .to_le_bytes(),
        );
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.thermal_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.drift_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnarCryoThermalDriftError> {
        if bytes.len() != SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN {
            return Err(SnarCryoThermalDriftError::InvalidWireLength {
                expected: SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAR_CRYO_THERMAL_DRIFT_MAGIC {
            return Err(SnarCryoThermalDriftError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != SNAR_WIRE_VERSION {
            return Err(SnarCryoThermalDriftError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_SNAR_STAGES {
            return Err(SnarCryoThermalDriftError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION
            ..=PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION)
            .contains(&profile_id)
        {
            return Err(SnarCryoThermalDriftError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_snar_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(SnarCryoThermalDriftError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_thermal_sensors_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_thermal_drift_rate_pico_k_per_s =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_decoherence_suppression_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_drift_compensation_gain_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cryo_stability_window_us =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_phonon_backaction_damping_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_thermal_noise_spectral_density_nano_v =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAR_LATENCY_NS {
            return Err(SnarCryoThermalDriftError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_SNAR_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnarCryoThermalDriftError::IdenticalEndpointIdentities);
        }

        let mut thermal_calibration_merkle_root = [0u8; 32];
        thermal_calibration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut drift_telemetry_digest = [0u8; 32];
        drift_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_thermal_sensors_count,
            mean_thermal_drift_rate_pico_k_per_s,
            mean_decoherence_suppression_permille,
            mean_drift_compensation_gain_permille,
            mean_cryo_stability_window_us,
            mean_phonon_backaction_damping_permille,
            mean_thermal_noise_spectral_density_nano_v,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            thermal_calibration_merkle_root,
            drift_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical SNAR descriptor prefix.
pub fn compute_snar_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAR_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAR_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over thermal drift calibration entries.
pub fn compute_snar_merkle_root(entries: &[SnarThermalCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-SNAR-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 16];
            leaf[0..4].copy_from_slice(&entry.sensor_id.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.drift_compensation_gain_permille.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.cryo_stability_window_us.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.phonon_backaction_damping_permille.to_le_bytes());
            blake3_hash(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(&buf));
        }
        level = next;
    }

    level[0]
}

/// Deterministic thermal calibration sensor generator for testing & verification sweeps.
pub fn make_test_snar_sensor(id: u32) -> SnarThermalCalibrationEntry {
    SnarThermalCalibrationEntry {
        sensor_id: id,
        drift_compensation_gain_permille: 850 + (id % 15) * 10,
        cryo_stability_window_us: 1000 + (id % 20) * 50,
        phonon_backaction_damping_permille: 900 + (id % 10) * 10,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnarCryoThermalDriftError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidSensorCount { count: usize },
    CompensationGainOutOfBounds { gain_permille: u32 },
    StabilityWindowOutOfBounds { window_us: u32 },
    PhononDampingOutOfBounds { damping_permille: u32 },
    DriftRateOutOfBounds { drift_rate_pico_k_per_s: u32 },
    DecoherenceSuppressionOutOfBounds { suppression_permille: u32 },
    NoiseDensityOutOfBounds { noise_nano_v: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for SnarCryoThermalDriftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNAR wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid SNAR wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SNAR wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid SNAR lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAR profile_id: {profile_id}")
            }
            Self::InvalidSensorCount { count } => {
                write!(f, "Invalid SNAR thermal sensor count: {count}")
            }
            Self::CompensationGainOutOfBounds { gain_permille } => {
                write!(
                    f,
                    "Drift compensation gain {gain_permille} permille out of bounds ({MIN_SNAR_COMPENSATION_GAIN_PERMILLE}..={MAX_SNAR_COMPENSATION_GAIN_PERMILLE})"
                )
            }
            Self::StabilityWindowOutOfBounds { window_us } => {
                write!(
                    f,
                    "Cryo stability window {window_us} us out of bounds ({MIN_SNAR_STABILITY_WINDOW_US}..={MAX_SNAR_STABILITY_WINDOW_US})"
                )
            }
            Self::PhononDampingOutOfBounds { damping_permille } => {
                write!(
                    f,
                    "Phonon backaction damping {damping_permille} permille out of bounds ({MIN_SNAR_PHONON_DAMPING_PERMILLE}..={MAX_SNAR_PHONON_DAMPING_PERMILLE})"
                )
            }
            Self::DriftRateOutOfBounds {
                drift_rate_pico_k_per_s,
            } => {
                write!(
                    f,
                    "Thermal drift rate {drift_rate_pico_k_per_s} pK/s out of bounds ({MIN_SNAR_DRIFT_RATE_PICO_K_PER_S}..={MAX_SNAR_DRIFT_RATE_PICO_K_PER_S})"
                )
            }
            Self::DecoherenceSuppressionOutOfBounds {
                suppression_permille,
            } => {
                write!(
                    f,
                    "Decoherence suppression {suppression_permille} permille out of bounds ({MIN_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE}..={MAX_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE})"
                )
            }
            Self::NoiseDensityOutOfBounds { noise_nano_v } => {
                write!(
                    f,
                    "Thermal noise spectral density {noise_nano_v} nV out of bounds ({MIN_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V}..={MAX_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Source master HGEI and target HGEI must be distinct identities"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic SNAR epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "SNAR execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNAR Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid SNAR lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnarCryoThermalDriftError {}

// ============================================================================
// STAGE 269 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Autonomous Cryo-Thermal Drift Calibration & Active Decoherence Suppression Engine.
#[derive(Debug, Clone)]
pub struct SnarCryoThermalDriftEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_thermal_sensors: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub thermal_calibration_merkle_root: [u8; 32],
    pub drift_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_thermal_drift_rate_pico_k_per_s: u32,
    pub mean_decoherence_suppression_permille: u32,
    pub mean_drift_compensation_gain_permille: u32,
    pub mean_cryo_stability_window_us: u32,
    pub mean_phonon_backaction_damping_permille: u32,
    pub mean_thermal_noise_spectral_density_nano_v: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl SnarCryoThermalDriftEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
            evaluated_thermal_sensors: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            thermal_calibration_merkle_root: [0u8; 32],
            drift_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_thermal_drift_rate_pico_k_per_s: 0,
            mean_decoherence_suppression_permille: 0,
            mean_drift_compensation_gain_permille: 0,
            mean_cryo_stability_window_us: 0,
            mean_phonon_backaction_damping_permille: 0,
            mean_thermal_noise_spectral_density_nano_v: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize thermal drift sensor lattice & compute calibration Merkle root.
    pub fn initialize_thermal_drift_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnarThermalCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnarCryoThermalDriftError> {
        if !(PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION
            ..=PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION)
            .contains(&profile_id)
        {
            return Err(SnarCryoThermalDriftError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnarCryoThermalDriftError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_SNAR_THERMAL_SENSORS as usize..=MAX_SNAR_THERMAL_SENSORS as usize).contains(&count)
        {
            return Err(SnarCryoThermalDriftError::InvalidSensorCount { count });
        }

        let mut sum_gain = 0u64;
        let mut sum_window = 0u64;
        let mut sum_damping = 0u64;

        for entry in calibration {
            if !(MIN_SNAR_COMPENSATION_GAIN_PERMILLE..=MAX_SNAR_COMPENSATION_GAIN_PERMILLE)
                .contains(&entry.drift_compensation_gain_permille)
            {
                return Err(SnarCryoThermalDriftError::CompensationGainOutOfBounds {
                    gain_permille: entry.drift_compensation_gain_permille,
                });
            }
            if !(MIN_SNAR_STABILITY_WINDOW_US..=MAX_SNAR_STABILITY_WINDOW_US)
                .contains(&entry.cryo_stability_window_us)
            {
                return Err(SnarCryoThermalDriftError::StabilityWindowOutOfBounds {
                    window_us: entry.cryo_stability_window_us,
                });
            }
            if !(MIN_SNAR_PHONON_DAMPING_PERMILLE..=MAX_SNAR_PHONON_DAMPING_PERMILLE)
                .contains(&entry.phonon_backaction_damping_permille)
            {
                return Err(SnarCryoThermalDriftError::PhononDampingOutOfBounds {
                    damping_permille: entry.phonon_backaction_damping_permille,
                });
            }
            sum_gain += entry.drift_compensation_gain_permille as u64;
            sum_window += entry.cryo_stability_window_us as u64;
            sum_damping += entry.phonon_backaction_damping_permille as u64;
        }

        let merkle_root = compute_snar_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_thermal_sensors = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.thermal_calibration_merkle_root = merkle_root;
        self.mean_drift_compensation_gain_permille = (sum_gain / count as u64) as u32;
        self.mean_cryo_stability_window_us = (sum_window / count as u64) as u32;
        self.mean_phonon_backaction_damping_permille = (sum_damping / count as u64) as u32;
        self.lifecycle_flags = FLAG_SNAR_THERMAL_DRIFT_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve thermal drift telemetry & decoherence suppression metrics.
    pub fn resolve_thermal_telemetry(
        &mut self,
        telemetry: &[SnarThermalTelemetryEntry],
    ) -> Result<[u8; 32], SnarCryoThermalDriftError> {
        if (self.lifecycle_flags & FLAG_SNAR_THERMAL_DRIFT_INITIALIZED) == 0 {
            return Err(SnarCryoThermalDriftError::InvalidLifecycleOrder {
                required: FLAG_SNAR_THERMAL_DRIFT_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_thermal_sensors as usize {
            return Err(SnarCryoThermalDriftError::InvalidSensorCount { count });
        }

        let mut sum_drift = 0u64;
        let mut sum_suppression = 0u64;
        let mut sum_noise = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.thermal_calibration_merkle_root);

        for entry in telemetry {
            if !(MIN_SNAR_DRIFT_RATE_PICO_K_PER_S..=MAX_SNAR_DRIFT_RATE_PICO_K_PER_S)
                .contains(&entry.thermal_drift_rate_pico_k_per_s)
            {
                return Err(SnarCryoThermalDriftError::DriftRateOutOfBounds {
                    drift_rate_pico_k_per_s: entry.thermal_drift_rate_pico_k_per_s,
                });
            }
            if !(MIN_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE
                ..=MAX_SNAR_DECOHERENCE_SUPPRESSION_PERMILLE)
                .contains(&entry.decoherence_suppression_permille)
            {
                return Err(
                    SnarCryoThermalDriftError::DecoherenceSuppressionOutOfBounds {
                        suppression_permille: entry.decoherence_suppression_permille,
                    },
                );
            }
            if !(MIN_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V..=MAX_SNAR_NOISE_SPECTRAL_DENSITY_NANO_V)
                .contains(&entry.thermal_noise_spectral_density_nano_v)
            {
                return Err(SnarCryoThermalDriftError::NoiseDensityOutOfBounds {
                    noise_nano_v: entry.thermal_noise_spectral_density_nano_v,
                });
            }

            sum_drift += entry.thermal_drift_rate_pico_k_per_s as u64;
            sum_suppression += entry.decoherence_suppression_permille as u64;
            sum_noise += entry.thermal_noise_spectral_density_nano_v as u64;

            hash_input.extend_from_slice(&entry.sensor_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.thermal_drift_rate_pico_k_per_s.to_le_bytes());
            hash_input.extend_from_slice(&entry.decoherence_suppression_permille.to_le_bytes());
            hash_input
                .extend_from_slice(&entry.thermal_noise_spectral_density_nano_v.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_thermal_drift_rate_pico_k_per_s = (sum_drift / count as u64) as u32;
        self.mean_decoherence_suppression_permille = (sum_suppression / count as u64) as u32;
        self.mean_thermal_noise_spectral_density_nano_v = (sum_noise / count as u64) as u32;
        self.drift_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAR_THERMAL_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnarDescriptor, [u8; SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN]), SnarCryoThermalDriftError>
    {
        let required = FLAG_SNAR_THERMAL_DRIFT_INITIALIZED | FLAG_SNAR_THERMAL_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnarCryoThermalDriftError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnarCryoThermalDriftError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_SNAR_LATENCY_NS {
            return Err(SnarCryoThermalDriftError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_SNAR_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(SNAR_DOMAIN_CONTEXT.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.thermal_calibration_merkle_root);
        post_input.extend_from_slice(&self.drift_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_thermal_sensors.to_le_bytes());
        post_input.extend_from_slice(&self.mean_thermal_drift_rate_pico_k_per_s.to_le_bytes());
        post_input.extend_from_slice(&self.mean_decoherence_suppression_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_drift_compensation_gain_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_cryo_stability_window_us.to_le_bytes());
        post_input.extend_from_slice(&self.mean_phonon_backaction_damping_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_thermal_noise_spectral_density_nano_v
                .to_le_bytes(),
        );
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_SNAR_STAGES;

        let mut descriptor = SnarDescriptor {
            magic: SNAR_CRYO_THERMAL_DRIFT_MAGIC,
            version: SNAR_WIRE_VERSION,
            flags: FLAG_ALL_SNAR_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_thermal_sensors_count: self.evaluated_thermal_sensors,
            mean_thermal_drift_rate_pico_k_per_s: self.mean_thermal_drift_rate_pico_k_per_s,
            mean_decoherence_suppression_permille: self.mean_decoherence_suppression_permille,
            mean_drift_compensation_gain_permille: self.mean_drift_compensation_gain_permille,
            mean_cryo_stability_window_us: self.mean_cryo_stability_window_us,
            mean_phonon_backaction_damping_permille: self.mean_phonon_backaction_damping_permille,
            mean_thermal_noise_spectral_density_nano_v: self
                .mean_thermal_noise_spectral_density_nano_v,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            thermal_calibration_merkle_root: self.thermal_calibration_merkle_root,
            drift_telemetry_digest: self.drift_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_snar_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step SNAR lifecycle atomically with execution latency measurement.
    pub fn execute_full_snar_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnarThermalCalibrationEntry],
        telemetry: &[SnarThermalTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnarDescriptor, [u8; SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN]), SnarCryoThermalDriftError>
    {
        let t0 = Instant::now();
        self.initialize_thermal_drift_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_thermal_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage269_snar_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnarCryoThermalDriftEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnarThermalCalibrationEntry> =
            (1..=16).map(make_test_snar_sensor).collect();
        let telemetry: Vec<SnarThermalTelemetryEntry> = (1..=16)
            .map(|id| SnarThermalTelemetryEntry {
                sensor_id: id,
                thermal_drift_rate_pico_k_per_s: 120 + (id % 10) * 15,
                decoherence_suppression_permille: 980 + (id % 6) * 3,
                thermal_noise_spectral_density_nano_v: 45 + (id % 12) * 4,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snar_lifecycle(
                PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 269 SNAR lifecycle failed");

        assert_eq!(wire.len(), SNAR_CRYO_THERMAL_DRIFT_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAR_CRYO_THERMAL_DRIFT_MAGIC);
        let decoded = SnarDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnarDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage269_snar_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snar_sensor(1), make_test_snar_sensor(2)];
        let telemetry = vec![
            SnarThermalTelemetryEntry {
                sensor_id: 1,
                thermal_drift_rate_pico_k_per_s: 150,
                decoherence_suppression_permille: 985,
                thermal_noise_spectral_density_nano_v: 50,
            },
            SnarThermalTelemetryEntry {
                sensor_id: 2,
                thermal_drift_rate_pico_k_per_s: 160,
                decoherence_suppression_permille: 988,
                thermal_noise_spectral_density_nano_v: 55,
            },
        ];

        let mut engine = SnarCryoThermalDriftEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_thermal_drift_and_calibration(
                PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION,
                &calibration,
                &tx,
                &tx,
            ),
            Err(SnarCryoThermalDriftError::IdenticalEndpointIdentities)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_snar_lifecycle(
                PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(SnarCryoThermalDriftError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNAR_LATENCY_NS + 1),
            Err(SnarCryoThermalDriftError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage269_snar_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_AUTONOMOUS_THERMAL_DRIFT_COMPENSATION,
            PROFILE_ACTIVE_PHONON_DECOHERENCE_SUPPRESSION,
            PROFILE_DILUTION_FRIDGE_THERMAL_STABILIZATION,
            PROFILE_CONTINUOUS_VARIABLE_NOISE_REJECTION,
        ];

        let calibration: Vec<SnarThermalCalibrationEntry> =
            (1..=8).map(make_test_snar_sensor).collect();
        let telemetry: Vec<SnarThermalTelemetryEntry> = (1..=8)
            .map(|id| SnarThermalTelemetryEntry {
                sensor_id: id,
                thermal_drift_rate_pico_k_per_s: 200 + id * 10,
                decoherence_suppression_permille: 970 + id * 3,
                thermal_noise_spectral_density_nano_v: 60 + id * 5,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine = SnarCryoThermalDriftEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snar_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_thermal_sensors_count, 8);
            assert!(desc.mean_thermal_drift_rate_pico_k_per_s >= 200);
            assert!(desc.mean_decoherence_suppression_permille >= 970);
            assert!(desc.mean_drift_compensation_gain_permille >= 850);
            assert!(desc.execution_latency_ns <= MAX_SNAR_LATENCY_NS);

            let decoded = SnarDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
