#![forbid(unsafe_code)]
//! # Stage 182: Bose-Einstein Condensate (BEC) Matter-Wave Interferometer & Atom-Laser Quantum Inertial Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-382: Bose-Einstein Condensate Matter-Wave Interferometry Interfaces
//! - ADR-413: Bose-Einstein Condensate (BEC) Matter-Wave Interferometer & Atom-Laser Quantum Inertial Mesh Engine (Stage 182)
//! - IETF draft-hyperii-core-protocol-03: Section 9.182 (Stage 182 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 182 BEC Matter-Wave Interferometer Wire Descriptor (`HBEC` in ASCII).
pub const BEC_INTERFEROMETER_MAGIC: [u8; 4] = [0x48, 0x42, 0x45, 0x43];

/// Wire protocol version for Stage 182 BEC Interferometer Engine.
pub const BEC_INTERFEROMETER_VERSION: u8 = 1;

/// Exact wire length for Stage 182 Canonical Wire Descriptor (240 bytes).
pub const BEC_INTERFEROMETER_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_BEC_INTERFEROMETER_STR: &str = "HYPERII-V3-BEC-INTERFEROMETER-V1";

/// Alias for BLAKE3 domain separation context.
pub const BEC_INTERFEROMETER_MAC_DOMAIN_CTX: &str = DOMAIN_BEC_INTERFEROMETER_STR;

// ----------------------------------------------------------------------------
// BEC Matter-Wave Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Rubidium-87 (Rb-87) All-Optical Gravimetric BEC Interferometer.
pub const PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC: u16 = 1;

/// Profile 2: Sodium-23 (Na-23) Atom Laser Continuous Outcoupler.
pub const PROFILE_SODIUM_23_ATOM_LASER_CONTINUOUS_OUTCOUPLER: u16 = 2;

/// Profile 3: Potassium-41 (K-41) Tunable Feshbach Matter-Wave Interferometer.
pub const PROFILE_POTASSIUM_41_TUNABLE_FESHBACH_INTERFEROMETER: u16 = 3;

/// Profile 4: Chip-Scale Atom-Chip Portable BEC Inertial Navigation Unit.
pub const PROFILE_CHIP_SCALE_ATOM_CHIP_PORTABLE_BEC_INERTIAL: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Condensate sites, atom count, condensate fraction, and temperature calibrated.
pub const FLAG_BEC_CONDENSATE_CALIBRATED: u8 = 0x01;

/// Step 2: Bragg recoil velocity, baseline time, fringe visibility, and gradient measured.
pub const FLAG_BEC_MATTER_WAVES_MEASURED: u8 = 0x02;

/// Step 3: BEC interferometer post-state root latched with monotonic epoch progression.
pub const FLAG_BEC_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_BEC_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_BEC_STAGES: u8 = FLAG_BEC_CONDENSATE_CALIBRATED
    | FLAG_BEC_MATTER_WAVES_MEASURED
    | FLAG_BEC_STATE_LATCHED
    | FLAG_BEC_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated BEC trap sites (1).
pub const MIN_BEC_CONDENSATE_SITES: u32 = 1;
/// Maximum evaluated BEC trap sites (4,096).
pub const MAX_BEC_CONDENSATE_SITES: u32 = 4_096;

/// Minimum macroscopic condensate atom number N (1,000 atoms).
pub const MIN_CONDENSATE_ATOM_COUNT: u32 = 1_000;
/// Maximum macroscopic condensate atom number N (10,000,000 atoms).
pub const MAX_CONDENSATE_ATOM_COUNT: u32 = 10_000_000;

/// Minimum degenerate condensate fraction in permille (700 ‰ = 70.0%).
pub const MIN_CONDENSATE_FRACTION_PERMILLE: u32 = 700;
/// Maximum degenerate condensate fraction in permille (1,000 ‰ = 100.0%).
pub const MAX_CONDENSATE_FRACTION_PERMILLE: u32 = 1_000;

/// Minimum condensate temperature in nK (1 nK).
pub const MIN_CONDENSATE_TEMPERATURE_NK: u32 = 1;
/// Maximum condensate temperature in nK (500 nK).
pub const MAX_CONDENSATE_TEMPERATURE_NK: u32 = 500;

/// Minimum Bragg pulse recoil velocity in µm/s (100 µm/s).
pub const MIN_BRAGG_PULSE_RECOIL_UM_S: u32 = 100;
/// Maximum Bragg pulse recoil velocity in µm/s (50,000 µm/s = 50 mm/s).
pub const MAX_BRAGG_PULSE_RECOIL_UM_S: u32 = 50_000;

/// Minimum interferometer interrogation baseline time in ms (1 ms).
pub const MIN_INTERFEROMETER_BASELINE_MS: u32 = 1;
/// Maximum interferometer interrogation baseline time in ms (2,000 ms = 2.0 s).
pub const MAX_INTERFEROMETER_BASELINE_MS: u32 = 2_000;

/// Minimum matter-wave interference fringe visibility in permille (500 ‰ = 50.0%).
pub const MIN_FRINGE_VISIBILITY_PERMILLE: u32 = 500;
/// Maximum matter-wave interference fringe visibility in permille (1,000 ‰ = 100.0%).
pub const MAX_FRINGE_VISIBILITY_PERMILLE: u32 = 1_000;

/// Minimum measured gravitational gradient in Eötvös (1 E).
pub const MIN_GRAVITATIONAL_GRADIENT_EOTVOS: u32 = 1;
/// Maximum measured gravitational gradient in Eötvös (10,000 E).
pub const MAX_GRAVITATIONAL_GRADIENT_EOTVOS: u32 = 10_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_BEC_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual Bose-Einstein Condensate trap site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BecCondensateCalibrationEntry {
    /// Trap site index (0..=4095).
    pub site_index: u32,
    /// Total condensate atom population N (1,000..=10,000,000).
    pub condensate_atom_count: u32,
    /// Degenerate condensate fraction in permille (700..=1,000 ‰).
    pub condensate_fraction_permille: u32,
    /// Ultracold condensate temperature in nK (1..=500 nK).
    pub condensate_temperature_nk: u32,
}

/// Telemetry measurement record for matter-wave interferometry dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BecMatterWaveTelemetryEntry {
    /// Trap site index.
    pub site_index: u32,
    /// Measured Bragg diffraction pulse recoil velocity in µm/s (100..=50,000 µm/s).
    pub bragg_pulse_recoil_velocity_um_s: u32,
    /// Free-fall / waveguide interrogation baseline time T in ms (1..=2,000 ms).
    pub interferometer_baseline_time_ms: u32,
    /// Matter-wave interference fringe visibility in permille (500..=1,000 ‰).
    pub fringe_visibility_permille: u32,
    /// Measured gravitational gradient in Eötvös (1..=10,000 E).
    pub gravitational_gradient_eotvos: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_recoil_um_s, mean_baseline_ms, mean_visibility, mean_gradient).
pub type BecTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 182 BEC Interferometer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BecInterferometerDescriptor {
    /// Magic header bytes (`HBEC` = `[0x48, 0x42, 0x45, 0x43]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected BEC interferometer profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated condensate site count (1..=4,096).
    pub condensate_site_count: u32,
    /// Mean condensate atom population N.
    pub condensate_atom_count: u32,
    /// Mean condensate fraction in permille.
    pub condensate_fraction_permille: u32,
    /// Mean ultracold condensate temperature in nK.
    pub condensate_temperature_nk: u32,
    /// Mean Bragg pulse recoil velocity in µm/s.
    pub bragg_pulse_recoil_velocity_um_s: u32,
    /// Mean interrogation baseline time in ms.
    pub interferometer_baseline_time_ms: u32,
    /// Mean matter-wave fringe visibility in permille.
    pub fringe_visibility_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all condensate calibration records (32 bytes).
    pub bec_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over matter-wave dynamics and fringe records (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after BEC state synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

impl BecInterferometerDescriptor {
    /// Serializes this descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; BEC_INTERFEROMETER_WIRE_LEN] {
        let mut buf = [0u8; BEC_INTERFEROMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.condensate_site_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.condensate_atom_count.to_le_bytes());
        buf[20..24].copy_from_slice(&self.condensate_fraction_permille.to_le_bytes());
        buf[24..28].copy_from_slice(&self.condensate_temperature_nk.to_le_bytes());
        buf[28..32].copy_from_slice(&self.bragg_pulse_recoil_velocity_um_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.interferometer_baseline_time_ms.to_le_bytes());
        buf[36..40].copy_from_slice(&self.fringe_visibility_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.bec_calibration_merkle_root);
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
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, BecInterferometerError> {
        if bytes.len() != BEC_INTERFEROMETER_WIRE_LEN {
            return Err(BecInterferometerError::InvalidWireLength {
                expected: BEC_INTERFEROMETER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != BEC_INTERFEROMETER_MAGIC {
            return Err(BecInterferometerError::InvalidMagic {
                expected: BEC_INTERFEROMETER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != BEC_INTERFEROMETER_VERSION {
            return Err(BecInterferometerError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_BEC_STAGES {
            return Err(BecInterferometerError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(BecInterferometerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let condensate_site_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_BEC_CONDENSATE_SITES..=MAX_BEC_CONDENSATE_SITES).contains(&condensate_site_count) {
            return Err(BecInterferometerError::SiteCountOutOfBounds {
                count: condensate_site_count,
            });
        }

        let condensate_atom_count =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CONDENSATE_ATOM_COUNT..=MAX_CONDENSATE_ATOM_COUNT).contains(&condensate_atom_count)
        {
            return Err(BecInterferometerError::CondensateAtomCountOutOfBounds {
                count: condensate_atom_count,
            });
        }

        let condensate_fraction_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CONDENSATE_FRACTION_PERMILLE..=MAX_CONDENSATE_FRACTION_PERMILLE)
            .contains(&condensate_fraction_permille)
        {
            return Err(BecInterferometerError::CondensateFractionOutOfBounds {
                fraction: condensate_fraction_permille,
            });
        }

        let condensate_temperature_nk =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_CONDENSATE_TEMPERATURE_NK..=MAX_CONDENSATE_TEMPERATURE_NK)
            .contains(&condensate_temperature_nk)
        {
            return Err(BecInterferometerError::CondensateTemperatureOutOfBounds {
                temp_nk: condensate_temperature_nk,
            });
        }

        let bragg_pulse_recoil_velocity_um_s =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_BRAGG_PULSE_RECOIL_UM_S..=MAX_BRAGG_PULSE_RECOIL_UM_S)
            .contains(&bragg_pulse_recoil_velocity_um_s)
        {
            return Err(BecInterferometerError::BraggRecoilOutOfBounds {
                recoil_um_s: bragg_pulse_recoil_velocity_um_s,
            });
        }

        let interferometer_baseline_time_ms =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_INTERFEROMETER_BASELINE_MS..=MAX_INTERFEROMETER_BASELINE_MS)
            .contains(&interferometer_baseline_time_ms)
        {
            return Err(BecInterferometerError::InterferometerBaselineOutOfBounds {
                baseline_ms: interferometer_baseline_time_ms,
            });
        }

        let fringe_visibility_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FRINGE_VISIBILITY_PERMILLE..=MAX_FRINGE_VISIBILITY_PERMILLE)
            .contains(&fringe_visibility_permille)
        {
            return Err(BecInterferometerError::FringeVisibilityOutOfBounds {
                visibility: fringe_visibility_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_BEC_LATENCY_NS {
            return Err(BecInterferometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(BecInterferometerError::EndpointIdentityCollision);
        }

        let mut bec_calibration_merkle_root = [0u8; 32];
        bec_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            condensate_site_count,
            condensate_atom_count,
            condensate_fraction_permille,
            condensate_temperature_nk,
            bragg_pulse_recoil_velocity_um_s,
            interferometer_baseline_time_ms,
            fringe_visibility_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            bec_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(BecInterferometerError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 182 ERROR DEFINITIONS
// ============================================================================

/// Error conditions encountered during Stage 182 BEC Interferometer execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BecInterferometerError {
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
    SiteCountOutOfBounds {
        count: u32,
    },
    CondensateAtomCountOutOfBounds {
        count: u32,
    },
    CondensateFractionOutOfBounds {
        fraction: u32,
    },
    CondensateTemperatureOutOfBounds {
        temp_nk: u32,
    },
    BraggRecoilOutOfBounds {
        recoil_um_s: u32,
    },
    InterferometerBaselineOutOfBounds {
        baseline_ms: u32,
    },
    FringeVisibilityOutOfBounds {
        visibility: u32,
    },
    GravitationalGradientOutOfBounds {
        gradient_eotvos: u32,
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

impl fmt::Display for BecInterferometerError {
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
                write!(f, "Unsupported BEC version: {version}")
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(f, "Incomplete lifecycle flags: {flags:#04x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid BEC profile ID: {profile_id}")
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
            Self::SiteCountOutOfBounds { count } => {
                write!(f, "Condensate site count out of bounds: {count}")
            }
            Self::CondensateAtomCountOutOfBounds { count } => {
                write!(f, "Condensate atom count out of bounds: {count}")
            }
            Self::CondensateFractionOutOfBounds { fraction } => {
                write!(f, "Condensate fraction out of bounds: {fraction} ‰")
            }
            Self::CondensateTemperatureOutOfBounds { temp_nk } => {
                write!(f, "Condensate temperature out of bounds: {temp_nk} nK")
            }
            Self::BraggRecoilOutOfBounds { recoil_um_s } => {
                write!(f, "Bragg recoil velocity out of bounds: {recoil_um_s} µm/s")
            }
            Self::InterferometerBaselineOutOfBounds { baseline_ms } => {
                write!(f, "Interferometer baseline out of bounds: {baseline_ms} ms")
            }
            Self::FringeVisibilityOutOfBounds { visibility } => {
                write!(f, "Fringe visibility out of bounds: {visibility} ‰")
            }
            Self::GravitationalGradientOutOfBounds { gradient_eotvos } => {
                write!(
                    f,
                    "Gravitational gradient out of bounds: {gradient_eotvos} E"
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
                    "Latency budget exceeded: {latency_ns} ns > {MAX_BEC_LATENCY_NS} ns"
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

impl std::error::Error for BecInterferometerError {}

// ============================================================================
// STAGE 182 ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 182 BEC Matter-Wave Interferometer Engine.
#[derive(Debug)]
pub struct BecInterferometerEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    condensate_site_count: u32,
    mean_atom_count: u32,
    mean_fraction_permille: u32,
    mean_temperature_nk: u32,
    mean_recoil_velocity_um_s: u32,
    mean_baseline_time_ms: u32,
    mean_visibility_permille: u32,
    mean_gradient_eotvos: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl BecInterferometerEngine {
    /// Creates a new engine initialized at the specified baseline epoch.
    pub fn new(baseline_epoch: u32) -> Self {
        Self {
            current_epoch: baseline_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            condensate_site_count: 0,
            mean_atom_count: 0,
            mean_fraction_permille: 0,
            mean_temperature_nk: 0,
            mean_recoil_velocity_um_s: 0,
            mean_baseline_time_ms: 0,
            mean_visibility_permille: 0,
            mean_gradient_eotvos: 0,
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

    /// Step 1: Calibrate condensate traps, atom population, fraction, and temperature.
    pub fn step1_calibrate_condensates(
        &mut self,
        profile_id: u16,
        calibrations: &[BecCondensateCalibrationEntry],
    ) -> Result<[u8; 32], BecInterferometerError> {
        self.start_time = Instant::now();

        if !(1..=4).contains(&profile_id) {
            return Err(BecInterferometerError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(BecInterferometerError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_BEC_CONDENSATE_SITES as usize {
            return Err(BecInterferometerError::SiteCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_atom: u64 = 0;
        let mut sum_frac: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (idx, entry) in calibrations.iter().enumerate() {
            if entry.site_index != idx as u32 {
                return Err(BecInterferometerError::SiteCountOutOfBounds {
                    count: entry.site_index,
                });
            }
            if !(MIN_CONDENSATE_ATOM_COUNT..=MAX_CONDENSATE_ATOM_COUNT)
                .contains(&entry.condensate_atom_count)
            {
                return Err(BecInterferometerError::CondensateAtomCountOutOfBounds {
                    count: entry.condensate_atom_count,
                });
            }
            if !(MIN_CONDENSATE_FRACTION_PERMILLE..=MAX_CONDENSATE_FRACTION_PERMILLE)
                .contains(&entry.condensate_fraction_permille)
            {
                return Err(BecInterferometerError::CondensateFractionOutOfBounds {
                    fraction: entry.condensate_fraction_permille,
                });
            }
            if !(MIN_CONDENSATE_TEMPERATURE_NK..=MAX_CONDENSATE_TEMPERATURE_NK)
                .contains(&entry.condensate_temperature_nk)
            {
                return Err(BecInterferometerError::CondensateTemperatureOutOfBounds {
                    temp_nk: entry.condensate_temperature_nk,
                });
            }

            sum_atom += entry.condensate_atom_count as u64;
            sum_frac += entry.condensate_fraction_permille as u64;
            sum_temp += entry.condensate_temperature_nk as u64;
        }

        let n = calibrations.len() as u64;
        self.profile_id = profile_id;
        self.condensate_site_count = calibrations.len() as u32;
        self.mean_atom_count = (sum_atom / n) as u32;
        self.mean_fraction_permille = (sum_frac / n) as u32;
        self.mean_temperature_nk = (sum_temp / n) as u32;

        let root = compute_bec_calibration_merkle_root(calibrations);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_BEC_CONDENSATE_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure matter-wave Bragg recoil, baseline interrogation time, fringe visibility, and gravitational gradient.
    pub fn step2_measure_matter_wave_fringes(
        &mut self,
        telemetry: &[BecMatterWaveTelemetryEntry],
    ) -> Result<BecTelemetryOutput, BecInterferometerError> {
        if self.lifecycle_flags & FLAG_BEC_CONDENSATE_CALIBRATED == 0 {
            return Err(BecInterferometerError::InvalidLifecycleOrder {
                expected_flag: FLAG_BEC_CONDENSATE_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(BecInterferometerError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.condensate_site_count as usize {
            return Err(BecInterferometerError::MismatchedEntryCount {
                cal_count: self.condensate_site_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_recoil: u64 = 0;
        let mut sum_base: u64 = 0;
        let mut sum_vis: u64 = 0;
        let mut sum_grad: u64 = 0;

        for (idx, entry) in telemetry.iter().enumerate() {
            if entry.site_index != idx as u32 {
                return Err(BecInterferometerError::SiteCountOutOfBounds {
                    count: entry.site_index,
                });
            }
            if !(MIN_BRAGG_PULSE_RECOIL_UM_S..=MAX_BRAGG_PULSE_RECOIL_UM_S)
                .contains(&entry.bragg_pulse_recoil_velocity_um_s)
            {
                return Err(BecInterferometerError::BraggRecoilOutOfBounds {
                    recoil_um_s: entry.bragg_pulse_recoil_velocity_um_s,
                });
            }
            if !(MIN_INTERFEROMETER_BASELINE_MS..=MAX_INTERFEROMETER_BASELINE_MS)
                .contains(&entry.interferometer_baseline_time_ms)
            {
                return Err(BecInterferometerError::InterferometerBaselineOutOfBounds {
                    baseline_ms: entry.interferometer_baseline_time_ms,
                });
            }
            if !(MIN_FRINGE_VISIBILITY_PERMILLE..=MAX_FRINGE_VISIBILITY_PERMILLE)
                .contains(&entry.fringe_visibility_permille)
            {
                return Err(BecInterferometerError::FringeVisibilityOutOfBounds {
                    visibility: entry.fringe_visibility_permille,
                });
            }
            if !(MIN_GRAVITATIONAL_GRADIENT_EOTVOS..=MAX_GRAVITATIONAL_GRADIENT_EOTVOS)
                .contains(&entry.gravitational_gradient_eotvos)
            {
                return Err(BecInterferometerError::GravitationalGradientOutOfBounds {
                    gradient_eotvos: entry.gravitational_gradient_eotvos,
                });
            }

            sum_recoil += entry.bragg_pulse_recoil_velocity_um_s as u64;
            sum_base += entry.interferometer_baseline_time_ms as u64;
            sum_vis += entry.fringe_visibility_permille as u64;
            sum_grad += entry.gravitational_gradient_eotvos as u64;
        }

        let n = telemetry.len() as u64;
        let mean_recoil = (sum_recoil / n) as u32;
        let mean_base = (sum_base / n) as u32;
        let mean_vis = (sum_vis / n) as u32;
        let mean_grad = (sum_grad / n) as u32;

        self.mean_recoil_velocity_um_s = mean_recoil;
        self.mean_baseline_time_ms = mean_base;
        self.mean_visibility_permille = mean_vis;
        self.mean_gradient_eotvos = mean_grad;

        let digest = compute_bec_telemetry_digest(telemetry);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_BEC_MATTER_WAVES_MEASURED;

        Ok((digest, mean_recoil, mean_base, mean_vis, mean_grad))
    }

    /// Step 3: Latch BEC interferometer state, monotonic epoch, and seal 240-byte descriptor.
    pub fn step3_latch_bec_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            BecInterferometerDescriptor,
            [u8; BEC_INTERFEROMETER_WIRE_LEN],
        ),
        BecInterferometerError,
    > {
        if self.lifecycle_flags & FLAG_BEC_MATTER_WAVES_MEASURED == 0 {
            return Err(BecInterferometerError::InvalidLifecycleOrder {
                expected_flag: FLAG_BEC_MATTER_WAVES_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(BecInterferometerError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(BecInterferometerError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_BEC_LATENCY_NS {
            return Err(BecInterferometerError::LatencyBudgetExceeded {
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

        self.lifecycle_flags |= FLAG_BEC_STATE_LATCHED | FLAG_BEC_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        // Assembly of descriptor slice (0..208)
        let mut wire = [0u8; BEC_INTERFEROMETER_WIRE_LEN];
        wire[0..4].copy_from_slice(&BEC_INTERFEROMETER_MAGIC);
        wire[4] = BEC_INTERFEROMETER_VERSION;
        wire[5] = self.lifecycle_flags;
        wire[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        wire[8..12].copy_from_slice(&target_epoch.to_le_bytes());
        wire[12..16].copy_from_slice(&self.condensate_site_count.to_le_bytes());
        wire[16..20].copy_from_slice(&self.mean_atom_count.to_le_bytes());
        wire[20..24].copy_from_slice(&self.mean_fraction_permille.to_le_bytes());
        wire[24..28].copy_from_slice(&self.mean_temperature_nk.to_le_bytes());
        wire[28..32].copy_from_slice(&self.mean_recoil_velocity_um_s.to_le_bytes());
        wire[32..36].copy_from_slice(&self.mean_baseline_time_ms.to_le_bytes());
        wire[36..40].copy_from_slice(&self.mean_visibility_permille.to_le_bytes());
        wire[40..48].copy_from_slice(&elapsed_ns.to_le_bytes());
        wire[48..80].copy_from_slice(tx_master);
        wire[80..112].copy_from_slice(rx_target);
        wire[112..144].copy_from_slice(&self.calibration_merkle_root);
        wire[144..176].copy_from_slice(&self.telemetry_digest);
        wire[176..208].copy_from_slice(&latched_post_state_root);

        let mut descriptor = BecInterferometerDescriptor {
            magic: BEC_INTERFEROMETER_MAGIC,
            version: BEC_INTERFEROMETER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            condensate_site_count: self.condensate_site_count,
            condensate_atom_count: self.mean_atom_count,
            condensate_fraction_permille: self.mean_fraction_permille,
            condensate_temperature_nk: self.mean_temperature_nk,
            bragg_pulse_recoil_velocity_um_s: self.mean_recoil_velocity_um_s,
            interferometer_baseline_time_ms: self.mean_baseline_time_ms,
            fringe_visibility_permille: self.mean_visibility_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            bec_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_bec_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[BecCondensateCalibrationEntry],
        telemetry: &[BecMatterWaveTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            BecInterferometerDescriptor,
            [u8; BEC_INTERFEROMETER_WIRE_LEN],
        ),
        BecInterferometerError,
    > {
        self.step1_calibrate_condensates(profile_id, calibrations)?;
        self.step2_measure_matter_wave_fringes(telemetry)?;
        self.step3_latch_bec_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// HELPER FUNCTIONS & MERKLE COMPUTATION
// ============================================================================

/// Computes the cryptographic Merkle root over all BEC condensate calibration entries.
pub fn compute_bec_calibration_merkle_root(entries: &[BecCondensateCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.site_index.to_le_bytes());
            buf[4..8].copy_from_slice(&e.condensate_atom_count.to_le_bytes());
            buf[8..12].copy_from_slice(&e.condensate_fraction_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&e.condensate_temperature_nk.to_le_bytes());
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

/// Computes the cryptographic digest over all BEC matter-wave telemetry entries.
pub fn compute_bec_telemetry_digest(entries: &[BecMatterWaveTelemetryEntry]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(entries.len() * 20);
    for e in entries {
        payload.extend_from_slice(&e.site_index.to_le_bytes());
        payload.extend_from_slice(&e.bragg_pulse_recoil_velocity_um_s.to_le_bytes());
        payload.extend_from_slice(&e.interferometer_baseline_time_ms.to_le_bytes());
        payload.extend_from_slice(&e.fringe_visibility_permille.to_le_bytes());
        payload.extend_from_slice(&e.gravitational_gradient_eotvos.to_le_bytes());
    }
    blake3_hash(&payload)
}

/// Helper generating deterministic node test HGEI identity keys.
pub fn make_test_bec_node(seed: u8) -> [u8; 32] {
    let mut key = [seed; 32];
    key[0] = seed ^ 0x5C;
    key[31] = seed ^ 0xC5;
    key
}

/// Computes the keyed BLAKE3 MAC over bytes 0..208 for a BEC descriptor.
pub fn compute_bec_interferometer_mac(
    desc: &BecInterferometerDescriptor,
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
    fn test_bec_interferometer_full_lifecycle_and_wire_roundtrip() {
        let origin = make_test_bec_node(0x21);
        let dest = make_test_bec_node(0x22);
        let mut engine = BecInterferometerEngine::new(0);

        let mut cals = Vec::new();
        let mut telemetry = Vec::new();

        for i in 0..16 {
            cals.push(BecCondensateCalibrationEntry {
                site_index: i,
                condensate_atom_count: 50_000 + (i % 20) * 1_000,
                condensate_fraction_permille: 850 + (i % 10) * 10,
                condensate_temperature_nk: 50 + (i % 15) * 5,
            });
            telemetry.push(BecMatterWaveTelemetryEntry {
                site_index: i,
                bragg_pulse_recoil_velocity_um_s: 1_500 + (i % 10) * 50,
                interferometer_baseline_time_ms: 100 + (i % 20) * 10,
                fringe_visibility_permille: 800 + (i % 15) * 10,
                gravitational_gradient_eotvos: 200 + (i % 10) * 20,
            });
        }

        let (desc, wire) = engine
            .execute_full_bec_lifecycle(
                PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
                &cals,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("BEC lifecycle failed");

        assert_eq!(desc.magic, BEC_INTERFEROMETER_MAGIC);
        assert_eq!(desc.version, BEC_INTERFEROMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_BEC_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.condensate_site_count, 16);
        assert_eq!(desc.tx_master_hgei, origin);
        assert_eq!(desc.rx_target_hgei, dest);
        assert!(desc.execution_latency_ns <= MAX_BEC_LATENCY_NS);

        let decoded = BecInterferometerDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_bec_interferometer_bounds_and_validations() {
        let origin = make_test_bec_node(0x31);
        let dest = make_test_bec_node(0x32);
        let mut engine = BecInterferometerEngine::new(5);

        // 1. Invalid profile ID
        let res = engine.step1_calibrate_condensates(99, &[]);
        assert!(matches!(
            res,
            Err(BecInterferometerError::InvalidProfileId { .. })
        ));

        // 2. Empty calibration entries
        let res = engine
            .step1_calibrate_condensates(PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC, &[]);
        assert!(matches!(
            res,
            Err(BecInterferometerError::EmptyCalibrationEntries)
        ));

        // 3. Atom count out of bounds
        let bad_cal = vec![BecCondensateCalibrationEntry {
            site_index: 0,
            condensate_atom_count: 500, // < MIN_CONDENSATE_ATOM_COUNT (1,000)
            condensate_fraction_permille: 800,
            condensate_temperature_nk: 50,
        }];
        let res = engine
            .step1_calibrate_condensates(PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC, &bad_cal);
        assert!(matches!(
            res,
            Err(BecInterferometerError::CondensateAtomCountOutOfBounds { .. })
        ));

        // 4. Non-monotonic epoch progression
        let valid_cal = vec![BecCondensateCalibrationEntry {
            site_index: 0,
            condensate_atom_count: 20_000,
            condensate_fraction_permille: 850,
            condensate_temperature_nk: 40,
        }];
        let valid_telemetry = vec![BecMatterWaveTelemetryEntry {
            site_index: 0,
            bragg_pulse_recoil_velocity_um_s: 1_200,
            interferometer_baseline_time_ms: 150,
            fringe_visibility_permille: 850,
            gravitational_gradient_eotvos: 250,
        }];
        engine
            .step1_calibrate_condensates(
                PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
                &valid_cal,
            )
            .unwrap();
        engine
            .step2_measure_matter_wave_fringes(&valid_telemetry)
            .unwrap();

        let epoch_res = engine.step3_latch_bec_state(5, &origin, &dest); // proposed <= last (5 <= 5)
        assert!(matches!(
            epoch_res,
            Err(BecInterferometerError::NonMonotonicEpoch { .. })
        ));

        // 5. Endpoint identity collision
        let collision_res = engine.step3_latch_bec_state(6, &origin, &origin);
        assert!(matches!(
            collision_res,
            Err(BecInterferometerError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_bec_interferometer_16_point_tamper_matrix() {
        let origin = make_test_bec_node(0x41);
        let dest = make_test_bec_node(0x42);
        let mut engine = BecInterferometerEngine::new(0);

        let cal = vec![BecCondensateCalibrationEntry {
            site_index: 0,
            condensate_atom_count: 10_000,
            condensate_fraction_permille: 900,
            condensate_temperature_nk: 25,
        }];
        let telemetry = vec![BecMatterWaveTelemetryEntry {
            site_index: 0,
            bragg_pulse_recoil_velocity_um_s: 1_000,
            interferometer_baseline_time_ms: 100,
            fringe_visibility_permille: 900,
            gravitational_gradient_eotvos: 150,
        }];

        let (_desc, wire) = engine
            .execute_full_bec_lifecycle(
                PROFILE_RUBIDIUM_87_ALL_OPTICAL_GRAVIMETRIC_BEC,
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
            let res = BecInterferometerDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
