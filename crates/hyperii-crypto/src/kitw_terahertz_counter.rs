#![forbid(unsafe_code)]
//! # Stage 189: Superconducting Kinetic Inductance Traveling-Wave (KITW) Terahertz Photon Counter & Hot-Spot Thermalization Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-389: Superconducting Kinetic Inductance Terahertz Photon Counter Interfaces
//! - ADR-420: Superconducting Kinetic Inductance Traveling-Wave (KITW) Terahertz Photon Counter & Hot-Spot Thermalization Engine (Stage 189)
//! - IETF draft-hyperii-core-protocol-03: Section 9.189 (Stage 189 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 189 KITW Terahertz Photon Counter Wire Descriptor (`HKTC` in ASCII).
pub const KITW_TERAHERTZ_COUNTER_MAGIC: [u8; 4] = [0x48, 0x4B, 0x54, 0x43];

/// Wire protocol version for Stage 189 KITW Terahertz Photon Counter Engine.
pub const KITW_TERAHERTZ_COUNTER_VERSION: u8 = 1;

/// Exact wire length for Stage 189 Canonical Wire Descriptor (240 bytes).
pub const KITW_TERAHERTZ_COUNTER_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 189 BLAKE3 MAC verification.
pub const DOMAIN_KITW_TERAHERTZ_COUNTER_STR: &str = "HYPERII-V3-KITW-TERAHERTZ-COUNTER-V1";

/// Stage lifecycle flags.
pub const FLAG_KITW_RESONATOR_CALIBRATED: u8 = 0x01;
pub const FLAG_KITW_THERMALIZATION_MEASURED: u8 = 0x02;
pub const FLAG_KITW_STATE_LATCHED: u8 = 0x04;
pub const FLAG_KITW_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_KITW_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// TiN/NbTiN Traveling-Wave Parametric Sub-THz Photon Counter.
pub const PROFILE_TIN_NBTI_TRAVELING_WAVE_SUB_THZ_COUNTER: u16 = 1;

/// Granular Aluminum High Kinetic Inductance Single-Quanta Detector.
pub const PROFILE_GRANULAR_ALUMINUM_HIGH_KINETIC_INDUCTANCE_DETECTOR: u16 = 2;

/// Frequency-Division Multiplexed KID Submillimeter Focal-Plane Array.
pub const PROFILE_FREQUENCY_MULTIPLEXED_KID_SUBMILLIMETER_ARRAY: u16 = 3;

/// Phonon-Trapping Membrane Hot-Spot Microcalorimeter for THz Astronomy.
pub const PROFILE_PHONON_TRAPPING_HOT_SPOT_CALORIMETER: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated counter pixels (1 pixel).
pub const MIN_KITW_PIXEL_COUNT: u32 = 1;
/// Maximum allowable evaluated counter pixels (1,000 pixels).
pub const MAX_KITW_PIXEL_COUNT: u32 = 1_000;

/// Minimum kinetic inductance fraction α_k in permille (100 ‰ = 0.100).
pub const MIN_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE: u32 = 100;
/// Maximum kinetic inductance fraction α_k in permille (999 ‰ = 0.999).
pub const MAX_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE: u32 = 999;

/// Minimum internal quality factor Q_i (5,000).
pub const MIN_KITW_QUALITY_FACTOR_QI: u32 = 5_000;
/// Maximum internal quality factor Q_i (2,000,000).
pub const MAX_KITW_QUALITY_FACTOR_QI: u32 = 2_000_000;

/// Minimum readout probe microwave frequency in MHz (500 MHz).
pub const MIN_KITW_READOUT_PROBE_FREQUENCY_MHZ: u32 = 500;
/// Maximum readout probe microwave frequency in MHz (20,000 MHz = 20 GHz).
pub const MAX_KITW_READOUT_PROBE_FREQUENCY_MHZ: u32 = 20_000;

/// Minimum detection optical bandwidth in GHz (100 GHz = 0.1 THz).
pub const MIN_KITW_DETECTION_BANDWIDTH_GHZ: u32 = 100;
/// Maximum detection optical bandwidth in GHz (10,000 GHz = 10 THz).
pub const MAX_KITW_DETECTION_BANDWIDTH_GHZ: u32 = 10_000;

/// Minimum responsivity in radians per electron-volt (10 rad/eV).
pub const MIN_KITW_RESPONSIVITY_RADIANS_PER_EV: u32 = 10;
/// Maximum responsivity in radians per electron-volt (10,000 rad/eV).
pub const MAX_KITW_RESPONSIVITY_RADIANS_PER_EV: u32 = 10_000;

/// Minimum quasiparticle recombination relaxation time in microseconds (1 μs).
pub const MIN_KITW_QUASIPARTICLE_RECOMBINATION_US: u32 = 1;
/// Maximum quasiparticle recombination relaxation time in microseconds (5,000 μs = 5 ms).
pub const MAX_KITW_QUASIPARTICLE_RECOMBINATION_US: u32 = 5_000;

/// Maximum allowable execution latency for Stage 189 operations (10.0 ms = 10,000,000 ns).
pub const MAX_KITW_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 189 KITW Terahertz Photon Counter Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KitwTerahertzCounterError {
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
    PixelCountOutOfBounds {
        count: u32,
    },
    KineticInductanceFractionOutOfBounds {
        fraction_permille: u32,
    },
    QualityFactorOutOfBounds {
        quality_factor_qi: u32,
    },
    ReadoutProbeFrequencyOutOfBounds {
        freq_mhz: u32,
    },
    DetectionBandwidthOutOfBounds {
        bandwidth_ghz: u32,
    },
    ResponsivityOutOfBounds {
        responsivity_rad_ev: u32,
    },
    QuasiparticleRecombinationOutOfBounds {
        recombination_us: u32,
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

impl fmt::Display for KitwTerahertzCounterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "KITW wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid KITW magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported KITW wire version: {version} (expected {KITW_TERAHERTZ_COUNTER_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete KITW lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_KITW_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid KITW profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::PixelCountOutOfBounds { count } => {
                write!(
                    f,
                    "KITW evaluated pixel count {count} out of bounds ({MIN_KITW_PIXEL_COUNT}..={MAX_KITW_PIXEL_COUNT})"
                )
            }
            Self::KineticInductanceFractionOutOfBounds { fraction_permille } => {
                write!(
                    f,
                    "Kinetic inductance fraction α_k {fraction_permille} ‰ out of bounds ({MIN_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE}..={MAX_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE})"
                )
            }
            Self::QualityFactorOutOfBounds { quality_factor_qi } => {
                write!(
                    f,
                    "Internal quality factor Q_i {quality_factor_qi} out of bounds ({MIN_KITW_QUALITY_FACTOR_QI}..={MAX_KITW_QUALITY_FACTOR_QI})"
                )
            }
            Self::ReadoutProbeFrequencyOutOfBounds { freq_mhz } => {
                write!(
                    f,
                    "Readout probe frequency {freq_mhz} MHz out of bounds ({MIN_KITW_READOUT_PROBE_FREQUENCY_MHZ}..={MAX_KITW_READOUT_PROBE_FREQUENCY_MHZ})"
                )
            }
            Self::DetectionBandwidthOutOfBounds { bandwidth_ghz } => {
                write!(
                    f,
                    "Detection optical bandwidth {bandwidth_ghz} GHz out of bounds ({MIN_KITW_DETECTION_BANDWIDTH_GHZ}..={MAX_KITW_DETECTION_BANDWIDTH_GHZ})"
                )
            }
            Self::ResponsivityOutOfBounds {
                responsivity_rad_ev,
            } => {
                write!(
                    f,
                    "Responsivity {responsivity_rad_ev} rad/eV out of bounds ({MIN_KITW_RESPONSIVITY_RADIANS_PER_EV}..={MAX_KITW_RESPONSIVITY_RADIANS_PER_EV})"
                )
            }
            Self::QuasiparticleRecombinationOutOfBounds { recombination_us } => {
                write!(
                    f,
                    "Quasiparticle recombination time {recombination_us} μs out of bounds ({MIN_KITW_QUASIPARTICLE_RECOMBINATION_US}..={MAX_KITW_QUASIPARTICLE_RECOMBINATION_US})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "KITW resonator calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "KITW thermalization telemetry entries set cannot be empty"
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
                    "KITW execution latency {latency_ns} ns exceeded budget of {MAX_KITW_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for KITW descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid KITW lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for KitwTerahertzCounterError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual kinetic inductance counter pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitwResonatorCalibrationEntry {
    pub pixel_index: u32,
    pub kinetic_inductance_fraction_permille: u32,
    pub resonator_quality_factor_qi: u32,
    pub readout_probe_frequency_mhz: u32,
}

/// Hot-spot thermalization telemetry entry for THz detection responsivity and recombination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KitwThermalizationTelemetryEntry {
    pub pixel_index: u32,
    pub detection_bandwidth_ghz: u32,
    pub responsivity_radians_per_ev: u32,
    pub quasiparticle_recombination_us: u32,
}

/// Canonical 240-byte wire descriptor for Stage 189 KITW Terahertz Photon Counter Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KitwTerahertzCounterDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_pixel_count: u32,
    pub mean_kinetic_inductance_fraction_permille: u32,
    pub mean_resonator_quality_factor_qi: u32,
    pub mean_readout_probe_frequency_mhz: u32,
    pub mean_detection_bandwidth_ghz: u32,
    pub mean_responsivity_radians_per_ev: u32,
    pub mean_quasiparticle_recombination_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_calibration_merkle_root: [u8; 32],
    pub thermalization_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl KitwTerahertzCounterDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; KITW_TERAHERTZ_COUNTER_WIRE_LEN] {
        let mut bytes = [0u8; KITW_TERAHERTZ_COUNTER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_pixel_count.to_le_bytes());
        bytes[16..20]
            .copy_from_slice(&self.mean_kinetic_inductance_fraction_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_resonator_quality_factor_qi.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_readout_probe_frequency_mhz.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_detection_bandwidth_ghz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_responsivity_radians_per_ev.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_quasiparticle_recombination_us.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.resonator_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.thermalization_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_KITW_TERAHERTZ_COUNTER_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, KitwTerahertzCounterError> {
        if bytes.len() != KITW_TERAHERTZ_COUNTER_WIRE_LEN {
            return Err(KitwTerahertzCounterError::InvalidWireLength {
                expected: KITW_TERAHERTZ_COUNTER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != KITW_TERAHERTZ_COUNTER_MAGIC {
            return Err(KitwTerahertzCounterError::InvalidMagic {
                expected: KITW_TERAHERTZ_COUNTER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != KITW_TERAHERTZ_COUNTER_VERSION {
            return Err(KitwTerahertzCounterError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_KITW_STAGES {
            return Err(KitwTerahertzCounterError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(KitwTerahertzCounterError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_pixel_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_KITW_PIXEL_COUNT..=MAX_KITW_PIXEL_COUNT).contains(&evaluated_pixel_count) {
            return Err(KitwTerahertzCounterError::PixelCountOutOfBounds {
                count: evaluated_pixel_count,
            });
        }

        let mean_kinetic_inductance_fraction_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE
            ..=MAX_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE)
            .contains(&mean_kinetic_inductance_fraction_permille)
        {
            return Err(
                KitwTerahertzCounterError::KineticInductanceFractionOutOfBounds {
                    fraction_permille: mean_kinetic_inductance_fraction_permille,
                },
            );
        }

        let mean_resonator_quality_factor_qi =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_KITW_QUALITY_FACTOR_QI..=MAX_KITW_QUALITY_FACTOR_QI)
            .contains(&mean_resonator_quality_factor_qi)
        {
            return Err(KitwTerahertzCounterError::QualityFactorOutOfBounds {
                quality_factor_qi: mean_resonator_quality_factor_qi,
            });
        }

        let mean_readout_probe_frequency_mhz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_KITW_READOUT_PROBE_FREQUENCY_MHZ..=MAX_KITW_READOUT_PROBE_FREQUENCY_MHZ)
            .contains(&mean_readout_probe_frequency_mhz)
        {
            return Err(
                KitwTerahertzCounterError::ReadoutProbeFrequencyOutOfBounds {
                    freq_mhz: mean_readout_probe_frequency_mhz,
                },
            );
        }

        let mean_detection_bandwidth_ghz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_KITW_DETECTION_BANDWIDTH_GHZ..=MAX_KITW_DETECTION_BANDWIDTH_GHZ)
            .contains(&mean_detection_bandwidth_ghz)
        {
            return Err(KitwTerahertzCounterError::DetectionBandwidthOutOfBounds {
                bandwidth_ghz: mean_detection_bandwidth_ghz,
            });
        }

        let mean_responsivity_radians_per_ev =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_KITW_RESPONSIVITY_RADIANS_PER_EV..=MAX_KITW_RESPONSIVITY_RADIANS_PER_EV)
            .contains(&mean_responsivity_radians_per_ev)
        {
            return Err(KitwTerahertzCounterError::ResponsivityOutOfBounds {
                responsivity_rad_ev: mean_responsivity_radians_per_ev,
            });
        }

        let mean_quasiparticle_recombination_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_KITW_QUASIPARTICLE_RECOMBINATION_US..=MAX_KITW_QUASIPARTICLE_RECOMBINATION_US)
            .contains(&mean_quasiparticle_recombination_us)
        {
            return Err(
                KitwTerahertzCounterError::QuasiparticleRecombinationOutOfBounds {
                    recombination_us: mean_quasiparticle_recombination_us,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_KITW_LATENCY_NS {
            return Err(KitwTerahertzCounterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(KitwTerahertzCounterError::EndpointIdentityCollision);
        }

        let mut resonator_calibration_merkle_root = [0u8; 32];
        resonator_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut thermalization_telemetry_digest = [0u8; 32];
        thermalization_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_pixel_count,
            mean_kinetic_inductance_fraction_permille,
            mean_resonator_quality_factor_qi,
            mean_readout_probe_frequency_mhz,
            mean_detection_bandwidth_ghz,
            mean_responsivity_radians_per_ev,
            mean_quasiparticle_recombination_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resonator_calibration_merkle_root,
            thermalization_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(KitwTerahertzCounterError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 189 KITW Terahertz Photon Counter Engine.
#[derive(Debug, Clone)]
pub struct KitwTerahertzCounterEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    evaluated_pixel_count: u32,
    mean_kinetic_inductance_fraction_permille: u32,
    mean_resonator_quality_factor_qi: u32,
    mean_readout_probe_frequency_mhz: u32,
    mean_detection_bandwidth_ghz: u32,
    mean_responsivity_radians_per_ev: u32,
    mean_quasiparticle_recombination_us: u32,
}

impl KitwTerahertzCounterEngine {
    /// Instantiates a new KITW Terahertz Counter engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            evaluated_pixel_count: 0,
            mean_kinetic_inductance_fraction_permille: 0,
            mean_resonator_quality_factor_qi: 0,
            mean_readout_probe_frequency_mhz: 0,
            mean_detection_bandwidth_ghz: 0,
            mean_responsivity_radians_per_ev: 0,
            mean_quasiparticle_recombination_us: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate kinetic inductance resonators, α_k fraction, Q_i factor, and probe frequencies.
    pub fn step1_calibrate_resonators(
        &mut self,
        profile_id: u16,
        calibrations: &[KitwResonatorCalibrationEntry],
    ) -> Result<[u8; 32], KitwTerahertzCounterError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(KitwTerahertzCounterError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(KitwTerahertzCounterError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_KITW_PIXEL_COUNT as usize {
            return Err(KitwTerahertzCounterError::PixelCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_alpha: u64 = 0;
        let mut sum_qi: u64 = 0;
        let mut sum_probe: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.pixel_index != idx as u32 {
                return Err(KitwTerahertzCounterError::PixelCountOutOfBounds {
                    count: c.pixel_index,
                });
            }
            if !(MIN_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE
                ..=MAX_KITW_KINETIC_INDUCTANCE_FRACTION_PERMILLE)
                .contains(&c.kinetic_inductance_fraction_permille)
            {
                return Err(
                    KitwTerahertzCounterError::KineticInductanceFractionOutOfBounds {
                        fraction_permille: c.kinetic_inductance_fraction_permille,
                    },
                );
            }
            if !(MIN_KITW_QUALITY_FACTOR_QI..=MAX_KITW_QUALITY_FACTOR_QI)
                .contains(&c.resonator_quality_factor_qi)
            {
                return Err(KitwTerahertzCounterError::QualityFactorOutOfBounds {
                    quality_factor_qi: c.resonator_quality_factor_qi,
                });
            }
            if !(MIN_KITW_READOUT_PROBE_FREQUENCY_MHZ..=MAX_KITW_READOUT_PROBE_FREQUENCY_MHZ)
                .contains(&c.readout_probe_frequency_mhz)
            {
                return Err(
                    KitwTerahertzCounterError::ReadoutProbeFrequencyOutOfBounds {
                        freq_mhz: c.readout_probe_frequency_mhz,
                    },
                );
            }

            sum_alpha += c.kinetic_inductance_fraction_permille as u64;
            sum_qi += c.resonator_quality_factor_qi as u64;
            sum_probe += c.readout_probe_frequency_mhz as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-KITW-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.pixel_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.kinetic_inductance_fraction_permille.to_le_bytes());
            leaf_data.extend_from_slice(&c.resonator_quality_factor_qi.to_le_bytes());
            leaf_data.extend_from_slice(&c.readout_probe_frequency_mhz.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.evaluated_pixel_count = n as u32;
        self.mean_kinetic_inductance_fraction_permille = (sum_alpha / n as u64) as u32;
        self.mean_resonator_quality_factor_qi = (sum_qi / n as u64) as u32;
        self.mean_readout_probe_frequency_mhz = (sum_probe / n as u64) as u32;

        let root = compute_kitw_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_KITW_RESONATOR_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure THz hot-spot thermalization bandwidth, responsivity, and recombination relaxation.
    pub fn step2_measure_thermalization(
        &mut self,
        telemetry: &[KitwThermalizationTelemetryEntry],
    ) -> Result<[u8; 32], KitwTerahertzCounterError> {
        if self.lifecycle_flags & FLAG_KITW_RESONATOR_CALIBRATED == 0 {
            return Err(KitwTerahertzCounterError::InvalidLifecycleOrder {
                expected_flag: FLAG_KITW_RESONATOR_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(KitwTerahertzCounterError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_pixel_count as usize {
            return Err(KitwTerahertzCounterError::MismatchedEntryCount {
                cal_count: self.evaluated_pixel_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_bw: u64 = 0;
        let mut sum_resp: u64 = 0;
        let mut sum_recomb: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-KITW-THERMALIZATION-TELEMETRY-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.pixel_index != idx as u32 {
                return Err(KitwTerahertzCounterError::PixelCountOutOfBounds {
                    count: t.pixel_index,
                });
            }
            if !(MIN_KITW_DETECTION_BANDWIDTH_GHZ..=MAX_KITW_DETECTION_BANDWIDTH_GHZ)
                .contains(&t.detection_bandwidth_ghz)
            {
                return Err(KitwTerahertzCounterError::DetectionBandwidthOutOfBounds {
                    bandwidth_ghz: t.detection_bandwidth_ghz,
                });
            }
            if !(MIN_KITW_RESPONSIVITY_RADIANS_PER_EV..=MAX_KITW_RESPONSIVITY_RADIANS_PER_EV)
                .contains(&t.responsivity_radians_per_ev)
            {
                return Err(KitwTerahertzCounterError::ResponsivityOutOfBounds {
                    responsivity_rad_ev: t.responsivity_radians_per_ev,
                });
            }
            if !(MIN_KITW_QUASIPARTICLE_RECOMBINATION_US..=MAX_KITW_QUASIPARTICLE_RECOMBINATION_US)
                .contains(&t.quasiparticle_recombination_us)
            {
                return Err(
                    KitwTerahertzCounterError::QuasiparticleRecombinationOutOfBounds {
                        recombination_us: t.quasiparticle_recombination_us,
                    },
                );
            }

            sum_bw += t.detection_bandwidth_ghz as u64;
            sum_resp += t.responsivity_radians_per_ev as u64;
            sum_recomb += t.quasiparticle_recombination_us as u64;

            msg.extend_from_slice(&t.pixel_index.to_le_bytes());
            msg.extend_from_slice(&t.detection_bandwidth_ghz.to_le_bytes());
            msg.extend_from_slice(&t.responsivity_radians_per_ev.to_le_bytes());
            msg.extend_from_slice(&t.quasiparticle_recombination_us.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_detection_bandwidth_ghz = (sum_bw / n as u64) as u32;
        self.mean_responsivity_radians_per_ev = (sum_resp / n as u64) as u32;
        self.mean_quasiparticle_recombination_us = (sum_recomb / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_KITW_THERMALIZATION_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_kitw_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            KitwTerahertzCounterDescriptor,
            [u8; KITW_TERAHERTZ_COUNTER_WIRE_LEN],
        ),
        KitwTerahertzCounterError,
    > {
        if self.lifecycle_flags & FLAG_KITW_THERMALIZATION_MEASURED == 0 {
            return Err(KitwTerahertzCounterError::InvalidLifecycleOrder {
                expected_flag: FLAG_KITW_THERMALIZATION_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(KitwTerahertzCounterError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(KitwTerahertzCounterError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_KITW_LATENCY_NS {
            return Err(KitwTerahertzCounterError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-KITW-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_KITW_STATE_LATCHED | FLAG_KITW_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = KitwTerahertzCounterDescriptor {
            magic: KITW_TERAHERTZ_COUNTER_MAGIC,
            version: KITW_TERAHERTZ_COUNTER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_pixel_count: self.evaluated_pixel_count,
            mean_kinetic_inductance_fraction_permille: self
                .mean_kinetic_inductance_fraction_permille,
            mean_resonator_quality_factor_qi: self.mean_resonator_quality_factor_qi,
            mean_readout_probe_frequency_mhz: self.mean_readout_probe_frequency_mhz,
            mean_detection_bandwidth_ghz: self.mean_detection_bandwidth_ghz,
            mean_responsivity_radians_per_ev: self.mean_responsivity_radians_per_ev,
            mean_quasiparticle_recombination_us: self.mean_quasiparticle_recombination_us,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            resonator_calibration_merkle_root: self.calibration_merkle_root,
            thermalization_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_kitw_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[KitwResonatorCalibrationEntry],
        telemetry: &[KitwThermalizationTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            KitwTerahertzCounterDescriptor,
            [u8; KITW_TERAHERTZ_COUNTER_WIRE_LEN],
        ),
        KitwTerahertzCounterError,
    > {
        self.step1_calibrate_resonators(profile_id, calibrations)?;
        self.step2_measure_thermalization(telemetry)?;
        self.step3_latch_kitw_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_kitw_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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
pub fn make_test_kitw_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x4B; // 'K'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_kitw_terahertz_counter_mac(
    desc: &KitwTerahertzCounterDescriptor,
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

    fn generate_calibrations(count: usize) -> Vec<KitwResonatorCalibrationEntry> {
        (0..count)
            .map(|i| KitwResonatorCalibrationEntry {
                pixel_index: i as u32,
                kinetic_inductance_fraction_permille: 500 + ((i % 40) as u32) * 10,
                resonator_quality_factor_qi: 50_000 + ((i % 30) as u32) * 5_000,
                readout_probe_frequency_mhz: 4_000 + ((i % 20) as u32) * 100,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<KitwThermalizationTelemetryEntry> {
        (0..count)
            .map(|i| KitwThermalizationTelemetryEntry {
                pixel_index: i as u32,
                detection_bandwidth_ghz: 1_000 + ((i % 25) as u32) * 50,
                responsivity_radians_per_ev: 500 + ((i % 20) as u32) * 20,
                quasiparticle_recombination_us: 100 + ((i % 15) as u32) * 10,
            })
            .collect()
    }

    #[test]
    fn test_kitw_terahertz_counter_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(
            std::mem::size_of::<KitwTerahertzCounterDescriptor>(),
            KITW_TERAHERTZ_COUNTER_WIRE_LEN
        );

        let tx = make_test_kitw_node(0xAA);
        let rx = make_test_kitw_node(0xBB);

        for profile in 1..=4 {
            let mut engine = KitwTerahertzCounterEngine::new(100);
            let cal = generate_calibrations(16);
            let tele = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_kitw_lifecycle(profile, &cal, &tele, 101, &tx, &rx)
                .expect("full lifecycle should succeed");

            assert_eq!(wire.len(), KITW_TERAHERTZ_COUNTER_WIRE_LEN);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.epoch, 101);
            assert_eq!(desc.evaluated_pixel_count, 16);
            assert_eq!(desc.flags, FLAG_ALL_KITW_STAGES);

            let decoded = KitwTerahertzCounterDescriptor::from_wire_bytes(&wire)
                .expect("wire roundtrip decoding should succeed");
            assert_eq!(decoded, desc);
        }
    }

    #[test]
    fn test_kitw_terahertz_counter_bounds_and_validations() {
        let tx = make_test_kitw_node(0x11);
        let rx = make_test_kitw_node(0x22);

        // 1. Invalid profile ID
        let mut engine = KitwTerahertzCounterEngine::new(10);
        let cal = generate_calibrations(5);
        assert!(matches!(
            engine.step1_calibrate_resonators(5, &cal),
            Err(KitwTerahertzCounterError::InvalidProfileId { profile_id: 5 })
        ));

        // 2. Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_resonators(1, &[]),
            Err(KitwTerahertzCounterError::EmptyCalibrationEntries)
        ));

        // 3. Calibration bounds: pixel out of order
        let mut bad_cal = generate_calibrations(3);
        bad_cal[1].pixel_index = 99;
        assert!(matches!(
            engine.step1_calibrate_resonators(1, &bad_cal),
            Err(KitwTerahertzCounterError::PixelCountOutOfBounds { count: 99 })
        ));

        // 4. Kinetic inductance fraction out of bounds
        let mut bad_cal_frac = generate_calibrations(2);
        bad_cal_frac[0].kinetic_inductance_fraction_permille = 50; // below min 100
        assert!(matches!(
            engine.step1_calibrate_resonators(1, &bad_cal_frac),
            Err(
                KitwTerahertzCounterError::KineticInductanceFractionOutOfBounds {
                    fraction_permille: 50
                }
            )
        ));

        // 5. Quality factor out of bounds
        let mut bad_cal_q = generate_calibrations(2);
        bad_cal_q[0].resonator_quality_factor_qi = 1_000; // below min 5,000
        assert!(matches!(
            engine.step1_calibrate_resonators(1, &bad_cal_q),
            Err(KitwTerahertzCounterError::QualityFactorOutOfBounds {
                quality_factor_qi: 1_000
            })
        ));

        // 6. Readout probe frequency out of bounds
        let mut bad_cal_probe = generate_calibrations(2);
        bad_cal_probe[0].readout_probe_frequency_mhz = 25_000; // above max 20,000
        assert!(matches!(
            engine.step1_calibrate_resonators(1, &bad_cal_probe),
            Err(KitwTerahertzCounterError::ReadoutProbeFrequencyOutOfBounds { freq_mhz: 25_000 })
        ));

        // Valid Step 1
        let mut engine = KitwTerahertzCounterEngine::new(50);
        let good_cal = generate_calibrations(4);
        assert!(engine.step1_calibrate_resonators(1, &good_cal).is_ok());

        // 7. Step 2 before Step 1 check on a fresh engine
        let mut fresh = KitwTerahertzCounterEngine::new(10);
        let tele = generate_telemetry(4);
        assert!(matches!(
            fresh.step2_measure_thermalization(&tele),
            Err(KitwTerahertzCounterError::InvalidLifecycleOrder { .. })
        ));

        // 8. Empty telemetry
        assert!(matches!(
            engine.step2_measure_thermalization(&[]),
            Err(KitwTerahertzCounterError::EmptyTelemetryEntries)
        ));

        // 9. Mismatched entry count
        let mismatch_tele = generate_telemetry(3);
        assert!(matches!(
            engine.step2_measure_thermalization(&mismatch_tele),
            Err(KitwTerahertzCounterError::MismatchedEntryCount {
                cal_count: 4,
                tele_count: 3
            })
        ));

        // 10. Detection bandwidth out of bounds
        let mut bad_tele_bw = generate_telemetry(4);
        bad_tele_bw[0].detection_bandwidth_ghz = 50; // below min 100
        assert!(matches!(
            engine.step2_measure_thermalization(&bad_tele_bw),
            Err(KitwTerahertzCounterError::DetectionBandwidthOutOfBounds { bandwidth_ghz: 50 })
        ));

        // 11. Responsivity out of bounds
        let mut bad_tele_resp = generate_telemetry(4);
        bad_tele_resp[0].responsivity_radians_per_ev = 5; // below min 10
        assert!(matches!(
            engine.step2_measure_thermalization(&bad_tele_resp),
            Err(KitwTerahertzCounterError::ResponsivityOutOfBounds {
                responsivity_rad_ev: 5
            })
        ));

        // 12. Quasiparticle recombination out of bounds
        let mut bad_tele_recomb = generate_telemetry(4);
        bad_tele_recomb[0].quasiparticle_recombination_us = 10_000; // above max 5,000
        assert!(matches!(
            engine.step2_measure_thermalization(&bad_tele_recomb),
            Err(
                KitwTerahertzCounterError::QuasiparticleRecombinationOutOfBounds {
                    recombination_us: 10_000
                }
            )
        ));

        // Valid Step 2
        let good_tele = generate_telemetry(4);
        assert!(engine.step2_measure_thermalization(&good_tele).is_ok());

        // 13. Non-monotonic epoch in Step 3
        assert!(matches!(
            engine.step3_latch_kitw_state(50, &tx, &rx),
            Err(KitwTerahertzCounterError::NonMonotonicEpoch {
                last_epoch: 50,
                proposed: 50
            })
        ));

        // 14. Endpoint collision in Step 3
        assert!(matches!(
            engine.step3_latch_kitw_state(51, &tx, &tx),
            Err(KitwTerahertzCounterError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_kitw_terahertz_counter_16_point_tamper_matrix() {
        let tx = make_test_kitw_node(0x33);
        let rx = make_test_kitw_node(0x44);
        let mut engine = KitwTerahertzCounterEngine::new(200);
        let cal = generate_calibrations(8);
        let tele = generate_telemetry(8);

        let (_desc, wire) = engine
            .execute_full_kitw_lifecycle(1, &cal, &tele, 201, &tx, &rx)
            .expect("should produce valid wire descriptor");

        let tamper_offsets: [usize; 16] = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // evaluated_pixel_count
            16,  // mean_kinetic_inductance_fraction_permille
            20,  // mean_resonator_quality_factor_qi
            24,  // mean_readout_probe_frequency_mhz
            28,  // mean_detection_bandwidth_ghz
            32,  // mean_responsivity_radians_per_ev
            36,  // mean_quasiparticle_recombination_us
            48,  // tx_master
            80,  // rx_target
            112, // resonator_calibration_merkle_root
            208, // keyed_blake3_mac
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                KitwTerahertzCounterDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at byte offset {offset} must be rejected by parser or MAC verification"
            );
        }
    }
}
