#![forbid(unsafe_code)]
//! # Stage 187: Solid-State Single-Photon Source (SPS) & Quantum Dot Microcavity Deterministic Indistinguishability Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-387: Solid-State Quantum Dot Single-Photon Source Microcavity Interfaces
//! - ADR-418: Solid-State Single-Photon Source (SPS) & Quantum Dot Microcavity Deterministic Indistinguishability Engine (Stage 187)
//! - IETF draft-hyperii-core-protocol-03: Section 9.187 (Stage 187 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 187 Single-Photon Source Wire Descriptor (`HSPS` in ASCII).
pub const SINGLE_PHOTON_SOURCE_MAGIC: [u8; 4] = [0x48, 0x53, 0x50, 0x53];

/// Wire protocol version for Stage 187 Single-Photon Source Engine.
pub const SINGLE_PHOTON_SOURCE_VERSION: u8 = 1;

/// Exact wire length for Stage 187 Canonical Wire Descriptor (240 bytes).
pub const SINGLE_PHOTON_SOURCE_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 187 BLAKE3 MAC verification.
pub const DOMAIN_SINGLE_PHOTON_SOURCE_STR: &str = "HYPERII-V3-SOLID-STATE-SINGLE-PHOTON-SOURCE-V1";

/// Stage lifecycle flags.
pub const FLAG_SPS_MICROCAVITY_CALIBRATED: u8 = 0x01;
pub const FLAG_SPS_INDISTINGUISHABILITY_MEASURED: u8 = 0x02;
pub const FLAG_SPS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SPS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SPS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// InGaAs Quantum Dot embedded in GaAs/AlAs DBR Micropillar Optical Cavity.
pub const PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS: u16 = 1;

/// Circular Bragg Grating 'Bullseye' Cavity with Broadband Purcell Factor Enhancement.
pub const PROFILE_CIRCULAR_BRAGG_GRATING_BULLSEYE_PURCELL_SPS: u16 = 2;

/// Biexciton-Exciton Radiative Cascade Deterministic Polarization-Entangled Photon Pair Source.
pub const PROFILE_POLARIZATION_ENTANGLED_BIEXCITON_PHOTON_PAIR: u16 = 3;

/// Resonance Fluorescence Cryogenic Fiber-Pigtailed Plug-and-Play Single-Photon Emitter.
pub const PROFILE_RESONANCE_FLUORESCENCE_FIBER_PIGTAILED_PLUG_PLAY: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated single-photon emitters (1 emitter).
pub const MIN_SPS_EMITTER_COUNT: u32 = 1;
/// Maximum allowable evaluated single-photon emitters (1,000 emitters).
pub const MAX_SPS_EMITTER_COUNT: u32 = 1_000;

/// Minimum cavity Purcell enhancement factor F_P (1).
pub const MIN_PURCELL_FACTOR_FP: u32 = 1;
/// Maximum cavity Purcell enhancement factor F_P (200).
pub const MAX_PURCELL_FACTOR_FP: u32 = 200;

/// Minimum microcavity optical quality factor Q (500).
pub const MIN_CAVITY_QUALITY_FACTOR_Q: u32 = 500;
/// Maximum microcavity optical quality factor Q (500,000).
pub const MAX_CAVITY_QUALITY_FACTOR_Q: u32 = 500_000;

/// Minimum optical pulse repetition rate in MHz (1 MHz).
pub const MIN_PULSE_REPETITION_RATE_MHZ: u32 = 1;
/// Maximum optical pulse repetition rate in MHz (1,000 MHz = 1 GHz).
pub const MAX_PULSE_REPETITION_RATE_MHZ: u32 = 1_000;

/// Minimum second-order correlation g^(2)(0) in permille (1 ‰ = 0.001).
pub const MIN_SECOND_ORDER_CORRELATION_G2_PERMILLE: u32 = 1;
/// Maximum second-order correlation g^(2)(0) in permille (200 ‰ = 0.200).
pub const MAX_SECOND_ORDER_CORRELATION_G2_PERMILLE: u32 = 200;

/// Minimum Hong-Ou-Mandel two-photon indistinguishability in permille (800 ‰ = 80.0%).
pub const MIN_HOM_INDISTINGUISHABILITY_PERMILLE: u32 = 800;
/// Maximum Hong-Ou-Mandel two-photon indistinguishability in permille (1,000 ‰ = 100.0%).
pub const MAX_HOM_INDISTINGUISHABILITY_PERMILLE: u32 = 1_000;

/// Minimum first-lens extraction efficiency / brightness in permille (100 ‰ = 10.0%).
pub const MIN_FIRST_LENS_BRIGHTNESS_PERMILLE: u32 = 100;
/// Maximum first-lens extraction efficiency / brightness in permille (900 ‰ = 90.0%).
pub const MAX_FIRST_LENS_BRIGHTNESS_PERMILLE: u32 = 900;

/// Maximum allowable execution latency for Stage 187 operations (10.0 ms = 10,000,000 ns).
pub const MAX_SPS_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 187 Solid-State Single-Photon Source Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SinglePhotonSourceError {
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
    EmitterCountOutOfBounds {
        count: u32,
    },
    PurcellFactorOutOfBounds {
        factor_fp: u32,
    },
    QualityFactorOutOfBounds {
        quality_factor_q: u32,
    },
    RepetitionRateOutOfBounds {
        rep_rate_mhz: u32,
    },
    SecondOrderCorrelationOutOfBounds {
        g2_permille: u32,
    },
    HomIndistinguishabilityOutOfBounds {
        hom_permille: u32,
    },
    FirstLensBrightnessOutOfBounds {
        brightness_permille: u32,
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

impl fmt::Display for SinglePhotonSourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "SPS wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid SPS magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported SPS wire version: {version} (expected {SINGLE_PHOTON_SOURCE_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete SPS lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_SPS_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SPS profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::EmitterCountOutOfBounds { count } => {
                write!(
                    f,
                    "SPS evaluated emitter count {count} out of bounds ({MIN_SPS_EMITTER_COUNT}..={MAX_SPS_EMITTER_COUNT})"
                )
            }
            Self::PurcellFactorOutOfBounds { factor_fp } => {
                write!(
                    f,
                    "Purcell enhancement factor F_P {factor_fp} out of bounds ({MIN_PURCELL_FACTOR_FP}..={MAX_PURCELL_FACTOR_FP})"
                )
            }
            Self::QualityFactorOutOfBounds { quality_factor_q } => {
                write!(
                    f,
                    "Microcavity quality factor Q {quality_factor_q} out of bounds ({MIN_CAVITY_QUALITY_FACTOR_Q}..={MAX_CAVITY_QUALITY_FACTOR_Q})"
                )
            }
            Self::RepetitionRateOutOfBounds { rep_rate_mhz } => {
                write!(
                    f,
                    "Repetition rate {rep_rate_mhz} MHz out of bounds ({MIN_PULSE_REPETITION_RATE_MHZ}..={MAX_PULSE_REPETITION_RATE_MHZ})"
                )
            }
            Self::SecondOrderCorrelationOutOfBounds { g2_permille } => {
                write!(
                    f,
                    "Second-order correlation g^(2)(0) {g2_permille} ‰ out of bounds ({MIN_SECOND_ORDER_CORRELATION_G2_PERMILLE}..={MAX_SECOND_ORDER_CORRELATION_G2_PERMILLE})"
                )
            }
            Self::HomIndistinguishabilityOutOfBounds { hom_permille } => {
                write!(
                    f,
                    "HOM indistinguishability {hom_permille} ‰ out of bounds ({MIN_HOM_INDISTINGUISHABILITY_PERMILLE}..={MAX_HOM_INDISTINGUISHABILITY_PERMILLE})"
                )
            }
            Self::FirstLensBrightnessOutOfBounds {
                brightness_permille,
            } => {
                write!(
                    f,
                    "First-lens extraction brightness {brightness_permille} ‰ out of bounds ({MIN_FIRST_LENS_BRIGHTNESS_PERMILLE}..={MAX_FIRST_LENS_BRIGHTNESS_PERMILLE})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "SPS microcavity calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "SPS quantum optics telemetry entries set cannot be empty"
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
                    "SPS execution latency {latency_ns} ns exceeded budget of {MAX_SPS_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for SPS descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid SPS lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for SinglePhotonSourceError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual microcavity single-photon emitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpsMicrocavityCalibrationEntry {
    pub emitter_index: u32,
    pub purcell_factor_fp: u32,
    pub cavity_quality_factor_q: u32,
    pub pulse_repetition_rate_mhz: u32,
}

/// Quantum optics telemetry entry for indistinguishability and multiphoton suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpsQuantumOpticsTelemetryEntry {
    pub emitter_index: u32,
    pub second_order_correlation_g2_permille: u32,
    pub hom_indistinguishability_permille: u32,
    pub first_lens_brightness_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 187 Solid-State Single-Photon Source Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinglePhotonSourceDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_emitter_count: u32,
    pub mean_purcell_factor_fp: u32,
    pub mean_cavity_quality_factor_q: u32,
    pub mean_pulse_repetition_rate_mhz: u32,
    pub mean_second_order_correlation_g2_permille: u32,
    pub mean_hom_indistinguishability_permille: u32,
    pub mean_first_lens_brightness_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub microcavity_calibration_merkle_root: [u8; 32],
    pub quantum_optics_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SinglePhotonSourceDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; SINGLE_PHOTON_SOURCE_WIRE_LEN] {
        let mut bytes = [0u8; SINGLE_PHOTON_SOURCE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_emitter_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_purcell_factor_fp.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_cavity_quality_factor_q.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_pulse_repetition_rate_mhz.to_le_bytes());
        bytes[28..32]
            .copy_from_slice(&self.mean_second_order_correlation_g2_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_hom_indistinguishability_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_first_lens_brightness_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.microcavity_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.quantum_optics_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_SINGLE_PHOTON_SOURCE_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SinglePhotonSourceError> {
        if bytes.len() != SINGLE_PHOTON_SOURCE_WIRE_LEN {
            return Err(SinglePhotonSourceError::InvalidWireLength {
                expected: SINGLE_PHOTON_SOURCE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SINGLE_PHOTON_SOURCE_MAGIC {
            return Err(SinglePhotonSourceError::InvalidMagic {
                expected: SINGLE_PHOTON_SOURCE_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SINGLE_PHOTON_SOURCE_VERSION {
            return Err(SinglePhotonSourceError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SPS_STAGES {
            return Err(SinglePhotonSourceError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SinglePhotonSourceError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_emitter_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SPS_EMITTER_COUNT..=MAX_SPS_EMITTER_COUNT).contains(&evaluated_emitter_count) {
            return Err(SinglePhotonSourceError::EmitterCountOutOfBounds {
                count: evaluated_emitter_count,
            });
        }

        let mean_purcell_factor_fp =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_PURCELL_FACTOR_FP..=MAX_PURCELL_FACTOR_FP).contains(&mean_purcell_factor_fp) {
            return Err(SinglePhotonSourceError::PurcellFactorOutOfBounds {
                factor_fp: mean_purcell_factor_fp,
            });
        }

        let mean_cavity_quality_factor_q =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CAVITY_QUALITY_FACTOR_Q..=MAX_CAVITY_QUALITY_FACTOR_Q)
            .contains(&mean_cavity_quality_factor_q)
        {
            return Err(SinglePhotonSourceError::QualityFactorOutOfBounds {
                quality_factor_q: mean_cavity_quality_factor_q,
            });
        }

        let mean_pulse_repetition_rate_mhz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_PULSE_REPETITION_RATE_MHZ..=MAX_PULSE_REPETITION_RATE_MHZ)
            .contains(&mean_pulse_repetition_rate_mhz)
        {
            return Err(SinglePhotonSourceError::RepetitionRateOutOfBounds {
                rep_rate_mhz: mean_pulse_repetition_rate_mhz,
            });
        }

        let mean_second_order_correlation_g2_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SECOND_ORDER_CORRELATION_G2_PERMILLE..=MAX_SECOND_ORDER_CORRELATION_G2_PERMILLE)
            .contains(&mean_second_order_correlation_g2_permille)
        {
            return Err(SinglePhotonSourceError::SecondOrderCorrelationOutOfBounds {
                g2_permille: mean_second_order_correlation_g2_permille,
            });
        }

        let mean_hom_indistinguishability_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HOM_INDISTINGUISHABILITY_PERMILLE..=MAX_HOM_INDISTINGUISHABILITY_PERMILLE)
            .contains(&mean_hom_indistinguishability_permille)
        {
            return Err(
                SinglePhotonSourceError::HomIndistinguishabilityOutOfBounds {
                    hom_permille: mean_hom_indistinguishability_permille,
                },
            );
        }

        let mean_first_lens_brightness_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FIRST_LENS_BRIGHTNESS_PERMILLE..=MAX_FIRST_LENS_BRIGHTNESS_PERMILLE)
            .contains(&mean_first_lens_brightness_permille)
        {
            return Err(SinglePhotonSourceError::FirstLensBrightnessOutOfBounds {
                brightness_permille: mean_first_lens_brightness_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SPS_LATENCY_NS {
            return Err(SinglePhotonSourceError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SinglePhotonSourceError::EndpointIdentityCollision);
        }

        let mut microcavity_calibration_merkle_root = [0u8; 32];
        microcavity_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut quantum_optics_telemetry_digest = [0u8; 32];
        quantum_optics_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_emitter_count,
            mean_purcell_factor_fp,
            mean_cavity_quality_factor_q,
            mean_pulse_repetition_rate_mhz,
            mean_second_order_correlation_g2_permille,
            mean_hom_indistinguishability_permille,
            mean_first_lens_brightness_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            microcavity_calibration_merkle_root,
            quantum_optics_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SinglePhotonSourceError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 187 Solid-State Single-Photon Source Engine.
#[derive(Debug, Clone)]
pub struct SinglePhotonSourceEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    evaluated_emitter_count: u32,
    mean_purcell_factor_fp: u32,
    mean_cavity_quality_factor_q: u32,
    mean_pulse_repetition_rate_mhz: u32,
    mean_second_order_correlation_g2_permille: u32,
    mean_hom_indistinguishability_permille: u32,
    mean_first_lens_brightness_permille: u32,
}

impl SinglePhotonSourceEngine {
    /// Instantiates a new Single-Photon Source engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            evaluated_emitter_count: 0,
            mean_purcell_factor_fp: 0,
            mean_cavity_quality_factor_q: 0,
            mean_pulse_repetition_rate_mhz: 0,
            mean_second_order_correlation_g2_permille: 0,
            mean_hom_indistinguishability_permille: 0,
            mean_first_lens_brightness_permille: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate quantum dot microcavity Purcell enhancement and repetition rate across emitters.
    pub fn step1_calibrate_microcavity(
        &mut self,
        profile_id: u16,
        calibrations: &[SpsMicrocavityCalibrationEntry],
    ) -> Result<[u8; 32], SinglePhotonSourceError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(SinglePhotonSourceError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(SinglePhotonSourceError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_SPS_EMITTER_COUNT as usize {
            return Err(SinglePhotonSourceError::EmitterCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_fp: u64 = 0;
        let mut sum_q: u64 = 0;
        let mut sum_rep: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.emitter_index != idx as u32 {
                return Err(SinglePhotonSourceError::EmitterCountOutOfBounds {
                    count: c.emitter_index,
                });
            }
            if !(MIN_PURCELL_FACTOR_FP..=MAX_PURCELL_FACTOR_FP).contains(&c.purcell_factor_fp) {
                return Err(SinglePhotonSourceError::PurcellFactorOutOfBounds {
                    factor_fp: c.purcell_factor_fp,
                });
            }
            if !(MIN_CAVITY_QUALITY_FACTOR_Q..=MAX_CAVITY_QUALITY_FACTOR_Q)
                .contains(&c.cavity_quality_factor_q)
            {
                return Err(SinglePhotonSourceError::QualityFactorOutOfBounds {
                    quality_factor_q: c.cavity_quality_factor_q,
                });
            }
            if !(MIN_PULSE_REPETITION_RATE_MHZ..=MAX_PULSE_REPETITION_RATE_MHZ)
                .contains(&c.pulse_repetition_rate_mhz)
            {
                return Err(SinglePhotonSourceError::RepetitionRateOutOfBounds {
                    rep_rate_mhz: c.pulse_repetition_rate_mhz,
                });
            }

            sum_fp += c.purcell_factor_fp as u64;
            sum_q += c.cavity_quality_factor_q as u64;
            sum_rep += c.pulse_repetition_rate_mhz as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-SPS-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.emitter_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.purcell_factor_fp.to_le_bytes());
            leaf_data.extend_from_slice(&c.cavity_quality_factor_q.to_le_bytes());
            leaf_data.extend_from_slice(&c.pulse_repetition_rate_mhz.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.evaluated_emitter_count = n as u32;
        self.mean_purcell_factor_fp = (sum_fp / n as u64) as u32;
        self.mean_cavity_quality_factor_q = (sum_q / n as u64) as u32;
        self.mean_pulse_repetition_rate_mhz = (sum_rep / n as u64) as u32;

        let root = compute_sps_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_SPS_MICROCAVITY_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure single-photon indistinguishability, antibunching g^(2)(0), and extraction brightness.
    pub fn step2_measure_indistinguishability(
        &mut self,
        telemetry: &[SpsQuantumOpticsTelemetryEntry],
    ) -> Result<[u8; 32], SinglePhotonSourceError> {
        if self.lifecycle_flags & FLAG_SPS_MICROCAVITY_CALIBRATED == 0 {
            return Err(SinglePhotonSourceError::InvalidLifecycleOrder {
                expected_flag: FLAG_SPS_MICROCAVITY_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SinglePhotonSourceError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_emitter_count as usize {
            return Err(SinglePhotonSourceError::MismatchedEntryCount {
                cal_count: self.evaluated_emitter_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_g2: u64 = 0;
        let mut sum_hom: u64 = 0;
        let mut sum_brightness: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-SPS-QUANTUM-OPTICS-TELEMETRY-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.emitter_index != idx as u32 {
                return Err(SinglePhotonSourceError::EmitterCountOutOfBounds {
                    count: t.emitter_index,
                });
            }
            if !(MIN_SECOND_ORDER_CORRELATION_G2_PERMILLE
                ..=MAX_SECOND_ORDER_CORRELATION_G2_PERMILLE)
                .contains(&t.second_order_correlation_g2_permille)
            {
                return Err(SinglePhotonSourceError::SecondOrderCorrelationOutOfBounds {
                    g2_permille: t.second_order_correlation_g2_permille,
                });
            }
            if !(MIN_HOM_INDISTINGUISHABILITY_PERMILLE..=MAX_HOM_INDISTINGUISHABILITY_PERMILLE)
                .contains(&t.hom_indistinguishability_permille)
            {
                return Err(
                    SinglePhotonSourceError::HomIndistinguishabilityOutOfBounds {
                        hom_permille: t.hom_indistinguishability_permille,
                    },
                );
            }
            if !(MIN_FIRST_LENS_BRIGHTNESS_PERMILLE..=MAX_FIRST_LENS_BRIGHTNESS_PERMILLE)
                .contains(&t.first_lens_brightness_permille)
            {
                return Err(SinglePhotonSourceError::FirstLensBrightnessOutOfBounds {
                    brightness_permille: t.first_lens_brightness_permille,
                });
            }

            sum_g2 += t.second_order_correlation_g2_permille as u64;
            sum_hom += t.hom_indistinguishability_permille as u64;
            sum_brightness += t.first_lens_brightness_permille as u64;

            msg.extend_from_slice(&t.emitter_index.to_le_bytes());
            msg.extend_from_slice(&t.second_order_correlation_g2_permille.to_le_bytes());
            msg.extend_from_slice(&t.hom_indistinguishability_permille.to_le_bytes());
            msg.extend_from_slice(&t.first_lens_brightness_permille.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_second_order_correlation_g2_permille = (sum_g2 / n as u64) as u32;
        self.mean_hom_indistinguishability_permille = (sum_hom / n as u64) as u32;
        self.mean_first_lens_brightness_permille = (sum_brightness / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SPS_INDISTINGUISHABILITY_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_sps_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SinglePhotonSourceDescriptor,
            [u8; SINGLE_PHOTON_SOURCE_WIRE_LEN],
        ),
        SinglePhotonSourceError,
    > {
        if self.lifecycle_flags & FLAG_SPS_INDISTINGUISHABILITY_MEASURED == 0 {
            return Err(SinglePhotonSourceError::InvalidLifecycleOrder {
                expected_flag: FLAG_SPS_INDISTINGUISHABILITY_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(SinglePhotonSourceError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(SinglePhotonSourceError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_SPS_LATENCY_NS {
            return Err(SinglePhotonSourceError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-SPS-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_SPS_STATE_LATCHED | FLAG_SPS_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = SinglePhotonSourceDescriptor {
            magic: SINGLE_PHOTON_SOURCE_MAGIC,
            version: SINGLE_PHOTON_SOURCE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_emitter_count: self.evaluated_emitter_count,
            mean_purcell_factor_fp: self.mean_purcell_factor_fp,
            mean_cavity_quality_factor_q: self.mean_cavity_quality_factor_q,
            mean_pulse_repetition_rate_mhz: self.mean_pulse_repetition_rate_mhz,
            mean_second_order_correlation_g2_permille: self
                .mean_second_order_correlation_g2_permille,
            mean_hom_indistinguishability_permille: self.mean_hom_indistinguishability_permille,
            mean_first_lens_brightness_permille: self.mean_first_lens_brightness_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            microcavity_calibration_merkle_root: self.calibration_merkle_root,
            quantum_optics_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_sps_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[SpsMicrocavityCalibrationEntry],
        telemetry: &[SpsQuantumOpticsTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SinglePhotonSourceDescriptor,
            [u8; SINGLE_PHOTON_SOURCE_WIRE_LEN],
        ),
        SinglePhotonSourceError,
    > {
        self.step1_calibrate_microcavity(profile_id, calibrations)?;
        self.step2_measure_indistinguishability(telemetry)?;
        self.step3_latch_sps_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_sps_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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
pub fn make_test_sps_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x53; // 'S'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_single_photon_source_mac(
    desc: &SinglePhotonSourceDescriptor,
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

    fn generate_calibrations(count: usize) -> Vec<SpsMicrocavityCalibrationEntry> {
        (0..count)
            .map(|i| SpsMicrocavityCalibrationEntry {
                emitter_index: i as u32,
                purcell_factor_fp: 15 + ((i % 20) as u32),
                cavity_quality_factor_q: 10_000 + ((i % 15) as u32) * 500,
                pulse_repetition_rate_mhz: 80 + ((i % 10) as u32) * 5,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<SpsQuantumOpticsTelemetryEntry> {
        (0..count)
            .map(|i| SpsQuantumOpticsTelemetryEntry {
                emitter_index: i as u32,
                second_order_correlation_g2_permille: 10 + ((i % 15) as u32),
                hom_indistinguishability_permille: 950 + ((i % 10) as u32) * 4,
                first_lens_brightness_permille: 400 + ((i % 12) as u32) * 10,
            })
            .collect()
    }

    #[test]
    fn test_single_photon_source_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(std::mem::size_of::<SinglePhotonSourceDescriptor>(), 240);

        let tx = make_test_sps_node(0x01);
        let rx = make_test_sps_node(0x02);
        let mut current_epoch = 100;
        let mut engine = SinglePhotonSourceEngine::new(current_epoch);

        for profile in [
            PROFILE_INGAAS_MICROPILLED_CAVITY_DETERMINISTIC_SPS,
            PROFILE_CIRCULAR_BRAGG_GRATING_BULLSEYE_PURCELL_SPS,
            PROFILE_POLARIZATION_ENTANGLED_BIEXCITON_PHOTON_PAIR,
            PROFILE_RESONANCE_FLUORESCENCE_FIBER_PIGTAILED_PLUG_PLAY,
        ] {
            current_epoch += 5;
            let calibs = generate_calibrations(16);
            let telem = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_sps_lifecycle(profile, &calibs, &telem, current_epoch, &tx, &rx)
                .unwrap();

            assert_eq!(desc.epoch, current_epoch);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.magic, SINGLE_PHOTON_SOURCE_MAGIC);
            assert_eq!(desc.version, SINGLE_PHOTON_SOURCE_VERSION);
            assert_eq!(desc.flags, FLAG_ALL_SPS_STAGES);
            assert_eq!(wire.len(), SINGLE_PHOTON_SOURCE_WIRE_LEN);

            let decoded = SinglePhotonSourceDescriptor::from_wire_bytes(&wire).unwrap();
            assert_eq!(desc, decoded);
        }
    }

    #[test]
    fn test_single_photon_source_bounds_and_validations() {
        let tx = make_test_sps_node(0x10);
        let rx = make_test_sps_node(0x20);

        let mut engine = SinglePhotonSourceEngine::new(10);

        // Invalid profile
        assert_eq!(
            engine
                .step1_calibrate_microcavity(99, &generate_calibrations(4))
                .unwrap_err(),
            SinglePhotonSourceError::InvalidProfileId { profile_id: 99 }
        );

        // Empty calibration
        assert_eq!(
            engine.step1_calibrate_microcavity(1, &[]).unwrap_err(),
            SinglePhotonSourceError::EmptyCalibrationEntries
        );

        // Calibration out of bounds
        let invalid_calib = vec![SpsMicrocavityCalibrationEntry {
            emitter_index: 0,
            purcell_factor_fp: 250, // max is 200
            cavity_quality_factor_q: 10_000,
            pulse_repetition_rate_mhz: 80,
        }];
        assert_eq!(
            engine
                .step1_calibrate_microcavity(1, &invalid_calib)
                .unwrap_err(),
            SinglePhotonSourceError::PurcellFactorOutOfBounds { factor_fp: 250 }
        );

        let calibs = generate_calibrations(4);
        engine.step1_calibrate_microcavity(1, &calibs).unwrap();

        // Empty telemetry
        assert_eq!(
            engine.step2_measure_indistinguishability(&[]).unwrap_err(),
            SinglePhotonSourceError::EmptyTelemetryEntries
        );

        // Telemetry out of bounds
        let invalid_telem = vec![
            SpsQuantumOpticsTelemetryEntry {
                emitter_index: 0,
                second_order_correlation_g2_permille: 300, // max is 200
                hom_indistinguishability_permille: 950,
                first_lens_brightness_permille: 400,
            };
            4
        ];
        assert_eq!(
            engine
                .step2_measure_indistinguishability(&invalid_telem)
                .unwrap_err(),
            SinglePhotonSourceError::SecondOrderCorrelationOutOfBounds { g2_permille: 300 }
        );

        let telem = generate_telemetry(4);
        engine.step2_measure_indistinguishability(&telem).unwrap();

        // Endpoint collision check
        assert_eq!(
            engine.step3_latch_sps_state(15, &tx, &tx).unwrap_err(),
            SinglePhotonSourceError::EndpointIdentityCollision
        );

        // Epoch monotonicity check
        let (desc, _) = engine.step3_latch_sps_state(15, &tx, &rx).unwrap();
        assert_eq!(desc.epoch, 15);

        assert_eq!(
            engine.step3_latch_sps_state(15, &tx, &rx).unwrap_err(),
            SinglePhotonSourceError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 15
            }
        );
        assert_eq!(
            engine.step3_latch_sps_state(14, &tx, &rx).unwrap_err(),
            SinglePhotonSourceError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 14
            }
        );
    }

    #[test]
    fn test_single_photon_source_16_point_tamper_matrix() {
        let tx = make_test_sps_node(0xAA);
        let rx = make_test_sps_node(0xBB);

        let mut engine = SinglePhotonSourceEngine::new(0);
        let calibs = generate_calibrations(8);
        let telem = generate_telemetry(8);
        let (desc, canonical_bytes) = engine
            .execute_full_sps_lifecycle(1, &calibs, &telem, 1, &tx, &rx)
            .unwrap();

        assert_eq!(desc.to_wire_bytes(), canonical_bytes);
        assert!(SinglePhotonSourceDescriptor::from_wire_bytes(&canonical_bytes).is_ok());

        // 16 tamper offsets across the entire 240-byte descriptor
        let tamper_offsets: [usize; 16] = [
            0,   // magic byte 0
            2,   // magic byte 2
            4,   // version
            5,   // flags
            6,   // profile id
            8,   // epoch
            12,  // emitter count
            16,  // purcell factor
            20,  // cavity q
            24,  // pulse rep rate
            28,  // g2 permille
            40,  // execution latency
            48,  // tx master hgei
            80,  // rx target hgei
            112, // calibration root
            208, // keyed blake3 mac byte
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            let result = SinglePhotonSourceDescriptor::from_wire_bytes(&tampered);
            assert!(
                result.is_err(),
                "Tamper at byte offset {offset} must fail deserialization/MAC verification"
            );
        }
    }
}
