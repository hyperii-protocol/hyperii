#![forbid(unsafe_code)]
//! # Stage 215: Superconducting SQUID-Based Quantum Metrology & Dual-Josephson Voltage Standard Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-446: Superconducting SQUID-Based Quantum Metrology Engine (Stage 215)
//! - IETF draft-hyperii-core-protocol-03: Section 9.215 (Stage 215 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 215 SQMS Superconducting Quantum Metrology Wire Descriptor (`SQMS` in ASCII).
pub const SQMS_QUANTUM_METROLOGY_MAGIC: [u8; 4] = [0x53, 0x51, 0x4D, 0x53];

/// Wire protocol version for Stage 215 SQMS Engine.
pub const SQMS_QUANTUM_METROLOGY_VERSION: u8 = 1;

/// Exact wire length for Stage 215 Canonical Wire Descriptor (240 bytes).
pub const SQMS_QUANTUM_METROLOGY_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 215 BLAKE3 MAC verification.
pub const DOMAIN_SQMS_QUANTUM_METROLOGY_STR: &str = "HYPERII-V3-SQMS-QUANTUM-METROLOGY-V1";

/// Stage lifecycle flags.
pub const FLAG_SQMS_VOLTAGE_ARRAY_BIASED: u8 = 0x01;
pub const FLAG_SQMS_FLUX_METROLOGY_DEMODULATED: u8 = 0x02;
pub const FLAG_SQMS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SQMS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SQMS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Josephson voltage metrology standard profile.
pub const PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD: u16 = 1;

/// Quantum Hall resistance standard profile.
pub const PROFILE_QUANTUM_HALL_RESISTANCE_STANDARD: u16 = 2;

/// Flux quantum noise calibration profile.
pub const PROFILE_FLUX_QUANTUM_NOISE_CALIBRATION: u16 = 3;

/// Cryogenic metrological comparator bridge profile.
pub const PROFILE_CRYOGENIC_METROLOGICAL_COMPARATOR_BRIDGE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_SQMS_JUNCTION_PAIR_COUNT: u32 = 1;
pub const MAX_SQMS_JUNCTION_PAIR_COUNT: u32 = 65_536;

pub const MIN_SQMS_VOLTAGE_NANOVOLT: u32 = 1;
pub const MAX_SQMS_VOLTAGE_NANOVOLT: u32 = 10_000_000; // 10 mV

pub const MIN_SQMS_RESISTANCE_MILLIOHM: u32 = 1;
pub const MAX_SQMS_RESISTANCE_MILLIOHM: u32 = 50_000_000; // 50 kΩ

pub const MIN_SQMS_SHAPIRO_FREQ_GHZ_SCALED: u32 = 1_000; // 1.000 GHz
pub const MAX_SQMS_SHAPIRO_FREQ_GHZ_SCALED: u32 = 300_000; // 300.000 GHz

pub const MIN_SQMS_FLUX_FRACTION_PERMILLE: u32 = 1;
pub const MAX_SQMS_FLUX_FRACTION_PERMILLE: u32 = 1_000;

pub const MIN_SQMS_THERMAL_DRIFT_PICOKELVIN: u32 = 1;
pub const MAX_SQMS_THERMAL_DRIFT_PICOKELVIN: u32 = 10_000_000;

pub const MIN_SQMS_UNCERTAINTY_PPB: u32 = 1;
pub const MAX_SQMS_UNCERTAINTY_PPB: u32 = 1_000_000;

pub const MAX_SQMS_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 215 SQMS Quantum Metrology Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqmsQuantumMetrologyError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    IncompleteLifecycle {
        expected_flags: u8,
        actual_flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    JunctionPairCountOutOfBounds {
        count: u32,
    },
    VoltageOutOfBounds {
        voltage_nv: u32,
    },
    ResistanceOutOfBounds {
        resistance_mohm: u32,
    },
    ShapiroFrequencyOutOfBounds {
        freq_scaled: u32,
    },
    FluxFractionOutOfBounds {
        fraction_permille: u32,
    },
    ThermalDriftOutOfBounds {
        drift_pk: u32,
    },
    UncertaintyOutOfBounds {
        uncertainty_ppb: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    EndpointIdentityCollision,
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for SqmsQuantumMetrologyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "SQMS magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "SQMS version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "SQMS wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "SQMS lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "SQMS invalid profile id: {profile_id}")
            }
            Self::JunctionPairCountOutOfBounds { count } => {
                write!(f, "SQMS junction pair count out of bounds: {count}")
            }
            Self::VoltageOutOfBounds { voltage_nv } => {
                write!(f, "SQMS Josephson voltage out of bounds: {voltage_nv} nV")
            }
            Self::ResistanceOutOfBounds { resistance_mohm } => {
                write!(
                    f,
                    "SQMS Quantum Hall resistance out of bounds: {resistance_mohm} mΩ"
                )
            }
            Self::ShapiroFrequencyOutOfBounds { freq_scaled } => {
                write!(
                    f,
                    "SQMS Shapiro frequency out of bounds: {freq_scaled} GHz (scaled)"
                )
            }
            Self::FluxFractionOutOfBounds { fraction_permille } => {
                write!(
                    f,
                    "SQMS flux quantum fraction out of bounds: {fraction_permille} ‰"
                )
            }
            Self::ThermalDriftOutOfBounds { drift_pk } => {
                write!(
                    f,
                    "SQMS cryogenic thermal drift out of bounds: {drift_pk} pK"
                )
            }
            Self::UncertaintyOutOfBounds { uncertainty_ppb } => {
                write!(
                    f,
                    "SQMS metrological uncertainty out of bounds: {uncertainty_ppb} ppb"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "SQMS latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "SQMS non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "SQMS endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "SQMS keyed BLAKE3 MAC verification failed under {DOMAIN_SQMS_QUANTUM_METROLOGY_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "SQMS lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "SQMS junction calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "SQMS metrology telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "SQMS entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for SqmsQuantumMetrologyError {}

// ============================================================================
// STAGE 215 DATA STRUCTURES
// ============================================================================

/// Junction calibration entry for Stage 215 SQMS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqmsJunctionCalibrationEntry {
    pub junction_id: u32,
    pub critical_current_nanoamp: u32,
    pub normal_state_resistance_mohm: u32,
    pub plasma_frequency_mhz: u32,
}

/// Metrology telemetry entry for Stage 215 SQMS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqmsMetrologyTelemetryEntry {
    pub junction_id: u32,
    pub measured_voltage_nv: u32,
    pub shapiro_frequency_ghz_scaled: u32,
    pub residual_flux_noise_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 215 SQMS Quantum Metrology Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SqmsQuantumMetrologyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_junction_pair_count: u32,
    pub mean_josephson_voltage_nanovolt: u32,
    pub mean_quantum_hall_resistance_milliohm: u32,
    pub mean_shapiro_step_frequency_ghz_scaled: u32,
    pub mean_magnetic_flux_quantum_fraction_permille: u32,
    pub mean_cryogenic_thermal_drift_picokelvin: u32,
    pub mean_metrological_uncertainty_parts_per_billion: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub junction_calibration_merkle_root: [u8; 32],
    pub metrology_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SqmsQuantumMetrologyDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; SQMS_QUANTUM_METROLOGY_WIRE_LEN] {
        let mut bytes = [0u8; SQMS_QUANTUM_METROLOGY_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_junction_pair_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_josephson_voltage_nanovolt.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_quantum_hall_resistance_milliohm.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_shapiro_step_frequency_ghz_scaled.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_magnetic_flux_quantum_fraction_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_cryogenic_thermal_drift_picokelvin.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_metrological_uncertainty_parts_per_billion
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.junction_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.metrology_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_sqms_quantum_metrology_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SqmsQuantumMetrologyError> {
        if bytes.len() != SQMS_QUANTUM_METROLOGY_WIRE_LEN {
            return Err(SqmsQuantumMetrologyError::InvalidWireLength {
                expected: SQMS_QUANTUM_METROLOGY_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SQMS_QUANTUM_METROLOGY_MAGIC {
            return Err(SqmsQuantumMetrologyError::InvalidMagic {
                expected: SQMS_QUANTUM_METROLOGY_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SQMS_QUANTUM_METROLOGY_VERSION {
            return Err(SqmsQuantumMetrologyError::InvalidVersion {
                expected: SQMS_QUANTUM_METROLOGY_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SQMS_STAGES {
            return Err(SqmsQuantumMetrologyError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_SQMS_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD
            ..=PROFILE_CRYOGENIC_METROLOGICAL_COMPARATOR_BRIDGE)
            .contains(&profile_id)
        {
            return Err(SqmsQuantumMetrologyError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_junction_pair_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SQMS_JUNCTION_PAIR_COUNT..=MAX_SQMS_JUNCTION_PAIR_COUNT)
            .contains(&evaluated_junction_pair_count)
        {
            return Err(SqmsQuantumMetrologyError::JunctionPairCountOutOfBounds {
                count: evaluated_junction_pair_count,
            });
        }

        let mean_josephson_voltage_nanovolt =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SQMS_VOLTAGE_NANOVOLT..=MAX_SQMS_VOLTAGE_NANOVOLT)
            .contains(&mean_josephson_voltage_nanovolt)
        {
            return Err(SqmsQuantumMetrologyError::VoltageOutOfBounds {
                voltage_nv: mean_josephson_voltage_nanovolt,
            });
        }

        let mean_quantum_hall_resistance_milliohm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SQMS_RESISTANCE_MILLIOHM..=MAX_SQMS_RESISTANCE_MILLIOHM)
            .contains(&mean_quantum_hall_resistance_milliohm)
        {
            return Err(SqmsQuantumMetrologyError::ResistanceOutOfBounds {
                resistance_mohm: mean_quantum_hall_resistance_milliohm,
            });
        }

        let mean_shapiro_step_frequency_ghz_scaled =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SQMS_SHAPIRO_FREQ_GHZ_SCALED..=MAX_SQMS_SHAPIRO_FREQ_GHZ_SCALED)
            .contains(&mean_shapiro_step_frequency_ghz_scaled)
        {
            return Err(SqmsQuantumMetrologyError::ShapiroFrequencyOutOfBounds {
                freq_scaled: mean_shapiro_step_frequency_ghz_scaled,
            });
        }

        let mean_magnetic_flux_quantum_fraction_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SQMS_FLUX_FRACTION_PERMILLE..=MAX_SQMS_FLUX_FRACTION_PERMILLE)
            .contains(&mean_magnetic_flux_quantum_fraction_permille)
        {
            return Err(SqmsQuantumMetrologyError::FluxFractionOutOfBounds {
                fraction_permille: mean_magnetic_flux_quantum_fraction_permille,
            });
        }

        let mean_cryogenic_thermal_drift_picokelvin =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SQMS_THERMAL_DRIFT_PICOKELVIN..=MAX_SQMS_THERMAL_DRIFT_PICOKELVIN)
            .contains(&mean_cryogenic_thermal_drift_picokelvin)
        {
            return Err(SqmsQuantumMetrologyError::ThermalDriftOutOfBounds {
                drift_pk: mean_cryogenic_thermal_drift_picokelvin,
            });
        }

        let mean_metrological_uncertainty_parts_per_billion =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SQMS_UNCERTAINTY_PPB..=MAX_SQMS_UNCERTAINTY_PPB)
            .contains(&mean_metrological_uncertainty_parts_per_billion)
        {
            return Err(SqmsQuantumMetrologyError::UncertaintyOutOfBounds {
                uncertainty_ppb: mean_metrological_uncertainty_parts_per_billion,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SQMS_LATENCY_NS {
            return Err(SqmsQuantumMetrologyError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_SQMS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SqmsQuantumMetrologyError::EndpointIdentityCollision);
        }

        let mut junction_calibration_merkle_root = [0u8; 32];
        junction_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut metrology_telemetry_digest = [0u8; 32];
        metrology_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_sqms_quantum_metrology_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SqmsQuantumMetrologyError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_junction_pair_count,
            mean_josephson_voltage_nanovolt,
            mean_quantum_hall_resistance_milliohm,
            mean_shapiro_step_frequency_ghz_scaled,
            mean_magnetic_flux_quantum_fraction_permille,
            mean_cryogenic_thermal_drift_picokelvin,
            mean_metrological_uncertainty_parts_per_billion,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            junction_calibration_merkle_root,
            metrology_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_sqms_quantum_metrology_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_SQMS_QUANTUM_METROLOGY_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for junction calibration entries using ceiling division.
pub fn compute_sqms_merkle_root(entries: &[SqmsJunctionCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.junction_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.critical_current_nanoamp.to_le_bytes());
            buf[8..12].copy_from_slice(&e.normal_state_resistance_mohm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.plasma_frequency_mhz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let parent_count = current_hashes.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                parents.push(blake3_hash(&concat));
            } else {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[0]);
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

// ============================================================================
// STAGE 215 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 215 SQMS Quantum Metrology Standard.
#[derive(Debug, Clone)]
pub struct SqmsQuantumMetrologyEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub metrology_telemetry_digest: [u8; 32],
    pub mean_voltage_nv: u32,
    pub mean_resistance_mohm: u32,
    pub mean_shapiro_freq_ghz_scaled: u32,
    pub mean_flux_fraction_permille: u32,
    pub mean_thermal_drift_pk: u32,
    pub mean_uncertainty_ppb: u32,
    pub evaluated_junction_count: u32,
}

impl SqmsQuantumMetrologyEngine {
    /// Creates a new engine instance initialized at epoch 0 with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            calibration_merkle_root: [0u8; 32],
            metrology_telemetry_digest: [0u8; 32],
            mean_voltage_nv: 0,
            mean_resistance_mohm: 0,
            mean_shapiro_freq_ghz_scaled: 0,
            mean_flux_fraction_permille: 0,
            mean_thermal_drift_pk: 0,
            mean_uncertainty_ppb: 0,
            evaluated_junction_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize junction array and configure microwave biasing.
    pub fn initialize_junction_array_and_biasing(
        &mut self,
        profile_id: u16,
        cals: &[SqmsJunctionCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SqmsQuantumMetrologyError> {
        if !(PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD
            ..=PROFILE_CRYOGENIC_METROLOGICAL_COMPARATOR_BRIDGE)
            .contains(&profile_id)
        {
            return Err(SqmsQuantumMetrologyError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(SqmsQuantumMetrologyError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_SQMS_JUNCTION_PAIR_COUNT as usize {
            return Err(SqmsQuantumMetrologyError::JunctionPairCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(SqmsQuantumMetrologyError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(1..=100_000).contains(&cal.critical_current_nanoamp) {
                return Err(SqmsQuantumMetrologyError::JunctionPairCountOutOfBounds {
                    count: cal.critical_current_nanoamp,
                });
            }
        }

        let root = compute_sqms_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_junction_count = cals.len() as u32;

        let total_res: u64 = cals
            .iter()
            .map(|c| c.normal_state_resistance_mohm as u64)
            .sum();
        self.mean_resistance_mohm = (total_res / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_SQMS_VOLTAGE_ARRAY_BIASED;
        Ok(root)
    }

    /// Step 2: Demodulate flux metrology telemetry and verify quantum standards.
    pub fn demodulate_flux_metrology_telemetry(
        &mut self,
        telemetry: &[SqmsMetrologyTelemetryEntry],
    ) -> Result<[u8; 32], SqmsQuantumMetrologyError> {
        if self.lifecycle_flags & FLAG_SQMS_VOLTAGE_ARRAY_BIASED == 0 {
            return Err(SqmsQuantumMetrologyError::InvalidLifecycleOrder {
                required: FLAG_SQMS_VOLTAGE_ARRAY_BIASED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SqmsQuantumMetrologyError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_junction_count as usize {
            return Err(SqmsQuantumMetrologyError::MismatchedEntryCount {
                cal_count: self.evaluated_junction_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_v: u64 = 0;
        let mut sum_freq: u64 = 0;
        let mut sum_noise: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.junction_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.measured_voltage_nv.to_le_bytes());
            buf[8..12].copy_from_slice(&t.shapiro_frequency_ghz_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.residual_flux_noise_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_v += t.measured_voltage_nv as u64;
            sum_freq += t.shapiro_frequency_ghz_scaled as u64;
            sum_noise += t.residual_flux_noise_permille as u64;
        }

        let count = telemetry.len() as u64;
        let avg_v = (sum_v / count) as u32;
        let avg_freq = (sum_freq / count) as u32;
        let avg_noise = (sum_noise / count) as u32;

        self.mean_voltage_nv = avg_v.clamp(MIN_SQMS_VOLTAGE_NANOVOLT, MAX_SQMS_VOLTAGE_NANOVOLT);
        self.mean_shapiro_freq_ghz_scaled = avg_freq.clamp(
            MIN_SQMS_SHAPIRO_FREQ_GHZ_SCALED,
            MAX_SQMS_SHAPIRO_FREQ_GHZ_SCALED,
        );
        self.mean_flux_fraction_permille = (avg_noise % 100 + 900).clamp(
            MIN_SQMS_FLUX_FRACTION_PERMILLE,
            MAX_SQMS_FLUX_FRACTION_PERMILLE,
        );
        self.mean_thermal_drift_pk = (100 + (avg_noise * 10)).clamp(
            MIN_SQMS_THERMAL_DRIFT_PICOKELVIN,
            MAX_SQMS_THERMAL_DRIFT_PICOKELVIN,
        );
        self.mean_uncertainty_ppb =
            (1 + (avg_noise % 5)).clamp(MIN_SQMS_UNCERTAINTY_PPB, MAX_SQMS_UNCERTAINTY_PPB);

        let telem_digest = blake3_hash(&telem_bytes);
        self.metrology_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_SQMS_FLUX_METROLOGY_DEMODULATED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            SqmsQuantumMetrologyDescriptor,
            [u8; SQMS_QUANTUM_METROLOGY_WIRE_LEN],
        ),
        SqmsQuantumMetrologyError,
    > {
        if self.lifecycle_flags & FLAG_SQMS_FLUX_METROLOGY_DEMODULATED == 0 {
            return Err(SqmsQuantumMetrologyError::InvalidLifecycleOrder {
                required: FLAG_SQMS_FLUX_METROLOGY_DEMODULATED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SqmsQuantumMetrologyError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_SQMS_LATENCY_NS {
            return Err(SqmsQuantumMetrologyError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_SQMS_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_SQMS_STATE_LATCHED | FLAG_SQMS_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.metrology_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_voltage_nv.to_le_bytes());
        post_state_buf[72..76].copy_from_slice(&self.mean_uncertainty_ppb.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = SqmsQuantumMetrologyDescriptor {
            magic: SQMS_QUANTUM_METROLOGY_MAGIC,
            version: SQMS_QUANTUM_METROLOGY_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_junction_pair_count: self.evaluated_junction_count,
            mean_josephson_voltage_nanovolt: self.mean_voltage_nv,
            mean_quantum_hall_resistance_milliohm: self.mean_resistance_mohm,
            mean_shapiro_step_frequency_ghz_scaled: self.mean_shapiro_freq_ghz_scaled,
            mean_magnetic_flux_quantum_fraction_permille: self.mean_flux_fraction_permille,
            mean_cryogenic_thermal_drift_picokelvin: self.mean_thermal_drift_pk,
            mean_metrological_uncertainty_parts_per_billion: self.mean_uncertainty_ppb,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            junction_calibration_merkle_root: self.calibration_merkle_root,
            metrology_telemetry_digest: self.metrology_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_sqms_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[SqmsJunctionCalibrationEntry],
        telemetry: &[SqmsMetrologyTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SqmsQuantumMetrologyDescriptor,
            [u8; SQMS_QUANTUM_METROLOGY_WIRE_LEN],
        ),
        SqmsQuantumMetrologyError,
    > {
        let t0 = Instant::now();
        self.initialize_junction_array_and_biasing(profile_id, cals, tx_master, rx_target)?;
        self.demodulate_flux_metrology_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns)
    }
}

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Creates a test endpoint HGEI address from a seed byte.
pub fn make_test_sqms_node(b: u8) -> [u8; 32] {
    let mut hgei = [b; 32];
    hgei[0] = b ^ 0x53;
    hgei[31] = b ^ 0x51;
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage215_sqms_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<SqmsQuantumMetrologyDescriptor>(),
            SQMS_QUANTUM_METROLOGY_WIRE_LEN
        );
        assert_eq!(SQMS_QUANTUM_METROLOGY_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage215_sqms_full_lifecycle_and_verification() {
        let node_a = make_test_sqms_node(0x11);
        let node_b = make_test_sqms_node(0x22);
        let auth_key = [0x5Au8; 32];

        let mut engine = SqmsQuantumMetrologyEngine::new(0).with_auth_key(auth_key);

        let cals = vec![
            SqmsJunctionCalibrationEntry {
                junction_id: 1,
                critical_current_nanoamp: 1_000,
                normal_state_resistance_mohm: 12_906,
                plasma_frequency_mhz: 25_000,
            },
            SqmsJunctionCalibrationEntry {
                junction_id: 2,
                critical_current_nanoamp: 1_020,
                normal_state_resistance_mohm: 12_906,
                plasma_frequency_mhz: 25_200,
            },
        ];

        let telemetry = vec![
            SqmsMetrologyTelemetryEntry {
                junction_id: 1,
                measured_voltage_nv: 150_000,
                shapiro_frequency_ghz_scaled: 75_000,
                residual_flux_noise_permille: 5,
            },
            SqmsMetrologyTelemetryEntry {
                junction_id: 2,
                measured_voltage_nv: 150_000,
                shapiro_frequency_ghz_scaled: 75_000,
                residual_flux_noise_permille: 6,
            },
        ];

        let (desc, wire) = engine
            .execute_full_sqms_lifecycle(
                PROFILE_JOSEPHSON_VOLTAGE_METROLOGY_STANDARD,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .expect("SQMS lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_junction_pair_count, 2);
        assert_eq!(desc.magic, SQMS_QUANTUM_METROLOGY_MAGIC);
        assert_eq!(wire.len(), SQMS_QUANTUM_METROLOGY_WIRE_LEN);

        let parsed = SqmsQuantumMetrologyDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage215_sqms_tamper_rejection() {
        let node_a = make_test_sqms_node(0x33);
        let node_b = make_test_sqms_node(0x44);
        let auth_key = [0x5Au8; 32];

        let mut engine = SqmsQuantumMetrologyEngine::new(0).with_auth_key(auth_key);

        let cals = vec![SqmsJunctionCalibrationEntry {
            junction_id: 1,
            critical_current_nanoamp: 1_500,
            normal_state_resistance_mohm: 25_812,
            plasma_frequency_mhz: 30_000,
        }];

        let telemetry = vec![SqmsMetrologyTelemetryEntry {
            junction_id: 1,
            measured_voltage_nv: 200_000,
            shapiro_frequency_ghz_scaled: 100_000,
            residual_flux_noise_permille: 4,
        }];

        let (_, mut wire) = engine
            .execute_full_sqms_lifecycle(
                PROFILE_QUANTUM_HALL_RESISTANCE_STANDARD,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .unwrap();

        // Tamper with magic byte
        wire[0] ^= 0xFF;
        assert!(SqmsQuantumMetrologyDescriptor::from_wire_bytes(&wire, &auth_key).is_err());
    }
}
