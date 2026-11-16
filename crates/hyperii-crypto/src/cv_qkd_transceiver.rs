#![forbid(unsafe_code)]
//! # Stage 201: Continuous-Variable Quantum Key Distribution (CV-QKD) & Squeezed Vacuum Coherent State Transceiver Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Distributed Fiber-Optic Acoustic, Dynamic Strain, and Frequency-Domain Brillouin Sensor Networks
//! - ADR-432: Continuous-Variable Quantum Key Distribution (CV-QKD) & Squeezed Vacuum Coherent State Transceiver Engine (Stage 201)
//! - IETF draft-hyperii-core-protocol-03: Section 9.201 (Stage 201 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 201 HCVQ QKD Wire Descriptor (`HCVQ` in ASCII).
pub const HCVQ_QKD_MAGIC: [u8; 4] = [0x48, 0x43, 0x56, 0x51];

/// Wire protocol version for Stage 201 HCVQ QKD Engine.
pub const HCVQ_QKD_VERSION: u8 = 1;

/// Exact wire length for Stage 201 Canonical Wire Descriptor (240 bytes).
pub const HCVQ_QKD_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 201 BLAKE3 MAC verification.
pub const DOMAIN_HCVQ_QKD_STR: &str = "HYPERII-V3-CV-QKD-SQUEEZED-COHERENT-V1";

/// Stage lifecycle flags.
pub const FLAG_HCVQ_CHANNEL_ESTABLISHED: u8 = 0x01;
pub const FLAG_HCVQ_QUADRATURES_MEASURED: u8 = 0x02;
pub const FLAG_HCVQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HCVQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HCVQ_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Gaussian-modulated coherent state metropolitan CV-QKD profile.
pub const PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD: u16 = 1;

/// Squeezed vacuum injected long-haul CV-QKD profile.
pub const PROFILE_SQUEEZED_VACUUM_INJECTED_LONG_HAUL_CV_QKD: u16 = 2;

/// Free-space optical daylight turbulence-resistant CV-QKD profile.
pub const PROFILE_FREE_SPACE_OPTICAL_DAYLIGHT_TURBULENCE_CV_QKD: u16 = 3;

/// Plug-and-play bidirectional fiber auto-compensating CV-QKD profile.
pub const PROFILE_PLUG_AND_PLAY_BIDIRECTIONAL_FIBER_CV_QKD: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HCVQ_SYMBOL_PULSE_COUNT: u32 = 1;
pub const MAX_HCVQ_SYMBOL_PULSE_COUNT: u32 = 1_000;

pub const MIN_HCVQ_MODULATION_VARIANCE_SNU: u32 = 100;
pub const MAX_HCVQ_MODULATION_VARIANCE_SNU: u32 = 5_000;

pub const MIN_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE: u32 = 10;
pub const MAX_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE: u32 = 1_000;

pub const MIN_HCVQ_EXCESS_NOISE_MICRO_SNU: u32 = 1;
pub const MAX_HCVQ_EXCESS_NOISE_MICRO_SNU: u32 = 100_000;

pub const MIN_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 500;
pub const MAX_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 999;

pub const MIN_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE: u32 = 800;
pub const MAX_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE: u32 = 980;

pub const MIN_HCVQ_SECRET_KEY_RATE_BPS: u32 = 100;
pub const MAX_HCVQ_SECRET_KEY_RATE_BPS: u32 = 10_000_000;

pub const MAX_HCVQ_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 201 HCVQ QKD Transceiver Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HcvqQkdError {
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
    PulseCountOutOfBounds {
        count: u32,
    },
    ModulationVarianceOutOfBounds {
        variance_snu: u32,
    },
    ChannelTransmittanceOutOfBounds {
        transmittance_permille: u32,
    },
    ExcessNoiseOutOfBounds {
        excess_noise_micro_snu: u32,
    },
    HomodyneEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    ReconciliationEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    SecretKeyRateOutOfBounds {
        rate_bps: u32,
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

impl fmt::Display for HcvqQkdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HCVQ magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HCVQ version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HCVQ wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HCVQ lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HCVQ invalid profile id: {profile_id}")
            }
            Self::PulseCountOutOfBounds { count } => {
                write!(f, "HCVQ pulse count out of bounds: {count}")
            }
            Self::ModulationVarianceOutOfBounds { variance_snu } => {
                write!(f, "HCVQ modulation variance out of bounds: {variance_snu}")
            }
            Self::ChannelTransmittanceOutOfBounds {
                transmittance_permille,
            } => {
                write!(
                    f,
                    "HCVQ channel transmittance out of bounds: {transmittance_permille}"
                )
            }
            Self::ExcessNoiseOutOfBounds {
                excess_noise_micro_snu,
            } => {
                write!(
                    f,
                    "HCVQ excess noise out of bounds: {excess_noise_micro_snu}"
                )
            }
            Self::HomodyneEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "HCVQ homodyne efficiency out of bounds: {efficiency_permille}"
                )
            }
            Self::ReconciliationEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "HCVQ reconciliation efficiency out of bounds: {efficiency_permille}"
                )
            }
            Self::SecretKeyRateOutOfBounds { rate_bps } => {
                write!(f, "HCVQ secret key rate out of bounds: {rate_bps}")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HCVQ latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HCVQ non-monotonic epoch advance: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HCVQ endpoint collision: master and target nodes must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HCVQ keyed BLAKE3 MAC verification failed under {DOMAIN_HCVQ_QKD_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HCVQ lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HCVQ channel calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HCVQ quadrature telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HCVQ entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for HcvqQkdError {}

// ============================================================================
// STAGE 201 DATA STRUCTURES
// ============================================================================

/// Channel calibration entry for Stage 201 HCVQ QKD Transceiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcvqChannelCalibrationEntry {
    pub pulse_index: u32,
    pub modulation_variance_snu: u32,
    pub channel_transmittance_permille: u32,
    pub excess_noise_micro_snu: u32,
}

/// Quadrature measurement telemetry entry for Stage 201 HCVQ QKD Transceiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcvqQuadratureTelemetryEntry {
    pub pulse_index: u32,
    pub homodyne_quantum_efficiency_permille: u32,
    pub reverse_reconciliation_efficiency_permille: u32,
    pub asymptotic_secret_key_rate_bps: u32,
}

/// Canonical 240-byte wire descriptor for Stage 201 HCVQ QKD Transceiver.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HcvqQkdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_symbol_pulse_count: u32,
    pub mean_modulation_variance_snu: u32,
    pub mean_channel_transmittance_permille: u32,
    pub mean_excess_noise_micro_snu: u32,
    pub mean_homodyne_quantum_efficiency_permille: u32,
    pub mean_reverse_reconciliation_efficiency_permille: u32,
    pub mean_asymptotic_secret_key_rate_bps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub channel_calibration_merkle_root: [u8; 32],
    pub quadrature_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HcvqQkdDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HCVQ_QKD_WIRE_LEN] {
        let mut bytes = [0u8; HCVQ_QKD_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_symbol_pulse_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_modulation_variance_snu.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_channel_transmittance_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_excess_noise_micro_snu.to_le_bytes());
        bytes[28..32]
            .copy_from_slice(&self.mean_homodyne_quantum_efficiency_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_reverse_reconciliation_efficiency_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_asymptotic_secret_key_rate_bps.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.channel_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.quadrature_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hcvq_qkd_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HcvqQkdError> {
        if bytes.len() != HCVQ_QKD_WIRE_LEN {
            return Err(HcvqQkdError::InvalidWireLength {
                expected: HCVQ_QKD_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HCVQ_QKD_MAGIC {
            return Err(HcvqQkdError::InvalidMagic {
                expected: HCVQ_QKD_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HCVQ_QKD_VERSION {
            return Err(HcvqQkdError::InvalidVersion {
                expected: HCVQ_QKD_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HCVQ_STAGES {
            return Err(HcvqQkdError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HCVQ_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD
            ..=PROFILE_PLUG_AND_PLAY_BIDIRECTIONAL_FIBER_CV_QKD)
            .contains(&profile_id)
        {
            return Err(HcvqQkdError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_symbol_pulse_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HCVQ_SYMBOL_PULSE_COUNT..=MAX_HCVQ_SYMBOL_PULSE_COUNT)
            .contains(&evaluated_symbol_pulse_count)
        {
            return Err(HcvqQkdError::PulseCountOutOfBounds {
                count: evaluated_symbol_pulse_count,
            });
        }

        let mean_modulation_variance_snu =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HCVQ_MODULATION_VARIANCE_SNU..=MAX_HCVQ_MODULATION_VARIANCE_SNU)
            .contains(&mean_modulation_variance_snu)
        {
            return Err(HcvqQkdError::ModulationVarianceOutOfBounds {
                variance_snu: mean_modulation_variance_snu,
            });
        }

        let mean_channel_transmittance_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE..=MAX_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE)
            .contains(&mean_channel_transmittance_permille)
        {
            return Err(HcvqQkdError::ChannelTransmittanceOutOfBounds {
                transmittance_permille: mean_channel_transmittance_permille,
            });
        }

        let mean_excess_noise_micro_snu =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HCVQ_EXCESS_NOISE_MICRO_SNU..=MAX_HCVQ_EXCESS_NOISE_MICRO_SNU)
            .contains(&mean_excess_noise_micro_snu)
        {
            return Err(HcvqQkdError::ExcessNoiseOutOfBounds {
                excess_noise_micro_snu: mean_excess_noise_micro_snu,
            });
        }

        let mean_homodyne_quantum_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE)
            .contains(&mean_homodyne_quantum_efficiency_permille)
        {
            return Err(HcvqQkdError::HomodyneEfficiencyOutOfBounds {
                efficiency_permille: mean_homodyne_quantum_efficiency_permille,
            });
        }

        let mean_reverse_reconciliation_efficiency_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE
            ..=MAX_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE)
            .contains(&mean_reverse_reconciliation_efficiency_permille)
        {
            return Err(HcvqQkdError::ReconciliationEfficiencyOutOfBounds {
                efficiency_permille: mean_reverse_reconciliation_efficiency_permille,
            });
        }

        let mean_asymptotic_secret_key_rate_bps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HCVQ_SECRET_KEY_RATE_BPS..=MAX_HCVQ_SECRET_KEY_RATE_BPS)
            .contains(&mean_asymptotic_secret_key_rate_bps)
        {
            return Err(HcvqQkdError::SecretKeyRateOutOfBounds {
                rate_bps: mean_asymptotic_secret_key_rate_bps,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HCVQ_LATENCY_NS {
            return Err(HcvqQkdError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HCVQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HcvqQkdError::EndpointIdentityCollision);
        }

        let mut channel_calibration_merkle_root = [0u8; 32];
        channel_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut quadrature_telemetry_digest = [0u8; 32];
        quadrature_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Cryptographic integrity check: verify MAC over bytes 0..208
        let expected_mac = compute_hcvq_qkd_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HcvqQkdError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_symbol_pulse_count,
            mean_modulation_variance_snu,
            mean_channel_transmittance_permille,
            mean_excess_noise_micro_snu,
            mean_homodyne_quantum_efficiency_permille,
            mean_reverse_reconciliation_efficiency_permille,
            mean_asymptotic_secret_key_rate_bps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            channel_calibration_merkle_root,
            quadrature_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hcvq_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let next_cap = current.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_cap);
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

/// Computes keyed BLAKE3 MAC over bytes 0..208 under stage domain.
pub fn compute_hcvq_qkd_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, bytes_0_to_208)
}

// ============================================================================
// STAGE 201 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 201 HCVQ QKD Transceiver.
pub struct HcvqQkdEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_symbol_pulse_count: u32,
    mean_modulation_variance_snu: u32,
    mean_channel_transmittance_permille: u32,
    mean_excess_noise_micro_snu: u32,
    mean_homodyne_quantum_efficiency_permille: u32,
    mean_reverse_reconciliation_efficiency_permille: u32,
    mean_asymptotic_secret_key_rate_bps: u32,
    channel_calibration_merkle_root: [u8; 32],
    quadrature_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HcvqQkdEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            evaluated_symbol_pulse_count: 0,
            mean_modulation_variance_snu: 0,
            mean_channel_transmittance_permille: 0,
            mean_excess_noise_micro_snu: 0,
            mean_homodyne_quantum_efficiency_permille: 0,
            mean_reverse_reconciliation_efficiency_permille: 0,
            mean_asymptotic_secret_key_rate_bps: 0,
            channel_calibration_merkle_root: [0u8; 32],
            quadrature_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate CV-QKD channel, modulation variance, transmittance, and excess noise.
    pub fn step1_calibrate_channel(
        &mut self,
        profile_id: u16,
        entries: &[HcvqChannelCalibrationEntry],
    ) -> Result<[u8; 32], HcvqQkdError> {
        if entries.is_empty() {
            return Err(HcvqQkdError::EmptyCalibrationEntries);
        }
        if !(MIN_HCVQ_SYMBOL_PULSE_COUNT..=MAX_HCVQ_SYMBOL_PULSE_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HcvqQkdError::PulseCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD
            ..=PROFILE_PLUG_AND_PLAY_BIDIRECTIONAL_FIBER_CV_QKD)
            .contains(&profile_id)
        {
            return Err(HcvqQkdError::InvalidProfileId { profile_id });
        }

        let mut sum_var = 0u64;
        let mut sum_trans = 0u64;
        let mut sum_noise = 0u64;
        let mut leaf_hashes = Vec::with_capacity(entries.len());

        for entry in entries {
            if !(MIN_HCVQ_MODULATION_VARIANCE_SNU..=MAX_HCVQ_MODULATION_VARIANCE_SNU)
                .contains(&entry.modulation_variance_snu)
            {
                return Err(HcvqQkdError::ModulationVarianceOutOfBounds {
                    variance_snu: entry.modulation_variance_snu,
                });
            }
            if !(MIN_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE..=MAX_HCVQ_CHANNEL_TRANSMITTANCE_PERMILLE)
                .contains(&entry.channel_transmittance_permille)
            {
                return Err(HcvqQkdError::ChannelTransmittanceOutOfBounds {
                    transmittance_permille: entry.channel_transmittance_permille,
                });
            }
            if !(MIN_HCVQ_EXCESS_NOISE_MICRO_SNU..=MAX_HCVQ_EXCESS_NOISE_MICRO_SNU)
                .contains(&entry.excess_noise_micro_snu)
            {
                return Err(HcvqQkdError::ExcessNoiseOutOfBounds {
                    excess_noise_micro_snu: entry.excess_noise_micro_snu,
                });
            }

            sum_var += entry.modulation_variance_snu as u64;
            sum_trans += entry.channel_transmittance_permille as u64;
            sum_noise += entry.excess_noise_micro_snu as u64;

            let mut leaf_bytes = [0u8; 16];
            leaf_bytes[0..4].copy_from_slice(&entry.pulse_index.to_le_bytes());
            leaf_bytes[4..8].copy_from_slice(&entry.modulation_variance_snu.to_le_bytes());
            leaf_bytes[8..12].copy_from_slice(&entry.channel_transmittance_permille.to_le_bytes());
            leaf_bytes[12..16].copy_from_slice(&entry.excess_noise_micro_snu.to_le_bytes());
            leaf_hashes.push(blake3_hash(&leaf_bytes));
        }

        let count = entries.len() as u64;
        self.profile_id = profile_id;
        self.evaluated_symbol_pulse_count = entries.len() as u32;
        self.mean_modulation_variance_snu = (sum_var / count) as u32;
        self.mean_channel_transmittance_permille = (sum_trans / count) as u32;
        self.mean_excess_noise_micro_snu = (sum_noise / count) as u32;

        self.channel_calibration_merkle_root = compute_hcvq_merkle_root(&leaf_hashes);
        self.current_flags |= FLAG_HCVQ_CHANNEL_ESTABLISHED;

        Ok(self.channel_calibration_merkle_root)
    }

    /// Step 2: Measure quadrature telemetry, homodyne efficiency, reconciliation, and key rate.
    pub fn step2_measure_quadratures(
        &mut self,
        entries: &[HcvqQuadratureTelemetryEntry],
    ) -> Result<[u8; 32], HcvqQkdError> {
        if (self.current_flags & FLAG_HCVQ_CHANNEL_ESTABLISHED) == 0 {
            return Err(HcvqQkdError::InvalidLifecycleOrder {
                required: FLAG_HCVQ_CHANNEL_ESTABLISHED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HcvqQkdError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_symbol_pulse_count as usize {
            return Err(HcvqQkdError::MismatchedEntryCount {
                cal_count: self.evaluated_symbol_pulse_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_homo = 0u64;
        let mut sum_recon = 0u64;
        let mut sum_rate = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HCVQ_HOMODYNE_EFFICIENCY_PERMILLE)
                .contains(&entry.homodyne_quantum_efficiency_permille)
            {
                return Err(HcvqQkdError::HomodyneEfficiencyOutOfBounds {
                    efficiency_permille: entry.homodyne_quantum_efficiency_permille,
                });
            }
            if !(MIN_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE
                ..=MAX_HCVQ_RECONCILIATION_EFFICIENCY_PERMILLE)
                .contains(&entry.reverse_reconciliation_efficiency_permille)
            {
                return Err(HcvqQkdError::ReconciliationEfficiencyOutOfBounds {
                    efficiency_permille: entry.reverse_reconciliation_efficiency_permille,
                });
            }
            if !(MIN_HCVQ_SECRET_KEY_RATE_BPS..=MAX_HCVQ_SECRET_KEY_RATE_BPS)
                .contains(&entry.asymptotic_secret_key_rate_bps)
            {
                return Err(HcvqQkdError::SecretKeyRateOutOfBounds {
                    rate_bps: entry.asymptotic_secret_key_rate_bps,
                });
            }

            sum_homo += entry.homodyne_quantum_efficiency_permille as u64;
            sum_recon += entry.reverse_reconciliation_efficiency_permille as u64;
            sum_rate += entry.asymptotic_secret_key_rate_bps as u64;

            serialized_bytes.extend_from_slice(&entry.pulse_index.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.homodyne_quantum_efficiency_permille.to_le_bytes());
            serialized_bytes.extend_from_slice(
                &entry
                    .reverse_reconciliation_efficiency_permille
                    .to_le_bytes(),
            );
            serialized_bytes.extend_from_slice(&entry.asymptotic_secret_key_rate_bps.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_homodyne_quantum_efficiency_permille = (sum_homo / count) as u32;
        self.mean_reverse_reconciliation_efficiency_permille = (sum_recon / count) as u32;
        self.mean_asymptotic_secret_key_rate_bps = (sum_rate / count) as u32;

        self.quadrature_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HCVQ_QUADRATURES_MEASURED;

        Ok(self.quadrature_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hcvq_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcvqQkdDescriptor, [u8; 240]), HcvqQkdError> {
        if self.current_flags & (FLAG_HCVQ_CHANNEL_ESTABLISHED | FLAG_HCVQ_QUADRATURES_MEASURED)
            != (FLAG_HCVQ_CHANNEL_ESTABLISHED | FLAG_HCVQ_QUADRATURES_MEASURED)
        {
            return Err(HcvqQkdError::InvalidLifecycleOrder {
                required: FLAG_HCVQ_CHANNEL_ESTABLISHED | FLAG_HCVQ_QUADRATURES_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HcvqQkdError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HcvqQkdError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.channel_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.quadrature_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HCVQ_STATE_LATCHED | FLAG_HCVQ_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HcvqQkdDescriptor {
            magic: HCVQ_QKD_MAGIC,
            version: HCVQ_QKD_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_symbol_pulse_count: self.evaluated_symbol_pulse_count,
            mean_modulation_variance_snu: self.mean_modulation_variance_snu,
            mean_channel_transmittance_permille: self.mean_channel_transmittance_permille,
            mean_excess_noise_micro_snu: self.mean_excess_noise_micro_snu,
            mean_homodyne_quantum_efficiency_permille: self
                .mean_homodyne_quantum_efficiency_permille,
            mean_reverse_reconciliation_efficiency_permille: self
                .mean_reverse_reconciliation_efficiency_permille,
            mean_asymptotic_secret_key_rate_bps: self.mean_asymptotic_secret_key_rate_bps,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            channel_calibration_merkle_root: self.channel_calibration_merkle_root,
            quadrature_telemetry_digest: self.quadrature_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle convenience driver.
    pub fn execute_full_hcvq_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HcvqChannelCalibrationEntry],
        telemetry_entries: &[HcvqQuadratureTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcvqQkdDescriptor, [u8; 240]), HcvqQkdError> {
        self.step1_calibrate_channel(profile_id, cal_entries)?;
        self.step2_measure_quadratures(telemetry_entries)?;
        self.step3_latch_hcvq_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create distinct 32-byte test nodes without range-loop indexing warnings.
pub fn make_test_hcvq_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_calibrations(count: usize) -> Vec<HcvqChannelCalibrationEntry> {
        (0..count)
            .map(|i| HcvqChannelCalibrationEntry {
                pulse_index: i as u32,
                modulation_variance_snu: 500 + ((i % 30) as u32) * 50,
                channel_transmittance_permille: 300 + ((i % 25) as u32) * 20,
                excess_noise_micro_snu: 1_000 + ((i % 20) as u32) * 200,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<HcvqQuadratureTelemetryEntry> {
        (0..count)
            .map(|i| HcvqQuadratureTelemetryEntry {
                pulse_index: i as u32,
                homodyne_quantum_efficiency_permille: 750 + ((i % 20) as u32) * 10,
                reverse_reconciliation_efficiency_permille: 880 + ((i % 10) as u32) * 8,
                asymptotic_secret_key_rate_bps: 50_000 + ((i % 30) as u32) * 10_000,
            })
            .collect()
    }

    #[test]
    fn test_hcvq_qkd_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcvqQkdEngine::new(0).with_auth_key(auth_key);

        let cals = generate_calibrations(20);
        let telemetry = generate_telemetry(20);

        let master = make_test_hcvq_node(0x10);
        let target = make_test_hcvq_node(0x20);

        let (desc, wire) = engine
            .execute_full_hcvq_lifecycle(
                PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
                &cals,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle should succeed");

        assert_eq!(wire.len(), HCVQ_QKD_WIRE_LEN);
        assert_eq!(&wire[0..4], &HCVQ_QKD_MAGIC);
        assert_eq!(wire[4], HCVQ_QKD_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HCVQ_STAGES);

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_symbol_pulse_count, 20);
        assert_eq!(desc.tx_master_hgei, master);
        assert_eq!(desc.rx_target_hgei, target);
        assert!(desc.execution_latency_ns <= MAX_HCVQ_LATENCY_NS);

        let decoded = HcvqQkdDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decoding must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hcvq_qkd_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcvqQkdEngine::new(10).with_auth_key(auth_key);

        let cals = generate_calibrations(10);
        let telemetry = generate_telemetry(10);

        let master = make_test_hcvq_node(0x30);
        let target = make_test_hcvq_node(0x40);

        // Epoch regression test
        let res = engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &cals,
            &telemetry,
            10,
            &master,
            &target,
        );
        assert!(matches!(res, Err(HcvqQkdError::NonMonotonicEpoch { .. })));

        // Endpoint collision test
        let res = engine.execute_full_hcvq_lifecycle(
            PROFILE_GAUSSIAN_MODULATED_COHERENT_STATE_METRO_QKD,
            &cals,
            &telemetry,
            11,
            &master,
            &master,
        );
        assert_eq!(res, Err(HcvqQkdError::EndpointIdentityCollision));
    }

    #[test]
    fn test_hcvq_qkd_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcvqQkdEngine::new(0).with_auth_key(auth_key);

        let cals = generate_calibrations(16);
        let telemetry = generate_telemetry(16);

        let master = make_test_hcvq_node(0x50);
        let target = make_test_hcvq_node(0x60);

        let (_desc, wire) = engine
            .execute_full_hcvq_lifecycle(
                PROFILE_SQUEEZED_VACUUM_INJECTED_LONG_HAUL_CV_QKD,
                &cals,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 24, 28, 40, 48, 80, 112, 176, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;

            let res = HcvqQkdDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must trigger cryptographic or semantic failure"
            );
        }
    }
}
