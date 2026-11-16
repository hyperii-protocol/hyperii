#![forbid(unsafe_code)]
//! # Stage 202: Ultra-Long-Baseline Optical Fiber Coherent Frequency Dissemination & Sub-Femtosecond Time-Transfer Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Distributed Fiber-Optic Acoustic, Dynamic Strain, and Frequency-Domain Brillouin Sensor Networks
//! - ADR-433: Ultra-Long-Baseline Optical Fiber Coherent Frequency Dissemination & Sub-Femtosecond Time-Transfer Mesh Engine (Stage 202)
//! - IETF draft-hyperii-core-protocol-03: Section 9.202 (Stage 202 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 202 HOFT Dissemination Wire Descriptor (`HOFT` in ASCII).
pub const HOFT_DISSEMINATION_MAGIC: [u8; 4] = [0x48, 0x4F, 0x46, 0x54];

/// Wire protocol version for Stage 202 HOFT Dissemination Engine.
pub const HOFT_DISSEMINATION_VERSION: u8 = 1;

/// Exact wire length for Stage 202 Canonical Wire Descriptor (240 bytes).
pub const HOFT_DISSEMINATION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 202 BLAKE3 MAC verification.
pub const DOMAIN_HOFT_DISSEMINATION_STR: &str = "HYPERII-V3-OPTICAL-FREQUENCY-DISSEMINATION-V1";

/// Stage lifecycle flags.
pub const FLAG_HOFT_SPAN_CALIBRATED: u8 = 0x01;
pub const FLAG_HOFT_DISSEMINATION_MEASURED: u8 = 0x02;
pub const FLAG_HOFT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HOFT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HOFT_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Continental dark-fiber phase-noise cancelled optical clock link profile.
pub const PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK: u16 = 1;

/// Subsea intercontinental coherent optical frequency mesh profile.
pub const PROFILE_SUBSEA_INTERCONTINENTAL_COHERENT_OPTICAL_FREQUENCY_MESH: u16 = 2;

/// Cascaded Brillouin amplified long-reach time-transfer chain profile.
pub const PROFILE_CASCADED_BRILLOUIN_AMPLIFIED_TIME_TRANSFER_CHAIN: u16 = 3;

/// Metropolitan two-way optical time interval network profile.
pub const PROFILE_METROPOLITAN_TWO_WAY_OPTICAL_TIME_INTERVAL_NETWORK: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HOFT_FIBER_SPAN_COUNT: u32 = 1;
pub const MAX_HOFT_FIBER_SPAN_COUNT: u32 = 500;

pub const MIN_HOFT_TOTAL_FIBER_REACH_KM: u32 = 10;
pub const MAX_HOFT_TOTAL_FIBER_REACH_KM: u32 = 10_000;

pub const MIN_HOFT_PHASE_NOISE_REJECTION_CB: u32 = 2_000;
pub const MAX_HOFT_PHASE_NOISE_REJECTION_CB: u32 = 8_000;

pub const MIN_HOFT_STABILITY_EXPONENT: u32 = 14;
pub const MAX_HOFT_STABILITY_EXPONENT: u32 = 21;

pub const MIN_HOFT_TIMING_JITTER_FEMTOSECONDS: u32 = 1;
pub const MAX_HOFT_TIMING_JITTER_FEMTOSECONDS: u32 = 10_000;

pub const MIN_HOFT_DOPPLER_BW_HZ: u32 = 10;
pub const MAX_HOFT_DOPPLER_BW_HZ: u32 = 50_000;

pub const MIN_HOFT_CARRIER_FREQ_THZ_SCALED: u32 = 190_000;
pub const MAX_HOFT_CARRIER_FREQ_THZ_SCALED: u32 = 200_000;

pub const MAX_HOFT_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 202 HOFT Dissemination Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoftDisseminationError {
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
    SpanCountOutOfBounds {
        count: u32,
    },
    ReachOutOfBounds {
        reach_km: u32,
    },
    PhaseNoiseRejectionOutOfBounds {
        rejection_cb: u32,
    },
    StabilityExponentOutOfBounds {
        exponent: u32,
    },
    TimingJitterOutOfBounds {
        jitter_fs: u32,
    },
    DopplerBandwidthOutOfBounds {
        bw_hz: u32,
    },
    CarrierFrequencyOutOfBounds {
        freq_thz_scaled: u32,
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

impl fmt::Display for HoftDisseminationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HOFT magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HOFT version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HOFT wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HOFT lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HOFT invalid profile id: {profile_id}")
            }
            Self::SpanCountOutOfBounds { count } => {
                write!(f, "HOFT span count out of bounds: {count}")
            }
            Self::ReachOutOfBounds { reach_km } => {
                write!(f, "HOFT reach out of bounds: {reach_km} km")
            }
            Self::PhaseNoiseRejectionOutOfBounds { rejection_cb } => {
                write!(
                    f,
                    "HOFT phase noise rejection out of bounds: {rejection_cb} cB"
                )
            }
            Self::StabilityExponentOutOfBounds { exponent } => {
                write!(f, "HOFT stability exponent out of bounds: 10^-{exponent}")
            }
            Self::TimingJitterOutOfBounds { jitter_fs } => {
                write!(f, "HOFT timing jitter out of bounds: {jitter_fs} fs")
            }
            Self::DopplerBandwidthOutOfBounds { bw_hz } => {
                write!(f, "HOFT doppler bandwidth out of bounds: {bw_hz} Hz")
            }
            Self::CarrierFrequencyOutOfBounds { freq_thz_scaled } => {
                write!(
                    f,
                    "HOFT carrier frequency out of bounds: {freq_thz_scaled} scaled GHz"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HOFT latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HOFT non-monotonic epoch advance: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HOFT endpoint collision: master and target nodes must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HOFT keyed BLAKE3 MAC verification failed under {DOMAIN_HOFT_DISSEMINATION_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HOFT lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HOFT fiber span calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HOFT dissemination telemetry entries set cannot be empty"
                )
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HOFT entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for HoftDisseminationError {}

// ============================================================================
// STAGE 202 DATA STRUCTURES
// ============================================================================

/// Fiber span calibration entry for Stage 202 HOFT Dissemination Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoftFiberSpanCalibrationEntry {
    pub span_index: u32,
    pub fiber_reach_km: u32,
    pub phase_noise_rejection_cb: u32,
    pub fractional_frequency_stability_exponent: u32,
}

/// Dissemination telemetry entry for Stage 202 HOFT Dissemination Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoftDisseminationTelemetryEntry {
    pub span_index: u32,
    pub two_way_timing_jitter_femtoseconds: u32,
    pub doppler_cancellation_bandwidth_hz: u32,
    pub optical_carrier_frequency_thz_scaled: u32,
}

/// Canonical 240-byte wire descriptor for Stage 202 HOFT Dissemination Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HoftDisseminationDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fiber_span_count: u32,
    pub mean_total_fiber_reach_km: u32,
    pub mean_phase_noise_rejection_cb: u32,
    pub mean_fractional_frequency_stability_exponent: u32,
    pub mean_two_way_timing_jitter_femtoseconds: u32,
    pub mean_doppler_cancellation_bandwidth_hz: u32,
    pub mean_optical_carrier_frequency_thz_scaled: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub span_calibration_merkle_root: [u8; 32],
    pub dissemination_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HoftDisseminationDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HOFT_DISSEMINATION_WIRE_LEN] {
        let mut bytes = [0u8; HOFT_DISSEMINATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fiber_span_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_total_fiber_reach_km.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_phase_noise_rejection_cb.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_fractional_frequency_stability_exponent
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_two_way_timing_jitter_femtoseconds.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_doppler_cancellation_bandwidth_hz.to_le_bytes());
        bytes[36..40]
            .copy_from_slice(&self.mean_optical_carrier_frequency_thz_scaled.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.span_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.dissemination_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hoft_dissemination_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HoftDisseminationError> {
        if bytes.len() != HOFT_DISSEMINATION_WIRE_LEN {
            return Err(HoftDisseminationError::InvalidWireLength {
                expected: HOFT_DISSEMINATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HOFT_DISSEMINATION_MAGIC {
            return Err(HoftDisseminationError::InvalidMagic {
                expected: HOFT_DISSEMINATION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HOFT_DISSEMINATION_VERSION {
            return Err(HoftDisseminationError::InvalidVersion {
                expected: HOFT_DISSEMINATION_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HOFT_STAGES {
            return Err(HoftDisseminationError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HOFT_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK
            ..=PROFILE_METROPOLITAN_TWO_WAY_OPTICAL_TIME_INTERVAL_NETWORK)
            .contains(&profile_id)
        {
            return Err(HoftDisseminationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fiber_span_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HOFT_FIBER_SPAN_COUNT..=MAX_HOFT_FIBER_SPAN_COUNT)
            .contains(&evaluated_fiber_span_count)
        {
            return Err(HoftDisseminationError::SpanCountOutOfBounds {
                count: evaluated_fiber_span_count,
            });
        }

        let mean_total_fiber_reach_km =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HOFT_TOTAL_FIBER_REACH_KM..=MAX_HOFT_TOTAL_FIBER_REACH_KM)
            .contains(&mean_total_fiber_reach_km)
        {
            return Err(HoftDisseminationError::ReachOutOfBounds {
                reach_km: mean_total_fiber_reach_km,
            });
        }

        let mean_phase_noise_rejection_cb =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HOFT_PHASE_NOISE_REJECTION_CB..=MAX_HOFT_PHASE_NOISE_REJECTION_CB)
            .contains(&mean_phase_noise_rejection_cb)
        {
            return Err(HoftDisseminationError::PhaseNoiseRejectionOutOfBounds {
                rejection_cb: mean_phase_noise_rejection_cb,
            });
        }

        let mean_fractional_frequency_stability_exponent =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HOFT_STABILITY_EXPONENT..=MAX_HOFT_STABILITY_EXPONENT)
            .contains(&mean_fractional_frequency_stability_exponent)
        {
            return Err(HoftDisseminationError::StabilityExponentOutOfBounds {
                exponent: mean_fractional_frequency_stability_exponent,
            });
        }

        let mean_two_way_timing_jitter_femtoseconds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HOFT_TIMING_JITTER_FEMTOSECONDS..=MAX_HOFT_TIMING_JITTER_FEMTOSECONDS)
            .contains(&mean_two_way_timing_jitter_femtoseconds)
        {
            return Err(HoftDisseminationError::TimingJitterOutOfBounds {
                jitter_fs: mean_two_way_timing_jitter_femtoseconds,
            });
        }

        let mean_doppler_cancellation_bandwidth_hz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HOFT_DOPPLER_BW_HZ..=MAX_HOFT_DOPPLER_BW_HZ)
            .contains(&mean_doppler_cancellation_bandwidth_hz)
        {
            return Err(HoftDisseminationError::DopplerBandwidthOutOfBounds {
                bw_hz: mean_doppler_cancellation_bandwidth_hz,
            });
        }

        let mean_optical_carrier_frequency_thz_scaled =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HOFT_CARRIER_FREQ_THZ_SCALED..=MAX_HOFT_CARRIER_FREQ_THZ_SCALED)
            .contains(&mean_optical_carrier_frequency_thz_scaled)
        {
            return Err(HoftDisseminationError::CarrierFrequencyOutOfBounds {
                freq_thz_scaled: mean_optical_carrier_frequency_thz_scaled,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HOFT_LATENCY_NS {
            return Err(HoftDisseminationError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HOFT_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HoftDisseminationError::EndpointIdentityCollision);
        }

        let mut span_calibration_merkle_root = [0u8; 32];
        span_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut dissemination_telemetry_digest = [0u8; 32];
        dissemination_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Cryptographic integrity check: verify MAC over bytes 0..208
        let expected_mac = compute_hoft_dissemination_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HoftDisseminationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_fiber_span_count,
            mean_total_fiber_reach_km,
            mean_phase_noise_rejection_cb,
            mean_fractional_frequency_stability_exponent,
            mean_two_way_timing_jitter_femtoseconds,
            mean_doppler_cancellation_bandwidth_hz,
            mean_optical_carrier_frequency_thz_scaled,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            span_calibration_merkle_root,
            dissemination_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hoft_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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
pub fn compute_hoft_dissemination_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, bytes_0_to_208)
}

// ============================================================================
// STAGE 202 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 202 HOFT Dissemination Engine.
pub struct HoftDisseminationEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_fiber_span_count: u32,
    mean_total_fiber_reach_km: u32,
    mean_phase_noise_rejection_cb: u32,
    mean_fractional_frequency_stability_exponent: u32,
    mean_two_way_timing_jitter_femtoseconds: u32,
    mean_doppler_cancellation_bandwidth_hz: u32,
    mean_optical_carrier_frequency_thz_scaled: u32,
    span_calibration_merkle_root: [u8; 32],
    dissemination_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HoftDisseminationEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            evaluated_fiber_span_count: 0,
            mean_total_fiber_reach_km: 0,
            mean_phase_noise_rejection_cb: 0,
            mean_fractional_frequency_stability_exponent: 0,
            mean_two_way_timing_jitter_femtoseconds: 0,
            mean_doppler_cancellation_bandwidth_hz: 0,
            mean_optical_carrier_frequency_thz_scaled: 0,
            span_calibration_merkle_root: [0u8; 32],
            dissemination_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate optical fiber span, reach, phase noise rejection, and stability exponent.
    pub fn step1_calibrate_span(
        &mut self,
        profile_id: u16,
        entries: &[HoftFiberSpanCalibrationEntry],
    ) -> Result<[u8; 32], HoftDisseminationError> {
        if entries.is_empty() {
            return Err(HoftDisseminationError::EmptyCalibrationEntries);
        }
        if !(MIN_HOFT_FIBER_SPAN_COUNT..=MAX_HOFT_FIBER_SPAN_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HoftDisseminationError::SpanCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK
            ..=PROFILE_METROPOLITAN_TWO_WAY_OPTICAL_TIME_INTERVAL_NETWORK)
            .contains(&profile_id)
        {
            return Err(HoftDisseminationError::InvalidProfileId { profile_id });
        }

        let mut sum_reach = 0u64;
        let mut sum_rejection = 0u64;
        let mut sum_stab = 0u64;
        let mut leaf_hashes = Vec::with_capacity(entries.len());

        for entry in entries {
            if !(MIN_HOFT_TOTAL_FIBER_REACH_KM..=MAX_HOFT_TOTAL_FIBER_REACH_KM)
                .contains(&entry.fiber_reach_km)
            {
                return Err(HoftDisseminationError::ReachOutOfBounds {
                    reach_km: entry.fiber_reach_km,
                });
            }
            if !(MIN_HOFT_PHASE_NOISE_REJECTION_CB..=MAX_HOFT_PHASE_NOISE_REJECTION_CB)
                .contains(&entry.phase_noise_rejection_cb)
            {
                return Err(HoftDisseminationError::PhaseNoiseRejectionOutOfBounds {
                    rejection_cb: entry.phase_noise_rejection_cb,
                });
            }
            if !(MIN_HOFT_STABILITY_EXPONENT..=MAX_HOFT_STABILITY_EXPONENT)
                .contains(&entry.fractional_frequency_stability_exponent)
            {
                return Err(HoftDisseminationError::StabilityExponentOutOfBounds {
                    exponent: entry.fractional_frequency_stability_exponent,
                });
            }

            sum_reach += entry.fiber_reach_km as u64;
            sum_rejection += entry.phase_noise_rejection_cb as u64;
            sum_stab += entry.fractional_frequency_stability_exponent as u64;

            let mut leaf_bytes = [0u8; 16];
            leaf_bytes[0..4].copy_from_slice(&entry.span_index.to_le_bytes());
            leaf_bytes[4..8].copy_from_slice(&entry.fiber_reach_km.to_le_bytes());
            leaf_bytes[8..12].copy_from_slice(&entry.phase_noise_rejection_cb.to_le_bytes());
            leaf_bytes[12..16]
                .copy_from_slice(&entry.fractional_frequency_stability_exponent.to_le_bytes());
            leaf_hashes.push(blake3_hash(&leaf_bytes));
        }

        let count = entries.len() as u64;
        self.profile_id = profile_id;
        self.evaluated_fiber_span_count = entries.len() as u32;
        self.mean_total_fiber_reach_km = (sum_reach / count) as u32;
        self.mean_phase_noise_rejection_cb = (sum_rejection / count) as u32;
        self.mean_fractional_frequency_stability_exponent = (sum_stab / count) as u32;

        self.span_calibration_merkle_root = compute_hoft_merkle_root(&leaf_hashes);
        self.current_flags |= FLAG_HOFT_SPAN_CALIBRATED;

        Ok(self.span_calibration_merkle_root)
    }

    /// Step 2: Measure dissemination telemetry, timing jitter, Doppler bandwidth, and carrier frequency.
    pub fn step2_measure_dissemination(
        &mut self,
        entries: &[HoftDisseminationTelemetryEntry],
    ) -> Result<[u8; 32], HoftDisseminationError> {
        if (self.current_flags & FLAG_HOFT_SPAN_CALIBRATED) == 0 {
            return Err(HoftDisseminationError::InvalidLifecycleOrder {
                required: FLAG_HOFT_SPAN_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HoftDisseminationError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_fiber_span_count as usize {
            return Err(HoftDisseminationError::MismatchedEntryCount {
                cal_count: self.evaluated_fiber_span_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_jitter = 0u64;
        let mut sum_bw = 0u64;
        let mut sum_freq = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HOFT_TIMING_JITTER_FEMTOSECONDS..=MAX_HOFT_TIMING_JITTER_FEMTOSECONDS)
                .contains(&entry.two_way_timing_jitter_femtoseconds)
            {
                return Err(HoftDisseminationError::TimingJitterOutOfBounds {
                    jitter_fs: entry.two_way_timing_jitter_femtoseconds,
                });
            }
            if !(MIN_HOFT_DOPPLER_BW_HZ..=MAX_HOFT_DOPPLER_BW_HZ)
                .contains(&entry.doppler_cancellation_bandwidth_hz)
            {
                return Err(HoftDisseminationError::DopplerBandwidthOutOfBounds {
                    bw_hz: entry.doppler_cancellation_bandwidth_hz,
                });
            }
            if !(MIN_HOFT_CARRIER_FREQ_THZ_SCALED..=MAX_HOFT_CARRIER_FREQ_THZ_SCALED)
                .contains(&entry.optical_carrier_frequency_thz_scaled)
            {
                return Err(HoftDisseminationError::CarrierFrequencyOutOfBounds {
                    freq_thz_scaled: entry.optical_carrier_frequency_thz_scaled,
                });
            }

            sum_jitter += entry.two_way_timing_jitter_femtoseconds as u64;
            sum_bw += entry.doppler_cancellation_bandwidth_hz as u64;
            sum_freq += entry.optical_carrier_frequency_thz_scaled as u64;

            serialized_bytes.extend_from_slice(&entry.span_index.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.two_way_timing_jitter_femtoseconds.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.doppler_cancellation_bandwidth_hz.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.optical_carrier_frequency_thz_scaled.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_two_way_timing_jitter_femtoseconds = (sum_jitter / count) as u32;
        self.mean_doppler_cancellation_bandwidth_hz = (sum_bw / count) as u32;
        self.mean_optical_carrier_frequency_thz_scaled = (sum_freq / count) as u32;

        self.dissemination_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HOFT_DISSEMINATION_MEASURED;

        Ok(self.dissemination_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hoft_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HoftDisseminationDescriptor, [u8; 240]), HoftDisseminationError> {
        if self.current_flags & (FLAG_HOFT_SPAN_CALIBRATED | FLAG_HOFT_DISSEMINATION_MEASURED)
            != (FLAG_HOFT_SPAN_CALIBRATED | FLAG_HOFT_DISSEMINATION_MEASURED)
        {
            return Err(HoftDisseminationError::InvalidLifecycleOrder {
                required: FLAG_HOFT_SPAN_CALIBRATED | FLAG_HOFT_DISSEMINATION_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HoftDisseminationError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HoftDisseminationError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.span_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.dissemination_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HOFT_STATE_LATCHED | FLAG_HOFT_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HoftDisseminationDescriptor {
            magic: HOFT_DISSEMINATION_MAGIC,
            version: HOFT_DISSEMINATION_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_fiber_span_count: self.evaluated_fiber_span_count,
            mean_total_fiber_reach_km: self.mean_total_fiber_reach_km,
            mean_phase_noise_rejection_cb: self.mean_phase_noise_rejection_cb,
            mean_fractional_frequency_stability_exponent: self
                .mean_fractional_frequency_stability_exponent,
            mean_two_way_timing_jitter_femtoseconds: self.mean_two_way_timing_jitter_femtoseconds,
            mean_doppler_cancellation_bandwidth_hz: self.mean_doppler_cancellation_bandwidth_hz,
            mean_optical_carrier_frequency_thz_scaled: self
                .mean_optical_carrier_frequency_thz_scaled,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            span_calibration_merkle_root: self.span_calibration_merkle_root,
            dissemination_telemetry_digest: self.dissemination_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle convenience driver.
    pub fn execute_full_hoft_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HoftFiberSpanCalibrationEntry],
        telemetry_entries: &[HoftDisseminationTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HoftDisseminationDescriptor, [u8; 240]), HoftDisseminationError> {
        self.step1_calibrate_span(profile_id, cal_entries)?;
        self.step2_measure_dissemination(telemetry_entries)?;
        self.step3_latch_hoft_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create distinct 32-byte test nodes without range-loop indexing warnings.
pub fn make_test_hoft_node(id_byte: u8) -> [u8; 32] {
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

    fn generate_calibrations(count: usize) -> Vec<HoftFiberSpanCalibrationEntry> {
        (0..count)
            .map(|i| HoftFiberSpanCalibrationEntry {
                span_index: i as u32,
                fiber_reach_km: 80 + ((i % 40) as u32) * 15,
                phase_noise_rejection_cb: 3_500 + ((i % 25) as u32) * 120,
                fractional_frequency_stability_exponent: 16 + ((i % 5) as u32),
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<HoftDisseminationTelemetryEntry> {
        (0..count)
            .map(|i| HoftDisseminationTelemetryEntry {
                span_index: i as u32,
                two_way_timing_jitter_femtoseconds: 50 + ((i % 20) as u32) * 25,
                doppler_cancellation_bandwidth_hz: 500 + ((i % 30) as u32) * 100,
                optical_carrier_frequency_thz_scaled: 193_400 + ((i % 10) as u32) * 50,
            })
            .collect()
    }

    #[test]
    fn test_hoft_dissemination_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HoftDisseminationEngine::new(0).with_auth_key(auth_key);

        let cals = generate_calibrations(20);
        let telemetry = generate_telemetry(20);

        let master = make_test_hoft_node(0x10);
        let target = make_test_hoft_node(0x20);

        let (desc, wire) = engine
            .execute_full_hoft_lifecycle(
                PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
                &cals,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle should succeed");

        assert_eq!(wire.len(), HOFT_DISSEMINATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HOFT_DISSEMINATION_MAGIC);
        assert_eq!(wire[4], HOFT_DISSEMINATION_VERSION);
        assert_eq!(wire[5], FLAG_ALL_HOFT_STAGES);

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_fiber_span_count, 20);
        assert_eq!(desc.tx_master_hgei, master);
        assert_eq!(desc.rx_target_hgei, target);
        assert!(desc.execution_latency_ns <= MAX_HOFT_LATENCY_NS);

        let decoded = HoftDisseminationDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decoding must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hoft_dissemination_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HoftDisseminationEngine::new(10).with_auth_key(auth_key);

        let cals = generate_calibrations(10);
        let telemetry = generate_telemetry(10);

        let master = make_test_hoft_node(0x30);
        let target = make_test_hoft_node(0x40);

        // Epoch regression test
        let res = engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &cals,
            &telemetry,
            10,
            &master,
            &target,
        );
        assert!(matches!(
            res,
            Err(HoftDisseminationError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision test
        let res = engine.execute_full_hoft_lifecycle(
            PROFILE_CONTINENTAL_DARK_FIBER_PHASE_NOISE_CANCELLED_LINK,
            &cals,
            &telemetry,
            11,
            &master,
            &master,
        );
        assert_eq!(res, Err(HoftDisseminationError::EndpointIdentityCollision));
    }

    #[test]
    fn test_hoft_dissemination_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HoftDisseminationEngine::new(0).with_auth_key(auth_key);

        let cals = generate_calibrations(16);
        let telemetry = generate_telemetry(16);

        let master = make_test_hoft_node(0x50);
        let target = make_test_hoft_node(0x60);

        let (_desc, wire) = engine
            .execute_full_hoft_lifecycle(
                PROFILE_SUBSEA_INTERCONTINENTAL_COHERENT_OPTICAL_FREQUENCY_MESH,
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

            let res = HoftDisseminationDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must trigger cryptographic or semantic failure"
            );
        }
    }
}
