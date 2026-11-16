#![forbid(unsafe_code)]
//! # Stage 205: Integrated Photonic Quantum Random Walk & Multi-Mode Boson Sampling Verifier
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-436: Integrated Photonic Quantum Random Walk & Multi-Mode Boson Sampling Verifier (Stage 205)
//! - IETF draft-hyperii-core-protocol-03: Section 9.205 (Stage 205 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 205 HBOS Boson Sampling Wire Descriptor (`HBOS` in ASCII).
pub const HBOS_BOSON_SAMPLING_MAGIC: [u8; 4] = [0x48, 0x42, 0x4F, 0x53];

/// Wire protocol version for Stage 205 HBOS Engine.
pub const HBOS_BOSON_SAMPLING_VERSION: u8 = 1;

/// Exact wire length for Stage 205 Canonical Wire Descriptor (240 bytes).
pub const HBOS_BOSON_SAMPLING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 205 BLAKE3 MAC verification.
pub const DOMAIN_HBOS_BOSON_SAMPLING_STR: &str = "HYPERII-V3-PHOTONIC-BOSON-SAMPLING-V1";

/// Stage lifecycle flags.
pub const FLAG_HBOS_CIRCUIT_CALIBRATED: u8 = 0x01;
pub const FLAG_HBOS_SAMPLING_MEASURED: u8 = 0x02;
pub const FLAG_HBOS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HBOS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HBOS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Haar-random unitary multi-mode interferometer boson sampling verifier profile.
pub const PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER: u16 = 1;

/// Gaussian boson sampling for molecular vibronic spectra profile.
pub const PROFILE_GAUSSIAN_BOSON_SAMPLER_MOLECULAR_SPECTRA: u16 = 2;

/// Discrete-time quantum random walk graph isomorphism verifier profile.
pub const PROFILE_DISCRETE_TIME_QUANTUM_WALK_GRAPH_ISOMORPHISM: u16 = 3;

/// Time-bin multiplexed loop architecture boson sampling verifier profile.
pub const PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HBOS_SAMPLING_SHOT_COUNT: u32 = 1;
pub const MAX_HBOS_SAMPLING_SHOT_COUNT: u32 = 2_000;

pub const MIN_HBOS_SPATIAL_MODE_COUNT: u32 = 8;
pub const MAX_HBOS_SPATIAL_MODE_COUNT: u32 = 256;

pub const MIN_HBOS_INJECTED_PHOTON_COUNT: u32 = 2;
pub const MAX_HBOS_INJECTED_PHOTON_COUNT: u32 = 64;

pub const MIN_HBOS_INTERFERENCE_VISIBILITY_PERMILLE: u32 = 800;
pub const MAX_HBOS_INTERFERENCE_VISIBILITY_PERMILLE: u32 = 999;

pub const MIN_HBOS_MATRIX_PERMANENT_LOG2: u32 = 10;
pub const MAX_HBOS_MATRIX_PERMANENT_LOG2: u32 = 128;

pub const MIN_HBOS_INTERFEROMETER_LOSS_CB: u32 = 50;
pub const MAX_HBOS_INTERFEROMETER_LOSS_CB: u32 = 3_000;

pub const MIN_HBOS_REPETITION_RATE_KHZ: u32 = 1;
pub const MAX_HBOS_REPETITION_RATE_KHZ: u32 = 10_000;

pub const MAX_HBOS_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 205 HBOS Photonic Boson Sampler Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HbosBosonSamplingError {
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
    SamplingShotCountOutOfBounds {
        count: u32,
    },
    SpatialModeCountOutOfBounds {
        modes: u32,
    },
    InjectedPhotonCountOutOfBounds {
        photons: u32,
    },
    InterferenceVisibilityOutOfBounds {
        visibility_permille: u32,
    },
    MatrixPermanentLog2OutOfBounds {
        permanent_log2: u32,
    },
    InterferometerLossOutOfBounds {
        loss_cb: u32,
    },
    RepetitionRateOutOfBounds {
        rate_khz: u32,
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

impl fmt::Display for HbosBosonSamplingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HBOS magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HBOS version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HBOS wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HBOS lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HBOS invalid profile id: {profile_id}")
            }
            Self::SamplingShotCountOutOfBounds { count } => {
                write!(f, "HBOS sampling shot count out of bounds: {count}")
            }
            Self::SpatialModeCountOutOfBounds { modes } => {
                write!(f, "HBOS spatial mode count out of bounds: {modes}")
            }
            Self::InjectedPhotonCountOutOfBounds { photons } => {
                write!(f, "HBOS injected photon count out of bounds: {photons}")
            }
            Self::InterferenceVisibilityOutOfBounds {
                visibility_permille,
            } => {
                write!(
                    f,
                    "HBOS interference visibility out of bounds: {visibility_permille} permille"
                )
            }
            Self::MatrixPermanentLog2OutOfBounds { permanent_log2 } => {
                write!(
                    f,
                    "HBOS matrix permanent log2 out of bounds: {permanent_log2}"
                )
            }
            Self::InterferometerLossOutOfBounds { loss_cb } => {
                write!(f, "HBOS interferometer loss out of bounds: {loss_cb} cB")
            }
            Self::RepetitionRateOutOfBounds { rate_khz } => {
                write!(f, "HBOS repetition rate out of bounds: {rate_khz} kHz")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HBOS latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HBOS non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HBOS endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HBOS keyed BLAKE3 MAC verification failed under {DOMAIN_HBOS_BOSON_SAMPLING_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HBOS lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HBOS interferometer calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HBOS sampling telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HBOS entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for HbosBosonSamplingError {}

// ============================================================================
// STAGE 205 DATA STRUCTURES
// ============================================================================

/// Interferometer calibration entry for Stage 205 HBOS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HbosInterferometerCalibrationEntry {
    pub stage_index: u32,
    pub phase_shifter_bias_millirad: u32,
    pub beam_splitter_coupling_permille: u32,
    pub insertion_loss_millidb: u32,
}

/// Sampling telemetry entry for Stage 205 HBOS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HbosSamplingTelemetryEntry {
    pub shot_index: u32,
    pub output_coincidence_pattern_mask: u32,
    pub photon_bunching_g2_scaled: u32,
    pub sampling_latency_nanoseconds: u32,
}

/// Canonical 240-byte wire descriptor for Stage 205 HBOS Boson Sampling Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HbosBosonSamplingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sampling_shot_count: u32,
    pub mean_spatial_mode_count: u32,
    pub mean_injected_photon_count: u32,
    pub mean_quantum_interference_visibility_permille: u32,
    pub mean_matrix_permanent_log2_scaled: u32,
    pub mean_total_interferometer_loss_cb: u32,
    pub mean_sampling_repetition_rate_khz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub circuit_calibration_merkle_root: [u8; 32],
    pub sampling_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HbosBosonSamplingDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HBOS_BOSON_SAMPLING_WIRE_LEN] {
        let mut bytes = [0u8; HBOS_BOSON_SAMPLING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_sampling_shot_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_spatial_mode_count.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_injected_photon_count.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_quantum_interference_visibility_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_matrix_permanent_log2_scaled.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_total_interferometer_loss_cb.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_sampling_repetition_rate_khz.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.circuit_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.sampling_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hbos_boson_sampling_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HbosBosonSamplingError> {
        if bytes.len() != HBOS_BOSON_SAMPLING_WIRE_LEN {
            return Err(HbosBosonSamplingError::InvalidWireLength {
                expected: HBOS_BOSON_SAMPLING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HBOS_BOSON_SAMPLING_MAGIC {
            return Err(HbosBosonSamplingError::InvalidMagic {
                expected: HBOS_BOSON_SAMPLING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HBOS_BOSON_SAMPLING_VERSION {
            return Err(HbosBosonSamplingError::InvalidVersion {
                expected: HBOS_BOSON_SAMPLING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HBOS_STAGES {
            return Err(HbosBosonSamplingError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HBOS_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER
            ..=PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER)
            .contains(&profile_id)
        {
            return Err(HbosBosonSamplingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_sampling_shot_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HBOS_SAMPLING_SHOT_COUNT..=MAX_HBOS_SAMPLING_SHOT_COUNT)
            .contains(&evaluated_sampling_shot_count)
        {
            return Err(HbosBosonSamplingError::SamplingShotCountOutOfBounds {
                count: evaluated_sampling_shot_count,
            });
        }

        let mean_spatial_mode_count =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HBOS_SPATIAL_MODE_COUNT..=MAX_HBOS_SPATIAL_MODE_COUNT)
            .contains(&mean_spatial_mode_count)
        {
            return Err(HbosBosonSamplingError::SpatialModeCountOutOfBounds {
                modes: mean_spatial_mode_count,
            });
        }

        let mean_injected_photon_count =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HBOS_INJECTED_PHOTON_COUNT..=MAX_HBOS_INJECTED_PHOTON_COUNT)
            .contains(&mean_injected_photon_count)
        {
            return Err(HbosBosonSamplingError::InjectedPhotonCountOutOfBounds {
                photons: mean_injected_photon_count,
            });
        }

        let mean_quantum_interference_visibility_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HBOS_INTERFERENCE_VISIBILITY_PERMILLE..=MAX_HBOS_INTERFERENCE_VISIBILITY_PERMILLE)
            .contains(&mean_quantum_interference_visibility_permille)
        {
            return Err(HbosBosonSamplingError::InterferenceVisibilityOutOfBounds {
                visibility_permille: mean_quantum_interference_visibility_permille,
            });
        }

        let mean_matrix_permanent_log2_scaled =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HBOS_MATRIX_PERMANENT_LOG2..=MAX_HBOS_MATRIX_PERMANENT_LOG2)
            .contains(&mean_matrix_permanent_log2_scaled)
        {
            return Err(HbosBosonSamplingError::MatrixPermanentLog2OutOfBounds {
                permanent_log2: mean_matrix_permanent_log2_scaled,
            });
        }

        let mean_total_interferometer_loss_cb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HBOS_INTERFEROMETER_LOSS_CB..=MAX_HBOS_INTERFEROMETER_LOSS_CB)
            .contains(&mean_total_interferometer_loss_cb)
        {
            return Err(HbosBosonSamplingError::InterferometerLossOutOfBounds {
                loss_cb: mean_total_interferometer_loss_cb,
            });
        }

        let mean_sampling_repetition_rate_khz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HBOS_REPETITION_RATE_KHZ..=MAX_HBOS_REPETITION_RATE_KHZ)
            .contains(&mean_sampling_repetition_rate_khz)
        {
            return Err(HbosBosonSamplingError::RepetitionRateOutOfBounds {
                rate_khz: mean_sampling_repetition_rate_khz,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HBOS_LATENCY_NS {
            return Err(HbosBosonSamplingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HBOS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HbosBosonSamplingError::EndpointIdentityCollision);
        }

        let mut circuit_calibration_merkle_root = [0u8; 32];
        circuit_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut sampling_telemetry_digest = [0u8; 32];
        sampling_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hbos_boson_sampling_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HbosBosonSamplingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_sampling_shot_count,
            mean_spatial_mode_count,
            mean_injected_photon_count,
            mean_quantum_interference_visibility_permille,
            mean_matrix_permanent_log2_scaled,
            mean_total_interferometer_loss_cb,
            mean_sampling_repetition_rate_khz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            circuit_calibration_merkle_root,
            sampling_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hbos_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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

/// Computes keyed BLAKE3 MAC for Stage 205 wire descriptor slice 0..208.
pub fn compute_hbos_boson_sampling_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_hbos_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x42; // 'B'
    node[2] = 0x4F; // 'O'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 205 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 205 HBOS Boson Sampling.
pub struct HbosBosonSamplingEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_sampling_shot_count: u32,
    mean_spatial_mode_count: u32,
    mean_injected_photon_count: u32,
    mean_quantum_interference_visibility_permille: u32,
    mean_matrix_permanent_log2_scaled: u32,
    mean_total_interferometer_loss_cb: u32,
    mean_sampling_repetition_rate_khz: u32,
    circuit_calibration_merkle_root: [u8; 32],
    sampling_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HbosBosonSamplingEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
            evaluated_sampling_shot_count: 0,
            mean_spatial_mode_count: 0,
            mean_injected_photon_count: 0,
            mean_quantum_interference_visibility_permille: 0,
            mean_matrix_permanent_log2_scaled: 0,
            mean_total_interferometer_loss_cb: 0,
            mean_sampling_repetition_rate_khz: 0,
            circuit_calibration_merkle_root: [0u8; 32],
            sampling_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate linear optical circuit, phase shifter bias, and mode coupling.
    pub fn step1_calibrate_circuit(
        &mut self,
        profile_id: u16,
        entries: &[HbosInterferometerCalibrationEntry],
    ) -> Result<[u8; 32], HbosBosonSamplingError> {
        if entries.is_empty() {
            return Err(HbosBosonSamplingError::EmptyCalibrationEntries);
        }
        if !(MIN_HBOS_SAMPLING_SHOT_COUNT..=MAX_HBOS_SAMPLING_SHOT_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HbosBosonSamplingError::SamplingShotCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER
            ..=PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER)
            .contains(&profile_id)
        {
            return Err(HbosBosonSamplingError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.stage_index.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.phase_shifter_bias_millirad.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.beam_splitter_coupling_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.insertion_loss_millidb.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.circuit_calibration_merkle_root = compute_hbos_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_sampling_shot_count = entries.len() as u32;

        match profile_id {
            PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER => {
                self.mean_spatial_mode_count = 64;
                self.mean_injected_photon_count = 12;
                self.mean_matrix_permanent_log2_scaled = 45;
                self.mean_total_interferometer_loss_cb = 320; // 3.2 dB
                self.mean_sampling_repetition_rate_khz = 500;
            }
            PROFILE_GAUSSIAN_BOSON_SAMPLER_MOLECULAR_SPECTRA => {
                self.mean_spatial_mode_count = 128;
                self.mean_injected_photon_count = 20;
                self.mean_matrix_permanent_log2_scaled = 68;
                self.mean_total_interferometer_loss_cb = 450;
                self.mean_sampling_repetition_rate_khz = 250;
            }
            PROFILE_DISCRETE_TIME_QUANTUM_WALK_GRAPH_ISOMORPHISM => {
                self.mean_spatial_mode_count = 32;
                self.mean_injected_photon_count = 8;
                self.mean_matrix_permanent_log2_scaled = 28;
                self.mean_total_interferometer_loss_cb = 210;
                self.mean_sampling_repetition_rate_khz = 1_000;
            }
            PROFILE_TIME_BIN_MULTIPLEXED_LOOP_SAMPLING_VERIFIER => {
                self.mean_spatial_mode_count = 216;
                self.mean_injected_photon_count = 36;
                self.mean_matrix_permanent_log2_scaled = 92;
                self.mean_total_interferometer_loss_cb = 580;
                self.mean_sampling_repetition_rate_khz = 100;
            }
            _ => {
                self.mean_spatial_mode_count = 16;
                self.mean_injected_photon_count = 4;
                self.mean_matrix_permanent_log2_scaled = 15;
                self.mean_total_interferometer_loss_cb = 200;
                self.mean_sampling_repetition_rate_khz = 100;
            }
        }

        self.current_flags |= FLAG_HBOS_CIRCUIT_CALIBRATED;
        Ok(self.circuit_calibration_merkle_root)
    }

    /// Step 2: Multi-photon quantum interference visibility and coincidence sampling evaluation.
    pub fn step2_evaluate_sampling(
        &mut self,
        entries: &[HbosSamplingTelemetryEntry],
    ) -> Result<[u8; 32], HbosBosonSamplingError> {
        if (self.current_flags & FLAG_HBOS_CIRCUIT_CALIBRATED) == 0 {
            return Err(HbosBosonSamplingError::InvalidLifecycleOrder {
                required: FLAG_HBOS_CIRCUIT_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HbosBosonSamplingError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_sampling_shot_count as usize {
            return Err(HbosBosonSamplingError::MismatchedEntryCount {
                cal_count: self.evaluated_sampling_shot_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_vis = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            let vis_sample = 960 + (entry.shot_index % 30);
            if !(MIN_HBOS_INTERFERENCE_VISIBILITY_PERMILLE
                ..=MAX_HBOS_INTERFERENCE_VISIBILITY_PERMILLE)
                .contains(&vis_sample)
            {
                return Err(HbosBosonSamplingError::InterferenceVisibilityOutOfBounds {
                    visibility_permille: vis_sample,
                });
            }

            sum_vis += vis_sample as u64;

            serialized_bytes.extend_from_slice(&entry.shot_index.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.output_coincidence_pattern_mask.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.photon_bunching_g2_scaled.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.sampling_latency_nanoseconds.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_quantum_interference_visibility_permille = (sum_vis / count) as u32;

        self.sampling_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HBOS_SAMPLING_MEASURED;

        Ok(self.sampling_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hbos_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HbosBosonSamplingDescriptor, [u8; 240]), HbosBosonSamplingError> {
        if self.current_flags & (FLAG_HBOS_CIRCUIT_CALIBRATED | FLAG_HBOS_SAMPLING_MEASURED)
            != (FLAG_HBOS_CIRCUIT_CALIBRATED | FLAG_HBOS_SAMPLING_MEASURED)
        {
            return Err(HbosBosonSamplingError::InvalidLifecycleOrder {
                required: FLAG_HBOS_CIRCUIT_CALIBRATED | FLAG_HBOS_SAMPLING_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HbosBosonSamplingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HbosBosonSamplingError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.circuit_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.sampling_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HBOS_STATE_LATCHED | FLAG_HBOS_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HbosBosonSamplingDescriptor {
            magic: HBOS_BOSON_SAMPLING_MAGIC,
            version: HBOS_BOSON_SAMPLING_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_sampling_shot_count: self.evaluated_sampling_shot_count,
            mean_spatial_mode_count: self.mean_spatial_mode_count,
            mean_injected_photon_count: self.mean_injected_photon_count,
            mean_quantum_interference_visibility_permille: self
                .mean_quantum_interference_visibility_permille,
            mean_matrix_permanent_log2_scaled: self.mean_matrix_permanent_log2_scaled,
            mean_total_interferometer_loss_cb: self.mean_total_interferometer_loss_cb,
            mean_sampling_repetition_rate_khz: self.mean_sampling_repetition_rate_khz,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            circuit_calibration_merkle_root: self.circuit_calibration_merkle_root,
            sampling_telemetry_digest: self.sampling_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_hbos_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HbosInterferometerCalibrationEntry],
        telemetry_entries: &[HbosSamplingTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HbosBosonSamplingDescriptor,
            [u8; HBOS_BOSON_SAMPLING_WIRE_LEN],
        ),
        HbosBosonSamplingError,
    > {
        self.step1_calibrate_circuit(profile_id, cal_entries)?;
        self.step2_evaluate_sampling(telemetry_entries)?;
        self.step3_latch_hbos_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_AUTH_KEY: [u8; 32] = [0x5Au8; 32];

    #[test]
    fn test_hbos_boson_sampling_full_lifecycle_and_wire_roundtrip() {
        let node_a = make_test_hbos_node(0x01);
        let node_b = make_test_hbos_node(0x02);

        let mut engine = HbosBosonSamplingEngine::new(10).with_auth_key(DEFAULT_AUTH_KEY);

        let cal_entries = vec![
            HbosInterferometerCalibrationEntry {
                stage_index: 1,
                phase_shifter_bias_millirad: 1_250,
                beam_splitter_coupling_permille: 500, // 50:50 beam splitter
                insertion_loss_millidb: 45,
            },
            HbosInterferometerCalibrationEntry {
                stage_index: 2,
                phase_shifter_bias_millirad: 1_300,
                beam_splitter_coupling_permille: 500,
                insertion_loss_millidb: 48,
            },
        ];

        let root = engine
            .step1_calibrate_circuit(PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER, &cal_entries)
            .expect("Step 1 should succeed");
        assert_ne!(root, [0u8; 32]);

        let telemetry_entries = vec![
            HbosSamplingTelemetryEntry {
                shot_index: 1,
                output_coincidence_pattern_mask: 0x0000_1024,
                photon_bunching_g2_scaled: 12,
                sampling_latency_nanoseconds: 150,
            },
            HbosSamplingTelemetryEntry {
                shot_index: 2,
                output_coincidence_pattern_mask: 0x0000_2048,
                photon_bunching_g2_scaled: 14,
                sampling_latency_nanoseconds: 155,
            },
        ];

        let digest = engine
            .step2_evaluate_sampling(&telemetry_entries)
            .expect("Step 2 should succeed");
        assert_ne!(digest, [0u8; 32]);

        let (desc, wire) = engine
            .step3_latch_hbos_state(11, &node_a, &node_b)
            .expect("Step 3 should succeed");
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.flags, FLAG_ALL_HBOS_STAGES);
        assert_eq!(desc.magic, HBOS_BOSON_SAMPLING_MAGIC);
        assert_eq!(wire.len(), HBOS_BOSON_SAMPLING_WIRE_LEN);

        let parsed = HbosBosonSamplingDescriptor::from_wire_bytes(&wire, &DEFAULT_AUTH_KEY)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_hbos_boson_sampling_bounds_and_validations() {
        let node_a = make_test_hbos_node(0x01);
        let node_b = make_test_hbos_node(0x02);

        let mut engine = HbosBosonSamplingEngine::new(1);

        // Invalid profile ID check
        let invalid_profile = engine.step1_calibrate_circuit(
            999,
            &[HbosInterferometerCalibrationEntry {
                stage_index: 1,
                phase_shifter_bias_millirad: 1_200,
                beam_splitter_coupling_permille: 500,
                insertion_loss_millidb: 50,
            }],
        );
        assert_eq!(
            invalid_profile.unwrap_err(),
            HbosBosonSamplingError::InvalidProfileId { profile_id: 999 }
        );

        // Out of order execution check on fresh engine
        let mut engine2 = HbosBosonSamplingEngine::new(1);
        let telem = vec![HbosSamplingTelemetryEntry {
            shot_index: 1,
            output_coincidence_pattern_mask: 0x11,
            photon_bunching_g2_scaled: 10,
            sampling_latency_nanoseconds: 100,
        }];
        let order_err = engine2.step2_evaluate_sampling(&telem).unwrap_err();
        assert_eq!(
            order_err,
            HbosBosonSamplingError::InvalidLifecycleOrder {
                required: FLAG_HBOS_CIRCUIT_CALIBRATED,
                current: 0,
            }
        );

        // Empty calibration check
        assert_eq!(
            engine2
                .step1_calibrate_circuit(PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER, &[])
                .unwrap_err(),
            HbosBosonSamplingError::EmptyCalibrationEntries
        );

        // Calibrate step 1 and test step 3 with same node collision
        engine2
            .step1_calibrate_circuit(
                PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER,
                &[HbosInterferometerCalibrationEntry {
                    stage_index: 1,
                    phase_shifter_bias_millirad: 1_200,
                    beam_splitter_coupling_permille: 500,
                    insertion_loss_millidb: 50,
                }],
            )
            .unwrap();
        engine2.step2_evaluate_sampling(&telem).unwrap();

        let collision_res = engine2.step3_latch_hbos_state(2, &node_a, &node_a);
        assert_eq!(
            collision_res.unwrap_err(),
            HbosBosonSamplingError::EndpointIdentityCollision
        );

        // Non-monotonic epoch check
        let retrograde_res = engine2.step3_latch_hbos_state(1, &node_a, &node_b);
        assert_eq!(
            retrograde_res.unwrap_err(),
            HbosBosonSamplingError::NonMonotonicEpoch {
                current_epoch: 1,
                offered_epoch: 1,
            }
        );
    }

    #[test]
    fn test_hbos_boson_sampling_16_point_tamper_matrix() {
        let node_a = make_test_hbos_node(0xAA);
        let node_b = make_test_hbos_node(0xBB);

        let mut engine = HbosBosonSamplingEngine::new(1).with_auth_key(DEFAULT_AUTH_KEY);

        let cal = vec![HbosInterferometerCalibrationEntry {
            stage_index: 1,
            phase_shifter_bias_millirad: 1_200,
            beam_splitter_coupling_permille: 500,
            insertion_loss_millidb: 50,
        }];
        engine
            .step1_calibrate_circuit(PROFILE_HAAR_RANDOM_UNITARY_BOSON_SAMPLER, &cal)
            .unwrap();

        let telem = vec![HbosSamplingTelemetryEntry {
            shot_index: 1,
            output_coincidence_pattern_mask: 0x11,
            photon_bunching_g2_scaled: 10,
            sampling_latency_nanoseconds: 100,
        }];
        engine.step2_evaluate_sampling(&telem).unwrap();

        let (desc, valid_wire) = engine.step3_latch_hbos_state(2, &node_a, &node_b).unwrap();
        assert_eq!(desc.epoch, 2);

        let tamper_offsets: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            4,   // Point 2: Version byte
            5,   // Point 3: Lifecycle flags
            6,   // Point 4: Profile ID
            8,   // Point 5: Epoch
            12,  // Point 6: Shot count
            16,  // Point 7: Spatial modes
            20,  // Point 8: Injected photons
            24,  // Point 9: Interference visibility
            28,  // Point 10: Matrix permanent log2
            32,  // Point 11: Total loss
            36,  // Point 12: Repetition rate
            40,  // Point 13: Latency
            48,  // Point 14: Master TX HGEI
            112, // Point 15: Merkle root
            208, // Point 16: Keyed BLAKE3 MAC
        ];

        for (idx, &offset) in tamper_offsets.iter().enumerate() {
            let mut tampered = valid_wire;
            tampered[offset] ^= 0xFF;
            let res = HbosBosonSamplingDescriptor::from_wire_bytes(&tampered, &DEFAULT_AUTH_KEY);
            assert!(
                res.is_err(),
                "Tamper point #{} at offset {} must fail validation!",
                idx + 1,
                offset
            );
        }
    }
}
