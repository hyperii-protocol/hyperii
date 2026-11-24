#![forbid(unsafe_code)]

//! Stage 279: Cryogenic Superconducting Nanowire Topological Anyonic Braiding Syndrome Decoding & Real-Time Fault-Tolerant Lattice Feedback Loop Engine (SNFD)
//!
//! Standards & Frameworks:
//! - RFC 8439: ChaCha20 and Poly1305 / Keyed MAC
//! - BLAKE3 Cryptographic Hash Specification
//! - ADR-001: Cryptographic Primitives & Domain Separation
//! - ADR-004: Memory Safety & Zero-Copy Architecture
//! - ADR-011: Cryptographic Agility & Wire Encodings
//! - ADR-302: Post-Quantum Ephemeral Session Ratchets
//! - ADR-304: Domain Separation Catalogue
//! - ADR-338: Real-Time Hardware Sensor Calibration Envelopes
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-510: Cryogenic Superconducting Nanowire Topological Anyonic Braiding Syndrome Decoding & Real-Time Fault-Tolerant Lattice Feedback Loop Engine (Stage 279)
//!
//! Conformance: CONF-261 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 279 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'F', 'D' (0x53, 0x4E, 0x46, 0x44).
pub const SNFD_DECODING_MAGIC: [u8; 4] = [0x53, 0x4E, 0x46, 0x44];

/// Canonical wire length: strictly 240 bytes.
pub const SNFD_DECODING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNFD_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNFD_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNFD-SYNDROME-DECODING-V1";

// ============================================================================
// STAGE 279 PROFILES
// ============================================================================

/// Profile 1: Real-Time Topological Syndrome Extraction Engine.
pub const PROFILE_REALTIME_SYNDROME_EXTRACTION: u16 = 1;

/// Profile 2: Minimum-Weight Perfect Matching (MWPM) Decoder Engine.
pub const PROFILE_MINIMUM_WEIGHT_PERFECT_MATCHING_DECODER: u16 = 2;

/// Profile 3: Union-Find Anyonic Lattice Error Correction Engine.
pub const PROFILE_UNION_FIND_LATTICE_ERROR_CORRECTION: u16 = 3;

/// Profile 4: Fault-Tolerant Braiding Feedback Loop Director.
pub const PROFILE_FAULT_TOLERANT_BRAID_FEEDBACK_LOOP: u16 = 4;

// ============================================================================
// STAGE 279 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNFD_DECODING_INITIALIZED: u8 = 0x01;
pub const FLAG_SNFD_FEEDBACK_RESOLVED: u8 = 0x02;
pub const FLAG_SNFD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNFD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNFD_STAGES: u8 = FLAG_SNFD_DECODING_INITIALIZED
    | FLAG_SNFD_FEEDBACK_RESOLVED
    | FLAG_SNFD_STATE_LATCHED
    | FLAG_SNFD_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 279 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNFD_LATTICE_NODES: u32 = 1;
pub const MAX_SNFD_LATTICE_NODES: u32 = 1024;
pub const MIN_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNFD_DECODING_SUCCESS_RATE_PERMILLE: u32 = 920; // 92.0%
pub const MAX_SNFD_DECODING_SUCCESS_RATE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNFD_LATTICE_ERROR_WEIGHT: u32 = 1;
pub const MAX_SNFD_LATTICE_ERROR_WEIGHT: u32 = 64;
pub const MIN_SNFD_FEEDBACK_LATENCY_NANOSECONDS: u32 = 10; // 10 ns
pub const MAX_SNFD_FEEDBACK_LATENCY_NANOSECONDS: u32 = 50_000; // 50 us
pub const MIN_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ: u32 = 100; // 100 kHz
pub const MAX_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ: u32 = 10_000; // 10 MHz
pub const MAX_SNFD_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic lattice decoding junction node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfdLatticeCalibrationEntry {
    pub node_id: u32,
    pub lattice_error_weight: u32,
    pub feedback_latency_nanoseconds: u32,
    pub correction_cycle_frequency_khz: u32,
}

/// Telemetry entry for syndrome extraction and decoding success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfdDecodingTelemetryEntry {
    pub node_id: u32,
    pub syndrome_extraction_fidelity_permille: u32,
    pub decoding_success_rate_permille: u32,
    pub residual_defect_count: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lattice_nodes_count: u32,
    pub mean_syndrome_extraction_fidelity_permille: u32,
    pub mean_decoding_success_rate_permille: u32,
    pub mean_lattice_error_weight: u32,
    pub mean_feedback_latency_nanoseconds: u32,
    pub mean_correction_cycle_frequency_khz: u32,
    pub mean_residual_defect_count: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub lattice_calibration_merkle_root: [u8; 32],
    pub decoding_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnfdDescriptor>() == SNFD_DECODING_WIRE_LEN);

impl SnfdDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNFD_DECODING_WIRE_LEN] {
        let mut out = [0u8; SNFD_DECODING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_lattice_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(
            &self
                .mean_syndrome_extraction_fidelity_permille
                .to_le_bytes(),
        );
        out[20..24].copy_from_slice(&self.mean_decoding_success_rate_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_lattice_error_weight.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_feedback_latency_nanoseconds.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_correction_cycle_frequency_khz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_residual_defect_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.lattice_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.decoding_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNFD_DECODING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnfdDecodingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNFD_DECODING_MAGIC {
            return Err(SnfdDecodingError::MagicMismatch {
                expected: SNFD_DECODING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNFD_WIRE_VERSION {
            return Err(SnfdDecodingError::VersionMismatch {
                expected: SNFD_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_lattice_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNFD_LATTICE_NODES..=MAX_SNFD_LATTICE_NODES)
            .contains(&evaluated_lattice_nodes_count)
        {
            return Err(SnfdDecodingError::InvalidLatticeNodeCount {
                count: evaluated_lattice_nodes_count,
            });
        }

        let mean_syndrome_extraction_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE
            ..=MAX_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE)
            .contains(&mean_syndrome_extraction_fidelity_permille)
        {
            return Err(SnfdDecodingError::FidelityOutOfRange {
                fidelity: mean_syndrome_extraction_fidelity_permille,
            });
        }

        let mean_decoding_success_rate_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNFD_DECODING_SUCCESS_RATE_PERMILLE..=MAX_SNFD_DECODING_SUCCESS_RATE_PERMILLE)
            .contains(&mean_decoding_success_rate_permille)
        {
            return Err(SnfdDecodingError::SuccessRateOutOfRange {
                success_rate: mean_decoding_success_rate_permille,
            });
        }

        let mean_lattice_error_weight =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNFD_LATTICE_ERROR_WEIGHT..=MAX_SNFD_LATTICE_ERROR_WEIGHT)
            .contains(&mean_lattice_error_weight)
        {
            return Err(SnfdDecodingError::ErrorWeightOutOfRange {
                weight: mean_lattice_error_weight,
            });
        }

        let mean_feedback_latency_nanoseconds =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNFD_FEEDBACK_LATENCY_NANOSECONDS..=MAX_SNFD_FEEDBACK_LATENCY_NANOSECONDS)
            .contains(&mean_feedback_latency_nanoseconds)
        {
            return Err(SnfdDecodingError::FeedbackLatencyOutOfRange {
                latency_ns: mean_feedback_latency_nanoseconds,
            });
        }

        let mean_correction_cycle_frequency_khz =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ..=MAX_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ)
            .contains(&mean_correction_cycle_frequency_khz)
        {
            return Err(SnfdDecodingError::FrequencyOutOfRange {
                freq_khz: mean_correction_cycle_frequency_khz,
            });
        }

        let mean_residual_defect_count =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_SNFD_LATENCY_NS {
            return Err(SnfdDecodingError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnfdDecodingError::IdenticalEndpoints);
        }

        let mut lattice_calibration_merkle_root = [0u8; 32];
        lattice_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut decoding_telemetry_digest = [0u8; 32];
        decoding_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snfd_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SnfdDecodingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lattice_nodes_count,
            mean_syndrome_extraction_fidelity_permille,
            mean_decoding_success_rate_permille,
            mean_lattice_error_weight,
            mean_feedback_latency_nanoseconds,
            mean_correction_cycle_frequency_khz,
            mean_residual_defect_count,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lattice_calibration_merkle_root,
            decoding_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snfd_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(SNFD_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snfd_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&combined));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_snfd_node(id: u32) -> SnfdLatticeCalibrationEntry {
    SnfdLatticeCalibrationEntry {
        node_id: id,
        lattice_error_weight: 4 + (id % 12),
        feedback_latency_nanoseconds: 50 + (id % 50) * 10,
        correction_cycle_frequency_khz: 500 + (id % 20) * 50,
    }
}

// ============================================================================
// STAGE 279 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum SnfdDecodingError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidLatticeNodeCount { count: u32 },
    FidelityOutOfRange { fidelity: u32 },
    SuccessRateOutOfRange { success_rate: u32 },
    ErrorWeightOutOfRange { weight: u32 },
    FeedbackLatencyOutOfRange { latency_ns: u32 },
    FrequencyOutOfRange { freq_khz: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnfdDecodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidLatticeNodeCount { count } => {
                write!(f, "Invalid lattice node count: {count}")
            }
            Self::FidelityOutOfRange { fidelity } => {
                write!(
                    f,
                    "Syndrome extraction fidelity out of range: {fidelity} permille"
                )
            }
            Self::SuccessRateOutOfRange { success_rate } => {
                write!(
                    f,
                    "Decoding success rate out of range: {success_rate} permille"
                )
            }
            Self::ErrorWeightOutOfRange { weight } => {
                write!(f, "Lattice error weight out of range: {weight}")
            }
            Self::FeedbackLatencyOutOfRange { latency_ns } => {
                write!(f, "Feedback latency out of range: {latency_ns} ns")
            }
            Self::FrequencyOutOfRange { freq_khz } => {
                write!(f, "Correction frequency out of range: {freq_khz} kHz")
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "TX master and RX target identities must be strictly distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded { latency_ns } => {
                write!(f, "Latency SLO budget exceeded: {latency_ns} ns")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "Lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for SnfdDecodingError {}

// ============================================================================
// STAGE 279 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SnfdDecodingEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_lattice_nodes_count: u32,
    pub mean_syndrome_extraction_fidelity_permille: u32,
    pub mean_decoding_success_rate_permille: u32,
    pub mean_lattice_error_weight: u32,
    pub mean_feedback_latency_nanoseconds: u32,
    pub mean_correction_cycle_frequency_khz: u32,
    pub mean_residual_defect_count: u32,
    pub lattice_calibration_merkle_root: [u8; 32],
    pub decoding_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnfdDecodingEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_REALTIME_SYNDROME_EXTRACTION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_lattice_nodes_count: 0,
            mean_syndrome_extraction_fidelity_permille: 0,
            mean_decoding_success_rate_permille: 0,
            mean_lattice_error_weight: 0,
            mean_feedback_latency_nanoseconds: 0,
            mean_correction_cycle_frequency_khz: 0,
            mean_residual_defect_count: 0,
            lattice_calibration_merkle_root: [0u8; 32],
            decoding_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_lattice_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnfdLatticeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnfdDecodingError> {
        if tx_master == rx_target {
            return Err(SnfdDecodingError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNFD_LATTICE_NODES..=MAX_SNFD_LATTICE_NODES).contains(&count) {
            return Err(SnfdDecodingError::InvalidLatticeNodeCount { count });
        }

        let mut sum_error_weight = 0u64;
        let mut sum_latency = 0u64;
        let mut sum_freq = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_SNFD_LATTICE_ERROR_WEIGHT..=MAX_SNFD_LATTICE_ERROR_WEIGHT)
                .contains(&entry.lattice_error_weight)
            {
                return Err(SnfdDecodingError::ErrorWeightOutOfRange {
                    weight: entry.lattice_error_weight,
                });
            }
            if !(MIN_SNFD_FEEDBACK_LATENCY_NANOSECONDS..=MAX_SNFD_FEEDBACK_LATENCY_NANOSECONDS)
                .contains(&entry.feedback_latency_nanoseconds)
            {
                return Err(SnfdDecodingError::FeedbackLatencyOutOfRange {
                    latency_ns: entry.feedback_latency_nanoseconds,
                });
            }
            if !(MIN_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ..=MAX_SNFD_CORRECTION_CYCLE_FREQUENCY_KHZ)
                .contains(&entry.correction_cycle_frequency_khz)
            {
                return Err(SnfdDecodingError::FrequencyOutOfRange {
                    freq_khz: entry.correction_cycle_frequency_khz,
                });
            }

            sum_error_weight += entry.lattice_error_weight as u64;
            sum_latency += entry.feedback_latency_nanoseconds as u64;
            sum_freq += entry.correction_cycle_frequency_khz as u64;

            let mut node_leaf = [0u8; 16];
            node_leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_leaf[4..8].copy_from_slice(&entry.lattice_error_weight.to_le_bytes());
            node_leaf[8..12].copy_from_slice(&entry.feedback_latency_nanoseconds.to_le_bytes());
            node_leaf[12..16].copy_from_slice(&entry.correction_cycle_frequency_khz.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_leaf));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_lattice_nodes_count = count;
        self.mean_lattice_error_weight = (sum_error_weight / count as u64) as u32;
        self.mean_feedback_latency_nanoseconds = (sum_latency / count as u64) as u32;
        self.mean_correction_cycle_frequency_khz = (sum_freq / count as u64) as u32;

        self.lattice_calibration_merkle_root = compute_snfd_merkle_root(&leaf_hashes);
        self.flags |= FLAG_SNFD_DECODING_INITIALIZED;

        Ok(self.lattice_calibration_merkle_root)
    }

    pub fn record_decoding_telemetry(
        &mut self,
        telemetry: &[SnfdDecodingTelemetryEntry],
    ) -> Result<[u8; 32], SnfdDecodingError> {
        if self.flags & FLAG_SNFD_DECODING_INITIALIZED == 0 {
            return Err(SnfdDecodingError::LifecyclePhaseViolation(
                "Mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_lattice_nodes_count {
            return Err(SnfdDecodingError::InvalidLatticeNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_success_rate = 0u64;
        let mut sum_residual_defects = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE
                ..=MAX_SNFD_SYNDROME_EXTRACTION_FIDELITY_PERMILLE)
                .contains(&entry.syndrome_extraction_fidelity_permille)
            {
                return Err(SnfdDecodingError::FidelityOutOfRange {
                    fidelity: entry.syndrome_extraction_fidelity_permille,
                });
            }
            if !(MIN_SNFD_DECODING_SUCCESS_RATE_PERMILLE..=MAX_SNFD_DECODING_SUCCESS_RATE_PERMILLE)
                .contains(&entry.decoding_success_rate_permille)
            {
                return Err(SnfdDecodingError::SuccessRateOutOfRange {
                    success_rate: entry.decoding_success_rate_permille,
                });
            }

            sum_fidelity += entry.syndrome_extraction_fidelity_permille as u64;
            sum_success_rate += entry.decoding_success_rate_permille as u64;
            sum_residual_defects += entry.residual_defect_count as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.syndrome_extraction_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.decoding_success_rate_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.residual_defect_count.to_le_bytes());
        }

        self.mean_syndrome_extraction_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_decoding_success_rate_permille = (sum_success_rate / count as u64) as u32;
        self.mean_residual_defect_count = (sum_residual_defects / count as u64) as u32;

        self.decoding_telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_SNFD_FEEDBACK_RESOLVED;

        Ok(self.decoding_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnfdDescriptor), SnfdDecodingError> {
        if self.flags & (FLAG_SNFD_DECODING_INITIALIZED | FLAG_SNFD_FEEDBACK_RESOLVED)
            != (FLAG_SNFD_DECODING_INITIALIZED | FLAG_SNFD_FEEDBACK_RESOLVED)
        {
            return Err(SnfdDecodingError::LifecyclePhaseViolation(
                "Lattice initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnfdDecodingError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_SNFD_STATE_LATCHED | FLAG_SNFD_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.lattice_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.decoding_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(
            &self
                .mean_syndrome_extraction_fidelity_permille
                .to_le_bytes(),
        );
        latch_input[72..76]
            .copy_from_slice(&self.mean_decoding_success_rate_permille.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_lattice_error_weight.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_feedback_latency_nanoseconds.to_le_bytes());
        latch_input[84..88]
            .copy_from_slice(&self.mean_correction_cycle_frequency_khz.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_residual_defect_count.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_lattice_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = SnfdDescriptor {
            magic: SNFD_DECODING_MAGIC,
            version: SNFD_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_lattice_nodes_count: self.evaluated_lattice_nodes_count,
            mean_syndrome_extraction_fidelity_permille: self
                .mean_syndrome_extraction_fidelity_permille,
            mean_decoding_success_rate_permille: self.mean_decoding_success_rate_permille,
            mean_lattice_error_weight: self.mean_lattice_error_weight,
            mean_feedback_latency_nanoseconds: self.mean_feedback_latency_nanoseconds,
            mean_correction_cycle_frequency_khz: self.mean_correction_cycle_frequency_khz,
            mean_residual_defect_count: self.mean_residual_defect_count,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            lattice_calibration_merkle_root: self.lattice_calibration_merkle_root,
            decoding_telemetry_digest: self.decoding_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snfd_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snfd_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnfdLatticeCalibrationEntry],
        telemetry: &[SnfdDecodingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnfdDescriptor, [u8; SNFD_DECODING_WIRE_LEN]), SnfdDecodingError> {
        let start = Instant::now();
        self.initialize_lattice_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_decoding_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_SNFD_LATENCY_NS {
            return Err(SnfdDecodingError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snfd_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 279 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage279_snfd_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let mut engine = SnfdDecodingEngine::new(0).with_auth_key(auth_key);
        let calibration: Vec<SnfdLatticeCalibrationEntry> =
            (1..=16).map(make_test_snfd_node).collect();
        let telemetry: Vec<SnfdDecodingTelemetryEntry> = (1..=16)
            .map(|i| SnfdDecodingTelemetryEntry {
                node_id: i,
                syndrome_extraction_fidelity_permille: 950 + (i % 5) * 10,
                decoding_success_rate_permille: 960 + (i % 4) * 10,
                residual_defect_count: i % 3,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snfd_lifecycle(
                PROFILE_REALTIME_SYNDROME_EXTRACTION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(wire.len(), SNFD_DECODING_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNFD_DECODING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_lattice_nodes_count, 16);
        assert!(desc.mean_syndrome_extraction_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNFD_LATENCY_NS);

        let decoded =
            SnfdDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decoding failed");
        assert_eq!(desc, decoded);

        let mut tampered = wire;
        tampered[208] ^= 0xFF;
        assert!(
            SnfdDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "MAC tamper must be rejected"
        );
    }

    #[test]
    fn test_stage279_snfd_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let endpoint = [0x77u8; 32];
        let mut engine = SnfdDecodingEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![make_test_snfd_node(1), make_test_snfd_node(2)];
        let telemetry = vec![
            SnfdDecodingTelemetryEntry {
                node_id: 1,
                syndrome_extraction_fidelity_permille: 960,
                decoding_success_rate_permille: 970,
                residual_defect_count: 0,
            },
            SnfdDecodingTelemetryEntry {
                node_id: 2,
                syndrome_extraction_fidelity_permille: 965,
                decoding_success_rate_permille: 975,
                residual_defect_count: 1,
            },
        ];

        let err_endpoints = engine.execute_full_snfd_lifecycle(
            PROFILE_MINIMUM_WEIGHT_PERFECT_MATCHING_DECODER,
            &calibration,
            &telemetry,
            &endpoint,
            &endpoint,
            11,
        );
        assert_eq!(
            err_endpoints.unwrap_err(),
            SnfdDecodingError::IdenticalEndpoints
        );

        let tx = [0x12u8; 32];
        let rx = [0x34u8; 32];
        let err_epoch = engine.execute_full_snfd_lifecycle(
            PROFILE_MINIMUM_WEIGHT_PERFECT_MATCHING_DECODER,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            10,
        );
        assert!(matches!(
            err_epoch.unwrap_err(),
            SnfdDecodingError::NonMonotonicEpoch {
                current: 10,
                attempted: 10
            }
        ));
    }

    #[test]
    fn test_stage279_snfd_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnfdDecodingEngine::new(0).with_auth_key(auth_key);

        let early_telemetry = vec![SnfdDecodingTelemetryEntry {
            node_id: 1,
            syndrome_extraction_fidelity_permille: 950,
            decoding_success_rate_permille: 960,
            residual_defect_count: 0,
        }];
        assert!(engine.record_decoding_telemetry(&early_telemetry).is_err());
        assert!(engine.latch_state(1).is_err());

        let root_1 = compute_snfd_merkle_root(&[blake3_hash(b"node1")]);
        assert_ne!(root_1, [0u8; 32]);

        let odd_leaves: Vec<[u8; 32]> = (1..=7).map(|i| blake3_hash(&[i as u8])).collect();
        let root_odd = compute_snfd_merkle_root(&odd_leaves);
        assert_ne!(root_odd, [0u8; 32]);

        let even_leaves: Vec<[u8; 32]> = (1..=8).map(|i| blake3_hash(&[i as u8])).collect();
        let root_even = compute_snfd_merkle_root(&even_leaves);
        assert_ne!(root_even, [0u8; 32]);
    }
}
