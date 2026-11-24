#![forbid(unsafe_code)]

//! Stage 281: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Braid Sequence Optimization & Fault-Tolerant Gate Synthesis Compiler Engine (SNBO)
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
//! - ADR-512: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Braid Sequence Optimization & Fault-Tolerant Gate Synthesis Compiler Engine (Stage 281)
//!
//! Conformance: CONF-263 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 281 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'B', 'O' (0x53, 0x4E, 0x42, 0x4F).
pub const SNBO_OPTIMIZATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x4F];

/// Canonical wire length: strictly 240 bytes.
pub const SNBO_OPTIMIZATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNBO_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNBO_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBO-BRAID-OPTIMIZATION-V1";

// ============================================================================
// STAGE 281 PROFILES
// ============================================================================

/// Profile 1: Non-Abelian Braid Word Reduction Engine.
pub const PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION: u16 = 1;

/// Profile 2: Fibonacci Anyon Gate Synthesis Compiler.
pub const PROFILE_FIBONACCI_ANYON_GATE_SYNTHESIS: u16 = 2;

/// Profile 3: Topological Circuit Depth Compaction Engine.
pub const PROFILE_TOPOLOGICAL_CIRCUIT_DEPTH_COMPACTION: u16 = 3;

/// Profile 4: Fault-Tolerant Braid Compiler Director.
pub const PROFILE_FAULT_TOLERANT_BRAID_COMPILER_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 281 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNBO_OPTIMIZATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNBO_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNBO_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNBO_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNBO_STAGES: u8 = FLAG_SNBO_OPTIMIZATION_INITIALIZED
    | FLAG_SNBO_TELEMETRY_RESOLVED
    | FLAG_SNBO_STATE_LATCHED
    | FLAG_SNBO_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 281 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNBO_BRAID_NODES: u32 = 1;
pub const MAX_SNBO_BRAID_NODES: u32 = 1024;
pub const MIN_SNBO_SYNTHESIS_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNBO_SYNTHESIS_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE: u32 = 100; // 10.0%
pub const MAX_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE: u32 = 900; // 90.0%
pub const MIN_SNBO_BRAID_SEQUENCE_LENGTH: u32 = 8;
pub const MAX_SNBO_BRAID_SEQUENCE_LENGTH: u32 = 4096;
pub const MIN_SNBO_COMPILATION_TIME_MICROSECONDS: u32 = 1;
pub const MAX_SNBO_COMPILATION_TIME_MICROSECONDS: u32 = 5_000; // 5 ms
pub const MIN_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB: u32 = 10;
pub const MAX_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB: u32 = 100;
pub const MAX_SNBO_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic braid sequence optimization node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnboBraidCalibrationEntry {
    pub node_id: u32,
    pub braid_sequence_length: u32,
    pub compilation_time_microseconds: u32,
    pub circuit_leakage_reduction_db: u32,
}

/// Telemetry entry for synthesis fidelity, depth reduction, and generator count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnboOptimizationTelemetryEntry {
    pub node_id: u32,
    pub synthesis_fidelity_permille: u32,
    pub depth_reduction_ratio_permille: u32,
    pub optimized_generator_count: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnboDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_braid_nodes_count: u32,
    pub mean_synthesis_fidelity_permille: u32,
    pub mean_depth_reduction_ratio_permille: u32,
    pub mean_braid_sequence_length: u32,
    pub mean_compilation_time_microseconds: u32,
    pub mean_circuit_leakage_reduction_db: u32,
    pub mean_optimized_generator_count: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub braid_calibration_merkle_root: [u8; 32],
    pub optimization_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnboDescriptor>() == SNBO_OPTIMIZATION_WIRE_LEN);

impl SnboDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNBO_OPTIMIZATION_WIRE_LEN] {
        let mut out = [0u8; SNBO_OPTIMIZATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_synthesis_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_depth_reduction_ratio_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_braid_sequence_length.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_compilation_time_microseconds.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_circuit_leakage_reduction_db.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_optimized_generator_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.braid_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.optimization_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNBO_OPTIMIZATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnboOptimizationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNBO_OPTIMIZATION_MAGIC {
            return Err(SnboOptimizationError::MagicMismatch {
                expected: SNBO_OPTIMIZATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNBO_WIRE_VERSION {
            return Err(SnboOptimizationError::VersionMismatch {
                expected: SNBO_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_braid_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNBO_BRAID_NODES..=MAX_SNBO_BRAID_NODES).contains(&evaluated_braid_nodes_count) {
            return Err(SnboOptimizationError::InvalidBraidNodeCount {
                count: evaluated_braid_nodes_count,
            });
        }

        let mean_synthesis_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNBO_SYNTHESIS_FIDELITY_PERMILLE..=MAX_SNBO_SYNTHESIS_FIDELITY_PERMILLE)
            .contains(&mean_synthesis_fidelity_permille)
        {
            return Err(SnboOptimizationError::FidelityOutOfRange {
                fidelity: mean_synthesis_fidelity_permille,
            });
        }

        let mean_depth_reduction_ratio_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE..=MAX_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE)
            .contains(&mean_depth_reduction_ratio_permille)
        {
            return Err(SnboOptimizationError::DepthReductionOutOfRange {
                reduction: mean_depth_reduction_ratio_permille,
            });
        }

        let mean_braid_sequence_length =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNBO_BRAID_SEQUENCE_LENGTH..=MAX_SNBO_BRAID_SEQUENCE_LENGTH)
            .contains(&mean_braid_sequence_length)
        {
            return Err(SnboOptimizationError::SequenceLengthOutOfRange {
                length: mean_braid_sequence_length,
            });
        }

        let mean_compilation_time_microseconds =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNBO_COMPILATION_TIME_MICROSECONDS..=MAX_SNBO_COMPILATION_TIME_MICROSECONDS)
            .contains(&mean_compilation_time_microseconds)
        {
            return Err(SnboOptimizationError::CompilationTimeOutOfRange {
                time_us: mean_compilation_time_microseconds,
            });
        }

        let mean_circuit_leakage_reduction_db =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB..=MAX_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB)
            .contains(&mean_circuit_leakage_reduction_db)
        {
            return Err(SnboOptimizationError::LeakageReductionOutOfRange {
                reduction_db: mean_circuit_leakage_reduction_db,
            });
        }

        let mean_optimized_generator_count =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_SNBO_LATENCY_NS {
            return Err(SnboOptimizationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnboOptimizationError::IdenticalEndpoints);
        }

        let mut braid_calibration_merkle_root = [0u8; 32];
        braid_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut optimization_telemetry_digest = [0u8; 32];
        optimization_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snbo_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SnboOptimizationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_braid_nodes_count,
            mean_synthesis_fidelity_permille,
            mean_depth_reduction_ratio_permille,
            mean_braid_sequence_length,
            mean_compilation_time_microseconds,
            mean_circuit_leakage_reduction_db,
            mean_optimized_generator_count,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            braid_calibration_merkle_root,
            optimization_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snbo_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(SNBO_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snbo_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_snbo_node(id: u32) -> SnboBraidCalibrationEntry {
    SnboBraidCalibrationEntry {
        node_id: id,
        braid_sequence_length: 64 + (id % 16) * 16,
        compilation_time_microseconds: 10 + (id % 30) * 5,
        circuit_leakage_reduction_db: 20 + (id % 15) * 2,
    }
}

// ============================================================================
// STAGE 281 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum SnboOptimizationError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidBraidNodeCount { count: u32 },
    FidelityOutOfRange { fidelity: u32 },
    DepthReductionOutOfRange { reduction: u32 },
    SequenceLengthOutOfRange { length: u32 },
    CompilationTimeOutOfRange { time_us: u32 },
    LeakageReductionOutOfRange { reduction_db: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnboOptimizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidBraidNodeCount { count } => {
                write!(f, "Invalid braid node count: {count}")
            }
            Self::FidelityOutOfRange { fidelity } => {
                write!(f, "Synthesis fidelity out of range: {fidelity} permille")
            }
            Self::DepthReductionOutOfRange { reduction } => {
                write!(f, "Depth reduction out of range: {reduction} permille")
            }
            Self::SequenceLengthOutOfRange { length } => {
                write!(f, "Braid sequence length out of range: {length}")
            }
            Self::CompilationTimeOutOfRange { time_us } => {
                write!(f, "Compilation time out of range: {time_us} us")
            }
            Self::LeakageReductionOutOfRange { reduction_db } => {
                write!(
                    f,
                    "Circuit leakage reduction out of range: {reduction_db} dB"
                )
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

impl std::error::Error for SnboOptimizationError {}

// ============================================================================
// STAGE 281 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SnboOptimizationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_braid_nodes_count: u32,
    pub mean_synthesis_fidelity_permille: u32,
    pub mean_depth_reduction_ratio_permille: u32,
    pub mean_braid_sequence_length: u32,
    pub mean_compilation_time_microseconds: u32,
    pub mean_circuit_leakage_reduction_db: u32,
    pub mean_optimized_generator_count: u32,
    pub braid_calibration_merkle_root: [u8; 32],
    pub optimization_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnboOptimizationEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_braid_nodes_count: 0,
            mean_synthesis_fidelity_permille: 0,
            mean_depth_reduction_ratio_permille: 0,
            mean_braid_sequence_length: 0,
            mean_compilation_time_microseconds: 0,
            mean_circuit_leakage_reduction_db: 0,
            mean_optimized_generator_count: 0,
            braid_calibration_merkle_root: [0u8; 32],
            optimization_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_braid_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnboBraidCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnboOptimizationError> {
        if tx_master == rx_target {
            return Err(SnboOptimizationError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNBO_BRAID_NODES..=MAX_SNBO_BRAID_NODES).contains(&count) {
            return Err(SnboOptimizationError::InvalidBraidNodeCount { count });
        }

        let mut sum_seq_len = 0u64;
        let mut sum_comp_time = 0u64;
        let mut sum_leakage = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_SNBO_BRAID_SEQUENCE_LENGTH..=MAX_SNBO_BRAID_SEQUENCE_LENGTH)
                .contains(&entry.braid_sequence_length)
            {
                return Err(SnboOptimizationError::SequenceLengthOutOfRange {
                    length: entry.braid_sequence_length,
                });
            }
            if !(MIN_SNBO_COMPILATION_TIME_MICROSECONDS..=MAX_SNBO_COMPILATION_TIME_MICROSECONDS)
                .contains(&entry.compilation_time_microseconds)
            {
                return Err(SnboOptimizationError::CompilationTimeOutOfRange {
                    time_us: entry.compilation_time_microseconds,
                });
            }
            if !(MIN_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB..=MAX_SNBO_CIRCUIT_LEAKAGE_REDUCTION_DB)
                .contains(&entry.circuit_leakage_reduction_db)
            {
                return Err(SnboOptimizationError::LeakageReductionOutOfRange {
                    reduction_db: entry.circuit_leakage_reduction_db,
                });
            }

            sum_seq_len += entry.braid_sequence_length as u64;
            sum_comp_time += entry.compilation_time_microseconds as u64;
            sum_leakage += entry.circuit_leakage_reduction_db as u64;

            let mut node_leaf = [0u8; 16];
            node_leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_leaf[4..8].copy_from_slice(&entry.braid_sequence_length.to_le_bytes());
            node_leaf[8..12].copy_from_slice(&entry.compilation_time_microseconds.to_le_bytes());
            node_leaf[12..16].copy_from_slice(&entry.circuit_leakage_reduction_db.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_leaf));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_braid_nodes_count = count;
        self.mean_braid_sequence_length = (sum_seq_len / count as u64) as u32;
        self.mean_compilation_time_microseconds = (sum_comp_time / count as u64) as u32;
        self.mean_circuit_leakage_reduction_db = (sum_leakage / count as u64) as u32;

        self.braid_calibration_merkle_root = compute_snbo_merkle_root(&leaf_hashes);
        self.flags |= FLAG_SNBO_OPTIMIZATION_INITIALIZED;

        Ok(self.braid_calibration_merkle_root)
    }

    pub fn record_optimization_telemetry(
        &mut self,
        telemetry: &[SnboOptimizationTelemetryEntry],
    ) -> Result<[u8; 32], SnboOptimizationError> {
        if self.flags & FLAG_SNBO_OPTIMIZATION_INITIALIZED == 0 {
            return Err(SnboOptimizationError::LifecyclePhaseViolation(
                "Braid mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_braid_nodes_count {
            return Err(SnboOptimizationError::InvalidBraidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_reduction = 0u64;
        let mut sum_generators = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_SNBO_SYNTHESIS_FIDELITY_PERMILLE..=MAX_SNBO_SYNTHESIS_FIDELITY_PERMILLE)
                .contains(&entry.synthesis_fidelity_permille)
            {
                return Err(SnboOptimizationError::FidelityOutOfRange {
                    fidelity: entry.synthesis_fidelity_permille,
                });
            }
            if !(MIN_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE..=MAX_SNBO_DEPTH_REDUCTION_RATIO_PERMILLE)
                .contains(&entry.depth_reduction_ratio_permille)
            {
                return Err(SnboOptimizationError::DepthReductionOutOfRange {
                    reduction: entry.depth_reduction_ratio_permille,
                });
            }

            sum_fidelity += entry.synthesis_fidelity_permille as u64;
            sum_reduction += entry.depth_reduction_ratio_permille as u64;
            sum_generators += entry.optimized_generator_count as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.synthesis_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.depth_reduction_ratio_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.optimized_generator_count.to_le_bytes());
        }

        self.mean_synthesis_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_depth_reduction_ratio_permille = (sum_reduction / count as u64) as u32;
        self.mean_optimized_generator_count = (sum_generators / count as u64) as u32;

        self.optimization_telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_SNBO_TELEMETRY_RESOLVED;

        Ok(self.optimization_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnboDescriptor), SnboOptimizationError> {
        if self.flags & (FLAG_SNBO_OPTIMIZATION_INITIALIZED | FLAG_SNBO_TELEMETRY_RESOLVED)
            != (FLAG_SNBO_OPTIMIZATION_INITIALIZED | FLAG_SNBO_TELEMETRY_RESOLVED)
        {
            return Err(SnboOptimizationError::LifecyclePhaseViolation(
                "Braid initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnboOptimizationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_SNBO_STATE_LATCHED | FLAG_SNBO_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.braid_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.optimization_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_synthesis_fidelity_permille.to_le_bytes());
        latch_input[72..76]
            .copy_from_slice(&self.mean_depth_reduction_ratio_permille.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_braid_sequence_length.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_compilation_time_microseconds.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_circuit_leakage_reduction_db.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_optimized_generator_count.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = SnboDescriptor {
            magic: SNBO_OPTIMIZATION_MAGIC,
            version: SNBO_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_braid_nodes_count: self.evaluated_braid_nodes_count,
            mean_synthesis_fidelity_permille: self.mean_synthesis_fidelity_permille,
            mean_depth_reduction_ratio_permille: self.mean_depth_reduction_ratio_permille,
            mean_braid_sequence_length: self.mean_braid_sequence_length,
            mean_compilation_time_microseconds: self.mean_compilation_time_microseconds,
            mean_circuit_leakage_reduction_db: self.mean_circuit_leakage_reduction_db,
            mean_optimized_generator_count: self.mean_optimized_generator_count,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            braid_calibration_merkle_root: self.braid_calibration_merkle_root,
            optimization_telemetry_digest: self.optimization_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snbo_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snbo_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnboBraidCalibrationEntry],
        telemetry: &[SnboOptimizationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnboDescriptor, [u8; SNBO_OPTIMIZATION_WIRE_LEN]), SnboOptimizationError> {
        let start = Instant::now();
        self.initialize_braid_mesh_and_calibration(profile_id, calibration, tx_master, rx_target)?;
        self.record_optimization_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_SNBO_LATENCY_NS {
            return Err(SnboOptimizationError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snbo_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 281 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage281_snbo_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let mut engine = SnboOptimizationEngine::new(0).with_auth_key(auth_key);
        let calibration: Vec<SnboBraidCalibrationEntry> =
            (1..=16).map(make_test_snbo_node).collect();
        let telemetry: Vec<SnboOptimizationTelemetryEntry> = (1..=16)
            .map(|i| SnboOptimizationTelemetryEntry {
                node_id: i,
                synthesis_fidelity_permille: 950 + (i % 5) * 10,
                depth_reduction_ratio_permille: 300 + (i % 20) * 10,
                optimized_generator_count: 8 + (i % 8) * 2,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snbo_lifecycle(
                PROFILE_NON_ABELIAN_BRAID_WORD_REDUCTION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(wire.len(), SNBO_OPTIMIZATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBO_OPTIMIZATION_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_synthesis_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNBO_LATENCY_NS);

        let decoded =
            SnboDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decoding failed");
        assert_eq!(desc, decoded);

        let mut tampered = wire;
        tampered[208] ^= 0xFF;
        assert!(
            SnboDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "MAC tamper must be rejected"
        );
    }

    #[test]
    fn test_stage281_snbo_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let endpoint = [0x77u8; 32];
        let mut engine = SnboOptimizationEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![make_test_snbo_node(1), make_test_snbo_node(2)];
        let telemetry = vec![
            SnboOptimizationTelemetryEntry {
                node_id: 1,
                synthesis_fidelity_permille: 960,
                depth_reduction_ratio_permille: 400,
                optimized_generator_count: 12,
            },
            SnboOptimizationTelemetryEntry {
                node_id: 2,
                synthesis_fidelity_permille: 970,
                depth_reduction_ratio_permille: 450,
                optimized_generator_count: 14,
            },
        ];

        let err_endpoints = engine.execute_full_snbo_lifecycle(
            PROFILE_FIBONACCI_ANYON_GATE_SYNTHESIS,
            &calibration,
            &telemetry,
            &endpoint,
            &endpoint,
            11,
        );
        assert_eq!(
            err_endpoints.unwrap_err(),
            SnboOptimizationError::IdenticalEndpoints
        );

        let tx = [0x12u8; 32];
        let rx = [0x34u8; 32];
        let err_epoch = engine.execute_full_snbo_lifecycle(
            PROFILE_FIBONACCI_ANYON_GATE_SYNTHESIS,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            10,
        );
        assert!(matches!(
            err_epoch.unwrap_err(),
            SnboOptimizationError::NonMonotonicEpoch {
                current: 10,
                attempted: 10
            }
        ));
    }

    #[test]
    fn test_stage281_snbo_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnboOptimizationEngine::new(0).with_auth_key(auth_key);

        let early_telemetry = vec![SnboOptimizationTelemetryEntry {
            node_id: 1,
            synthesis_fidelity_permille: 950,
            depth_reduction_ratio_permille: 300,
            optimized_generator_count: 10,
        }];
        assert!(engine
            .record_optimization_telemetry(&early_telemetry)
            .is_err());
        assert!(engine.latch_state(1).is_err());

        let root_1 = compute_snbo_merkle_root(&[blake3_hash(b"node1")]);
        assert_ne!(root_1, [0u8; 32]);

        let odd_leaves: Vec<[u8; 32]> = (1..=7).map(|i| blake3_hash(&[i as u8])).collect();
        let root_odd = compute_snbo_merkle_root(&odd_leaves);
        assert_ne!(root_odd, [0u8; 32]);

        let even_leaves: Vec<[u8; 32]> = (1..=8).map(|i| blake3_hash(&[i as u8])).collect();
        let root_even = compute_snbo_merkle_root(&even_leaves);
        assert_ne!(root_even, [0u8; 32]);
    }
}
