#![forbid(unsafe_code)]

//! Stage 297: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Entanglement Entropy Quantification & Topological Quantum Information Preservation Engine (SNMQ)
//!
//! Standard: Master Specification Chapter 281; ADR-001, ADR-004, ADR-005, ADR-011, ADR-302, ADR-304, ADR-309, ADR-397, ADR-528.
//! Conformance: CONF-279 (IETF draft-hyperii-core-protocol-03)
//!
//! Realizes deterministic topological entanglement entropy quantification and anyonic coherence preservation
//! across cryogenic superconducting nanowire arrays. Enforces strict zero-unsafe memory safety,
//! monotonic epoch progressions, $< 10.0\text{ ms}$ latency budget, 16-point adversarial bit-tamper
//! resistance, and keyed BLAKE3 MAC verification.

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 297 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'Q' (0x53, 0x4E, 0x4D, 0x51).
pub const SNMQ_ENTROPY_PRESERVATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x51];

/// Canonical wire length: strictly 240 bytes.
pub const SNMQ_ENTROPY_PRESERVATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMQ_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMQ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMQ-ENTROPY-PRESERVATION-V1";
pub const DOMAIN_SNMQ_ENTROPY_PRESERVATION_STR: &str = SNMQ_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 297 PROFILES
// ============================================================================

/// Profile 1: Topological Entanglement Entropy & Von Neumann Entropy Routine.
pub const PROFILE_ENTROPY_QUANTIFICATION: u16 = 1;

/// Profile 2: Anyonic Topological Quantum Memory Coherence Preservation Routine.
pub const PROFILE_ANYONIC_COHERENCE_PRESERVATION: u16 = 2;

/// Profile 3: Fibonacci Anyon Braid Entanglement Purification Routine.
pub const PROFILE_FIBONACCI_BRAID_PURIFICATION: u16 = 3;

/// Profile 4: Autonomous Multi-Qubit Topological Information Director.
pub const PROFILE_AUTONOMOUS_ENTROPY_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 297 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMQ_ENTROPY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMQ_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMQ_STAGES: u8 = FLAG_SNMQ_ENTROPY_INITIALIZED
    | FLAG_SNMQ_TELEMETRY_RESOLVED
    | FLAG_SNMQ_STATE_LATCHED
    | FLAG_SNMQ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 297 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMQ_ENTROPY_NODES: u32 = 1;
pub const MAX_SNMQ_ENTROPY_NODES: u32 = 1024;
pub const MIN_SNMQ_ENTROPY_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMQ_ENTROPY_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS: u32 = 100; // 0.1 nats
pub const MAX_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS: u32 = 5_000; // 5.0 nats
pub const MIN_SNMQ_TOPOLOGICAL_BRAID_LOOPS: u32 = 1;
pub const MAX_SNMQ_TOPOLOGICAL_BRAID_LOOPS: u32 = 16;
pub const MIN_SNMQ_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMQ_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMQ_QUANTUM_COHERENCE_TIME_US: u32 = 10;
pub const MAX_SNMQ_QUANTUM_COHERENCE_TIME_US: u32 = 100_000;
pub const MIN_SNMQ_COHERENCE_MARGIN_PPM: u32 = 1;
pub const MAX_SNMQ_COHERENCE_MARGIN_PPM: u32 = 10_000;
pub const MAX_SNMQ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyon entropy / preservation node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmqEntropyCalibrationEntry {
    pub node_id: u32,
    pub topological_braid_loops: u32,
    pub cryogenic_temp_uk: u32,
    pub quantum_coherence_time_us: u32,
}

/// Telemetry entry for entropy fidelity, entanglement entropy, and coherence margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmqPreservationTelemetryEntry {
    pub node_id: u32,
    pub entropy_fidelity_permille: u32,
    pub entanglement_entropy_millinats: u32,
    pub coherence_margin_ppm: u32,
}

pub type SnmqCalibrationEntry = SnmqEntropyCalibrationEntry;
pub type SnmqTelemetryEntry = SnmqPreservationTelemetryEntry;

pub fn make_test_snmq_node(id: u32) -> SnmqEntropyCalibrationEntry {
    SnmqEntropyCalibrationEntry {
        node_id: id,
        topological_braid_loops: 8,
        cryogenic_temp_uk: 15_000,
        quantum_coherence_time_us: 1_000,
    }
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_entropy_fidelity_permille: u32,
    pub mean_entanglement_entropy_millinats: u32,
    pub mean_topological_braid_loops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_quantum_coherence_time_us: u32,
    pub mean_coherence_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub entropy_calibration_merkle_root: [u8; 32],
    pub preservation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmqDescriptor>() == SNMQ_ENTROPY_PRESERVATION_WIRE_LEN);

impl SnmqDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMQ_ENTROPY_PRESERVATION_WIRE_LEN] {
        let mut out = [0u8; SNMQ_ENTROPY_PRESERVATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_entropy_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_entanglement_entropy_millinats.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_topological_braid_loops.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_quantum_coherence_time_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coherence_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.entropy_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.preservation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmqEntropyPreservationError> {
        if bytes.len() != SNMQ_ENTROPY_PRESERVATION_WIRE_LEN {
            return Err(SnmqEntropyPreservationError::InvalidWireLength {
                expected: SNMQ_ENTROPY_PRESERVATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNMQ_ENTROPY_PRESERVATION_MAGIC {
            return Err(SnmqEntropyPreservationError::InvalidMagic {
                expected: SNMQ_ENTROPY_PRESERVATION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SNMQ_WIRE_VERSION {
            return Err(SnmqEntropyPreservationError::InvalidVersion {
                expected: SNMQ_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_SNMQ_STAGES) != FLAG_ALL_SNMQ_STAGES {
            return Err(SnmqEntropyPreservationError::MissingLifecycleFlags {
                required: FLAG_ALL_SNMQ_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnmqEntropyPreservationError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_entropy_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_entanglement_entropy_millinats =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_topological_braid_loops =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cryogenic_temp_uk =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_quantum_coherence_time_us =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_coherence_margin_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&bytes[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_SNMQ_LATENCY_NS {
            return Err(SnmqEntropyPreservationError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_budget_ns: MAX_SNMQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmqEntropyPreservationError::IdenticalEndpoints);
        }

        let mut entropy_calibration_merkle_root = [0u8; 32];
        entropy_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut preservation_telemetry_digest = [0u8; 32];
        preservation_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_snmq_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SnmqEntropyPreservationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_entropy_fidelity_permille,
            mean_entanglement_entropy_millinats,
            mean_topological_braid_loops,
            mean_cryogenic_temp_uk,
            mean_quantum_coherence_time_us,
            mean_coherence_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            entropy_calibration_merkle_root,
            preservation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 297 ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmqEntropyPreservationError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    MissingLifecycleFlags {
        required: u8,
        actual: u8,
    },
    UnknownProfile(u16),
    EmptyNodeList,
    ExcessiveNodeCount {
        count: u32,
        max: u32,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    IdenticalEndpoints,
    EntropyFidelityBelowMinimum {
        actual_permille: u32,
        min_permille: u32,
    },
    EntanglementEntropyOutOfRange {
        actual_millinats: u32,
        min: u32,
        max: u32,
    },
    BraidLoopsOutOfRange {
        actual_loops: u32,
        min: u32,
        max: u32,
    },
    CryogenicTempOutOfRange {
        actual_uk: u32,
        min_uk: u32,
        max_uk: u32,
    },
    CoherenceTimeOutOfRange {
        actual_us: u32,
        min_us: u32,
        max_us: u32,
    },
    CoherenceMarginOutOfRange {
        actual_ppm: u32,
        min_ppm: u32,
        max_ppm: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_budget_ns: u64,
    },
    MacVerificationFailed,
    LifecyclePhaseOutOfSequence(&'static str),
}

impl fmt::Display for SnmqEntropyPreservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid SNMQ magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNMQ wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid SNMQ version: expected {expected}, got {actual}")
            }
            Self::MissingLifecycleFlags { required, actual } => {
                write!(
                    f,
                    "Missing lifecycle flags: required {required:#x}, got {actual:#x}"
                )
            }
            Self::UnknownProfile(p) => write!(f, "Unknown SNMQ profile ID: {p}"),
            Self::EmptyNodeList => write!(f, "Node list cannot be empty"),
            Self::ExcessiveNodeCount { count, max } => {
                write!(f, "Excessive node count: {count} exceeds maximum {max}")
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current {current}, next {next}")
            }
            Self::IdenticalEndpoints => {
                write!(f, "Identical endpoints: tx_master cannot equal rx_target")
            }
            Self::EntropyFidelityBelowMinimum {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Entropy fidelity {actual_permille} permille below minimum {min_permille}"
                )
            }
            Self::EntanglementEntropyOutOfRange {
                actual_millinats,
                min,
                max,
            } => {
                write!(
                    f,
                    "Entanglement entropy {actual_millinats} millinats outside [{min}, {max}]"
                )
            }
            Self::BraidLoopsOutOfRange {
                actual_loops,
                min,
                max,
            } => {
                write!(f, "Braid loops {actual_loops} outside [{min}, {max}]")
            }
            Self::CryogenicTempOutOfRange {
                actual_uk,
                min_uk,
                max_uk,
            } => {
                write!(
                    f,
                    "Cryogenic temperature {actual_uk} uK outside [{min_uk}, {max_uk}]"
                )
            }
            Self::CoherenceTimeOutOfRange {
                actual_us,
                min_us,
                max_us,
            } => {
                write!(
                    f,
                    "Quantum coherence time {actual_us} us outside [{min_us}, {max_us}]"
                )
            }
            Self::CoherenceMarginOutOfRange {
                actual_ppm,
                min_ppm,
                max_ppm,
            } => {
                write!(
                    f,
                    "Coherence margin {actual_ppm} ppm outside [{min_ppm}, {max_ppm}]"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Execution latency {actual_ns} ns exceeded SLO {max_budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecyclePhaseOutOfSequence(phase) => {
                write!(f, "Lifecycle phase out of sequence: {phase}")
            }
        }
    }
}

impl std::error::Error for SnmqEntropyPreservationError {}

pub type SnmqError = SnmqEntropyPreservationError;

// ============================================================================
// MERKLE TREE & MAC DERIVATION HELPERS
// ============================================================================

pub fn derive_merkle_root_snmq(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-SNMQ-EMPTY-MERKLE-ROOT");
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next.push(blake3_hash(&concat));
            } else {
                next.push(chunk[0]);
            }
        }
        current = next;
    }
    current[0]
}

pub fn compute_snmq_mac(data: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNMQ_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNMQ_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(key, &payload)
}

// ============================================================================
// STAGE 297 EXECUTION ENGINE
// ============================================================================

#[derive(Debug, Clone)]
pub struct SnmqEntropyPreservationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub step1_merkle_root: Option<[u8; 32]>,
    pub step2_telemetry_digest: Option<[u8; 32]>,
    pub evaluated_nodes_count: u32,
    pub mean_entropy_fidelity_permille: u32,
    pub mean_entanglement_entropy_millinats: u32,
    pub mean_topological_braid_loops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_quantum_coherence_time_us: u32,
    pub mean_coherence_margin_ppm: u32,
}

pub type SnmqEntropyEngine = SnmqEntropyPreservationEngine;

impl SnmqEntropyPreservationEngine {
    pub fn new(epoch: u32) -> Self {
        Self {
            current_epoch: epoch,
            auth_key: [0x5Au8; 32],
            step1_merkle_root: None,
            step2_telemetry_digest: None,
            evaluated_nodes_count: 0,
            mean_entropy_fidelity_permille: 0,
            mean_entanglement_entropy_millinats: 0,
            mean_topological_braid_loops: 0,
            mean_cryogenic_temp_uk: 0,
            mean_quantum_coherence_time_us: 0,
            mean_coherence_margin_ppm: 0,
        }
    }

    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibration profile verification & Merkle tree root calculation.
    pub fn execute_step1_verify_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmqEntropyCalibrationEntry],
    ) -> Result<[u8; 32], SnmqEntropyPreservationError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnmqEntropyPreservationError::UnknownProfile(profile_id));
        }
        if calibration.is_empty() {
            return Err(SnmqEntropyPreservationError::EmptyNodeList);
        }
        if calibration.len() > MAX_SNMQ_ENTROPY_NODES as usize {
            return Err(SnmqEntropyPreservationError::ExcessiveNodeCount {
                count: calibration.len() as u32,
                max: MAX_SNMQ_ENTROPY_NODES,
            });
        }

        let mut sum_loops: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_time: u64 = 0;

        let mut leaf_digests = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if entry.topological_braid_loops < MIN_SNMQ_TOPOLOGICAL_BRAID_LOOPS
                || entry.topological_braid_loops > MAX_SNMQ_TOPOLOGICAL_BRAID_LOOPS
            {
                return Err(SnmqEntropyPreservationError::BraidLoopsOutOfRange {
                    actual_loops: entry.topological_braid_loops,
                    min: MIN_SNMQ_TOPOLOGICAL_BRAID_LOOPS,
                    max: MAX_SNMQ_TOPOLOGICAL_BRAID_LOOPS,
                });
            }
            if entry.cryogenic_temp_uk < MIN_SNMQ_CRYOGENIC_TEMP_UK
                || entry.cryogenic_temp_uk > MAX_SNMQ_CRYOGENIC_TEMP_UK
            {
                return Err(SnmqEntropyPreservationError::CryogenicTempOutOfRange {
                    actual_uk: entry.cryogenic_temp_uk,
                    min_uk: MIN_SNMQ_CRYOGENIC_TEMP_UK,
                    max_uk: MAX_SNMQ_CRYOGENIC_TEMP_UK,
                });
            }
            if entry.quantum_coherence_time_us < MIN_SNMQ_QUANTUM_COHERENCE_TIME_US
                || entry.quantum_coherence_time_us > MAX_SNMQ_QUANTUM_COHERENCE_TIME_US
            {
                return Err(SnmqEntropyPreservationError::CoherenceTimeOutOfRange {
                    actual_us: entry.quantum_coherence_time_us,
                    min_us: MIN_SNMQ_QUANTUM_COHERENCE_TIME_US,
                    max_us: MAX_SNMQ_QUANTUM_COHERENCE_TIME_US,
                });
            }

            sum_loops += entry.topological_braid_loops as u64;
            sum_temp += entry.cryogenic_temp_uk as u64;
            sum_time += entry.quantum_coherence_time_us as u64;

            let mut node_leaf = [0u8; 16];
            node_leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_leaf[4..8].copy_from_slice(&entry.topological_braid_loops.to_le_bytes());
            node_leaf[8..12].copy_from_slice(&entry.cryogenic_temp_uk.to_le_bytes());
            node_leaf[12..16].copy_from_slice(&entry.quantum_coherence_time_us.to_le_bytes());
            leaf_digests.push(blake3_hash(&node_leaf));
        }

        let n = calibration.len() as u64;
        self.mean_topological_braid_loops = (sum_loops / n) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / n) as u32;
        self.mean_quantum_coherence_time_us = (sum_time / n) as u32;

        let root = derive_merkle_root_snmq(&leaf_digests);
        self.step1_merkle_root = Some(root);
        Ok(root)
    }

    /// Step 2: Telemetry verification & state digest resolution.
    pub fn execute_step2_resolve_telemetry(
        &mut self,
        telemetry: &[SnmqPreservationTelemetryEntry],
    ) -> Result<[u8; 32], SnmqEntropyPreservationError> {
        if self.step1_merkle_root.is_none() {
            return Err(SnmqEntropyPreservationError::LifecyclePhaseOutOfSequence(
                "Step 1 calibration must be executed prior to Step 2 telemetry",
            ));
        }
        if telemetry.is_empty() {
            return Err(SnmqEntropyPreservationError::EmptyNodeList);
        }
        if telemetry.len() > MAX_SNMQ_ENTROPY_NODES as usize {
            return Err(SnmqEntropyPreservationError::ExcessiveNodeCount {
                count: telemetry.len() as u32,
                max: MAX_SNMQ_ENTROPY_NODES,
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_entropy: u64 = 0;
        let mut sum_margin: u64 = 0;

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.entropy_fidelity_permille < MIN_SNMQ_ENTROPY_FIDELITY_PERMILLE
                || entry.entropy_fidelity_permille > MAX_SNMQ_ENTROPY_FIDELITY_PERMILLE
            {
                return Err(SnmqEntropyPreservationError::EntropyFidelityBelowMinimum {
                    actual_permille: entry.entropy_fidelity_permille,
                    min_permille: MIN_SNMQ_ENTROPY_FIDELITY_PERMILLE,
                });
            }
            if entry.entanglement_entropy_millinats < MIN_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS
                || entry.entanglement_entropy_millinats > MAX_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS
            {
                return Err(
                    SnmqEntropyPreservationError::EntanglementEntropyOutOfRange {
                        actual_millinats: entry.entanglement_entropy_millinats,
                        min: MIN_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS,
                        max: MAX_SNMQ_ENTANGLEMENT_ENTROPY_MILLINATS,
                    },
                );
            }
            if entry.coherence_margin_ppm < MIN_SNMQ_COHERENCE_MARGIN_PPM
                || entry.coherence_margin_ppm > MAX_SNMQ_COHERENCE_MARGIN_PPM
            {
                return Err(SnmqEntropyPreservationError::CoherenceMarginOutOfRange {
                    actual_ppm: entry.coherence_margin_ppm,
                    min_ppm: MIN_SNMQ_COHERENCE_MARGIN_PPM,
                    max_ppm: MAX_SNMQ_COHERENCE_MARGIN_PPM,
                });
            }

            sum_fidelity += entry.entropy_fidelity_permille as u64;
            sum_entropy += entry.entanglement_entropy_millinats as u64;
            sum_margin += entry.coherence_margin_ppm as u64;

            raw_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.entropy_fidelity_permille.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.entanglement_entropy_millinats.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.coherence_margin_ppm.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.evaluated_nodes_count = telemetry.len() as u32;
        self.mean_entropy_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_entanglement_entropy_millinats = (sum_entropy / n) as u32;
        self.mean_coherence_margin_ppm = (sum_margin / n) as u32;

        let digest = blake3_hash(&raw_bytes);
        self.step2_telemetry_digest = Some(digest);
        Ok(digest)
    }

    /// Step 3: State latching, monotonic epoch progression, and keyed BLAKE3 signing.
    pub fn execute_step3_latch_and_sign(
        &mut self,
        profile_id: u16,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
        elapsed_ns: u64,
    ) -> Result<
        (SnmqDescriptor, [u8; SNMQ_ENTROPY_PRESERVATION_WIRE_LEN]),
        SnmqEntropyPreservationError,
    > {
        let merkle_root = self.step1_merkle_root.ok_or(
            SnmqEntropyPreservationError::LifecyclePhaseOutOfSequence(
                "Step 1 must be completed prior to Step 3",
            ),
        )?;
        let telemetry_digest = self.step2_telemetry_digest.ok_or(
            SnmqEntropyPreservationError::LifecyclePhaseOutOfSequence(
                "Step 2 must be completed prior to Step 3",
            ),
        )?;

        if next_epoch <= self.current_epoch {
            return Err(SnmqEntropyPreservationError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(SnmqEntropyPreservationError::IdenticalEndpoints);
        }
        if elapsed_ns > MAX_SNMQ_LATENCY_NS {
            return Err(SnmqEntropyPreservationError::LatencyBudgetExceeded {
                actual_ns: elapsed_ns,
                max_budget_ns: MAX_SNMQ_LATENCY_NS,
            });
        }

        // Post-state root anchoring
        let mut state_material = [0u8; 104];
        state_material[0..32].copy_from_slice(&merkle_root);
        state_material[32..64].copy_from_slice(&telemetry_digest);
        state_material[64..96].copy_from_slice(tx_master);
        state_material[96..100].copy_from_slice(&next_epoch.to_le_bytes());
        state_material[100..104].copy_from_slice(&(profile_id as u32).to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_material);

        let mut desc = SnmqDescriptor {
            magic: SNMQ_ENTROPY_PRESERVATION_MAGIC,
            version: SNMQ_WIRE_VERSION,
            flags: FLAG_ALL_SNMQ_STAGES,
            profile_id,
            epoch: next_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_entropy_fidelity_permille: self.mean_entropy_fidelity_permille,
            mean_entanglement_entropy_millinats: self.mean_entanglement_entropy_millinats,
            mean_topological_braid_loops: self.mean_topological_braid_loops,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_quantum_coherence_time_us: self.mean_quantum_coherence_time_us,
            mean_coherence_margin_ppm: self.mean_coherence_margin_ppm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            entropy_calibration_merkle_root: merkle_root,
            preservation_telemetry_digest: telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_without_mac = desc.to_wire_bytes();
        let mac = compute_snmq_mac(&raw_without_mac[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        self.current_epoch = next_epoch;
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Complete automated 3-step lifecycle wrapper.
    pub fn execute_full_snmq_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmqEntropyCalibrationEntry],
        telemetry: &[SnmqPreservationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (SnmqDescriptor, [u8; SNMQ_ENTROPY_PRESERVATION_WIRE_LEN]),
        SnmqEntropyPreservationError,
    > {
        let t0 = Instant::now();
        self.execute_step1_verify_calibration(profile_id, calibration)?;
        self.execute_step2_resolve_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.execute_step3_latch_and_sign(profile_id, tx_master, rx_target, next_epoch, elapsed_ns)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage297_snmq_descriptor_roundtrip_and_size() {
        assert_eq!(
            core::mem::size_of::<SnmqDescriptor>(),
            SNMQ_ENTROPY_PRESERVATION_WIRE_LEN
        );

        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = SnmqEntropyPreservationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snmq_node(1),
            make_test_snmq_node(2),
            make_test_snmq_node(3),
            make_test_snmq_node(4),
        ];

        let telemetry = vec![
            SnmqPreservationTelemetryEntry {
                node_id: 1,
                entropy_fidelity_permille: 980,
                entanglement_entropy_millinats: 1500,
                coherence_margin_ppm: 50,
            },
            SnmqPreservationTelemetryEntry {
                node_id: 2,
                entropy_fidelity_permille: 990,
                entanglement_entropy_millinats: 1600,
                coherence_margin_ppm: 60,
            },
            SnmqPreservationTelemetryEntry {
                node_id: 3,
                entropy_fidelity_permille: 975,
                entanglement_entropy_millinats: 1400,
                coherence_margin_ppm: 45,
            },
            SnmqPreservationTelemetryEntry {
                node_id: 4,
                entropy_fidelity_permille: 985,
                entanglement_entropy_millinats: 1550,
                coherence_margin_ppm: 70,
            },
        ];

        let (desc, wire) = engine
            .execute_full_snmq_lifecycle(
                PROFILE_ENTROPY_QUANTIFICATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 297 SNMQ lifecycle execution failed");

        assert_eq!(wire.len(), SNMQ_ENTROPY_PRESERVATION_WIRE_LEN);
        assert_eq!(desc.magic, SNMQ_ENTROPY_PRESERVATION_MAGIC);
        assert_eq!(desc.version, SNMQ_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNMQ_STAGES);
        assert_eq!(desc.profile_id, PROFILE_ENTROPY_QUANTIFICATION);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 4);
        assert!(desc.mean_entropy_fidelity_permille >= 950);
        assert!(desc.mean_entanglement_entropy_millinats >= 100);
        assert!(desc.execution_latency_ns <= MAX_SNMQ_LATENCY_NS);

        let decoded = SnmqDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding SNMQ descriptor from wire failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage297_snmq_epoch_regression_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];

        let mut engine = SnmqEntropyPreservationEngine::new(5).with_auth_key(auth_key);

        let calib = vec![make_test_snmq_node(1)];
        let telem = vec![SnmqPreservationTelemetryEntry {
            node_id: 1,
            entropy_fidelity_permille: 980,
            entanglement_entropy_millinats: 1200,
            coherence_margin_ppm: 50,
        }];

        // Epoch regression test
        let res = engine.execute_full_snmq_lifecycle(
            PROFILE_ENTROPY_QUANTIFICATION,
            &calib,
            &telem,
            &tx,
            &[0x22u8; 32],
            5, // Same as initial epoch -> must fail
        );
        assert!(matches!(
            res,
            Err(SnmqEntropyPreservationError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision test
        let res_col = engine.execute_full_snmq_lifecycle(
            PROFILE_ENTROPY_QUANTIFICATION,
            &calib,
            &telem,
            &tx,
            &tx, // tx == rx -> must fail
            6,
        );
        assert!(matches!(
            res_col,
            Err(SnmqEntropyPreservationError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_stage297_snmq_16_point_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = SnmqEntropyPreservationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmq_node(1), make_test_snmq_node(2)];
        let telemetry = vec![
            SnmqPreservationTelemetryEntry {
                node_id: 1,
                entropy_fidelity_permille: 980,
                entanglement_entropy_millinats: 1400,
                coherence_margin_ppm: 50,
            },
            SnmqPreservationTelemetryEntry {
                node_id: 2,
                entropy_fidelity_permille: 985,
                entanglement_entropy_millinats: 1450,
                coherence_margin_ppm: 55,
            },
        ];

        let (_desc, wire) = engine
            .execute_full_snmq_lifecycle(
                PROFILE_ENTROPY_QUANTIFICATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = SnmqDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail verification"
            );
        }
    }
}
