#![forbid(unsafe_code)]
//! # Stage 263: Cryogenic Superconducting Nanowire Topological Anyonic Fault-Tolerant Logical Gate Compilation & Solovay-Kitaev Synthesis Engine (`SNAC`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-494: Topological Anyonic Fault-Tolerant Logical Gate Compilation & Solovay-Kitaev Synthesis Engine (Stage 263)
//!
//! Conformance: CONF-245 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 263 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'C' (0x53, 0x4E, 0x41, 0x43).
pub const SNAC_LOGICAL_GATE_COMPILER_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x43];

/// Canonical wire length: strictly 240 bytes.
pub const SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAC_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAC-LOGICAL-GATE-COMPILER-V1";

// ============================================================================
// STAGE 263 PROFILES
// ============================================================================

/// Profile 1: Solovay-Kitaev Clifford+T Arbitrary Unitary Compilation Engine.
pub const PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION: u16 = 1;

/// Profile 2: Ross-Selinger Optimal T-Count Number-Theoretic Synthesis Engine.
pub const PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS: u16 = 2;

/// Profile 3: Non-Abelian Anyonic Braid Word Topological Compilation Engine.
pub const PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION: u16 = 3;

/// Profile 4: Cryogenic Parallel Logical Circuit Scheduler & Router.
pub const PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER: u16 = 4;

// ============================================================================
// STAGE 263 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAC_COMPILER_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAC_COMPILATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAC_STAGES: u8 = FLAG_SNAC_COMPILER_LATTICE_INITIALIZED
    | FLAG_SNAC_COMPILATION_TELEMETRY_RESOLVED
    | FLAG_SNAC_STATE_LATCHED
    | FLAG_SNAC_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 263 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAC_COMPILER_NODES: u32 = 1;
pub const MAX_SNAC_COMPILER_NODES: u32 = 1024;
pub const MIN_SNAC_COMPILED_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNAC_COMPILED_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAC_T_COMPRESSION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAC_T_COMPRESSION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAC_SYNTHESIS_EPSILON_PPB: u32 = 1;
pub const MAX_SNAC_SYNTHESIS_EPSILON_PPB: u32 = 10_000;
pub const MIN_SNAC_T_DEPTH_OVERHEAD: u32 = 1;
pub const MAX_SNAC_T_DEPTH_OVERHEAD: u32 = 5_000;
pub const MIN_SNAC_LOGICAL_CODE_DISTANCE: u32 = 3;
pub const MAX_SNAC_LOGICAL_CODE_DISTANCE: u32 = 63;
pub const MIN_SNAC_CLOCK_OVERHEAD_FACTOR: u32 = 1;
pub const MAX_SNAC_CLOCK_OVERHEAD_FACTOR: u32 = 1000;
pub const MAX_SNAC_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single cryogenic logical gate compilation node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnacCompilerCalibrationEntry {
    pub node_id: u32,
    pub target_synthesis_epsilon_ppb: u32,
    pub t_gate_depth_overhead: u32,
    pub logical_code_distance: u32,
}

/// Telemetry entry for compiled unitary fidelity, T-count compression efficiency, and clock overhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnacCompilerTelemetryEntry {
    pub node_id: u32,
    pub compiled_unitary_fidelity_permille: u32,
    pub t_count_compression_efficiency_permille: u32,
    pub logical_clock_overhead_factor: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnacDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_compiler_nodes_count: u32,
    pub mean_compiled_unitary_fidelity_permille: u32,
    pub mean_t_count_compression_efficiency_permille: u32,
    pub mean_target_synthesis_epsilon_ppb: u32,
    pub mean_t_gate_depth_overhead: u32,
    pub mean_logical_code_distance: u32,
    pub mean_logical_clock_overhead_factor: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub compiler_lattice_merkle_root: [u8; 32],
    pub compilation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () =
    assert!(core::mem::size_of::<SnacDescriptor>() == SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN);

impl SnacDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN] {
        let mut out = [0u8; SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_compiler_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_compiled_unitary_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(
            &self
                .mean_t_count_compression_efficiency_permille
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_target_synthesis_epsilon_ppb.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_t_gate_depth_overhead.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_logical_code_distance.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_logical_clock_overhead_factor.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.compiler_lattice_merkle_root);
        out[144..176].copy_from_slice(&self.compilation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnacLogicalGateCompilerError> {
        if bytes.len() != SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN {
            return Err(SnacLogicalGateCompilerError::InvalidWireLength {
                expected: SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAC_LOGICAL_GATE_COMPILER_MAGIC {
            return Err(SnacLogicalGateCompilerError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != SNAC_WIRE_VERSION {
            return Err(SnacLogicalGateCompilerError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_SNAC_STAGES {
            return Err(SnacLogicalGateCompilerError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION
            ..=PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER)
            .contains(&profile_id)
        {
            return Err(SnacLogicalGateCompilerError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_snac_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(SnacLogicalGateCompilerError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_compiler_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_compiled_unitary_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_t_count_compression_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_target_synthesis_epsilon_ppb =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_t_gate_depth_overhead =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_logical_code_distance =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_logical_clock_overhead_factor =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAC_LATENCY_NS {
            return Err(SnacLogicalGateCompilerError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_SNAC_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnacLogicalGateCompilerError::IdenticalEndpointIdentities);
        }

        let mut compiler_lattice_merkle_root = [0u8; 32];
        compiler_lattice_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut compilation_telemetry_digest = [0u8; 32];
        compilation_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_compiler_nodes_count,
            mean_compiled_unitary_fidelity_permille,
            mean_t_count_compression_efficiency_permille,
            mean_target_synthesis_epsilon_ppb,
            mean_t_gate_depth_overhead,
            mean_logical_code_distance,
            mean_logical_clock_overhead_factor,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            compiler_lattice_merkle_root,
            compilation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical descriptor prefix.
pub fn compute_snac_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAC_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAC_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over compiler calibration entries.
pub fn compute_snac_merkle_root(entries: &[SnacCompilerCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-SNAC-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"SNAC");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.target_synthesis_epsilon_ppb.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.t_gate_depth_overhead.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.logical_code_distance.to_le_bytes());
            blake3_hash(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(&buf));
        }
        level = next;
    }

    level[0]
}

/// Deterministic calibration node generator for testing & verification sweeps.
pub fn make_test_snac_node(id: u32) -> SnacCompilerCalibrationEntry {
    SnacCompilerCalibrationEntry {
        node_id: id,
        target_synthesis_epsilon_ppb: 10 + (id % 25) * 5,
        t_gate_depth_overhead: 45 + (id % 15) * 3,
        logical_code_distance: 7 + (id % 4) * 2,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnacLogicalGateCompilerError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    EpsilonOutOfBounds { epsilon_ppb: u32 },
    TDepthOutOfBounds { t_depth: u32 },
    CodeDistanceOutOfBounds { distance: u32 },
    CompiledFidelityOutOfBounds { fidelity_permille: u32 },
    TCompressionOutOfBounds { compression_permille: u32 },
    ClockOverheadOutOfBounds { factor: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for SnacLogicalGateCompilerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNAC wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid SNAC wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SNAC wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid SNAC lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAC profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid SNAC compiler node count: {count}")
            }
            Self::EpsilonOutOfBounds { epsilon_ppb } => {
                write!(
                    f,
                    "Synthesis epsilon {epsilon_ppb} ppb out of bounds ({MIN_SNAC_SYNTHESIS_EPSILON_PPB}..={MAX_SNAC_SYNTHESIS_EPSILON_PPB})"
                )
            }
            Self::TDepthOutOfBounds { t_depth } => {
                write!(
                    f,
                    "T-gate depth overhead {t_depth} out of bounds ({MIN_SNAC_T_DEPTH_OVERHEAD}..={MAX_SNAC_T_DEPTH_OVERHEAD})"
                )
            }
            Self::CodeDistanceOutOfBounds { distance } => {
                write!(
                    f,
                    "Logical code distance {distance} out of bounds ({MIN_SNAC_LOGICAL_CODE_DISTANCE}..={MAX_SNAC_LOGICAL_CODE_DISTANCE})"
                )
            }
            Self::CompiledFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Compiled unitary fidelity {fidelity_permille} permille out of bounds ({MIN_SNAC_COMPILED_FIDELITY_PERMILLE}..={MAX_SNAC_COMPILED_FIDELITY_PERMILLE})"
                )
            }
            Self::TCompressionOutOfBounds {
                compression_permille,
            } => {
                write!(
                    f,
                    "T-count compression efficiency {compression_permille} permille out of bounds ({MIN_SNAC_T_COMPRESSION_PERMILLE}..={MAX_SNAC_T_COMPRESSION_PERMILLE})"
                )
            }
            Self::ClockOverheadOutOfBounds { factor } => {
                write!(
                    f,
                    "Logical clock overhead factor {factor} out of bounds ({MIN_SNAC_CLOCK_OVERHEAD_FACTOR}..={MAX_SNAC_CLOCK_OVERHEAD_FACTOR})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Source master HGEI and target HGEI must be distinct identities"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic SNAC epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "SNAC execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNAC Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid SNAC lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnacLogicalGateCompilerError {}

// ============================================================================
// STAGE 263 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Fault-Tolerant Logical Gate Compilation & Solovay-Kitaev Synthesis Engine.
#[derive(Debug, Clone)]
pub struct SnacLogicalGateCompilerEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_compiler_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub compiler_lattice_merkle_root: [u8; 32],
    pub compilation_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_compiled_unitary_fidelity_permille: u32,
    pub mean_t_count_compression_efficiency_permille: u32,
    pub mean_target_synthesis_epsilon_ppb: u32,
    pub mean_t_gate_depth_overhead: u32,
    pub mean_logical_code_distance: u32,
    pub mean_logical_clock_overhead_factor: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl SnacLogicalGateCompilerEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
            evaluated_compiler_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            compiler_lattice_merkle_root: [0u8; 32],
            compilation_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_compiled_unitary_fidelity_permille: 0,
            mean_t_count_compression_efficiency_permille: 0,
            mean_target_synthesis_epsilon_ppb: 0,
            mean_t_gate_depth_overhead: 0,
            mean_logical_code_distance: 0,
            mean_logical_clock_overhead_factor: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize compiler lattice & compute calibration Merkle root.
    pub fn initialize_compiler_lattice_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnacCompilerCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnacLogicalGateCompilerError> {
        if !(PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION
            ..=PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER)
            .contains(&profile_id)
        {
            return Err(SnacLogicalGateCompilerError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnacLogicalGateCompilerError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_SNAC_COMPILER_NODES as usize..=MAX_SNAC_COMPILER_NODES as usize).contains(&count) {
            return Err(SnacLogicalGateCompilerError::InvalidNodeCount { count });
        }

        let mut sum_eps = 0u64;
        let mut sum_depth = 0u64;
        let mut sum_dist = 0u64;

        for entry in calibration {
            if !(MIN_SNAC_SYNTHESIS_EPSILON_PPB..=MAX_SNAC_SYNTHESIS_EPSILON_PPB)
                .contains(&entry.target_synthesis_epsilon_ppb)
            {
                return Err(SnacLogicalGateCompilerError::EpsilonOutOfBounds {
                    epsilon_ppb: entry.target_synthesis_epsilon_ppb,
                });
            }
            if !(MIN_SNAC_T_DEPTH_OVERHEAD..=MAX_SNAC_T_DEPTH_OVERHEAD)
                .contains(&entry.t_gate_depth_overhead)
            {
                return Err(SnacLogicalGateCompilerError::TDepthOutOfBounds {
                    t_depth: entry.t_gate_depth_overhead,
                });
            }
            if !(MIN_SNAC_LOGICAL_CODE_DISTANCE..=MAX_SNAC_LOGICAL_CODE_DISTANCE)
                .contains(&entry.logical_code_distance)
            {
                return Err(SnacLogicalGateCompilerError::CodeDistanceOutOfBounds {
                    distance: entry.logical_code_distance,
                });
            }
            sum_eps += entry.target_synthesis_epsilon_ppb as u64;
            sum_depth += entry.t_gate_depth_overhead as u64;
            sum_dist += entry.logical_code_distance as u64;
        }

        let merkle_root = compute_snac_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_compiler_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.compiler_lattice_merkle_root = merkle_root;
        self.mean_target_synthesis_epsilon_ppb = (sum_eps / count as u64) as u32;
        self.mean_t_gate_depth_overhead = (sum_depth / count as u64) as u32;
        self.mean_logical_code_distance = (sum_dist / count as u64) as u32;
        self.lifecycle_flags = FLAG_SNAC_COMPILER_LATTICE_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve logical gate compilation telemetry & compute state digest.
    pub fn resolve_compilation_telemetry(
        &mut self,
        telemetry: &[SnacCompilerTelemetryEntry],
    ) -> Result<[u8; 32], SnacLogicalGateCompilerError> {
        if (self.lifecycle_flags & FLAG_SNAC_COMPILER_LATTICE_INITIALIZED) == 0 {
            return Err(SnacLogicalGateCompilerError::InvalidLifecycleOrder {
                required: FLAG_SNAC_COMPILER_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_compiler_nodes as usize {
            return Err(SnacLogicalGateCompilerError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_compression = 0u64;
        let mut sum_clock = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.compiler_lattice_merkle_root);

        for entry in telemetry {
            if !(MIN_SNAC_COMPILED_FIDELITY_PERMILLE..=MAX_SNAC_COMPILED_FIDELITY_PERMILLE)
                .contains(&entry.compiled_unitary_fidelity_permille)
            {
                return Err(SnacLogicalGateCompilerError::CompiledFidelityOutOfBounds {
                    fidelity_permille: entry.compiled_unitary_fidelity_permille,
                });
            }
            if !(MIN_SNAC_T_COMPRESSION_PERMILLE..=MAX_SNAC_T_COMPRESSION_PERMILLE)
                .contains(&entry.t_count_compression_efficiency_permille)
            {
                return Err(SnacLogicalGateCompilerError::TCompressionOutOfBounds {
                    compression_permille: entry.t_count_compression_efficiency_permille,
                });
            }
            if !(MIN_SNAC_CLOCK_OVERHEAD_FACTOR..=MAX_SNAC_CLOCK_OVERHEAD_FACTOR)
                .contains(&entry.logical_clock_overhead_factor)
            {
                return Err(SnacLogicalGateCompilerError::ClockOverheadOutOfBounds {
                    factor: entry.logical_clock_overhead_factor,
                });
            }

            sum_fidelity += entry.compiled_unitary_fidelity_permille as u64;
            sum_compression += entry.t_count_compression_efficiency_permille as u64;
            sum_clock += entry.logical_clock_overhead_factor as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.compiled_unitary_fidelity_permille.to_le_bytes());
            hash_input
                .extend_from_slice(&entry.t_count_compression_efficiency_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.logical_clock_overhead_factor.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_compiled_unitary_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_t_count_compression_efficiency_permille = (sum_compression / count as u64) as u32;
        self.mean_logical_clock_overhead_factor = (sum_clock / count as u64) as u32;
        self.compilation_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAC_COMPILATION_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (SnacDescriptor, [u8; SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN]),
        SnacLogicalGateCompilerError,
    > {
        let required =
            FLAG_SNAC_COMPILER_LATTICE_INITIALIZED | FLAG_SNAC_COMPILATION_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnacLogicalGateCompilerError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnacLogicalGateCompilerError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_SNAC_LATENCY_NS {
            return Err(SnacLogicalGateCompilerError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_SNAC_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 36);
        post_input.extend_from_slice(SNAC_DOMAIN_CONTEXT.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.compiler_lattice_merkle_root);
        post_input.extend_from_slice(&self.compilation_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_compiler_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_compiled_unitary_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_t_count_compression_efficiency_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_target_synthesis_epsilon_ppb.to_le_bytes());
        post_input.extend_from_slice(&self.mean_t_gate_depth_overhead.to_le_bytes());
        post_input.extend_from_slice(&self.mean_logical_code_distance.to_le_bytes());
        post_input.extend_from_slice(&self.mean_logical_clock_overhead_factor.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_SNAC_STAGES;

        let mut descriptor = SnacDescriptor {
            magic: SNAC_LOGICAL_GATE_COMPILER_MAGIC,
            version: SNAC_WIRE_VERSION,
            flags: FLAG_ALL_SNAC_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_compiler_nodes_count: self.evaluated_compiler_nodes,
            mean_compiled_unitary_fidelity_permille: self.mean_compiled_unitary_fidelity_permille,
            mean_t_count_compression_efficiency_permille: self
                .mean_t_count_compression_efficiency_permille,
            mean_target_synthesis_epsilon_ppb: self.mean_target_synthesis_epsilon_ppb,
            mean_t_gate_depth_overhead: self.mean_t_gate_depth_overhead,
            mean_logical_code_distance: self.mean_logical_code_distance,
            mean_logical_clock_overhead_factor: self.mean_logical_clock_overhead_factor,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            compiler_lattice_merkle_root: self.compiler_lattice_merkle_root,
            compilation_telemetry_digest: self.compilation_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_snac_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step SNAC lifecycle atomically with execution latency measurement.
    pub fn execute_full_snac_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnacCompilerCalibrationEntry],
        telemetry: &[SnacCompilerTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (SnacDescriptor, [u8; SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN]),
        SnacLogicalGateCompilerError,
    > {
        let t0 = Instant::now();
        self.initialize_compiler_lattice_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_compilation_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage263_snac_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnacLogicalGateCompilerEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnacCompilerCalibrationEntry> =
            (1..=16).map(make_test_snac_node).collect();
        let telemetry: Vec<SnacCompilerTelemetryEntry> = (1..=16)
            .map(|id| SnacCompilerTelemetryEntry {
                node_id: id,
                compiled_unitary_fidelity_permille: 992 + (id % 8),
                t_count_compression_efficiency_permille: 940 + (id % 10) * 5,
                logical_clock_overhead_factor: 12 + (id % 6),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snac_lifecycle(
                PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 263 SNAC lifecycle failed");

        assert_eq!(wire.len(), SNAC_LOGICAL_GATE_COMPILER_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAC_LOGICAL_GATE_COMPILER_MAGIC);
        let decoded = SnacDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnacDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage263_snac_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snac_node(1), make_test_snac_node(2)];
        let telemetry = vec![
            SnacCompilerTelemetryEntry {
                node_id: 1,
                compiled_unitary_fidelity_permille: 996,
                t_count_compression_efficiency_permille: 965,
                logical_clock_overhead_factor: 14,
            },
            SnacCompilerTelemetryEntry {
                node_id: 2,
                compiled_unitary_fidelity_permille: 997,
                t_count_compression_efficiency_permille: 970,
                logical_clock_overhead_factor: 15,
            },
        ];

        let mut engine = SnacLogicalGateCompilerEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_compiler_lattice_and_calibration(
                PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS,
                &calibration,
                &tx,
                &tx
            ),
            Err(SnacLogicalGateCompilerError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_compiler_lattice_and_calibration(
                PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_compilation_telemetry(&telemetry)
            .expect("Telemetry failed");

        // Epoch regression rejected
        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(SnacLogicalGateCompilerError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // Latency SLO breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNAC_LATENCY_NS + 1),
            Err(SnacLogicalGateCompilerError::LatencySloExceeded { .. })
        ));

        // Valid advancement succeeds
        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage263_snac_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xA1u8; 32];
        let rx = [0xB2u8; 32];
        let calibration: Vec<SnacCompilerCalibrationEntry> =
            (1..=8).map(make_test_snac_node).collect();
        let telemetry: Vec<SnacCompilerTelemetryEntry> = (1..=8)
            .map(|id| SnacCompilerTelemetryEntry {
                node_id: id,
                compiled_unitary_fidelity_permille: 993 + (id % 6),
                t_count_compression_efficiency_permille: 950 + (id % 5) * 8,
                logical_clock_overhead_factor: 10 + (id % 4),
            })
            .collect();

        let profiles = [
            PROFILE_SOLOVAY_KITAEV_CLIFFORD_T_COMPILATION,
            PROFILE_ROSS_SELINGER_OPTIMAL_T_COUNT_SYNTHESIS,
            PROFILE_ANYONIC_BRAID_WORD_TOPOLOGICAL_COMPILATION,
            PROFILE_CRYOGENIC_PARALLEL_LOGICAL_CIRCUIT_SCHEDULER,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = SnacLogicalGateCompilerEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snac_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = SnacDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
