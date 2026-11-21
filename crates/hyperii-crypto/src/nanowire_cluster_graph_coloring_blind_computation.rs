#![forbid(unsafe_code)]
//! # Stage 249: Superconducting Nanowire Topological Entanglement Cluster State Graph Coloring & Blind Quantum Computation Engine (`SNCG`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-480: Superconducting Nanowire Topological Entanglement Cluster State Graph Coloring & Blind Quantum Computation Engine (Stage 249)
//!
//! Conformance: CONF-231 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 249 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNCG" (0x53, 0x4E, 0x43, 0x47).
pub const SNCG_GRAPH_COLORING_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x47];

/// Current Protocol Version for Stage 249.
pub const SNCG_GRAPH_COLORING_VERSION: u8 = 1;

/// Canonical wire length for Stage 249: strictly 240 bytes.
pub const SNCG_GRAPH_COLORING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNCG_GRAPH_COLORING_STR: &str = "HYPERII-V3-SNCG-GRAPH-COLORING-V1";

// ============================================================================
// STAGE 249 PROFILES
// ============================================================================

/// Profile 1: Measurement-Based Blind Quantum Computing Cluster Graph.
pub const PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH: u16 = 1;

/// Profile 2: Fault-Tolerant Topological Graph State Coloring.
pub const PROFILE_FAULT_TOLERANT_TOPOLOGICAL_GRAPH_COLORING: u16 = 2;

/// Profile 3: Cryogenic Nanowire Multi-Party Verifiable Blind Computation.
pub const PROFILE_CRYOGENIC_NANOWIRE_VERIFIABLE_BLIND_COMPUTATION: u16 = 3;

/// Profile 4: High-Threshold Surface Code Stabilizer Measurement Fabric.
pub const PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC: u16 = 4;

// ============================================================================
// STAGE 249 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNCG_CLUSTER_GRAPH_INITIALIZED: u8 = 0x01;
pub const FLAG_SNCG_BLIND_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNCG_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNCG_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNCG_STAGES: u8 = FLAG_SNCG_CLUSTER_GRAPH_INITIALIZED
    | FLAG_SNCG_BLIND_TELEMETRY_RESOLVED
    | FLAG_SNCG_STATE_LATCHED
    | FLAG_SNCG_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 249 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNCG_GRAPH_NODES: u32 = 1;
pub const MAX_SNCG_GRAPH_NODES: u32 = 1024;
pub const MIN_SNCG_CHROMATIC_NUMBER: u32 = 2;
pub const MAX_SNCG_CHROMATIC_NUMBER: u32 = 64;
pub const MIN_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNCG_STABILIZER_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNCG_STABILIZER_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNCG_CIRCUIT_DEPTH: u32 = 1;
pub const MAX_SNCG_CIRCUIT_DEPTH: u32 = 2000;
pub const MIN_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNCG_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single cluster state graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncgGraphNodeCalibrationEntry {
    pub node_id: u32,
    pub cluster_degree: u32,
    pub color_index: u32,
    pub measurement_basis_angle_mrad: u32,
}

/// Telemetry entry for blind privacy, cluster witness, and trap qubit detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncgBlindTelemetryEntry {
    pub node_id: u32,
    pub blind_privacy_fidelity_permille: u32,
    pub cluster_entanglement_witness_permille: u32,
    pub trap_qubit_detection_efficiency_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 249 SNCG Graph Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncgDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_graph_nodes_count: u32,
    pub mean_graph_coloring_chromatic_number: u32,
    pub mean_blind_computation_privacy_fidelity_permille: u32,
    pub mean_cluster_state_entanglement_witness_permille: u32,
    pub mean_stabilizer_measurement_efficiency_permille: u32,
    pub mean_blind_quantum_circuit_depth: u32,
    pub mean_verifiable_trap_qubit_detection_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cluster_graph_topology_merkle_root: [u8; 32],
    pub blind_computation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SncgDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNCG_GRAPH_COLORING_WIRE_LEN] {
        let mut bytes = [0u8; SNCG_GRAPH_COLORING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_graph_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_graph_coloring_chromatic_number.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_blind_computation_privacy_fidelity_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_cluster_state_entanglement_witness_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(
            &self
                .mean_stabilizer_measurement_efficiency_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_blind_quantum_circuit_depth.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_verifiable_trap_qubit_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.cluster_graph_topology_merkle_root);
        bytes[144..176].copy_from_slice(&self.blind_computation_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNCG_GRAPH_COLORING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SncgGraphColoringError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNCG_GRAPH_COLORING_MAGIC {
            return Err(SncgGraphColoringError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNCG_GRAPH_COLORING_VERSION {
            return Err(SncgGraphColoringError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNCG_STAGES {
            return Err(SncgGraphColoringError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH
            ..=PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC)
            .contains(&profile_id)
        {
            return Err(SncgGraphColoringError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_graph_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNCG_GRAPH_NODES..=MAX_SNCG_GRAPH_NODES).contains(&evaluated_graph_nodes_count) {
            return Err(SncgGraphColoringError::GraphNodesOutOfBounds {
                count: evaluated_graph_nodes_count,
            });
        }

        let mean_graph_coloring_chromatic_number =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNCG_CHROMATIC_NUMBER..=MAX_SNCG_CHROMATIC_NUMBER)
            .contains(&mean_graph_coloring_chromatic_number)
        {
            return Err(SncgGraphColoringError::ChromaticNumberOutOfBounds {
                chromatic_number: mean_graph_coloring_chromatic_number,
            });
        }

        let mean_blind_computation_privacy_fidelity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE..=MAX_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE)
            .contains(&mean_blind_computation_privacy_fidelity_permille)
        {
            return Err(SncgGraphColoringError::PrivacyFidelityOutOfBounds {
                fidelity_permille: mean_blind_computation_privacy_fidelity_permille,
            });
        }

        let mean_cluster_state_entanglement_witness_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE
            ..=MAX_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE)
            .contains(&mean_cluster_state_entanglement_witness_permille)
        {
            return Err(SncgGraphColoringError::EntanglementWitnessOutOfBounds {
                witness_permille: mean_cluster_state_entanglement_witness_permille,
            });
        }

        let mean_stabilizer_measurement_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNCG_STABILIZER_EFFICIENCY_PERMILLE..=MAX_SNCG_STABILIZER_EFFICIENCY_PERMILLE)
            .contains(&mean_stabilizer_measurement_efficiency_permille)
        {
            return Err(SncgGraphColoringError::StabilizerEfficiencyOutOfBounds {
                efficiency_permille: mean_stabilizer_measurement_efficiency_permille,
            });
        }

        let mean_blind_quantum_circuit_depth =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNCG_CIRCUIT_DEPTH..=MAX_SNCG_CIRCUIT_DEPTH)
            .contains(&mean_blind_quantum_circuit_depth)
        {
            return Err(SncgGraphColoringError::CircuitDepthOutOfBounds {
                depth: mean_blind_quantum_circuit_depth,
            });
        }

        let mean_verifiable_trap_qubit_detection_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE
            ..=MAX_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE)
            .contains(&mean_verifiable_trap_qubit_detection_efficiency_permille)
        {
            return Err(SncgGraphColoringError::TrapDetectionEfficiencyOutOfBounds {
                efficiency_permille: mean_verifiable_trap_qubit_detection_efficiency_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNCG_LATENCY_NS {
            return Err(SncgGraphColoringError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SncgGraphColoringError::EndpointIdentityCollision);
        }

        let mut cluster_graph_topology_merkle_root = [0u8; 32];
        cluster_graph_topology_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut blind_computation_telemetry_digest = [0u8; 32];
        blind_computation_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_sncg_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SncgGraphColoringError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_graph_nodes_count,
            mean_graph_coloring_chromatic_number,
            mean_blind_computation_privacy_fidelity_permille,
            mean_cluster_state_entanglement_witness_permille,
            mean_stabilizer_measurement_efficiency_permille,
            mean_blind_quantum_circuit_depth,
            mean_verifiable_trap_qubit_detection_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cluster_graph_topology_merkle_root,
            blind_computation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 249 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SncgGraphColoringError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    GraphNodesOutOfBounds {
        count: u32,
    },
    ChromaticNumberOutOfBounds {
        chromatic_number: u32,
    },
    PrivacyFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    EntanglementWitnessOutOfBounds {
        witness_permille: u32,
    },
    StabilizerEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    CircuitDepthOutOfBounds {
        depth: u32,
    },
    TrapDetectionEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for SncgGraphColoringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNCG magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNCG version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNCG flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNCG profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Graph node calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Blind telemetry entries cannot be empty")
            }
            Self::GraphNodesOutOfBounds { count } => {
                write!(f, "Graph node count out of bounds: {}", count)
            }
            Self::ChromaticNumberOutOfBounds { chromatic_number } => {
                write!(f, "Chromatic number out of bounds: {}", chromatic_number)
            }
            Self::PrivacyFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Privacy fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::EntanglementWitnessOutOfBounds { witness_permille } => {
                write!(
                    f,
                    "Entanglement witness out of bounds: {} permille",
                    witness_permille
                )
            }
            Self::StabilizerEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Stabilizer efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::CircuitDepthOutOfBounds { depth } => {
                write!(f, "Circuit depth out of bounds: {}", depth)
            }
            Self::TrapDetectionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Trap qubit detection efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibration={}, telemetry={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current={}, attempted={}",
                    current, next
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Endpoint identity collision: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {} ns exceeds budget {} ns",
                    latency_ns, MAX_SNCG_LATENCY_NS
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: requires flag 0x{:02x}, current=0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for SncgGraphColoringError {}

// ============================================================================
// STAGE 249 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_sncg_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNCG_GRAPH_COLORING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNCG_GRAPH_COLORING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_sncg_merkle_root(entries: &[SncgGraphNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.cluster_degree.to_le_bytes());
            buf[8..12].copy_from_slice(&e.color_index.to_le_bytes());
            buf[12..16].copy_from_slice(&e.measurement_basis_angle_mrad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_hashes = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_hashes.push(blake3_hash(&combined));
            } else {
                next_hashes.push(chunk[0]);
            }
        }
        current_hashes = next_hashes;
    }

    current_hashes[0]
}

pub fn make_test_sncg_node(id: u32) -> SncgGraphNodeCalibrationEntry {
    SncgGraphNodeCalibrationEntry {
        node_id: id,
        cluster_degree: 4 + (id % 6),
        color_index: (id % 4) + 1,
        measurement_basis_angle_mrad: 785 + (id % 8) * 100, // ~pi/4 increments
    }
}

// ============================================================================
// STAGE 249 GRAPH COLORING & BLIND ENGINE STATE MACHINE
// ============================================================================

pub struct SncgGraphColoringEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_graph_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cluster_graph_topology_merkle_root: [u8; 32],
    pub blind_computation_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_graph_coloring_chromatic_number: u32,
    pub mean_blind_computation_privacy_fidelity_permille: u32,
    pub mean_cluster_state_entanglement_witness_permille: u32,
    pub mean_stabilizer_measurement_efficiency_permille: u32,
    pub mean_blind_quantum_circuit_depth: u32,
    pub mean_verifiable_trap_qubit_detection_efficiency_permille: u32,
}

impl SncgGraphColoringEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_graph_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            cluster_graph_topology_merkle_root: [0u8; 32],
            blind_computation_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_graph_coloring_chromatic_number: 0,
            mean_blind_computation_privacy_fidelity_permille: 0,
            mean_cluster_state_entanglement_witness_permille: 0,
            mean_stabilizer_measurement_efficiency_permille: 0,
            mean_blind_quantum_circuit_depth: 0,
            mean_verifiable_trap_qubit_detection_efficiency_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize cluster graph topology calibration, chromatic number, and basis angles.
    pub fn initialize_cluster_graph_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SncgGraphNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SncgGraphColoringError> {
        if !(PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH
            ..=PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC)
            .contains(&profile_id)
        {
            return Err(SncgGraphColoringError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SncgGraphColoringError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNCG_GRAPH_NODES..=MAX_SNCG_GRAPH_NODES).contains(&count) {
            return Err(SncgGraphColoringError::GraphNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SncgGraphColoringError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_graph_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH => {
                self.mean_graph_coloring_chromatic_number = 4; // 4-colorable planar cluster
                self.mean_stabilizer_measurement_efficiency_permille = 965; // 96.5%
                self.mean_blind_quantum_circuit_depth = 256;
            }
            PROFILE_FAULT_TOLERANT_TOPOLOGICAL_GRAPH_COLORING => {
                self.mean_graph_coloring_chromatic_number = 6; // 6-colorable 3D cluster
                self.mean_stabilizer_measurement_efficiency_permille = 980; // 98.0%
                self.mean_blind_quantum_circuit_depth = 512;
            }
            PROFILE_CRYOGENIC_NANOWIRE_VERIFIABLE_BLIND_COMPUTATION => {
                self.mean_graph_coloring_chromatic_number = 3; // 3-colorable honeycomb
                self.mean_stabilizer_measurement_efficiency_permille = 990; // 99.0%
                self.mean_blind_quantum_circuit_depth = 128;
            }
            PROFILE_HIGH_THRESHOLD_SURFACE_CODE_STABILIZER_FABRIC => {
                self.mean_graph_coloring_chromatic_number = 8; // 8-colorable hyper-graph
                self.mean_stabilizer_measurement_efficiency_permille = 995; // 99.5%
                self.mean_blind_quantum_circuit_depth = 1024;
            }
            _ => {
                self.mean_graph_coloring_chromatic_number = 4;
                self.mean_stabilizer_measurement_efficiency_permille = 850;
                self.mean_blind_quantum_circuit_depth = 100;
            }
        }

        let root = compute_sncg_merkle_root(entries);
        self.cluster_graph_topology_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNCG_CLUSTER_GRAPH_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce blind telemetry, privacy fidelity, entanglement witness, and trap qubit detection.
    pub fn resolve_blind_telemetry_and_traps(
        &mut self,
        telemetry: &[SncgBlindTelemetryEntry],
    ) -> Result<[u8; 32], SncgGraphColoringError> {
        if (self.lifecycle_flags & FLAG_SNCG_CLUSTER_GRAPH_INITIALIZED) == 0 {
            return Err(SncgGraphColoringError::InvalidLifecycleOrder {
                required: FLAG_SNCG_CLUSTER_GRAPH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SncgGraphColoringError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_graph_nodes {
            return Err(SncgGraphColoringError::MismatchedEntryCount {
                calibration_count: self.evaluated_graph_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_wit = 0u64;
        let mut sum_trap = 0u64;

        for t in telemetry {
            if !(MIN_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE
                ..=MAX_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE)
                .contains(&t.blind_privacy_fidelity_permille)
            {
                return Err(SncgGraphColoringError::PrivacyFidelityOutOfBounds {
                    fidelity_permille: t.blind_privacy_fidelity_permille,
                });
            }
            if !(MIN_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE
                ..=MAX_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE)
                .contains(&t.cluster_entanglement_witness_permille)
            {
                return Err(SncgGraphColoringError::EntanglementWitnessOutOfBounds {
                    witness_permille: t.cluster_entanglement_witness_permille,
                });
            }
            if !(MIN_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE
                ..=MAX_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE)
                .contains(&t.trap_qubit_detection_efficiency_permille)
            {
                return Err(SncgGraphColoringError::TrapDetectionEfficiencyOutOfBounds {
                    efficiency_permille: t.trap_qubit_detection_efficiency_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.blind_privacy_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.cluster_entanglement_witness_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.trap_qubit_detection_efficiency_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.blind_privacy_fidelity_permille as u64;
            sum_wit += t.cluster_entanglement_witness_permille as u64;
            sum_trap += t.trap_qubit_detection_efficiency_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_wit = (sum_wit / n) as u32;
        let avg_trap = (sum_trap / n) as u32;

        self.mean_blind_computation_privacy_fidelity_permille = avg_fid.clamp(
            MIN_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE,
            MAX_SNCG_BLIND_PRIVACY_FIDELITY_PERMILLE,
        );
        self.mean_cluster_state_entanglement_witness_permille = avg_wit.clamp(
            MIN_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE,
            MAX_SNCG_CLUSTER_ENTANGLEMENT_WITNESS_PERMILLE,
        );
        self.mean_verifiable_trap_qubit_detection_efficiency_permille = avg_trap.clamp(
            MIN_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE,
            MAX_SNCG_TRAP_QUBIT_DETECTION_EFFICIENCY_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.blind_computation_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNCG_BLIND_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SncgDescriptor, [u8; SNCG_GRAPH_COLORING_WIRE_LEN]), SncgGraphColoringError> {
        if (self.lifecycle_flags & FLAG_SNCG_BLIND_TELEMETRY_RESOLVED) == 0 {
            return Err(SncgGraphColoringError::InvalidLifecycleOrder {
                required: FLAG_SNCG_BLIND_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SncgGraphColoringError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNCG_LATENCY_NS {
            return Err(SncgGraphColoringError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNCG_STATE_LATCHED | FLAG_SNCG_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and privacy fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.cluster_graph_topology_merkle_root);
        state_buf[36..68].copy_from_slice(&self.blind_computation_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(
            &self
                .mean_blind_computation_privacy_fidelity_permille
                .to_le_bytes(),
        );
        let latched_root = blake3_hash(&state_buf);

        let mut desc = SncgDescriptor {
            magic: SNCG_GRAPH_COLORING_MAGIC,
            version: SNCG_GRAPH_COLORING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_graph_nodes_count: self.evaluated_graph_nodes,
            mean_graph_coloring_chromatic_number: self.mean_graph_coloring_chromatic_number,
            mean_blind_computation_privacy_fidelity_permille: self
                .mean_blind_computation_privacy_fidelity_permille,
            mean_cluster_state_entanglement_witness_permille: self
                .mean_cluster_state_entanglement_witness_permille,
            mean_stabilizer_measurement_efficiency_permille: self
                .mean_stabilizer_measurement_efficiency_permille,
            mean_blind_quantum_circuit_depth: self.mean_blind_quantum_circuit_depth,
            mean_verifiable_trap_qubit_detection_efficiency_permille: self
                .mean_verifiable_trap_qubit_detection_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cluster_graph_topology_merkle_root: self.cluster_graph_topology_merkle_root,
            blind_computation_telemetry_digest: self.blind_computation_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_sncg_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_sncg_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SncgGraphNodeCalibrationEntry],
        telemetry: &[SncgBlindTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SncgDescriptor, [u8; SNCG_GRAPH_COLORING_WIRE_LEN]), SncgGraphColoringError> {
        let t0 = Instant::now();
        self.initialize_cluster_graph_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_blind_telemetry_and_traps(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 249 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sncg_descriptor_size_and_magic() {
        assert_eq!(
            core::mem::size_of::<SncgDescriptor>(),
            SNCG_GRAPH_COLORING_WIRE_LEN
        );
        assert_eq!(SNCG_GRAPH_COLORING_WIRE_LEN, 240);
        assert_eq!(SNCG_GRAPH_COLORING_MAGIC, [0x53, 0x4E, 0x43, 0x47]);
    }

    #[test]
    fn test_sncg_lifecycle_and_mac_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = SncgGraphColoringEngine::new(0).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=16).map(make_test_sncg_node).collect();
        let telemetry: Vec<_> = (1..=16)
            .map(|i| SncgBlindTelemetryEntry {
                node_id: i,
                blind_privacy_fidelity_permille: 975 + (i % 5) * 4,
                cluster_entanglement_witness_permille: 950 + (i % 6) * 5,
                trap_qubit_detection_efficiency_permille: 960 + (i % 4) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_sncg_lifecycle(
                PROFILE_MBQC_BLIND_QUANTUM_COMPUTING_CLUSTER_GRAPH,
                &nodes,
                &telemetry,
                &master,
                &target,
                1,
            )
            .expect("SNCG lifecycle execution failure");

        assert_eq!(desc.epoch, 1);
        assert_eq!(wire.len(), 240);
        assert_eq!(&wire[0..4], &SNCG_GRAPH_COLORING_MAGIC);

        let decoded = SncgDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("SNCG descriptor from wire bytes decoding failure");
        assert_eq!(decoded.epoch, 1);
        assert_eq!(decoded.evaluated_graph_nodes_count, 16);
        assert_eq!(decoded.mean_graph_coloring_chromatic_number, 4);
        assert_eq!(decoded.tx_master_hgei, master);
        assert_eq!(decoded.rx_target_hgei, target);
    }

    #[test]
    fn test_sncg_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = [0xAAu8; 32];
        let target = [0xBBu8; 32];
        let mut engine = SncgGraphColoringEngine::new(0).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=8).map(make_test_sncg_node).collect();
        let telemetry: Vec<_> = (1..=8)
            .map(|i| SncgBlindTelemetryEntry {
                node_id: i,
                blind_privacy_fidelity_permille: 980,
                cluster_entanglement_witness_permille: 960,
                trap_qubit_detection_efficiency_permille: 970,
            })
            .collect();

        let (_desc, mut wire) = engine
            .execute_full_sncg_lifecycle(
                PROFILE_FAULT_TOLERANT_TOPOLOGICAL_GRAPH_COLORING,
                &nodes,
                &telemetry,
                &master,
                &target,
                5,
            )
            .expect("SNCG lifecycle failed");

        // Tamper with payload byte
        wire[16] ^= 0x01;
        let err = SncgDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect_err("Should reject tampered payload");
        assert_eq!(err, SncgGraphColoringError::MacVerificationFailed);
    }
}
