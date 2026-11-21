#![forbid(unsafe_code)]
//! # Stage 260: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Flow Multiplexing & Dynamic Entanglement Scheduling Fabric (`HAMX`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-397: Free-Space Optical High-Precision Quantum Entanglement & Atmospheric Channel Correction
//! - ADR-491: Continuous-Variable Topological Anyonic Flow Multiplexing & Dynamic Entanglement Scheduling Fabric (Stage 260)
//!
//! Conformance: CONF-242 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 260 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMX" (0x48, 0x41, 0x4D, 0x58).
pub const HAMX_FLOW_MULTIPLEXING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x58];

/// Current Protocol Version for Stage 260.
pub const HAMX_FLOW_MULTIPLEXING_VERSION: u8 = 1;

/// Canonical wire length for Stage 260: strictly 240 bytes.
pub const HAMX_FLOW_MULTIPLEXING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMX_FLOW_MULTIPLEXING_STR: &str = "HYPERII-V3-HAMX-FLOW-MULTIPLEXING-V1";

// ============================================================================
// STAGE 260 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Anyonic Flow Multiplexing Relay.
pub const PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING: u16 = 1;

/// Profile 2: Dynamic Entanglement Traffic Scheduling Fabric.
pub const PROFILE_DYNAMIC_ENTANGLEMENT_TRAFFIC_SCHEDULING: u16 = 2;

/// Profile 3: Atmospheric Burst Buffer Dynamic Allocation Relay.
pub const PROFILE_ATMOSPHERIC_BURST_BUFFER_ALLOCATION: u16 = 3;

/// Profile 4: Topological QoS Bandwidth Reservation Engine.
pub const PROFILE_TOPOLOGICAL_QOS_BANDWIDTH_RESERVATION: u16 = 4;

// ============================================================================
// STAGE 260 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMX_SCHEDULING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMX_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMX_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMX_STAGES: u8 = FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED
    | FLAG_HAMX_SCHEDULING_TELEMETRY_RESOLVED
    | FLAG_HAMX_STATE_LATCHED
    | FLAG_HAMX_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 260 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMX_FLOW_NODES: u32 = 1;
pub const MAX_HAMX_FLOW_NODES: u32 = 1024;
pub const MIN_HAMX_MULTIPLEXED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMX_MULTIPLEXED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMX_SCHEDULING_FAIRNESS_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMX_SCHEDULING_FAIRNESS_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMX_ATMOSPHERIC_TRANSMISSIVITY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMX_ATMOSPHERIC_TRANSMISSIVITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMX_ALLOCATION_EFFICIENCY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMX_ALLOCATION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMX_MULTIPLEXING_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAMX_MULTIPLEXING_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAMX_QOS_BANDWIDTH_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMX_QOS_BANDWIDTH_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMX_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single space-ground anyonic flow multiplexing node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamxFlowCalibrationEntry {
    pub node_id: u32,
    pub atmospheric_transmissivity_permille: u32,
    pub allocation_efficiency_permille: u32,
    pub flow_coherence_us: u32,
}

/// Telemetry entry for multiplexed state fidelity, scheduling fairness, and propagation delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamxFlowTelemetryEntry {
    pub node_id: u32,
    pub multiplexed_state_fidelity_permille: u32,
    pub scheduling_fairness_permille: u32,
    pub propagation_delay_ns: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamxDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_flow_nodes_count: u32,
    pub mean_multiplexed_state_fidelity_permille: u32,
    pub mean_scheduling_fairness_permille: u32,
    pub mean_atmospheric_transmissivity_permille: u32,
    pub mean_allocation_efficiency_permille: u32,
    pub mean_multiplexing_throughput_kpps: u32,
    pub mean_qos_bandwidth_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub flow_multiplexing_merkle_root: [u8; 32],
    pub scheduling_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamxDescriptor>() == HAMX_FLOW_MULTIPLEXING_WIRE_LEN);

impl HamxDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMX_FLOW_MULTIPLEXING_WIRE_LEN] {
        let mut out = [0u8; HAMX_FLOW_MULTIPLEXING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_flow_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_multiplexed_state_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_scheduling_fairness_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_atmospheric_transmissivity_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_allocation_efficiency_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_multiplexing_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_qos_bandwidth_availability_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.flow_multiplexing_merkle_root);
        out[144..176].copy_from_slice(&self.scheduling_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAMX_FLOW_MULTIPLEXING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamxCvFlowMultiplexingError> {
        if bytes[0..4] != HAMX_FLOW_MULTIPLEXING_MAGIC {
            return Err(HamxCvFlowMultiplexingError::MagicMismatch {
                expected: HAMX_FLOW_MULTIPLEXING_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != HAMX_FLOW_MULTIPLEXING_VERSION {
            return Err(HamxCvFlowMultiplexingError::VersionMismatch {
                expected: HAMX_FLOW_MULTIPLEXING_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_hamx_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(HamxCvFlowMultiplexingError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_flow_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_multiplexed_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_scheduling_fairness_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_atmospheric_transmissivity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_allocation_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_multiplexing_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_qos_bandwidth_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut flow_multiplexing_merkle_root = [0u8; 32];
        flow_multiplexing_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut scheduling_telemetry_digest = [0u8; 32];
        scheduling_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_flow_nodes_count,
            mean_multiplexed_state_fidelity_permille,
            mean_scheduling_fairness_permille,
            mean_atmospheric_transmissivity_permille,
            mean_allocation_efficiency_permille,
            mean_multiplexing_throughput_kpps,
            mean_qos_bandwidth_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            flow_multiplexing_merkle_root,
            scheduling_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_hamx_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAMX_FLOW_MULTIPLEXING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAMX_FLOW_MULTIPLEXING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hamx_merkle_root(entries: &[HamxFlowCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.atmospheric_transmissivity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.allocation_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&e.flow_coherence_us.to_le_bytes());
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

pub fn make_test_hamx_node(id: u32) -> HamxFlowCalibrationEntry {
    HamxFlowCalibrationEntry {
        node_id: id,
        atmospheric_transmissivity_permille: 850 + (id % 15) * 5,
        allocation_efficiency_permille: 900 + (id % 10) * 5,
        flow_coherence_us: 1500 + (id % 20) * 10,
    }
}

// ============================================================================
// STAGE 260 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamxCvFlowMultiplexingError {
    MagicMismatch {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    VersionMismatch {
        expected: u8,
        actual: u8,
    },
    MacVerificationFailed,
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    FlowNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    TransmissivityOutOfBounds {
        transmissivity_permille: u32,
    },
    AllocationEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    MultiplexedFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SchedulingFairnessOutOfBounds {
        fairness_permille: u32,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current: u32,
        requested: u32,
    },
    ExecutionLatencyBudgetExceeded {
        latency_ns: u64,
        max_budget_ns: u64,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for HamxCvFlowMultiplexingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAMX profile ID {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::FlowNodesOutOfBounds { count } => {
                write!(f, "Flow nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => write!(f, "Invalid node ID {node_id}"),
            Self::TransmissivityOutOfBounds {
                transmissivity_permille,
            } => {
                write!(
                    f,
                    "Atmospheric transmissivity {transmissivity_permille}‰ out of bounds"
                )
            }
            Self::AllocationEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Allocation efficiency {efficiency_permille}‰ out of bounds"
                )
            }
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => write!(
                f,
                "Entry count mismatch: {calibration_count} calibrations vs {telemetry_count} telemetries"
            ),
            Self::MultiplexedFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Multiplexed state fidelity {fidelity_permille}‰ out of bounds"
                )
            }
            Self::SchedulingFairnessOutOfBounds { fairness_permille } => {
                write!(
                    f,
                    "Scheduling fairness {fairness_permille}‰ out of bounds"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master and Target HGEI cannot be identical")
            }
            Self::NonMonotonicEpoch { current, requested } => write!(
                f,
                "Non-monotonic epoch requested: current {current}, requested {requested}"
            ),
            Self::ExecutionLatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => write!(
                f,
                "Execution latency {latency_ns} ns exceeded budget {max_budget_ns} ns"
            ),
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HamxCvFlowMultiplexingError {}

// ============================================================================
// STAGE 260 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Flow Multiplexing & Dynamic Entanglement Scheduling Fabric.
#[derive(Debug, Clone)]
pub struct HamxCvFlowMultiplexingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_flow_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub flow_multiplexing_merkle_root: [u8; 32],
    pub scheduling_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_multiplexed_state_fidelity_permille: u32,
    pub mean_scheduling_fairness_permille: u32,
    pub mean_atmospheric_transmissivity_permille: u32,
    pub mean_allocation_efficiency_permille: u32,
    pub mean_multiplexing_throughput_kpps: u32,
    pub mean_qos_bandwidth_availability_permille: u32,
}

impl HamxCvFlowMultiplexingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
            evaluated_flow_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            flow_multiplexing_merkle_root: [0u8; 32],
            scheduling_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_multiplexed_state_fidelity_permille: 0,
            mean_scheduling_fairness_permille: 0,
            mean_atmospheric_transmissivity_permille: 0,
            mean_allocation_efficiency_permille: 0,
            mean_multiplexing_throughput_kpps: 0,
            mean_qos_bandwidth_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize flow multiplexing mesh and calibration.
    pub fn initialize_flow_multiplexing_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HamxFlowCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamxCvFlowMultiplexingError> {
        if !(PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING..=PROFILE_TOPOLOGICAL_QOS_BANDWIDTH_RESERVATION)
            .contains(&profile_id)
        {
            return Err(HamxCvFlowMultiplexingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HamxCvFlowMultiplexingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAMX_FLOW_NODES..=MAX_HAMX_FLOW_NODES).contains(&count) {
            return Err(HamxCvFlowMultiplexingError::FlowNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HamxCvFlowMultiplexingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_flow_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_transmissivity = 0u64;
        let mut sum_efficiency = 0u64;

        for entry in entries {
            if entry.node_id == 0 {
                return Err(HamxCvFlowMultiplexingError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_HAMX_ATMOSPHERIC_TRANSMISSIVITY_PERMILLE
                ..=MAX_HAMX_ATMOSPHERIC_TRANSMISSIVITY_PERMILLE)
                .contains(&entry.atmospheric_transmissivity_permille)
            {
                return Err(HamxCvFlowMultiplexingError::TransmissivityOutOfBounds {
                    transmissivity_permille: entry.atmospheric_transmissivity_permille,
                });
            }
            if !(MIN_HAMX_ALLOCATION_EFFICIENCY_PERMILLE..=MAX_HAMX_ALLOCATION_EFFICIENCY_PERMILLE)
                .contains(&entry.allocation_efficiency_permille)
            {
                return Err(
                    HamxCvFlowMultiplexingError::AllocationEfficiencyOutOfBounds {
                        efficiency_permille: entry.allocation_efficiency_permille,
                    },
                );
            }

            sum_transmissivity += entry.atmospheric_transmissivity_permille as u64;
            sum_efficiency += entry.allocation_efficiency_permille as u64;
        }

        let n = entries.len() as u64;
        self.mean_atmospheric_transmissivity_permille = (sum_transmissivity / n) as u32;
        self.mean_allocation_efficiency_permille = (sum_efficiency / n) as u32;
        self.mean_multiplexing_throughput_kpps = 1200 + (count * 15);
        self.mean_qos_bandwidth_availability_permille = 940;

        let merkle_root = compute_hamx_merkle_root(entries);
        self.flow_multiplexing_merkle_root = merkle_root;
        self.lifecycle_flags |= FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve scheduling telemetry.
    pub fn resolve_scheduling_telemetry(
        &mut self,
        telemetry: &[HamxFlowTelemetryEntry],
    ) -> Result<[u8; 32], HamxCvFlowMultiplexingError> {
        if (self.lifecycle_flags & FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED) == 0 {
            return Err(HamxCvFlowMultiplexingError::InvalidLifecycleOrder {
                required: FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HamxCvFlowMultiplexingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_flow_nodes as usize {
            return Err(HamxCvFlowMultiplexingError::MismatchedEntryCount {
                calibration_count: self.evaluated_flow_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_fairness = 0u64;

        let mut tele_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.node_id == 0 {
                return Err(HamxCvFlowMultiplexingError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_HAMX_MULTIPLEXED_STATE_FIDELITY_PERMILLE
                ..=MAX_HAMX_MULTIPLEXED_STATE_FIDELITY_PERMILLE)
                .contains(&entry.multiplexed_state_fidelity_permille)
            {
                return Err(
                    HamxCvFlowMultiplexingError::MultiplexedFidelityOutOfBounds {
                        fidelity_permille: entry.multiplexed_state_fidelity_permille,
                    },
                );
            }
            if !(MIN_HAMX_SCHEDULING_FAIRNESS_PERMILLE..=MAX_HAMX_SCHEDULING_FAIRNESS_PERMILLE)
                .contains(&entry.scheduling_fairness_permille)
            {
                return Err(HamxCvFlowMultiplexingError::SchedulingFairnessOutOfBounds {
                    fairness_permille: entry.scheduling_fairness_permille,
                });
            }

            sum_fidelity += entry.multiplexed_state_fidelity_permille as u64;
            sum_fairness += entry.scheduling_fairness_permille as u64;

            tele_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.multiplexed_state_fidelity_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.scheduling_fairness_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.propagation_delay_ns.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.mean_multiplexed_state_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_scheduling_fairness_permille = (sum_fairness / n) as u32;

        let digest = blake3_hash(&tele_bytes);
        self.scheduling_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMX_SCHEDULING_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HamxDescriptor, [u8; HAMX_FLOW_MULTIPLEXING_WIRE_LEN]), HamxCvFlowMultiplexingError>
    {
        let required =
            FLAG_HAMX_MULTIPLEXING_MESH_INITIALIZED | FLAG_HAMX_SCHEDULING_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamxCvFlowMultiplexingError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamxCvFlowMultiplexingError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_HAMX_LATENCY_NS {
            return Err(
                HamxCvFlowMultiplexingError::ExecutionLatencyBudgetExceeded {
                    latency_ns,
                    max_budget_ns: MAX_HAMX_LATENCY_NS,
                },
            );
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAMX_STATE_LATCHED | FLAG_HAMX_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.flow_multiplexing_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.scheduling_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80]
            .copy_from_slice(&self.mean_multiplexed_state_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = HamxDescriptor {
            magic: HAMX_FLOW_MULTIPLEXING_MAGIC,
            version: HAMX_FLOW_MULTIPLEXING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_flow_nodes_count: self.evaluated_flow_nodes,
            mean_multiplexed_state_fidelity_permille: self.mean_multiplexed_state_fidelity_permille,
            mean_scheduling_fairness_permille: self.mean_scheduling_fairness_permille,
            mean_atmospheric_transmissivity_permille: self.mean_atmospheric_transmissivity_permille,
            mean_allocation_efficiency_permille: self.mean_allocation_efficiency_permille,
            mean_multiplexing_throughput_kpps: self.mean_multiplexing_throughput_kpps,
            mean_qos_bandwidth_availability_permille: self.mean_qos_bandwidth_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            flow_multiplexing_merkle_root: self.flow_multiplexing_merkle_root,
            scheduling_telemetry_digest: self.scheduling_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_hamx_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_hamx_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HamxFlowCalibrationEntry],
        telemetry: &[HamxFlowTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamxDescriptor, [u8; HAMX_FLOW_MULTIPLEXING_WIRE_LEN]), HamxCvFlowMultiplexingError>
    {
        let t0 = Instant::now();
        self.initialize_flow_multiplexing_mesh_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_scheduling_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    /// Verification of sealed descriptor.
    pub fn verify_descriptor_integrity(
        desc: &HamxDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<bool, HamxCvFlowMultiplexingError> {
        let raw = desc.to_wire_bytes();
        let parsed = HamxDescriptor::from_wire_bytes(&raw, auth_key)?;
        Ok(parsed == *desc)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage260_hamx_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<HamxDescriptor>(),
            HAMX_FLOW_MULTIPLEXING_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = HamxCvFlowMultiplexingEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_hamx_node(1),
            make_test_hamx_node(2),
            make_test_hamx_node(3),
            make_test_hamx_node(4),
        ];

        let telemetries = vec![
            HamxFlowTelemetryEntry {
                node_id: 1,
                multiplexed_state_fidelity_permille: 994,
                scheduling_fairness_permille: 992,
                propagation_delay_ns: 1500,
            },
            HamxFlowTelemetryEntry {
                node_id: 2,
                multiplexed_state_fidelity_permille: 995,
                scheduling_fairness_permille: 993,
                propagation_delay_ns: 1520,
            },
            HamxFlowTelemetryEntry {
                node_id: 3,
                multiplexed_state_fidelity_permille: 996,
                scheduling_fairness_permille: 994,
                propagation_delay_ns: 1510,
            },
            HamxFlowTelemetryEntry {
                node_id: 4,
                multiplexed_state_fidelity_permille: 997,
                scheduling_fairness_permille: 995,
                propagation_delay_ns: 1490,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hamx_lifecycle(
                PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), HAMX_FLOW_MULTIPLEXING_WIRE_LEN);
        assert_eq!(desc.magic, HAMX_FLOW_MULTIPLEXING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_flow_nodes_count, 4);

        let decoded = HamxDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                HamxDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage260_hamx_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = HamxCvFlowMultiplexingEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_hamx_node(1)];
        let telemetries = vec![HamxFlowTelemetryEntry {
            node_id: 1,
            multiplexed_state_fidelity_permille: 992,
            scheduling_fairness_permille: 990,
            propagation_delay_ns: 1500,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_hamx_lifecycle(
                    PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
                    &calibrations,
                    &telemetries,
                    &node,
                    &node,
                    6,
                )
                .is_err(),
            "Identical endpoints must be rejected"
        );

        let target = [0x44u8; 32];
        // Epoch regression check (requested 5 <= current 5)
        assert!(
            engine
                .execute_full_hamx_lifecycle(
                    PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
                    &calibrations,
                    &telemetries,
                    &node,
                    &target,
                    5,
                )
                .is_err(),
            "Non-monotonic epoch must be rejected"
        );
    }

    #[test]
    fn test_stage260_hamx_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_SPACE_GROUND_FLOW_MULTIPLEXING,
            PROFILE_DYNAMIC_ENTANGLEMENT_TRAFFIC_SCHEDULING,
            PROFILE_ATMOSPHERIC_BURST_BUFFER_ALLOCATION,
            PROFILE_TOPOLOGICAL_QOS_BANDWIDTH_RESERVATION,
        ];

        let calibrations = vec![make_test_hamx_node(10)];
        let telemetries = vec![HamxFlowTelemetryEntry {
            node_id: 10,
            multiplexed_state_fidelity_permille: 995,
            scheduling_fairness_permille: 992,
            propagation_delay_ns: 1530,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = HamxCvFlowMultiplexingEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamx_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = HamxDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
