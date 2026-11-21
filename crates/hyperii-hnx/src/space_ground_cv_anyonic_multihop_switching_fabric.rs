#![forbid(unsafe_code)]
//! # Stage 258: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Routing Switching & Mesh Memory Routing Fabric (`HAMS`)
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
//! - ADR-489: Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Routing Switching & Mesh Memory Routing Fabric (Stage 258)
//!
//! Conformance: CONF-240 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 258 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMS" (0x48, 0x41, 0x4D, 0x53).
pub const HAMS_MULTI_HOP_SWITCHING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x53];

/// Current Protocol Version for Stage 258.
pub const HAMS_MULTI_HOP_SWITCHING_VERSION: u8 = 1;

/// Canonical wire length for Stage 258: strictly 240 bytes.
pub const HAMS_MULTI_HOP_SWITCHING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMS_MULTI_HOP_SWITCHING_STR: &str = "HYPERII-V3-HAMS-MULTI-HOP-SWITCHING-V1";

// ============================================================================
// STAGE 258 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Multi-Hop Entanglement Switching Relay.
pub const PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING: u16 = 1;

/// Profile 2: Orbital Constellation Anyonic Cross-Connect Switching Fabric.
pub const PROFILE_ORBITAL_CONSTELLATION_ANYONIC_CROSS_CONNECT: u16 = 2;

/// Profile 3: Dynamic Atmospheric Route Reconfiguration Relay.
pub const PROFILE_DYNAMIC_ATMOSPHERIC_ROUTE_RECONFIGURATION: u16 = 3;

/// Profile 4: Heterogeneous Continuous-Variable Memory Mesh Routing Engine.
pub const PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING: u16 = 4;

// ============================================================================
// STAGE 258 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMS_SWITCHING_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMS_SWITCHING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMS_STAGES: u8 = FLAG_HAMS_SWITCHING_MESH_INITIALIZED
    | FLAG_HAMS_SWITCHING_TELEMETRY_RESOLVED
    | FLAG_HAMS_STATE_LATCHED
    | FLAG_HAMS_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 258 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMS_SWITCH_NODES: u32 = 1;
pub const MAX_HAMS_SWITCH_NODES: u32 = 1024;
pub const MIN_HAMS_SWITCHED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMS_SWITCHED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMS_CROSS_CONNECT_ISOLATION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMS_CROSS_CONNECT_ISOLATION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMS_CHANNEL_TRANSMISSIVITY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMS_CHANNEL_TRANSMISSIVITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMS_SWITCHING_EFFICIENCY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMS_SWITCHING_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMS_SWITCHING_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAMS_SWITCHING_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAMS_ROUTE_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMS_ROUTE_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMS_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single space-ground anyonic switching node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamsSwitchCalibrationEntry {
    pub node_id: u32,
    pub channel_transmissivity_permille: u32,
    pub switching_efficiency_permille: u32,
    pub memory_coherence_us: u32,
}

/// Telemetry entry for switched state fidelity, cross-connect isolation, and propagation delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamsSwitchTelemetryEntry {
    pub node_id: u32,
    pub switched_state_fidelity_permille: u32,
    pub cross_connect_isolation_permille: u32,
    pub multi_hop_propagation_delay_ns: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamsDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_switch_nodes_count: u32,
    pub mean_switched_state_fidelity_permille: u32,
    pub mean_cross_connect_isolation_permille: u32,
    pub mean_channel_transmissivity_permille: u32,
    pub mean_switching_efficiency_permille: u32,
    pub mean_switching_throughput_kpps: u32,
    pub mean_mesh_route_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_switching_merkle_root: [u8; 32],
    pub switching_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamsDescriptor>() == HAMS_MULTI_HOP_SWITCHING_WIRE_LEN);

impl HamsDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMS_MULTI_HOP_SWITCHING_WIRE_LEN] {
        let mut out = [0u8; HAMS_MULTI_HOP_SWITCHING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_switch_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_switched_state_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_cross_connect_isolation_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_channel_transmissivity_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_switching_efficiency_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_switching_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_mesh_route_availability_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.anyonic_switching_merkle_root);
        out[144..176].copy_from_slice(&self.switching_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAMS_MULTI_HOP_SWITCHING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamsCvMultiHopSwitchingError> {
        if bytes[0..4] != HAMS_MULTI_HOP_SWITCHING_MAGIC {
            return Err(HamsCvMultiHopSwitchingError::MagicMismatch {
                expected: HAMS_MULTI_HOP_SWITCHING_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != HAMS_MULTI_HOP_SWITCHING_VERSION {
            return Err(HamsCvMultiHopSwitchingError::VersionMismatch {
                expected: HAMS_MULTI_HOP_SWITCHING_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_hams_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(HamsCvMultiHopSwitchingError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_switch_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_switched_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_cross_connect_isolation_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_channel_transmissivity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_switching_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_switching_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mesh_route_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut anyonic_switching_merkle_root = [0u8; 32];
        anyonic_switching_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut switching_telemetry_digest = [0u8; 32];
        switching_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_switch_nodes_count,
            mean_switched_state_fidelity_permille,
            mean_cross_connect_isolation_permille,
            mean_channel_transmissivity_permille,
            mean_switching_efficiency_permille,
            mean_switching_throughput_kpps,
            mean_mesh_route_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_switching_merkle_root,
            switching_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_hams_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAMS_MULTI_HOP_SWITCHING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAMS_MULTI_HOP_SWITCHING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hams_merkle_root(entries: &[HamsSwitchCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.channel_transmissivity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.switching_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&e.memory_coherence_us.to_le_bytes());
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

pub fn make_test_hams_node(id: u32) -> HamsSwitchCalibrationEntry {
    HamsSwitchCalibrationEntry {
        node_id: id,
        channel_transmissivity_permille: 950 + (id % 40),
        switching_efficiency_permille: 960 + (id % 30),
        memory_coherence_us: 2000 + (id % 20) * 50,
    }
}

// ============================================================================
// STAGE 258 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamsCvMultiHopSwitchingError {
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
    SwitchNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    ChannelTransmissivityOutOfBounds {
        transmissivity_permille: u32,
    },
    SwitchingEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    SwitchedStateFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    CrossConnectIsolationOutOfBounds {
        isolation_permille: u32,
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

impl fmt::Display for HamsCvMultiHopSwitchingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "HAMS magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "HAMS version mismatch: expected {expected}, got {actual}")
            }
            Self::MacVerificationFailed => write!(f, "HAMS Keyed BLAKE3 MAC verification failed"),
            Self::InvalidProfileId { profile_id } => write!(f, "Invalid HAMS profile ID: {profile_id}"),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::SwitchNodesOutOfBounds { count } => {
                write!(f, "Switch nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::ChannelTransmissivityOutOfBounds { transmissivity_permille } => {
                write!(f, "Channel transmissivity {transmissivity_permille}‰ out of bounds")
            }
            Self::SwitchingEfficiencyOutOfBounds { efficiency_permille } => {
                write!(f, "Switching efficiency {efficiency_permille}‰ out of bounds")
            }
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => write!(
                f,
                "Entry count mismatch: {calibration_count} calibrations vs {telemetry_count} telemetries"
            ),
            Self::SwitchedStateFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Switched state fidelity {fidelity_permille}‰ out of bounds")
            }
            Self::CrossConnectIsolationOutOfBounds { isolation_permille } => {
                write!(f, "Cross-connect isolation {isolation_permille}‰ out of bounds")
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

impl std::error::Error for HamsCvMultiHopSwitchingError {}

// ============================================================================
// STAGE 258 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Routing Switching & Mesh Memory Routing Fabric Engine.
#[derive(Debug, Clone)]
pub struct HamsCvMultiHopSwitchingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_switch_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_switching_merkle_root: [u8; 32],
    pub switching_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_switched_state_fidelity_permille: u32,
    pub mean_cross_connect_isolation_permille: u32,
    pub mean_channel_transmissivity_permille: u32,
    pub mean_switching_efficiency_permille: u32,
    pub mean_switching_throughput_kpps: u32,
    pub mean_mesh_route_availability_permille: u32,
}

impl HamsCvMultiHopSwitchingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
            evaluated_switch_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_switching_merkle_root: [0u8; 32],
            switching_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_switched_state_fidelity_permille: 0,
            mean_cross_connect_isolation_permille: 0,
            mean_channel_transmissivity_permille: 0,
            mean_switching_efficiency_permille: 0,
            mean_switching_throughput_kpps: 0,
            mean_mesh_route_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize multi-hop switching mesh and calibration.
    pub fn initialize_multi_hop_switching_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HamsSwitchCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamsCvMultiHopSwitchingError> {
        if !(PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING
            ..=PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING)
            .contains(&profile_id)
        {
            return Err(HamsCvMultiHopSwitchingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HamsCvMultiHopSwitchingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAMS_SWITCH_NODES..=MAX_HAMS_SWITCH_NODES).contains(&count) {
            return Err(HamsCvMultiHopSwitchingError::SwitchNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HamsCvMultiHopSwitchingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_switch_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_trans = 0u64;
        let mut sum_eff = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(HamsCvMultiHopSwitchingError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_HAMS_CHANNEL_TRANSMISSIVITY_PERMILLE
                ..=MAX_HAMS_CHANNEL_TRANSMISSIVITY_PERMILLE)
                .contains(&e.channel_transmissivity_permille)
            {
                return Err(
                    HamsCvMultiHopSwitchingError::ChannelTransmissivityOutOfBounds {
                        transmissivity_permille: e.channel_transmissivity_permille,
                    },
                );
            }
            if !(MIN_HAMS_SWITCHING_EFFICIENCY_PERMILLE..=MAX_HAMS_SWITCHING_EFFICIENCY_PERMILLE)
                .contains(&e.switching_efficiency_permille)
            {
                return Err(
                    HamsCvMultiHopSwitchingError::SwitchingEfficiencyOutOfBounds {
                        efficiency_permille: e.switching_efficiency_permille,
                    },
                );
            }

            sum_trans += e.channel_transmissivity_permille as u64;
            sum_eff += e.switching_efficiency_permille as u64;
        }

        let n = entries.len() as u64;
        self.mean_channel_transmissivity_permille = (sum_trans / n) as u32;
        self.mean_switching_efficiency_permille = (sum_eff / n) as u32;

        match profile_id {
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING => {
                self.mean_switching_throughput_kpps = 2400;
                self.mean_mesh_route_availability_permille = 989;
            }
            PROFILE_ORBITAL_CONSTELLATION_ANYONIC_CROSS_CONNECT => {
                self.mean_switching_throughput_kpps = 4200;
                self.mean_mesh_route_availability_permille = 994;
            }
            PROFILE_DYNAMIC_ATMOSPHERIC_ROUTE_RECONFIGURATION => {
                self.mean_switching_throughput_kpps = 2900;
                self.mean_mesh_route_availability_permille = 987;
            }
            PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING => {
                self.mean_switching_throughput_kpps = 5800;
                self.mean_mesh_route_availability_permille = 996;
            }
            _ => unreachable!(),
        }

        let merkle_root = compute_hams_merkle_root(entries);
        self.anyonic_switching_merkle_root = merkle_root;
        self.lifecycle_flags |= FLAG_HAMS_SWITCHING_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Transduce multi-hop switching telemetry and cross-connect resolution.
    pub fn resolve_multi_hop_switching_telemetry(
        &mut self,
        telemetry: &[HamsSwitchTelemetryEntry],
    ) -> Result<[u8; 32], HamsCvMultiHopSwitchingError> {
        if (self.lifecycle_flags & FLAG_HAMS_SWITCHING_MESH_INITIALIZED) == 0 {
            return Err(HamsCvMultiHopSwitchingError::InvalidLifecycleOrder {
                required: FLAG_HAMS_SWITCHING_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HamsCvMultiHopSwitchingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_switch_nodes {
            return Err(HamsCvMultiHopSwitchingError::MismatchedEntryCount {
                calibration_count: self.evaluated_switch_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_iso = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(HamsCvMultiHopSwitchingError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_HAMS_SWITCHED_STATE_FIDELITY_PERMILLE
                ..=MAX_HAMS_SWITCHED_STATE_FIDELITY_PERMILLE)
                .contains(&t.switched_state_fidelity_permille)
            {
                return Err(
                    HamsCvMultiHopSwitchingError::SwitchedStateFidelityOutOfBounds {
                        fidelity_permille: t.switched_state_fidelity_permille,
                    },
                );
            }
            if !(MIN_HAMS_CROSS_CONNECT_ISOLATION_PERMILLE
                ..=MAX_HAMS_CROSS_CONNECT_ISOLATION_PERMILLE)
                .contains(&t.cross_connect_isolation_permille)
            {
                return Err(
                    HamsCvMultiHopSwitchingError::CrossConnectIsolationOutOfBounds {
                        isolation_permille: t.cross_connect_isolation_permille,
                    },
                );
            }

            sum_fid += t.switched_state_fidelity_permille as u64;
            sum_iso += t.cross_connect_isolation_permille as u64;

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.switched_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.cross_connect_isolation_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.multi_hop_propagation_delay_ns.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);
        }

        let n = telemetry.len() as u64;
        self.mean_switched_state_fidelity_permille = (sum_fid / n) as u32;
        self.mean_cross_connect_isolation_permille = (sum_iso / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.switching_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMS_SWITCHING_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HamsDescriptor, [u8; HAMS_MULTI_HOP_SWITCHING_WIRE_LEN]),
        HamsCvMultiHopSwitchingError,
    > {
        let required =
            FLAG_HAMS_SWITCHING_MESH_INITIALIZED | FLAG_HAMS_SWITCHING_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamsCvMultiHopSwitchingError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamsCvMultiHopSwitchingError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_HAMS_LATENCY_NS {
            return Err(
                HamsCvMultiHopSwitchingError::ExecutionLatencyBudgetExceeded {
                    latency_ns,
                    max_budget_ns: MAX_HAMS_LATENCY_NS,
                },
            );
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAMS_STATE_LATCHED | FLAG_HAMS_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.anyonic_switching_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.switching_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80]
            .copy_from_slice(&self.mean_switched_state_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = HamsDescriptor {
            magic: HAMS_MULTI_HOP_SWITCHING_MAGIC,
            version: HAMS_MULTI_HOP_SWITCHING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_switch_nodes_count: self.evaluated_switch_nodes,
            mean_switched_state_fidelity_permille: self.mean_switched_state_fidelity_permille,
            mean_cross_connect_isolation_permille: self.mean_cross_connect_isolation_permille,
            mean_channel_transmissivity_permille: self.mean_channel_transmissivity_permille,
            mean_switching_efficiency_permille: self.mean_switching_efficiency_permille,
            mean_switching_throughput_kpps: self.mean_switching_throughput_kpps,
            mean_mesh_route_availability_permille: self.mean_mesh_route_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_switching_merkle_root: self.anyonic_switching_merkle_root,
            switching_telemetry_digest: self.switching_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_hams_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_hams_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HamsSwitchCalibrationEntry],
        telemetry: &[HamsSwitchTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HamsDescriptor, [u8; HAMS_MULTI_HOP_SWITCHING_WIRE_LEN]),
        HamsCvMultiHopSwitchingError,
    > {
        let t0 = Instant::now();
        self.initialize_multi_hop_switching_mesh_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_multi_hop_switching_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage258_hams_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<HamsDescriptor>(),
            HAMS_MULTI_HOP_SWITCHING_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = HamsCvMultiHopSwitchingEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_hams_node(1),
            make_test_hams_node(2),
            make_test_hams_node(3),
            make_test_hams_node(4),
        ];

        let telemetries = vec![
            HamsSwitchTelemetryEntry {
                node_id: 1,
                switched_state_fidelity_permille: 994,
                cross_connect_isolation_permille: 991,
                multi_hop_propagation_delay_ns: 25,
            },
            HamsSwitchTelemetryEntry {
                node_id: 2,
                switched_state_fidelity_permille: 995,
                cross_connect_isolation_permille: 992,
                multi_hop_propagation_delay_ns: 26,
            },
            HamsSwitchTelemetryEntry {
                node_id: 3,
                switched_state_fidelity_permille: 996,
                cross_connect_isolation_permille: 993,
                multi_hop_propagation_delay_ns: 27,
            },
            HamsSwitchTelemetryEntry {
                node_id: 4,
                switched_state_fidelity_permille: 997,
                cross_connect_isolation_permille: 994,
                multi_hop_propagation_delay_ns: 28,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hams_lifecycle(
                PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), HAMS_MULTI_HOP_SWITCHING_WIRE_LEN);
        assert_eq!(desc.magic, HAMS_MULTI_HOP_SWITCHING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_switch_nodes_count, 4);

        let decoded = HamsDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                HamsDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage258_hams_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = HamsCvMultiHopSwitchingEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_hams_node(1)];
        let telemetries = vec![HamsSwitchTelemetryEntry {
            node_id: 1,
            switched_state_fidelity_permille: 992,
            cross_connect_isolation_permille: 990,
            multi_hop_propagation_delay_ns: 20,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_hams_lifecycle(
                    PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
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
                .execute_full_hams_lifecycle(
                    PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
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
    fn test_stage258_hams_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_SWITCHING,
            PROFILE_ORBITAL_CONSTELLATION_ANYONIC_CROSS_CONNECT,
            PROFILE_DYNAMIC_ATMOSPHERIC_ROUTE_RECONFIGURATION,
            PROFILE_HETEROGENEOUS_CV_MEMORY_MESH_ROUTING,
        ];

        let calibrations = vec![make_test_hams_node(10)];
        let telemetries = vec![HamsSwitchTelemetryEntry {
            node_id: 10,
            switched_state_fidelity_permille: 995,
            cross_connect_isolation_permille: 992,
            multi_hop_propagation_delay_ns: 18,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = HamsCvMultiHopSwitchingEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hams_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = HamsDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
