#![forbid(unsafe_code)]
//! # Stage 254: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Teleportation Routing & Quantum Repeater Mesh Fabric (`HAAR`)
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
//! - ADR-485: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Teleportation Routing & Quantum Repeater Mesh Fabric (Stage 254)
//!
//! Conformance: CONF-236 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 254 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAAR" (0x48, 0x41, 0x41, 0x52).
pub const HAAR_ANYONIC_ROUTING_MAGIC: [u8; 4] = [0x48, 0x41, 0x41, 0x52];

/// Current Protocol Version for Stage 254.
pub const HAAR_ANYONIC_ROUTING_VERSION: u8 = 1;

/// Canonical wire length for Stage 254: strictly 240 bytes.
pub const HAAR_ANYONIC_ROUTING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAAR_ANYONIC_ROUTING_STR: &str = "HYPERII-V3-HAAR-ANYONIC-ROUTING-V1";

// ============================================================================
// STAGE 254 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Anyonic Repeater Relay Routing.
pub const PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING: u16 = 1;

/// Profile 2: Multi-Hop Constellation Anyonic Mesh Routing.
pub const PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING: u16 = 2;

/// Profile 3: Turbulence Adaptive Topological Rerouting.
pub const PROFILE_TURBULENCE_ADAPTIVE_TOPOLOGICAL_REROUTING: u16 = 3;

/// Profile 4: Ultra-Low-Latency Anyonic Quantum Teleportation Backbone.
pub const PROFILE_ULTRA_LOW_LATENCY_ANYONIC_QUANTUM_TELEPORTATION_BACKBONE: u16 = 4;

// ============================================================================
// STAGE 254 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAAR_ROUTING_CHANNEL_INITIALIZED: u8 = 0x01;
pub const FLAG_HAAR_ROUTING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAAR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAAR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAAR_STAGES: u8 = FLAG_HAAR_ROUTING_CHANNEL_INITIALIZED
    | FLAG_HAAR_ROUTING_TELEMETRY_RESOLVED
    | FLAG_HAAR_STATE_LATCHED
    | FLAG_HAAR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 254 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAAR_ROUTING_NODES: u32 = 1;
pub const MAX_HAAR_ROUTING_NODES: u32 = 1024;
pub const MIN_HAAR_TELEPORTED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAAR_TELEPORTED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAAR_REPEATER_BUFFER_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAAR_REPEATER_BUFFER_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAAR_CHANNEL_TRANSMISSIVITY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAAR_CHANNEL_TRANSMISSIVITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAAR_ROUTING_OVERHEAD_NS: u32 = 10;
pub const MAX_HAAR_ROUTING_OVERHEAD_NS: u32 = 5000;
pub const MIN_HAAR_ROUTING_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAAR_ROUTING_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAAR_MESH_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAAR_MESH_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAAR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic routing node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaarRouteCalibrationEntry {
    pub node_id: u32,
    pub channel_transmissivity_permille: u32,
    pub repeater_buffer_fidelity_permille: u32,
    pub atmospheric_strehl_ratio_permille: u32,
}

/// Telemetry entry for teleported state fidelity, routing overhead, and packet loss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaarRoutingTelemetryEntry {
    pub node_id: u32,
    pub teleported_state_fidelity_permille: u32,
    pub anyonic_routing_overhead_ns: u32,
    pub topological_packet_loss_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 254 HAAR Routing Fabric.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaarDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_routing_nodes_count: u32,
    pub mean_teleported_state_fidelity_permille: u32,
    pub mean_repeater_buffer_fidelity_permille: u32,
    pub mean_channel_transmissivity_permille: u32,
    pub mean_anyonic_routing_overhead_ns: u32,
    pub mean_topological_routing_throughput_kpps: u32,
    pub mean_mesh_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_routing_merkle_root: [u8; 32],
    pub routing_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HaarDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAAR_ANYONIC_ROUTING_WIRE_LEN] {
        let mut bytes = [0u8; HAAR_ANYONIC_ROUTING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_routing_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_teleported_state_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_repeater_buffer_fidelity_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_channel_transmissivity_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_anyonic_routing_overhead_ns.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_topological_routing_throughput_kpps.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_mesh_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.anyonic_routing_merkle_root);
        bytes[144..176].copy_from_slice(&self.routing_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HaarCvAnyonicRoutingError> {
        if bytes.len() != HAAR_ANYONIC_ROUTING_WIRE_LEN {
            return Err(HaarCvAnyonicRoutingError::InvalidWireLength {
                expected: HAAR_ANYONIC_ROUTING_WIRE_LEN,
                found: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAAR_ANYONIC_ROUTING_MAGIC {
            return Err(HaarCvAnyonicRoutingError::InvalidMagic {
                expected: HAAR_ANYONIC_ROUTING_MAGIC,
                found: magic,
            });
        }

        let version = bytes[4];
        if version != HAAR_ANYONIC_ROUTING_VERSION {
            return Err(HaarCvAnyonicRoutingError::UnsupportedVersion {
                expected: HAAR_ANYONIC_ROUTING_VERSION,
                found: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_HAAR_STAGES) != FLAG_ALL_HAAR_STAGES {
            return Err(HaarCvAnyonicRoutingError::IncompleteLifecycleFlags {
                flags,
                expected: FLAG_ALL_HAAR_STAGES,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HaarCvAnyonicRoutingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_routing_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_teleported_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_repeater_buffer_fidelity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_channel_transmissivity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_anyonic_routing_overhead_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_topological_routing_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mesh_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAAR_LATENCY_NS {
            return Err(HaarCvAnyonicRoutingError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HaarCvAnyonicRoutingError::EndpointIdentityCollision);
        }

        let mut anyonic_routing_merkle_root = [0u8; 32];
        anyonic_routing_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut routing_telemetry_digest = [0u8; 32];
        routing_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_haar_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HaarCvAnyonicRoutingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_routing_nodes_count,
            mean_teleported_state_fidelity_permille,
            mean_repeater_buffer_fidelity_permille,
            mean_channel_transmissivity_permille,
            mean_anyonic_routing_overhead_ns,
            mean_topological_routing_throughput_kpps,
            mean_mesh_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_routing_merkle_root,
            routing_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// Compile-time assertion: HaarDescriptor must be strictly 240 bytes.
const _: () = assert!(core::mem::size_of::<HaarDescriptor>() == HAAR_ANYONIC_ROUTING_WIRE_LEN);

// ============================================================================
// STAGE 254 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_haar_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAAR_ANYONIC_ROUTING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAAR_ANYONIC_ROUTING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_haar_merkle_root(entries: &[HaarRouteCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.channel_transmissivity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.repeater_buffer_fidelity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&e.atmospheric_strehl_ratio_permille.to_le_bytes());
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

pub fn make_test_haar_node(id: u32) -> HaarRouteCalibrationEntry {
    HaarRouteCalibrationEntry {
        node_id: id,
        channel_transmissivity_permille: 550 + (id % 12) * 25,
        repeater_buffer_fidelity_permille: 920 + (id % 8) * 8,
        atmospheric_strehl_ratio_permille: 840 + (id % 10) * 12,
    }
}

// ============================================================================
// STAGE 254 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaarCvAnyonicRoutingError {
    InvalidMagic {
        expected: [u8; 4],
        found: [u8; 4],
    },
    UnsupportedVersion {
        expected: u8,
        found: u8,
    },
    InvalidWireLength {
        expected: usize,
        found: usize,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    RoutingNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    ChannelTransmissivityOutOfBounds {
        transmissivity_permille: u32,
    },
    RepeaterBufferFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    TeleportedStateFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    RoutingOverheadOutOfBounds {
        overhead_ns: u32,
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
    IncompleteLifecycleFlags {
        flags: u8,
        expected: u8,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for HaarCvAnyonicRoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, found } => {
                write!(f, "Invalid magic: expected {expected:?}, found {found:?}")
            }
            Self::UnsupportedVersion { expected, found } => {
                write!(f, "Unsupported version: expected {expected}, found {found}")
            }
            Self::InvalidWireLength { expected, found } => {
                write!(f, "Invalid wire length: expected {expected}, found {found}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile ID: {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Empty calibration entries provided"),
            Self::EmptyTelemetryEntries => write!(f, "Empty telemetry entries provided"),
            Self::RoutingNodesOutOfBounds { count } => {
                write!(f, "Routing nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::ChannelTransmissivityOutOfBounds {
                transmissivity_permille,
            } => {
                write!(
                    f,
                    "Channel transmissivity {transmissivity_permille} out of bounds"
                )
            }
            Self::RepeaterBufferFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Repeater buffer fidelity {fidelity_permille} out of bounds"
                )
            }
            Self::TeleportedStateFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Teleported state fidelity {fidelity_permille} out of bounds"
                )
            }
            Self::RoutingOverheadOutOfBounds { overhead_ns } => {
                write!(f, "Routing overhead {overhead_ns} ns out of bounds")
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: next {next} <= current {current}")
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Origin and destination endpoints are identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency {latency_ns} ns exceeded budget")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::IncompleteLifecycleFlags { flags, expected } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: {flags:#04x}, expected {expected:#04x}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(f, "Invalid lifecycle order: requires flag {required:#04x}, current {current:#04x}")
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry count: calibration has {calibration_count}, telemetry has {telemetry_count}"
                )
            }
        }
    }
}

impl std::error::Error for HaarCvAnyonicRoutingError {}

// ============================================================================
// STAGE 254 ENGINE IMPLEMENTATION
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Teleportation Routing & Quantum Repeater Mesh Fabric Engine.
#[derive(Debug, Clone)]
pub struct HaarCvAnyonicRoutingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_routing_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_routing_merkle_root: [u8; 32],
    pub routing_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_teleported_state_fidelity_permille: u32,
    pub mean_repeater_buffer_fidelity_permille: u32,
    pub mean_channel_transmissivity_permille: u32,
    pub mean_anyonic_routing_overhead_ns: u32,
    pub mean_topological_routing_throughput_kpps: u32,
    pub mean_mesh_availability_permille: u32,
}

impl HaarCvAnyonicRoutingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING,
            evaluated_routing_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_routing_merkle_root: [0u8; 32],
            routing_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_teleported_state_fidelity_permille: 970,
            mean_repeater_buffer_fidelity_permille: 950,
            mean_channel_transmissivity_permille: 750,
            mean_anyonic_routing_overhead_ns: 120,
            mean_topological_routing_throughput_kpps: 2000,
            mean_mesh_availability_permille: 990,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize anyonic routing mesh and calibration.
    pub fn initialize_routing_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HaarRouteCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HaarCvAnyonicRoutingError> {
        if !(PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING
            ..=PROFILE_ULTRA_LOW_LATENCY_ANYONIC_QUANTUM_TELEPORTATION_BACKBONE)
            .contains(&profile_id)
        {
            return Err(HaarCvAnyonicRoutingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HaarCvAnyonicRoutingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAAR_ROUTING_NODES..=MAX_HAAR_ROUTING_NODES).contains(&count) {
            return Err(HaarCvAnyonicRoutingError::RoutingNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HaarCvAnyonicRoutingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_routing_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_trans = 0u64;
        let mut sum_buf = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(HaarCvAnyonicRoutingError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_HAAR_CHANNEL_TRANSMISSIVITY_PERMILLE
                ..=MAX_HAAR_CHANNEL_TRANSMISSIVITY_PERMILLE)
                .contains(&e.channel_transmissivity_permille)
            {
                return Err(
                    HaarCvAnyonicRoutingError::ChannelTransmissivityOutOfBounds {
                        transmissivity_permille: e.channel_transmissivity_permille,
                    },
                );
            }
            if !(MIN_HAAR_REPEATER_BUFFER_FIDELITY_PERMILLE
                ..=MAX_HAAR_REPEATER_BUFFER_FIDELITY_PERMILLE)
                .contains(&e.repeater_buffer_fidelity_permille)
            {
                return Err(
                    HaarCvAnyonicRoutingError::RepeaterBufferFidelityOutOfBounds {
                        fidelity_permille: e.repeater_buffer_fidelity_permille,
                    },
                );
            }

            sum_trans += e.channel_transmissivity_permille as u64;
            sum_buf += e.repeater_buffer_fidelity_permille as u64;
        }

        let n = entries.len() as u64;
        self.mean_channel_transmissivity_permille = (sum_trans / n) as u32;
        self.mean_repeater_buffer_fidelity_permille = (sum_buf / n) as u32;

        match profile_id {
            PROFILE_SPACE_GROUND_ANYONIC_REPEATER_RELAY_ROUTING => {
                self.mean_topological_routing_throughput_kpps = 1800;
                self.mean_mesh_availability_permille = 988;
            }
            PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING => {
                self.mean_topological_routing_throughput_kpps = 3200;
                self.mean_mesh_availability_permille = 992;
            }
            PROFILE_TURBULENCE_ADAPTIVE_TOPOLOGICAL_REROUTING => {
                self.mean_topological_routing_throughput_kpps = 2400;
                self.mean_mesh_availability_permille = 985;
            }
            PROFILE_ULTRA_LOW_LATENCY_ANYONIC_QUANTUM_TELEPORTATION_BACKBONE => {
                self.mean_topological_routing_throughput_kpps = 4800;
                self.mean_mesh_availability_permille = 997;
            }
            _ => {
                self.mean_topological_routing_throughput_kpps = 1500;
                self.mean_mesh_availability_permille = 950;
            }
        }

        let root = compute_haar_merkle_root(entries);
        self.anyonic_routing_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAAR_ROUTING_CHANNEL_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce routing telemetry and overhead resolution.
    pub fn resolve_routing_telemetry(
        &mut self,
        telemetry: &[HaarRoutingTelemetryEntry],
    ) -> Result<[u8; 32], HaarCvAnyonicRoutingError> {
        if (self.lifecycle_flags & FLAG_HAAR_ROUTING_CHANNEL_INITIALIZED) == 0 {
            return Err(HaarCvAnyonicRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAAR_ROUTING_CHANNEL_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HaarCvAnyonicRoutingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_routing_nodes {
            return Err(HaarCvAnyonicRoutingError::MismatchedEntryCount {
                calibration_count: self.evaluated_routing_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_ovh = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(HaarCvAnyonicRoutingError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_HAAR_TELEPORTED_STATE_FIDELITY_PERMILLE
                ..=MAX_HAAR_TELEPORTED_STATE_FIDELITY_PERMILLE)
                .contains(&t.teleported_state_fidelity_permille)
            {
                return Err(
                    HaarCvAnyonicRoutingError::TeleportedStateFidelityOutOfBounds {
                        fidelity_permille: t.teleported_state_fidelity_permille,
                    },
                );
            }
            if !(MIN_HAAR_ROUTING_OVERHEAD_NS..=MAX_HAAR_ROUTING_OVERHEAD_NS)
                .contains(&t.anyonic_routing_overhead_ns)
            {
                return Err(HaarCvAnyonicRoutingError::RoutingOverheadOutOfBounds {
                    overhead_ns: t.anyonic_routing_overhead_ns,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.teleported_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.anyonic_routing_overhead_ns.to_le_bytes());
            buf[12..16].copy_from_slice(&t.topological_packet_loss_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.teleported_state_fidelity_permille as u64;
            sum_ovh += t.anyonic_routing_overhead_ns as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_teleported_state_fidelity_permille = (sum_fid / n) as u32;
        self.mean_anyonic_routing_overhead_ns = (sum_ovh / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.routing_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAAR_ROUTING_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HaarDescriptor, [u8; HAAR_ANYONIC_ROUTING_WIRE_LEN]), HaarCvAnyonicRoutingError>
    {
        if (self.lifecycle_flags & FLAG_HAAR_ROUTING_TELEMETRY_RESOLVED) == 0 {
            return Err(HaarCvAnyonicRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAAR_ROUTING_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HaarCvAnyonicRoutingError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAAR_LATENCY_NS {
            return Err(HaarCvAnyonicRoutingError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAAR_STATE_LATCHED | FLAG_HAAR_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and teleported fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.anyonic_routing_merkle_root);
        state_buf[36..68].copy_from_slice(&self.routing_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_teleported_state_fidelity_permille.to_le_bytes());
        let latched_root = blake3_hash(&state_buf);

        let mut desc = HaarDescriptor {
            magic: HAAR_ANYONIC_ROUTING_MAGIC,
            version: HAAR_ANYONIC_ROUTING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_routing_nodes_count: self.evaluated_routing_nodes,
            mean_teleported_state_fidelity_permille: self.mean_teleported_state_fidelity_permille,
            mean_repeater_buffer_fidelity_permille: self.mean_repeater_buffer_fidelity_permille,
            mean_channel_transmissivity_permille: self.mean_channel_transmissivity_permille,
            mean_anyonic_routing_overhead_ns: self.mean_anyonic_routing_overhead_ns,
            mean_topological_routing_throughput_kpps: self.mean_topological_routing_throughput_kpps,
            mean_mesh_availability_permille: self.mean_mesh_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_routing_merkle_root: self.anyonic_routing_merkle_root,
            routing_telemetry_digest: self.routing_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_haar_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_haar_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HaarRouteCalibrationEntry],
        telemetry: &[HaarRoutingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HaarDescriptor, [u8; HAAR_ANYONIC_ROUTING_WIRE_LEN]), HaarCvAnyonicRoutingError>
    {
        let t0 = Instant::now();
        self.initialize_routing_mesh_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_routing_telemetry(telemetry)?;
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

    fn sample_calibrations(count: usize) -> Vec<HaarRouteCalibrationEntry> {
        (0..count)
            .map(|i| make_test_haar_node(i as u32 + 1))
            .collect()
    }

    fn sample_telemetries(count: usize) -> Vec<HaarRoutingTelemetryEntry> {
        (0..count)
            .map(|i| HaarRoutingTelemetryEntry {
                node_id: i as u32 + 1,
                teleported_state_fidelity_permille: 970 + (i as u32 % 5) * 5,
                anyonic_routing_overhead_ns: 80 + (i as u32 % 8) * 10,
                topological_packet_loss_permille: 5 + (i as u32 % 6) * 2,
            })
            .collect()
    }

    #[test]
    fn test_haar_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<HaarDescriptor>(),
            HAAR_ANYONIC_ROUTING_WIRE_LEN
        );
        assert_eq!(HAAR_ANYONIC_ROUTING_WIRE_LEN, 240);
    }

    #[test]
    fn test_haar_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x42u8; 32];
        let mut engine = HaarCvAnyonicRoutingEngine::new(0).with_auth_key(auth_key);
        let calibs = sample_calibrations(8);
        let telems = sample_telemetries(8);
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_haar_lifecycle(
                PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING,
                &calibs,
                &telems,
                &tx,
                &rx,
                1,
            )
            .expect("HAAR lifecycle failed");

        assert_eq!(desc.magic, HAAR_ANYONIC_ROUTING_MAGIC);
        assert_eq!(desc.version, HAAR_ANYONIC_ROUTING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAAR_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_MULTI_HOP_CONSTELLATION_ANYONIC_MESH_ROUTING
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_routing_nodes_count, 8);
        assert_eq!(wire.len(), HAAR_ANYONIC_ROUTING_WIRE_LEN);

        let decoded = HaarDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("HAAR wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_haar_tamper_rejection() {
        let auth_key = [0x77u8; 32];
        let mut engine = HaarCvAnyonicRoutingEngine::new(10).with_auth_key(auth_key);
        let calibs = sample_calibrations(4);
        let telems = sample_telemetries(4);
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let (_desc, mut wire) = engine
            .execute_full_haar_lifecycle(
                PROFILE_TURBULENCE_ADAPTIVE_TOPOLOGICAL_REROUTING,
                &calibs,
                &telems,
                &tx,
                &rx,
                11,
            )
            .expect("HAAR lifecycle failed");

        // Tampering at offset 16 (metrics)
        wire[16] ^= 0xFF;
        let res = HaarDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(matches!(
            res,
            Err(HaarCvAnyonicRoutingError::MacVerificationFailed)
        ));
    }
}
