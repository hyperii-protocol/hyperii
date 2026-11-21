#![forbid(unsafe_code)]
//! # Stage 256: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Purification Swapping & Distributed Quantum Memory Mesh Fabric (`HAMP`)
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
//! - ADR-487: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Purification Swapping & Distributed Quantum Memory Mesh Fabric (Stage 256)
//!
//! Conformance: CONF-238 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 256 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMP" (0x48, 0x41, 0x4D, 0x50).
pub const HAMP_MULTI_HOP_PURIFICATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x50];

/// Current Protocol Version for Stage 256.
pub const HAMP_MULTI_HOP_PURIFICATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 256: strictly 240 bytes.
pub const HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMP_MULTI_HOP_PURIFICATION_STR: &str =
    "HYPERII-V3-HAMP-MULTI-HOP-PURIFICATION-V1";

// ============================================================================
// STAGE 256 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Multi-Hop Entanglement Purification & Swapping Relay.
pub const PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION: u16 = 1;

/// Profile 2: Orbital Constellation Topological Swapping Mesh Fabric.
pub const PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING: u16 = 2;

/// Profile 3: Dynamic Atmospheric Decoherence Mitigation Relay.
pub const PROFILE_DYNAMIC_ATMOSPHERIC_DECOHERENCE_MITIGATION: u16 = 3;

/// Profile 4: Cross-Domain Distributed Quantum Memory Mesh Fabric.
pub const PROFILE_CROSS_DOMAIN_DISTRIBUTED_QUANTUM_MEMORY_MESH: u16 = 4;

// ============================================================================
// STAGE 256 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMP_MULTI_HOP_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMP_MULTI_HOP_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMP_STAGES: u8 = FLAG_HAMP_MULTI_HOP_INITIALIZED
    | FLAG_HAMP_MULTI_HOP_TELEMETRY_RESOLVED
    | FLAG_HAMP_STATE_LATCHED
    | FLAG_HAMP_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 256 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMP_HOP_NODES: u32 = 1;
pub const MAX_HAMP_HOP_NODES: u32 = 1024;
pub const MIN_HAMP_PURIFIED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMP_PURIFIED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMP_SWAPPING_SUCCESS_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMP_SWAPPING_SUCCESS_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMP_LINK_TRANSMISSIVITY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMP_LINK_TRANSMISSIVITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMP_PURIFICATION_EFFICIENCY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMP_PURIFICATION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMP_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAMP_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAMP_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMP_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMP_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single multi-hop quantum repeater node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HampMultiHopCalibrationEntry {
    pub node_id: u32,
    pub link_transmissivity_permille: u32,
    pub purification_efficiency_permille: u32,
    pub memory_coherence_us: u32,
}

/// Telemetry entry for purified state fidelity, swapping success, and propagation delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HampMultiHopTelemetryEntry {
    pub node_id: u32,
    pub purified_state_fidelity_permille: u32,
    pub swapping_success_permille: u32,
    pub multi_hop_propagation_delay_ns: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 256 HAMP Multi-Hop Purification Fabric.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HampDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_hop_nodes_count: u32,
    pub mean_purified_state_fidelity_permille: u32,
    pub mean_swapping_success_permille: u32,
    pub mean_link_transmissivity_permille: u32,
    pub mean_purification_efficiency_permille: u32,
    pub mean_multi_hop_throughput_kpps: u32,
    pub mean_mesh_entanglement_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_multi_hop_merkle_root: [u8; 32],
    pub multi_hop_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HampDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN] {
        let mut bytes = [0u8; HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_hop_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_purified_state_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_swapping_success_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_link_transmissivity_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_purification_efficiency_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_multi_hop_throughput_kpps.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_mesh_entanglement_availability_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.anyonic_multi_hop_merkle_root);
        bytes[144..176].copy_from_slice(&self.multi_hop_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HampCvMultiHopPurificationError> {
        if bytes.len() != HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN {
            return Err(HampCvMultiHopPurificationError::InvalidWireLength {
                expected: HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN,
                found: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMP_MULTI_HOP_PURIFICATION_MAGIC {
            return Err(HampCvMultiHopPurificationError::InvalidMagic {
                expected: HAMP_MULTI_HOP_PURIFICATION_MAGIC,
                found: magic,
            });
        }

        let version = bytes[4];
        if version != HAMP_MULTI_HOP_PURIFICATION_VERSION {
            return Err(HampCvMultiHopPurificationError::UnsupportedVersion {
                expected: HAMP_MULTI_HOP_PURIFICATION_VERSION,
                found: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_HAMP_STAGES) != FLAG_ALL_HAMP_STAGES {
            return Err(HampCvMultiHopPurificationError::IncompleteLifecycleFlags {
                flags,
                expected: FLAG_ALL_HAMP_STAGES,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HampCvMultiHopPurificationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_hop_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_purified_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_swapping_success_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_link_transmissivity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_purification_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_multi_hop_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mesh_entanglement_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAMP_LATENCY_NS {
            return Err(HampCvMultiHopPurificationError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HampCvMultiHopPurificationError::EndpointIdentityCollision);
        }

        let mut anyonic_multi_hop_merkle_root = [0u8; 32];
        anyonic_multi_hop_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut multi_hop_telemetry_digest = [0u8; 32];
        multi_hop_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hamp_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HampCvMultiHopPurificationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_hop_nodes_count,
            mean_purified_state_fidelity_permille,
            mean_swapping_success_permille,
            mean_link_transmissivity_permille,
            mean_purification_efficiency_permille,
            mean_multi_hop_throughput_kpps,
            mean_mesh_entanglement_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_multi_hop_merkle_root,
            multi_hop_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// Compile-time assertion: HampDescriptor must be strictly 240 bytes.
const _: () =
    assert!(core::mem::size_of::<HampDescriptor>() == HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN);

// ============================================================================
// STAGE 256 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_hamp_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed =
        Vec::with_capacity(DOMAIN_HAMP_MULTI_HOP_PURIFICATION_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAMP_MULTI_HOP_PURIFICATION_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hamp_merkle_root(entries: &[HampMultiHopCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.link_transmissivity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.purification_efficiency_permille.to_le_bytes());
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

pub fn make_test_hamp_node(id: u32) -> HampMultiHopCalibrationEntry {
    HampMultiHopCalibrationEntry {
        node_id: id,
        link_transmissivity_permille: 580 + (id % 12) * 25,
        purification_efficiency_permille: 820 + (id % 8) * 15,
        memory_coherence_us: 450 + (id % 10) * 30,
    }
}

// ============================================================================
// STAGE 256 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HampCvMultiHopPurificationError {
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
    HopNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    LinkTransmissivityOutOfBounds {
        transmissivity_permille: u32,
    },
    PurificationEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    PurifiedStateFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SwappingSuccessOutOfBounds {
        success_permille: u32,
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

impl fmt::Display for HampCvMultiHopPurificationError {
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
            Self::HopNodesOutOfBounds { count } => {
                write!(f, "Hop nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::LinkTransmissivityOutOfBounds {
                transmissivity_permille,
            } => {
                write!(
                    f,
                    "Link transmissivity {transmissivity_permille} out of bounds"
                )
            }
            Self::PurificationEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Purification efficiency {efficiency_permille} out of bounds"
                )
            }
            Self::PurifiedStateFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Purified state fidelity {fidelity_permille} out of bounds"
                )
            }
            Self::SwappingSuccessOutOfBounds { success_permille } => {
                write!(f, "Swapping success {success_permille} out of bounds")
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

impl std::error::Error for HampCvMultiHopPurificationError {}

// ============================================================================
// STAGE 256 ENGINE IMPLEMENTATION
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Hop Teleportation Entanglement Purification Swapping & Distributed Quantum Memory Mesh Fabric Engine.
#[derive(Debug, Clone)]
pub struct HampCvMultiHopPurificationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_hop_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_multi_hop_merkle_root: [u8; 32],
    pub multi_hop_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_purified_state_fidelity_permille: u32,
    pub mean_swapping_success_permille: u32,
    pub mean_link_transmissivity_permille: u32,
    pub mean_purification_efficiency_permille: u32,
    pub mean_multi_hop_throughput_kpps: u32,
    pub mean_mesh_entanglement_availability_permille: u32,
}

impl HampCvMultiHopPurificationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION,
            evaluated_hop_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_multi_hop_merkle_root: [0u8; 32],
            multi_hop_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_purified_state_fidelity_permille: 975,
            mean_swapping_success_permille: 955,
            mean_link_transmissivity_permille: 720,
            mean_purification_efficiency_permille: 880,
            mean_multi_hop_throughput_kpps: 2200,
            mean_mesh_entanglement_availability_permille: 990,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize multi-hop mesh and calibration.
    pub fn initialize_multi_hop_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HampMultiHopCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HampCvMultiHopPurificationError> {
        if !(PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION
            ..=PROFILE_CROSS_DOMAIN_DISTRIBUTED_QUANTUM_MEMORY_MESH)
            .contains(&profile_id)
        {
            return Err(HampCvMultiHopPurificationError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HampCvMultiHopPurificationError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAMP_HOP_NODES..=MAX_HAMP_HOP_NODES).contains(&count) {
            return Err(HampCvMultiHopPurificationError::HopNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HampCvMultiHopPurificationError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_hop_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_trans = 0u64;
        let mut sum_eff = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(HampCvMultiHopPurificationError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_HAMP_LINK_TRANSMISSIVITY_PERMILLE..=MAX_HAMP_LINK_TRANSMISSIVITY_PERMILLE)
                .contains(&e.link_transmissivity_permille)
            {
                return Err(
                    HampCvMultiHopPurificationError::LinkTransmissivityOutOfBounds {
                        transmissivity_permille: e.link_transmissivity_permille,
                    },
                );
            }
            if !(MIN_HAMP_PURIFICATION_EFFICIENCY_PERMILLE
                ..=MAX_HAMP_PURIFICATION_EFFICIENCY_PERMILLE)
                .contains(&e.purification_efficiency_permille)
            {
                return Err(
                    HampCvMultiHopPurificationError::PurificationEfficiencyOutOfBounds {
                        efficiency_permille: e.purification_efficiency_permille,
                    },
                );
            }

            sum_trans += e.link_transmissivity_permille as u64;
            sum_eff += e.purification_efficiency_permille as u64;
        }

        let n = entries.len() as u64;
        self.mean_link_transmissivity_permille = (sum_trans / n) as u32;
        self.mean_purification_efficiency_permille = (sum_eff / n) as u32;

        match profile_id {
            PROFILE_SPACE_GROUND_MULTI_HOP_ENTANGLEMENT_PURIFICATION => {
                self.mean_multi_hop_throughput_kpps = 2100;
                self.mean_mesh_entanglement_availability_permille = 988;
            }
            PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING => {
                self.mean_multi_hop_throughput_kpps = 3600;
                self.mean_mesh_entanglement_availability_permille = 993;
            }
            PROFILE_DYNAMIC_ATMOSPHERIC_DECOHERENCE_MITIGATION => {
                self.mean_multi_hop_throughput_kpps = 2600;
                self.mean_mesh_entanglement_availability_permille = 986;
            }
            PROFILE_CROSS_DOMAIN_DISTRIBUTED_QUANTUM_MEMORY_MESH => {
                self.mean_multi_hop_throughput_kpps = 5200;
                self.mean_mesh_entanglement_availability_permille = 998;
            }
            _ => {
                self.mean_multi_hop_throughput_kpps = 1800;
                self.mean_mesh_entanglement_availability_permille = 950;
            }
        }

        let root = compute_hamp_merkle_root(entries);
        self.anyonic_multi_hop_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAMP_MULTI_HOP_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce multi-hop telemetry and swapping success resolution.
    pub fn resolve_multi_hop_telemetry(
        &mut self,
        telemetry: &[HampMultiHopTelemetryEntry],
    ) -> Result<[u8; 32], HampCvMultiHopPurificationError> {
        if (self.lifecycle_flags & FLAG_HAMP_MULTI_HOP_INITIALIZED) == 0 {
            return Err(HampCvMultiHopPurificationError::InvalidLifecycleOrder {
                required: FLAG_HAMP_MULTI_HOP_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HampCvMultiHopPurificationError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_hop_nodes {
            return Err(HampCvMultiHopPurificationError::MismatchedEntryCount {
                calibration_count: self.evaluated_hop_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_swap = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(HampCvMultiHopPurificationError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_HAMP_PURIFIED_STATE_FIDELITY_PERMILLE
                ..=MAX_HAMP_PURIFIED_STATE_FIDELITY_PERMILLE)
                .contains(&t.purified_state_fidelity_permille)
            {
                return Err(
                    HampCvMultiHopPurificationError::PurifiedStateFidelityOutOfBounds {
                        fidelity_permille: t.purified_state_fidelity_permille,
                    },
                );
            }
            if !(MIN_HAMP_SWAPPING_SUCCESS_PERMILLE..=MAX_HAMP_SWAPPING_SUCCESS_PERMILLE)
                .contains(&t.swapping_success_permille)
            {
                return Err(
                    HampCvMultiHopPurificationError::SwappingSuccessOutOfBounds {
                        success_permille: t.swapping_success_permille,
                    },
                );
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.purified_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.swapping_success_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.multi_hop_propagation_delay_ns.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.purified_state_fidelity_permille as u64;
            sum_swap += t.swapping_success_permille as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_purified_state_fidelity_permille = (sum_fid / n) as u32;
        self.mean_swapping_success_permille = (sum_swap / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.multi_hop_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMP_MULTI_HOP_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HampDescriptor, [u8; HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN]),
        HampCvMultiHopPurificationError,
    > {
        if (self.lifecycle_flags & FLAG_HAMP_MULTI_HOP_TELEMETRY_RESOLVED) == 0 {
            return Err(HampCvMultiHopPurificationError::InvalidLifecycleOrder {
                required: FLAG_HAMP_MULTI_HOP_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HampCvMultiHopPurificationError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAMP_LATENCY_NS {
            return Err(HampCvMultiHopPurificationError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAMP_STATE_LATCHED | FLAG_HAMP_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and purified fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.anyonic_multi_hop_merkle_root);
        state_buf[36..68].copy_from_slice(&self.multi_hop_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_purified_state_fidelity_permille.to_le_bytes());
        let latched_root = blake3_hash(&state_buf);

        let mut desc = HampDescriptor {
            magic: HAMP_MULTI_HOP_PURIFICATION_MAGIC,
            version: HAMP_MULTI_HOP_PURIFICATION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_hop_nodes_count: self.evaluated_hop_nodes,
            mean_purified_state_fidelity_permille: self.mean_purified_state_fidelity_permille,
            mean_swapping_success_permille: self.mean_swapping_success_permille,
            mean_link_transmissivity_permille: self.mean_link_transmissivity_permille,
            mean_purification_efficiency_permille: self.mean_purification_efficiency_permille,
            mean_multi_hop_throughput_kpps: self.mean_multi_hop_throughput_kpps,
            mean_mesh_entanglement_availability_permille: self
                .mean_mesh_entanglement_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_multi_hop_merkle_root: self.anyonic_multi_hop_merkle_root,
            multi_hop_telemetry_digest: self.multi_hop_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_hamp_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_hamp_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HampMultiHopCalibrationEntry],
        telemetry: &[HampMultiHopTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HampDescriptor, [u8; HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN]),
        HampCvMultiHopPurificationError,
    > {
        let t0 = Instant::now();
        self.initialize_multi_hop_mesh_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_multi_hop_telemetry(telemetry)?;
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

    fn sample_calibrations(count: usize) -> Vec<HampMultiHopCalibrationEntry> {
        (0..count)
            .map(|i| make_test_hamp_node(i as u32 + 1))
            .collect()
    }

    fn sample_telemetries(count: usize) -> Vec<HampMultiHopTelemetryEntry> {
        (0..count)
            .map(|i| HampMultiHopTelemetryEntry {
                node_id: i as u32 + 1,
                purified_state_fidelity_permille: 970 + (i as u32 % 5) * 5,
                swapping_success_permille: 950 + (i as u32 % 6) * 6,
                multi_hop_propagation_delay_ns: 250 + (i as u32 % 8) * 20,
            })
            .collect()
    }

    #[test]
    fn test_hamp_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<HampDescriptor>(),
            HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN
        );
        assert_eq!(HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN, 240);
    }

    #[test]
    fn test_hamp_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x42u8; 32];
        let mut engine = HampCvMultiHopPurificationEngine::new(0).with_auth_key(auth_key);
        let calibs = sample_calibrations(8);
        let telems = sample_telemetries(8);
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hamp_lifecycle(
                PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING,
                &calibs,
                &telems,
                &tx,
                &rx,
                1,
            )
            .expect("HAMP lifecycle failed");

        assert_eq!(desc.magic, HAMP_MULTI_HOP_PURIFICATION_MAGIC);
        assert_eq!(desc.version, HAMP_MULTI_HOP_PURIFICATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAMP_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_ORBITAL_CONSTELLATION_TOPOLOGICAL_SWAPPING
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_hop_nodes_count, 8);
        assert_eq!(wire.len(), HAMP_MULTI_HOP_PURIFICATION_WIRE_LEN);

        let decoded = HampDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("HAMP wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hamp_tamper_rejection() {
        let auth_key = [0x77u8; 32];
        let mut engine = HampCvMultiHopPurificationEngine::new(10).with_auth_key(auth_key);
        let calibs = sample_calibrations(4);
        let telems = sample_telemetries(4);
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let (_desc, mut wire) = engine
            .execute_full_hamp_lifecycle(
                PROFILE_DYNAMIC_ATMOSPHERIC_DECOHERENCE_MITIGATION,
                &calibs,
                &telems,
                &tx,
                &rx,
                11,
            )
            .expect("HAMP lifecycle failed");

        // Tampering at offset 16 (metrics)
        wire[16] ^= 0xFF;
        let res = HampDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(matches!(
            res,
            Err(HampCvMultiHopPurificationError::MacVerificationFailed)
        ));
    }
}
