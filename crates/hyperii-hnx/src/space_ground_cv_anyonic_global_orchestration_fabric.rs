#![forbid(unsafe_code)]
//! # Stage 268: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Global Quantum Internet Orchestration & Quarter-Millennium Finality Fabric (`HAMQ`)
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
//! - ADR-499: Continuous-Variable Topological Anyonic Global Quantum Internet Orchestration & Quarter-Millennium Finality Fabric (Stage 268)
//!
//! Conformance: CONF-250 — Quarter-Millennium Conformance Milestone (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 268 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMQ" (0x48, 0x41, 0x4D, 0x51).
pub const HAMQ_GLOBAL_ORCHESTRATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x51];

/// Current Protocol Version for Stage 268.
pub const HAMQ_GLOBAL_ORCHESTRATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 268: strictly 240 bytes.
pub const HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMQ_GLOBAL_ORCHESTRATION_STR: &str =
    "HYPERII-V3-HAMQ-GLOBAL-QUANTUM-ORCHESTRATION-V1";

// ============================================================================
// STAGE 268 PROFILES
// ============================================================================

/// Profile 1: Global Multi-Shell Space-Ground Quantum Internet Control Plane.
pub const PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET: u16 = 1;

/// Profile 2: Planetary Topological Anyonic Mesh Control Plane.
pub const PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE: u16 = 2;

/// Profile 3: Cross-Constellation Entanglement Orchestration Fabric.
pub const PROFILE_CROSS_CONSTELLATION_ENTANGLEMENT_ORCHESTRATION: u16 = 3;

/// Profile 4: Quarter-Millennium Conformance Finality Anchor (`CONF-250`).
pub const PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR: u16 = 4;

// ============================================================================
// STAGE 268 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMQ_ORCHESTRATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMQ_STAGES: u8 = FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED
    | FLAG_HAMQ_ORCHESTRATION_TELEMETRY_RESOLVED
    | FLAG_HAMQ_STATE_LATCHED
    | FLAG_HAMQ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 268 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMQ_CONSTELLATION_NODES: u32 = 1;
pub const MAX_HAMQ_CONSTELLATION_NODES: u32 = 1024;
pub const MIN_HAMQ_E2E_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMQ_E2E_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMQ_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMQ_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMQ_COVERAGE_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMQ_COVERAGE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMQ_CONTROL_QUORUM_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMQ_CONTROL_QUORUM_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMQ_GLOBAL_THROUGHPUT_KPPS: u32 = 100;
pub const MAX_HAMQ_GLOBAL_THROUGHPUT_KPPS: u32 = 10_000;
pub const MIN_HAMQ_FINALITY_SCORE_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMQ_FINALITY_SCORE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMQ_CONVERGENCE_US: u32 = 10;
pub const MAX_HAMQ_CONVERGENCE_US: u32 = 50_000;
pub const MAX_HAMQ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single global quantum internet orchestration constellation node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamqOrchestrationCalibrationEntry {
    pub node_id: u32,
    pub constellation_coverage_permille: u32,
    pub control_plane_quorum_permille: u32,
    pub global_mesh_capacity_kpps: u32,
}

/// Telemetry entry for end-to-end entanglement fidelity, orchestration availability, and convergence delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamqOrchestrationTelemetryEntry {
    pub node_id: u32,
    pub end_to_end_entanglement_fidelity_permille: u32,
    pub global_orchestration_availability_permille: u32,
    pub control_plane_convergence_us: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_constellation_nodes_count: u32,
    pub mean_end_to_end_entanglement_fidelity_permille: u32,
    pub mean_global_orchestration_availability_permille: u32,
    pub mean_constellation_coverage_permille: u32,
    pub mean_control_plane_quorum_permille: u32,
    pub mean_global_mesh_throughput_kpps: u32,
    pub mean_quarter_millennium_finality_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub global_orchestration_merkle_root: [u8; 32],
    pub orchestration_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamqDescriptor>() == HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN);

impl HamqDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN] {
        let mut out = [0u8; HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_constellation_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(
            &self
                .mean_end_to_end_entanglement_fidelity_permille
                .to_le_bytes(),
        );
        out[20..24].copy_from_slice(
            &self
                .mean_global_orchestration_availability_permille
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_constellation_coverage_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_control_plane_quorum_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_global_mesh_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_quarter_millennium_finality_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.global_orchestration_merkle_root);
        out[144..176].copy_from_slice(&self.orchestration_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamqCvGlobalOrchestrationError> {
        if bytes.len() != HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN {
            return Err(HamqCvGlobalOrchestrationError::InvalidWireLength {
                expected: HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMQ_GLOBAL_ORCHESTRATION_MAGIC {
            return Err(HamqCvGlobalOrchestrationError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != HAMQ_GLOBAL_ORCHESTRATION_VERSION {
            return Err(HamqCvGlobalOrchestrationError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_HAMQ_STAGES {
            return Err(HamqCvGlobalOrchestrationError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET
            ..=PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR)
            .contains(&profile_id)
        {
            return Err(HamqCvGlobalOrchestrationError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_hamq_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(HamqCvGlobalOrchestrationError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_constellation_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_end_to_end_entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_global_orchestration_availability_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_constellation_coverage_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_control_plane_quorum_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_global_mesh_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_quarter_millennium_finality_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAMQ_LATENCY_NS {
            return Err(HamqCvGlobalOrchestrationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_HAMQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HamqCvGlobalOrchestrationError::IdenticalEndpointIdentities);
        }

        let mut global_orchestration_merkle_root = [0u8; 32];
        global_orchestration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut orchestration_telemetry_digest = [0u8; 32];
        orchestration_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_constellation_nodes_count,
            mean_end_to_end_entanglement_fidelity_permille,
            mean_global_orchestration_availability_permille,
            mean_constellation_coverage_permille,
            mean_control_plane_quorum_permille,
            mean_global_mesh_throughput_kpps,
            mean_quarter_millennium_finality_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            global_orchestration_merkle_root,
            orchestration_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical HAMQ descriptor prefix.
pub fn compute_hamq_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAMQ_GLOBAL_ORCHESTRATION_STR.len() + data.len());
    payload.extend_from_slice(DOMAIN_HAMQ_GLOBAL_ORCHESTRATION_STR.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over HAMQ orchestration calibration entries.
pub fn compute_hamq_merkle_root(entries: &[HamqOrchestrationCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-HAMQ-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"HAMQ");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.constellation_coverage_permille.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.control_plane_quorum_permille.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.global_mesh_capacity_kpps.to_le_bytes());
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

/// Deterministic constellation orchestration node generator for testing & verification sweeps.
pub fn make_test_hamq_node(id: u32) -> HamqOrchestrationCalibrationEntry {
    HamqOrchestrationCalibrationEntry {
        node_id: id,
        constellation_coverage_permille: 930 + (id % 10) * 6,
        control_plane_quorum_permille: 925 + (id % 10) * 7,
        global_mesh_capacity_kpps: 2400 + (id % 20) * 50,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamqCvGlobalOrchestrationError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    CoverageOutOfBounds { coverage_permille: u32 },
    ControlQuorumOutOfBounds { quorum_permille: u32 },
    E2eFidelityOutOfBounds { fidelity_permille: u32 },
    AvailabilityOutOfBounds { availability_permille: u32 },
    ConvergenceOutOfBounds { convergence_us: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for HamqCvGlobalOrchestrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMQ wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid HAMQ wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported HAMQ wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid HAMQ lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAMQ profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid HAMQ constellation node count: {count}")
            }
            Self::CoverageOutOfBounds { coverage_permille } => {
                write!(
                    f,
                    "Constellation coverage {coverage_permille} permille out of bounds ({MIN_HAMQ_COVERAGE_PERMILLE}..={MAX_HAMQ_COVERAGE_PERMILLE})"
                )
            }
            Self::ControlQuorumOutOfBounds { quorum_permille } => {
                write!(
                    f,
                    "Control plane quorum {quorum_permille} permille out of bounds ({MIN_HAMQ_CONTROL_QUORUM_PERMILLE}..={MAX_HAMQ_CONTROL_QUORUM_PERMILLE})"
                )
            }
            Self::E2eFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "End-to-end entanglement fidelity {fidelity_permille} permille out of bounds ({MIN_HAMQ_E2E_FIDELITY_PERMILLE}..={MAX_HAMQ_E2E_FIDELITY_PERMILLE})"
                )
            }
            Self::AvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Global orchestration availability {availability_permille} permille out of bounds ({MIN_HAMQ_AVAILABILITY_PERMILLE}..={MAX_HAMQ_AVAILABILITY_PERMILLE})"
                )
            }
            Self::ConvergenceOutOfBounds { convergence_us } => {
                write!(
                    f,
                    "Control plane convergence {convergence_us} us out of bounds ({MIN_HAMQ_CONVERGENCE_US}..={MAX_HAMQ_CONVERGENCE_US})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Transmitter master HGEI and receiver target HGEI must be distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic HAMQ epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "HAMQ execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HAMQ Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid HAMQ lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HamqCvGlobalOrchestrationError {}

// ============================================================================
// STAGE 268 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Global Quantum Internet Orchestration & Quarter-Millennium Finality Fabric.
#[derive(Debug, Clone)]
pub struct HamqCvGlobalOrchestrationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_constellation_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub global_orchestration_merkle_root: [u8; 32],
    pub orchestration_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_end_to_end_entanglement_fidelity_permille: u32,
    pub mean_global_orchestration_availability_permille: u32,
    pub mean_constellation_coverage_permille: u32,
    pub mean_control_plane_quorum_permille: u32,
    pub mean_global_mesh_throughput_kpps: u32,
    pub mean_quarter_millennium_finality_permille: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl HamqCvGlobalOrchestrationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET,
            evaluated_constellation_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            global_orchestration_merkle_root: [0u8; 32],
            orchestration_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_end_to_end_entanglement_fidelity_permille: 0,
            mean_global_orchestration_availability_permille: 0,
            mean_constellation_coverage_permille: 0,
            mean_control_plane_quorum_permille: 0,
            mean_global_mesh_throughput_kpps: 0,
            mean_quarter_millennium_finality_permille: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize global quantum internet orchestration mesh & compute calibration Merkle root.
    pub fn initialize_global_orchestration_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamqOrchestrationCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamqCvGlobalOrchestrationError> {
        if !(PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET
            ..=PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR)
            .contains(&profile_id)
        {
            return Err(HamqCvGlobalOrchestrationError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamqCvGlobalOrchestrationError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_HAMQ_CONSTELLATION_NODES as usize..=MAX_HAMQ_CONSTELLATION_NODES as usize)
            .contains(&count)
        {
            return Err(HamqCvGlobalOrchestrationError::InvalidNodeCount { count });
        }

        let mut sum_coverage = 0u64;
        let mut sum_quorum = 0u64;
        let mut sum_capacity = 0u64;

        for entry in calibration {
            if !(MIN_HAMQ_COVERAGE_PERMILLE..=MAX_HAMQ_COVERAGE_PERMILLE)
                .contains(&entry.constellation_coverage_permille)
            {
                return Err(HamqCvGlobalOrchestrationError::CoverageOutOfBounds {
                    coverage_permille: entry.constellation_coverage_permille,
                });
            }
            if !(MIN_HAMQ_CONTROL_QUORUM_PERMILLE..=MAX_HAMQ_CONTROL_QUORUM_PERMILLE)
                .contains(&entry.control_plane_quorum_permille)
            {
                return Err(HamqCvGlobalOrchestrationError::ControlQuorumOutOfBounds {
                    quorum_permille: entry.control_plane_quorum_permille,
                });
            }
            sum_coverage += entry.constellation_coverage_permille as u64;
            sum_quorum += entry.control_plane_quorum_permille as u64;
            sum_capacity += entry.global_mesh_capacity_kpps as u64;
        }

        let merkle_root = compute_hamq_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_constellation_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.global_orchestration_merkle_root = merkle_root;
        self.mean_constellation_coverage_permille = (sum_coverage / count as u64) as u32;
        self.mean_control_plane_quorum_permille = (sum_quorum / count as u64) as u32;
        let mean_cap = (sum_capacity / count as u64) as u32;
        self.mean_global_mesh_throughput_kpps = mean_cap.clamp(
            MIN_HAMQ_GLOBAL_THROUGHPUT_KPPS,
            MAX_HAMQ_GLOBAL_THROUGHPUT_KPPS,
        );
        self.lifecycle_flags = FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve global quantum internet orchestration telemetry & finality metrics.
    pub fn resolve_orchestration_telemetry(
        &mut self,
        telemetry: &[HamqOrchestrationTelemetryEntry],
    ) -> Result<[u8; 32], HamqCvGlobalOrchestrationError> {
        if (self.lifecycle_flags & FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED) == 0 {
            return Err(HamqCvGlobalOrchestrationError::InvalidLifecycleOrder {
                required: FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_constellation_nodes as usize {
            return Err(HamqCvGlobalOrchestrationError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_availability = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.global_orchestration_merkle_root);

        for entry in telemetry {
            if !(MIN_HAMQ_E2E_FIDELITY_PERMILLE..=MAX_HAMQ_E2E_FIDELITY_PERMILLE)
                .contains(&entry.end_to_end_entanglement_fidelity_permille)
            {
                return Err(HamqCvGlobalOrchestrationError::E2eFidelityOutOfBounds {
                    fidelity_permille: entry.end_to_end_entanglement_fidelity_permille,
                });
            }
            if !(MIN_HAMQ_AVAILABILITY_PERMILLE..=MAX_HAMQ_AVAILABILITY_PERMILLE)
                .contains(&entry.global_orchestration_availability_permille)
            {
                return Err(HamqCvGlobalOrchestrationError::AvailabilityOutOfBounds {
                    availability_permille: entry.global_orchestration_availability_permille,
                });
            }
            if !(MIN_HAMQ_CONVERGENCE_US..=MAX_HAMQ_CONVERGENCE_US)
                .contains(&entry.control_plane_convergence_us)
            {
                return Err(HamqCvGlobalOrchestrationError::ConvergenceOutOfBounds {
                    convergence_us: entry.control_plane_convergence_us,
                });
            }

            sum_fidelity += entry.end_to_end_entanglement_fidelity_permille as u64;
            sum_availability += entry.global_orchestration_availability_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(
                &entry
                    .end_to_end_entanglement_fidelity_permille
                    .to_le_bytes(),
            );
            hash_input.extend_from_slice(
                &entry
                    .global_orchestration_availability_permille
                    .to_le_bytes(),
            );
            hash_input.extend_from_slice(&entry.control_plane_convergence_us.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        let mean_fid = (sum_fidelity / count as u64) as u32;
        let mean_avail = (sum_availability / count as u64) as u32;
        self.mean_end_to_end_entanglement_fidelity_permille = mean_fid;
        self.mean_global_orchestration_availability_permille = mean_avail;
        self.mean_quarter_millennium_finality_permille =
            ((mean_fid + mean_avail + self.mean_control_plane_quorum_permille) / 3).clamp(
                MIN_HAMQ_FINALITY_SCORE_PERMILLE,
                MAX_HAMQ_FINALITY_SCORE_PERMILLE,
            );
        self.orchestration_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMQ_ORCHESTRATION_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch finality state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HamqDescriptor, [u8; HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN]),
        HamqCvGlobalOrchestrationError,
    > {
        let required =
            FLAG_HAMQ_ORCHESTRATION_MESH_INITIALIZED | FLAG_HAMQ_ORCHESTRATION_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamqCvGlobalOrchestrationError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamqCvGlobalOrchestrationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_HAMQ_LATENCY_NS {
            return Err(HamqCvGlobalOrchestrationError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_HAMQ_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 64);
        post_input.extend_from_slice(DOMAIN_HAMQ_GLOBAL_ORCHESTRATION_STR.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.global_orchestration_merkle_root);
        post_input.extend_from_slice(&self.orchestration_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_constellation_nodes.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_end_to_end_entanglement_fidelity_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(
            &self
                .mean_global_orchestration_availability_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_constellation_coverage_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_control_plane_quorum_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_global_mesh_throughput_kpps.to_le_bytes());
        post_input.extend_from_slice(&self.mean_quarter_millennium_finality_permille.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_HAMQ_STAGES;

        let mut descriptor = HamqDescriptor {
            magic: HAMQ_GLOBAL_ORCHESTRATION_MAGIC,
            version: HAMQ_GLOBAL_ORCHESTRATION_VERSION,
            flags: FLAG_ALL_HAMQ_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_constellation_nodes_count: self.evaluated_constellation_nodes,
            mean_end_to_end_entanglement_fidelity_permille: self
                .mean_end_to_end_entanglement_fidelity_permille,
            mean_global_orchestration_availability_permille: self
                .mean_global_orchestration_availability_permille,
            mean_constellation_coverage_permille: self.mean_constellation_coverage_permille,
            mean_control_plane_quorum_permille: self.mean_control_plane_quorum_permille,
            mean_global_mesh_throughput_kpps: self.mean_global_mesh_throughput_kpps,
            mean_quarter_millennium_finality_permille: self
                .mean_quarter_millennium_finality_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            global_orchestration_merkle_root: self.global_orchestration_merkle_root,
            orchestration_telemetry_digest: self.orchestration_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_hamq_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step HAMQ lifecycle atomically with execution latency measurement.
    pub fn execute_full_hamq_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamqOrchestrationCalibrationEntry],
        telemetry: &[HamqOrchestrationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HamqDescriptor, [u8; HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN]),
        HamqCvGlobalOrchestrationError,
    > {
        let t0 = Instant::now();
        self.initialize_global_orchestration_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_orchestration_telemetry(telemetry)?;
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
    fn test_stage268_hamq_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x55u8; 32];
        let rx = [0x66u8; 32];
        let mut engine = HamqCvGlobalOrchestrationEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamqOrchestrationCalibrationEntry> =
            (1..=16).map(make_test_hamq_node).collect();
        let telemetry: Vec<HamqOrchestrationTelemetryEntry> = (1..=16)
            .map(|id| HamqOrchestrationTelemetryEntry {
                node_id: id,
                end_to_end_entanglement_fidelity_permille: 992 + (id % 8),
                global_orchestration_availability_permille: 991 + (id % 9),
                control_plane_convergence_us: 250 + (id % 20) * 15,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamq_lifecycle(
                PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 268 HAMQ lifecycle failed");

        assert_eq!(wire.len(), HAMQ_GLOBAL_ORCHESTRATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMQ_GLOBAL_ORCHESTRATION_MAGIC);
        let decoded = HamqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HamqDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage268_hamq_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x77u8; 32];
        let rx = [0x88u8; 32];
        let calibration = vec![make_test_hamq_node(1), make_test_hamq_node(2)];
        let telemetry = vec![
            HamqOrchestrationTelemetryEntry {
                node_id: 1,
                end_to_end_entanglement_fidelity_permille: 995,
                global_orchestration_availability_permille: 994,
                control_plane_convergence_us: 280,
            },
            HamqOrchestrationTelemetryEntry {
                node_id: 2,
                end_to_end_entanglement_fidelity_permille: 996,
                global_orchestration_availability_permille: 995,
                control_plane_convergence_us: 290,
            },
        ];

        let mut engine = HamqCvGlobalOrchestrationEngine::new(5).with_auth_key(auth_key);

        assert!(matches!(
            engine.resolve_orchestration_telemetry(&telemetry),
            Err(HamqCvGlobalOrchestrationError::InvalidLifecycleOrder { .. })
        ));

        assert!(matches!(
            engine.initialize_global_orchestration_mesh_and_calibration(
                PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamqCvGlobalOrchestrationError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_global_orchestration_mesh_and_calibration(
                PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_orchestration_telemetry(&telemetry)
            .expect("Telemetry failed");

        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(HamqCvGlobalOrchestrationError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        assert!(matches!(
            engine.latch_state(6, MAX_HAMQ_LATENCY_NS + 1),
            Err(HamqCvGlobalOrchestrationError::LatencySloExceeded { .. })
        ));

        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage268_hamq_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xC1u8; 32];
        let rx = [0xD2u8; 32];
        let calibration: Vec<HamqOrchestrationCalibrationEntry> =
            (1..=8).map(make_test_hamq_node).collect();
        let telemetry: Vec<HamqOrchestrationTelemetryEntry> = (1..=8)
            .map(|id| HamqOrchestrationTelemetryEntry {
                node_id: id,
                end_to_end_entanglement_fidelity_permille: 993 + (id % 7),
                global_orchestration_availability_permille: 992 + (id % 8),
                control_plane_convergence_us: 260 + (id % 10) * 15,
            })
            .collect();

        let profiles = [
            PROFILE_GLOBAL_MULTI_SHELL_QUANTUM_INTERNET,
            PROFILE_PLANETARY_ANYONIC_CONTROL_PLANE,
            PROFILE_CROSS_CONSTELLATION_ENTANGLEMENT_ORCHESTRATION,
            PROFILE_QUARTER_MILLENNIUM_FINALITY_ANCHOR,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine =
                HamqCvGlobalOrchestrationEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamq_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = HamqDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
