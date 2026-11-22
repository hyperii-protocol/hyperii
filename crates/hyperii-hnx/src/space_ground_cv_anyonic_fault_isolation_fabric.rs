#![forbid(unsafe_code)]
//! # Stage 264: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Fault-Isolation & Autonomous Link Failover Mesh Fabric (`HAMF`)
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
//! - ADR-495: Continuous-Variable Topological Anyonic Fault-Isolation & Autonomous Link Failover Mesh Fabric (Stage 264)
//!
//! Conformance: CONF-246 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 264 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMF" (0x48, 0x41, 0x4D, 0x46).
pub const HAMF_FAULT_ISOLATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x46];

/// Current Protocol Version for Stage 264.
pub const HAMF_FAULT_ISOLATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 264: strictly 240 bytes.
pub const HAMF_FAULT_ISOLATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMF_FAULT_ISOLATION_STR: &str = "HYPERII-V3-HAMF-FAULT-ISOLATION-V1";

// ============================================================================
// STAGE 264 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Autonomous Link Failover Mesh.
pub const PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER: u16 = 1;

/// Profile 2: Topological Byzantine Fault Isolation Fabric.
pub const PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION: u16 = 2;

/// Profile 3: Redundant Optical Ground Station Handover Relay.
pub const PROFILE_REDUNDANT_OPTICAL_GROUND_STATION_HANDOVER: u16 = 3;

/// Profile 4: Zero-Loss Anyonic State Rerouting Engine.
pub const PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING: u16 = 4;

// ============================================================================
// STAGE 264 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMF_FAILOVER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMF_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMF_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMF_STAGES: u8 = FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED
    | FLAG_HAMF_FAILOVER_TELEMETRY_RESOLVED
    | FLAG_HAMF_STATE_LATCHED
    | FLAG_HAMF_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 264 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMF_FAILOVER_NODES: u32 = 1;
pub const MAX_HAMF_FAILOVER_NODES: u32 = 1024;
pub const MIN_HAMF_POST_FAILOVER_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMF_POST_FAILOVER_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMF_DETECTION_SENSITIVITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMF_DETECTION_SENSITIVITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMF_REROUTE_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAMF_REROUTE_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAMF_ZERO_LOSS_CONTINUITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMF_ZERO_LOSS_CONTINUITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMF_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single space-ground anyonic fault-isolation & failover node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamfFaultIsolationCalibrationEntry {
    pub node_id: u32,
    pub link_redundancy_margin_permille: u32,
    pub failover_detection_sensitivity_permille: u32,
    pub standby_coherence_reserve_us: u32,
}

/// Telemetry entry for post-failover fidelity, fault isolation accuracy, and reroute convergence delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamfFaultIsolationTelemetryEntry {
    pub node_id: u32,
    pub post_failover_fidelity_permille: u32,
    pub fault_isolation_accuracy_permille: u32,
    pub reroute_convergence_ns: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_failover_nodes_count: u32,
    pub mean_post_failover_fidelity_permille: u32,
    pub mean_fault_isolation_accuracy_permille: u32,
    pub mean_link_redundancy_margin_permille: u32,
    pub mean_failover_detection_sensitivity_permille: u32,
    pub mean_reroute_throughput_kpps: u32,
    pub mean_zero_loss_continuity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fault_isolation_merkle_root: [u8; 32],
    pub failover_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamfDescriptor>() == HAMF_FAULT_ISOLATION_WIRE_LEN);

impl HamfDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMF_FAULT_ISOLATION_WIRE_LEN] {
        let mut out = [0u8; HAMF_FAULT_ISOLATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_failover_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_post_failover_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_fault_isolation_accuracy_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_link_redundancy_margin_permille.to_le_bytes());
        out[28..32].copy_from_slice(
            &self
                .mean_failover_detection_sensitivity_permille
                .to_le_bytes(),
        );
        out[32..36].copy_from_slice(&self.mean_reroute_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_zero_loss_continuity_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.fault_isolation_merkle_root);
        out[144..176].copy_from_slice(&self.failover_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamfCvFaultIsolationError> {
        if bytes.len() != HAMF_FAULT_ISOLATION_WIRE_LEN {
            return Err(HamfCvFaultIsolationError::InvalidWireLength {
                expected: HAMF_FAULT_ISOLATION_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMF_FAULT_ISOLATION_MAGIC {
            return Err(HamfCvFaultIsolationError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != HAMF_FAULT_ISOLATION_VERSION {
            return Err(HamfCvFaultIsolationError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_HAMF_STAGES {
            return Err(HamfCvFaultIsolationError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER
            ..=PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING)
            .contains(&profile_id)
        {
            return Err(HamfCvFaultIsolationError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_hamf_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(HamfCvFaultIsolationError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_failover_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_post_failover_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_fault_isolation_accuracy_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_link_redundancy_margin_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_failover_detection_sensitivity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_reroute_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_zero_loss_continuity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAMF_LATENCY_NS {
            return Err(HamfCvFaultIsolationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_HAMF_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HamfCvFaultIsolationError::IdenticalEndpointIdentities);
        }

        let mut fault_isolation_merkle_root = [0u8; 32];
        fault_isolation_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut failover_telemetry_digest = [0u8; 32];
        failover_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_failover_nodes_count,
            mean_post_failover_fidelity_permille,
            mean_fault_isolation_accuracy_permille,
            mean_link_redundancy_margin_permille,
            mean_failover_detection_sensitivity_permille,
            mean_reroute_throughput_kpps,
            mean_zero_loss_continuity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            fault_isolation_merkle_root,
            failover_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical HAMF descriptor prefix.
pub fn compute_hamf_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAMF_FAULT_ISOLATION_STR.len() + data.len());
    payload.extend_from_slice(DOMAIN_HAMF_FAULT_ISOLATION_STR.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over HAMF calibration entries.
pub fn compute_hamf_merkle_root(entries: &[HamfFaultIsolationCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-HAMF-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"HAMF");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.link_redundancy_margin_permille.to_le_bytes());
            leaf[12..16]
                .copy_from_slice(&entry.failover_detection_sensitivity_permille.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.standby_coherence_reserve_us.to_le_bytes());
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

/// Deterministic failover node generator for testing & verification sweeps.
pub fn make_test_hamf_node(id: u32) -> HamfFaultIsolationCalibrationEntry {
    HamfFaultIsolationCalibrationEntry {
        node_id: id,
        link_redundancy_margin_permille: 820 + (id % 15) * 10,
        failover_detection_sensitivity_permille: 910 + (id % 9) * 8,
        standby_coherence_reserve_us: 1400 + (id % 20) * 15,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamfCvFaultIsolationError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    RedundancyMarginOutOfBounds { margin_permille: u32 },
    DetectionSensitivityOutOfBounds { sensitivity_permille: u32 },
    PostFailoverFidelityOutOfBounds { fidelity_permille: u32 },
    FaultIsolationAccuracyOutOfBounds { accuracy_permille: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for HamfCvFaultIsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMF wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid HAMF wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported HAMF wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid HAMF lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAMF profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid HAMF failover node count: {count}")
            }
            Self::RedundancyMarginOutOfBounds { margin_permille } => {
                write!(
                    f,
                    "Link redundancy margin {margin_permille} permille out of bounds ({MIN_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE}..={MAX_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE})"
                )
            }
            Self::DetectionSensitivityOutOfBounds {
                sensitivity_permille,
            } => {
                write!(
                    f,
                    "Failover detection sensitivity {sensitivity_permille} permille out of bounds ({MIN_HAMF_DETECTION_SENSITIVITY_PERMILLE}..={MAX_HAMF_DETECTION_SENSITIVITY_PERMILLE})"
                )
            }
            Self::PostFailoverFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Post-failover fidelity {fidelity_permille} permille out of bounds ({MIN_HAMF_POST_FAILOVER_FIDELITY_PERMILLE}..={MAX_HAMF_POST_FAILOVER_FIDELITY_PERMILLE})"
                )
            }
            Self::FaultIsolationAccuracyOutOfBounds { accuracy_permille } => {
                write!(
                    f,
                    "Fault isolation accuracy {accuracy_permille} permille out of bounds ({MIN_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE}..={MAX_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE})"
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
                    "Non-monotonic HAMF epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "HAMF execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HAMF Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid HAMF lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HamfCvFaultIsolationError {}

// ============================================================================
// STAGE 264 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Fault-Isolation & Autonomous Link Failover Mesh Fabric.
#[derive(Debug, Clone)]
pub struct HamfCvFaultIsolationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_failover_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fault_isolation_merkle_root: [u8; 32],
    pub failover_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_post_failover_fidelity_permille: u32,
    pub mean_fault_isolation_accuracy_permille: u32,
    pub mean_link_redundancy_margin_permille: u32,
    pub mean_failover_detection_sensitivity_permille: u32,
    pub mean_reroute_throughput_kpps: u32,
    pub mean_zero_loss_continuity_permille: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl HamfCvFaultIsolationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER,
            evaluated_failover_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            fault_isolation_merkle_root: [0u8; 32],
            failover_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_post_failover_fidelity_permille: 0,
            mean_fault_isolation_accuracy_permille: 0,
            mean_link_redundancy_margin_permille: 0,
            mean_failover_detection_sensitivity_permille: 0,
            mean_reroute_throughput_kpps: 0,
            mean_zero_loss_continuity_permille: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize fault-isolation mesh & compute calibration Merkle root.
    pub fn initialize_fault_isolation_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamfFaultIsolationCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamfCvFaultIsolationError> {
        if !(PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER
            ..=PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING)
            .contains(&profile_id)
        {
            return Err(HamfCvFaultIsolationError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamfCvFaultIsolationError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_HAMF_FAILOVER_NODES as usize..=MAX_HAMF_FAILOVER_NODES as usize).contains(&count) {
            return Err(HamfCvFaultIsolationError::InvalidNodeCount { count });
        }

        let mut sum_margin = 0u64;
        let mut sum_sensitivity = 0u64;
        let mut sum_reserve = 0u64;

        for entry in calibration {
            if !(MIN_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE
                ..=MAX_HAMF_LINK_REDUNDANCY_MARGIN_PERMILLE)
                .contains(&entry.link_redundancy_margin_permille)
            {
                return Err(HamfCvFaultIsolationError::RedundancyMarginOutOfBounds {
                    margin_permille: entry.link_redundancy_margin_permille,
                });
            }
            if !(MIN_HAMF_DETECTION_SENSITIVITY_PERMILLE..=MAX_HAMF_DETECTION_SENSITIVITY_PERMILLE)
                .contains(&entry.failover_detection_sensitivity_permille)
            {
                return Err(HamfCvFaultIsolationError::DetectionSensitivityOutOfBounds {
                    sensitivity_permille: entry.failover_detection_sensitivity_permille,
                });
            }
            sum_margin += entry.link_redundancy_margin_permille as u64;
            sum_sensitivity += entry.failover_detection_sensitivity_permille as u64;
            sum_reserve += entry.standby_coherence_reserve_us as u64;
        }

        let merkle_root = compute_hamf_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_failover_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.fault_isolation_merkle_root = merkle_root;
        self.mean_link_redundancy_margin_permille = (sum_margin / count as u64) as u32;
        self.mean_failover_detection_sensitivity_permille = (sum_sensitivity / count as u64) as u32;
        let mean_reserve = (sum_reserve / count as u64) as u32;
        self.mean_reroute_throughput_kpps = mean_reserve.clamp(
            MIN_HAMF_REROUTE_THROUGHPUT_KPPS,
            MAX_HAMF_REROUTE_THROUGHPUT_KPPS,
        );
        self.lifecycle_flags = FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve autonomous failover telemetry & compute telemetry digest.
    pub fn resolve_failover_telemetry(
        &mut self,
        telemetry: &[HamfFaultIsolationTelemetryEntry],
    ) -> Result<[u8; 32], HamfCvFaultIsolationError> {
        if (self.lifecycle_flags & FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED) == 0 {
            return Err(HamfCvFaultIsolationError::InvalidLifecycleOrder {
                required: FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_failover_nodes as usize {
            return Err(HamfCvFaultIsolationError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_accuracy = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.fault_isolation_merkle_root);

        for entry in telemetry {
            if !(MIN_HAMF_POST_FAILOVER_FIDELITY_PERMILLE
                ..=MAX_HAMF_POST_FAILOVER_FIDELITY_PERMILLE)
                .contains(&entry.post_failover_fidelity_permille)
            {
                return Err(HamfCvFaultIsolationError::PostFailoverFidelityOutOfBounds {
                    fidelity_permille: entry.post_failover_fidelity_permille,
                });
            }
            if !(MIN_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE
                ..=MAX_HAMF_FAULT_ISOLATION_ACCURACY_PERMILLE)
                .contains(&entry.fault_isolation_accuracy_permille)
            {
                return Err(
                    HamfCvFaultIsolationError::FaultIsolationAccuracyOutOfBounds {
                        accuracy_permille: entry.fault_isolation_accuracy_permille,
                    },
                );
            }

            sum_fidelity += entry.post_failover_fidelity_permille as u64;
            sum_accuracy += entry.fault_isolation_accuracy_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.post_failover_fidelity_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.fault_isolation_accuracy_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.reroute_convergence_ns.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        let mean_fid = (sum_fidelity / count as u64) as u32;
        let mean_acc = (sum_accuracy / count as u64) as u32;
        self.mean_post_failover_fidelity_permille = mean_fid;
        self.mean_fault_isolation_accuracy_permille = mean_acc;
        self.mean_zero_loss_continuity_permille =
            ((mean_fid + mean_acc + self.mean_failover_detection_sensitivity_permille) / 3).clamp(
                MIN_HAMF_ZERO_LOSS_CONTINUITY_PERMILLE,
                MAX_HAMF_ZERO_LOSS_CONTINUITY_PERMILLE,
            );
        self.failover_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMF_FAILOVER_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HamfDescriptor, [u8; HAMF_FAULT_ISOLATION_WIRE_LEN]), HamfCvFaultIsolationError>
    {
        let required =
            FLAG_HAMF_FAULT_ISOLATION_MESH_INITIALIZED | FLAG_HAMF_FAILOVER_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamfCvFaultIsolationError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamfCvFaultIsolationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_HAMF_LATENCY_NS {
            return Err(HamfCvFaultIsolationError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_HAMF_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(DOMAIN_HAMF_FAULT_ISOLATION_STR.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.fault_isolation_merkle_root);
        post_input.extend_from_slice(&self.failover_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_failover_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_post_failover_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_fault_isolation_accuracy_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_link_redundancy_margin_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_failover_detection_sensitivity_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_reroute_throughput_kpps.to_le_bytes());
        post_input.extend_from_slice(&self.mean_zero_loss_continuity_permille.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_HAMF_STAGES;

        let mut descriptor = HamfDescriptor {
            magic: HAMF_FAULT_ISOLATION_MAGIC,
            version: HAMF_FAULT_ISOLATION_VERSION,
            flags: FLAG_ALL_HAMF_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_failover_nodes_count: self.evaluated_failover_nodes,
            mean_post_failover_fidelity_permille: self.mean_post_failover_fidelity_permille,
            mean_fault_isolation_accuracy_permille: self.mean_fault_isolation_accuracy_permille,
            mean_link_redundancy_margin_permille: self.mean_link_redundancy_margin_permille,
            mean_failover_detection_sensitivity_permille: self
                .mean_failover_detection_sensitivity_permille,
            mean_reroute_throughput_kpps: self.mean_reroute_throughput_kpps,
            mean_zero_loss_continuity_permille: self.mean_zero_loss_continuity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            fault_isolation_merkle_root: self.fault_isolation_merkle_root,
            failover_telemetry_digest: self.failover_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_hamf_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step HAMF lifecycle atomically with execution latency measurement.
    pub fn execute_full_hamf_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamfFaultIsolationCalibrationEntry],
        telemetry: &[HamfFaultIsolationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamfDescriptor, [u8; HAMF_FAULT_ISOLATION_WIRE_LEN]), HamfCvFaultIsolationError>
    {
        let t0 = Instant::now();
        self.initialize_fault_isolation_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_failover_telemetry(telemetry)?;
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
    fn test_stage264_hamf_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x55u8; 32];
        let rx = [0x66u8; 32];
        let mut engine = HamfCvFaultIsolationEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamfFaultIsolationCalibrationEntry> =
            (1..=16).map(make_test_hamf_node).collect();
        let telemetry: Vec<HamfFaultIsolationTelemetryEntry> = (1..=16)
            .map(|id| HamfFaultIsolationTelemetryEntry {
                node_id: id,
                post_failover_fidelity_permille: 990 + (id % 10),
                fault_isolation_accuracy_permille: 988 + (id % 9),
                reroute_convergence_ns: 1200 + (id % 25) * 10,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamf_lifecycle(
                PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 264 HAMF lifecycle failed");

        assert_eq!(wire.len(), HAMF_FAULT_ISOLATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMF_FAULT_ISOLATION_MAGIC);
        let decoded = HamfDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HamfDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage264_hamf_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x77u8; 32];
        let rx = [0x88u8; 32];
        let calibration = vec![make_test_hamf_node(1), make_test_hamf_node(2)];
        let telemetry = vec![
            HamfFaultIsolationTelemetryEntry {
                node_id: 1,
                post_failover_fidelity_permille: 993,
                fault_isolation_accuracy_permille: 992,
                reroute_convergence_ns: 1100,
            },
            HamfFaultIsolationTelemetryEntry {
                node_id: 2,
                post_failover_fidelity_permille: 994,
                fault_isolation_accuracy_permille: 993,
                reroute_convergence_ns: 1150,
            },
        ];

        let mut engine = HamfCvFaultIsolationEngine::new(5).with_auth_key(auth_key);

        assert!(matches!(
            engine.initialize_fault_isolation_mesh_and_calibration(
                PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamfCvFaultIsolationError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_fault_isolation_mesh_and_calibration(
                PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_failover_telemetry(&telemetry)
            .expect("Telemetry failed");

        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(HamfCvFaultIsolationError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        assert!(matches!(
            engine.latch_state(6, MAX_HAMF_LATENCY_NS + 1),
            Err(HamfCvFaultIsolationError::LatencySloExceeded { .. })
        ));

        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage264_hamf_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xC1u8; 32];
        let rx = [0xD2u8; 32];
        let calibration: Vec<HamfFaultIsolationCalibrationEntry> =
            (1..=8).map(make_test_hamf_node).collect();
        let telemetry: Vec<HamfFaultIsolationTelemetryEntry> = (1..=8)
            .map(|id| HamfFaultIsolationTelemetryEntry {
                node_id: id,
                post_failover_fidelity_permille: 991 + (id % 8),
                fault_isolation_accuracy_permille: 989 + (id % 8),
                reroute_convergence_ns: 1250 + (id % 10) * 10,
            })
            .collect();

        let profiles = [
            PROFILE_SPACE_GROUND_AUTONOMOUS_LINK_FAILOVER,
            PROFILE_TOPOLOGICAL_BYZANTINE_FAULT_ISOLATION,
            PROFILE_REDUNDANT_OPTICAL_GROUND_STATION_HANDOVER,
            PROFILE_ZERO_LOSS_ANYONIC_STATE_REROUTING,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = HamfCvFaultIsolationEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamf_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = HamfDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
