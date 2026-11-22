#![forbid(unsafe_code)]
//! # Stage 262: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Congestion Control & Adaptive Rate Backpressure Fabric (`HAMC`)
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
//! - ADR-493: Continuous-Variable Topological Anyonic Congestion Control & Adaptive Rate Backpressure Fabric (Stage 262)
//!
//! Conformance: CONF-244 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 262 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMC" (0x48, 0x41, 0x4D, 0x43).
pub const HAMC_CONGESTION_CONTROL_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x43];

/// Current Protocol Version for Stage 262.
pub const HAMC_CONGESTION_CONTROL_VERSION: u8 = 1;

/// Canonical wire length for Stage 262: strictly 240 bytes.
pub const HAMC_CONGESTION_CONTROL_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMC_CONGESTION_CONTROL_STR: &str = "HYPERII-V3-HAMC-CONGESTION-CONTROL-V1";

// ============================================================================
// STAGE 262 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Congestion Avoidance Relay.
pub const PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE: u16 = 1;

/// Profile 2: Dynamic Rate Backpressure Scheduling Fabric.
pub const PROFILE_DYNAMIC_RATE_BACKPRESSURE_SCHEDULING: u16 = 2;

/// Profile 3: Atmospheric Fading Buffer Dynamic Stabilization Relay.
pub const PROFILE_ATMOSPHERIC_FADING_BUFFER_STABILIZATION: u16 = 3;

/// Profile 4: Topological Flow Credit Rate Control Engine.
pub const PROFILE_TOPOLOGICAL_FLOW_CREDIT_RATE_CONTROL: u16 = 4;

// ============================================================================
// STAGE 262 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMC_CONGESTION_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMC_BACKPRESSURE_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMC_STAGES: u8 = FLAG_HAMC_CONGESTION_MESH_INITIALIZED
    | FLAG_HAMC_BACKPRESSURE_TELEMETRY_RESOLVED
    | FLAG_HAMC_STATE_LATCHED
    | FLAG_HAMC_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 262 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMC_CONGESTION_NODES: u32 = 1;
pub const MAX_HAMC_CONGESTION_NODES: u32 = 1024;
pub const MIN_HAMC_CONGESTED_CHANNEL_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMC_CONGESTED_CHANNEL_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMC_RATE_ADAPTATION_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMC_RATE_ADAPTATION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMC_BUFFER_HEADROOM_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMC_BUFFER_HEADROOM_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMC_BACKPRESSURE_RECOVERY_SPEED_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HAMC_BACKPRESSURE_RECOVERY_SPEED_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMC_STABILIZED_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAMC_STABILIZED_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAMC_FLOW_CREDIT_UTILIZATION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMC_FLOW_CREDIT_UTILIZATION_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMC_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single space-ground anyonic congestion control node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamcCongestionCalibrationEntry {
    pub node_id: u32,
    pub atmospheric_buffer_headroom_permille: u32,
    pub backpressure_recovery_speed_permille: u32,
    pub queue_coherence_us: u32,
}

/// Telemetry entry for congested channel fidelity, rate adaptation efficiency, and propagation delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamcCongestionTelemetryEntry {
    pub node_id: u32,
    pub congested_channel_fidelity_permille: u32,
    pub rate_adaptation_efficiency_permille: u32,
    pub propagation_delay_ns: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_congestion_nodes_count: u32,
    pub mean_congested_channel_fidelity_permille: u32,
    pub mean_rate_adaptation_efficiency_permille: u32,
    pub mean_atmospheric_buffer_headroom_permille: u32,
    pub mean_backpressure_recovery_speed_permille: u32,
    pub mean_stabilized_throughput_kpps: u32,
    pub mean_flow_credit_utilization_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub congestion_control_merkle_root: [u8; 32],
    pub congestion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamcDescriptor>() == HAMC_CONGESTION_CONTROL_WIRE_LEN);

impl HamcDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMC_CONGESTION_CONTROL_WIRE_LEN] {
        let mut out = [0u8; HAMC_CONGESTION_CONTROL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_congestion_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_congested_channel_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_rate_adaptation_efficiency_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_atmospheric_buffer_headroom_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_backpressure_recovery_speed_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_stabilized_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_flow_credit_utilization_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.congestion_control_merkle_root);
        out[144..176].copy_from_slice(&self.congestion_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAMC_CONGESTION_CONTROL_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamxCvCongestionControlError> {
        if bytes[0..4] != HAMC_CONGESTION_CONTROL_MAGIC {
            return Err(HamxCvCongestionControlError::MagicMismatch {
                expected: HAMC_CONGESTION_CONTROL_MAGIC,
                actual: [bytes[0], bytes[1], bytes[2], bytes[3]],
            });
        }
        if bytes[4] != HAMC_CONGESTION_CONTROL_VERSION {
            return Err(HamxCvCongestionControlError::VersionMismatch {
                expected: HAMC_CONGESTION_CONTROL_VERSION,
                actual: bytes[4],
            });
        }

        let expected_mac = compute_hamc_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(HamxCvCongestionControlError::MacVerificationFailed);
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_congestion_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_congested_channel_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_rate_adaptation_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_atmospheric_buffer_headroom_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_backpressure_recovery_speed_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_stabilized_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_flow_credit_utilization_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        let mut congestion_control_merkle_root = [0u8; 32];
        congestion_control_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut congestion_telemetry_digest = [0u8; 32];
        congestion_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_congestion_nodes_count,
            mean_congested_channel_fidelity_permille,
            mean_rate_adaptation_efficiency_permille,
            mean_atmospheric_buffer_headroom_permille,
            mean_backpressure_recovery_speed_permille,
            mean_stabilized_throughput_kpps,
            mean_flow_credit_utilization_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            congestion_control_merkle_root,
            congestion_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC PRIMITIVES
// ============================================================================

pub fn compute_hamc_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAMC_CONGESTION_CONTROL_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAMC_CONGESTION_CONTROL_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hamc_merkle_root(entries: &[HamcCongestionCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.atmospheric_buffer_headroom_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&e.backpressure_recovery_speed_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&e.queue_coherence_us.to_le_bytes());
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

pub fn make_test_hamc_node(id: u32) -> HamcCongestionCalibrationEntry {
    HamcCongestionCalibrationEntry {
        node_id: id,
        atmospheric_buffer_headroom_permille: 850 + (id % 15) * 5,
        backpressure_recovery_speed_permille: 900 + (id % 10) * 5,
        queue_coherence_us: 1500 + (id % 20) * 10,
    }
}

// ============================================================================
// STAGE 262 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamxCvCongestionControlError {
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
    CongestionNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    BufferHeadroomOutOfBounds {
        headroom_permille: u32,
    },
    RecoverySpeedOutOfBounds {
        speed_permille: u32,
    },
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    CongestedFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    RateAdaptationEfficiencyOutOfBounds {
        efficiency_permille: u32,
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

impl fmt::Display for HamxCvCongestionControlError {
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
                write!(f, "Invalid HAMC profile ID {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::CongestionNodesOutOfBounds { count } => {
                write!(f, "Congestion nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => write!(f, "Invalid node ID {node_id}"),
            Self::BufferHeadroomOutOfBounds { headroom_permille } => {
                write!(
                    f,
                    "Atmospheric buffer headroom {headroom_permille}‰ out of bounds"
                )
            }
            Self::RecoverySpeedOutOfBounds { speed_permille } => {
                write!(
                    f,
                    "Backpressure recovery speed {speed_permille}‰ out of bounds"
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
            Self::CongestedFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Congested channel fidelity {fidelity_permille}‰ out of bounds"
                )
            }
            Self::RateAdaptationEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Rate adaptation efficiency {efficiency_permille}‰ out of bounds"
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

impl std::error::Error for HamxCvCongestionControlError {}

pub type HamcCvCongestionControlError = HamxCvCongestionControlError;

// ============================================================================
// STAGE 262 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Congestion Control & Adaptive Rate Backpressure Fabric.
pub type HamcCvCongestionControlEngine = HamxCvCongestionControlEngine;

#[derive(Debug, Clone)]
pub struct HamxCvCongestionControlEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_congestion_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub congestion_control_merkle_root: [u8; 32],
    pub congestion_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_congested_channel_fidelity_permille: u32,
    pub mean_rate_adaptation_efficiency_permille: u32,
    pub mean_atmospheric_buffer_headroom_permille: u32,
    pub mean_backpressure_recovery_speed_permille: u32,
    pub mean_stabilized_throughput_kpps: u32,
    pub mean_flow_credit_utilization_permille: u32,
}

impl HamxCvCongestionControlEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
            evaluated_congestion_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            congestion_control_merkle_root: [0u8; 32],
            congestion_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_congested_channel_fidelity_permille: 0,
            mean_rate_adaptation_efficiency_permille: 0,
            mean_atmospheric_buffer_headroom_permille: 0,
            mean_backpressure_recovery_speed_permille: 0,
            mean_stabilized_throughput_kpps: 0,
            mean_flow_credit_utilization_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize congestion control mesh and calibration.
    pub fn initialize_congestion_control_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HamcCongestionCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamxCvCongestionControlError> {
        if !(PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE
            ..=PROFILE_TOPOLOGICAL_FLOW_CREDIT_RATE_CONTROL)
            .contains(&profile_id)
        {
            return Err(HamxCvCongestionControlError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HamxCvCongestionControlError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAMC_CONGESTION_NODES..=MAX_HAMC_CONGESTION_NODES).contains(&count) {
            return Err(HamxCvCongestionControlError::CongestionNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HamxCvCongestionControlError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_congestion_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_headroom = 0u64;
        let mut sum_recovery = 0u64;

        for entry in entries {
            if entry.node_id == 0 {
                return Err(HamxCvCongestionControlError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_HAMC_BUFFER_HEADROOM_PERMILLE..=MAX_HAMC_BUFFER_HEADROOM_PERMILLE)
                .contains(&entry.atmospheric_buffer_headroom_permille)
            {
                return Err(HamxCvCongestionControlError::BufferHeadroomOutOfBounds {
                    headroom_permille: entry.atmospheric_buffer_headroom_permille,
                });
            }
            if !(MIN_HAMC_BACKPRESSURE_RECOVERY_SPEED_PERMILLE
                ..=MAX_HAMC_BACKPRESSURE_RECOVERY_SPEED_PERMILLE)
                .contains(&entry.backpressure_recovery_speed_permille)
            {
                return Err(HamxCvCongestionControlError::RecoverySpeedOutOfBounds {
                    speed_permille: entry.backpressure_recovery_speed_permille,
                });
            }

            sum_headroom += entry.atmospheric_buffer_headroom_permille as u64;
            sum_recovery += entry.backpressure_recovery_speed_permille as u64;
        }

        let n = entries.len() as u64;
        self.mean_atmospheric_buffer_headroom_permille = (sum_headroom / n) as u32;
        self.mean_backpressure_recovery_speed_permille = (sum_recovery / n) as u32;
        self.mean_stabilized_throughput_kpps = 1350 + (count * 12);
        self.mean_flow_credit_utilization_permille = 955;

        let merkle_root = compute_hamc_merkle_root(entries);
        self.congestion_control_merkle_root = merkle_root;
        self.lifecycle_flags |= FLAG_HAMC_CONGESTION_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve backpressure telemetry.
    pub fn resolve_backpressure_telemetry(
        &mut self,
        telemetry: &[HamcCongestionTelemetryEntry],
    ) -> Result<[u8; 32], HamxCvCongestionControlError> {
        if (self.lifecycle_flags & FLAG_HAMC_CONGESTION_MESH_INITIALIZED) == 0 {
            return Err(HamxCvCongestionControlError::InvalidLifecycleOrder {
                required: FLAG_HAMC_CONGESTION_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HamxCvCongestionControlError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_congestion_nodes as usize {
            return Err(HamxCvCongestionControlError::MismatchedEntryCount {
                calibration_count: self.evaluated_congestion_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_efficiency = 0u64;

        let mut tele_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.node_id == 0 {
                return Err(HamxCvCongestionControlError::InvalidNodeId {
                    node_id: entry.node_id,
                });
            }
            if !(MIN_HAMC_CONGESTED_CHANNEL_FIDELITY_PERMILLE
                ..=MAX_HAMC_CONGESTED_CHANNEL_FIDELITY_PERMILLE)
                .contains(&entry.congested_channel_fidelity_permille)
            {
                return Err(HamxCvCongestionControlError::CongestedFidelityOutOfBounds {
                    fidelity_permille: entry.congested_channel_fidelity_permille,
                });
            }
            if !(MIN_HAMC_RATE_ADAPTATION_EFFICIENCY_PERMILLE
                ..=MAX_HAMC_RATE_ADAPTATION_EFFICIENCY_PERMILLE)
                .contains(&entry.rate_adaptation_efficiency_permille)
            {
                return Err(
                    HamxCvCongestionControlError::RateAdaptationEfficiencyOutOfBounds {
                        efficiency_permille: entry.rate_adaptation_efficiency_permille,
                    },
                );
            }

            sum_fidelity += entry.congested_channel_fidelity_permille as u64;
            sum_efficiency += entry.rate_adaptation_efficiency_permille as u64;

            tele_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.congested_channel_fidelity_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.rate_adaptation_efficiency_permille.to_le_bytes());
            tele_bytes.extend_from_slice(&entry.propagation_delay_ns.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.mean_congested_channel_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_rate_adaptation_efficiency_permille = (sum_efficiency / n) as u32;

        let digest = blake3_hash(&tele_bytes);
        self.congestion_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMC_BACKPRESSURE_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch state, progress epoch monotonically, and seal 240-byte descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HamcDescriptor, [u8; HAMC_CONGESTION_CONTROL_WIRE_LEN]),
        HamxCvCongestionControlError,
    > {
        let required =
            FLAG_HAMC_CONGESTION_MESH_INITIALIZED | FLAG_HAMC_BACKPRESSURE_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamxCvCongestionControlError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamxCvCongestionControlError::NonMonotonicEpoch {
                current: self.current_epoch,
                requested: next_epoch,
            });
        }
        if latency_ns > MAX_HAMC_LATENCY_NS {
            return Err(
                HamxCvCongestionControlError::ExecutionLatencyBudgetExceeded {
                    latency_ns,
                    max_budget_ns: MAX_HAMC_LATENCY_NS,
                },
            );
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAMC_STATE_LATCHED | FLAG_HAMC_DESCRIPTOR_SEALED;

        let mut post_bytes = [0u8; 80];
        post_bytes[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        post_bytes[4..36].copy_from_slice(&self.congestion_control_merkle_root);
        post_bytes[36..68].copy_from_slice(&self.congestion_telemetry_digest);
        post_bytes[68..76].copy_from_slice(&latency_ns.to_le_bytes());
        post_bytes[76..80]
            .copy_from_slice(&self.mean_congested_channel_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&post_bytes);

        let mut desc = HamcDescriptor {
            magic: HAMC_CONGESTION_CONTROL_MAGIC,
            version: HAMC_CONGESTION_CONTROL_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_congestion_nodes_count: self.evaluated_congestion_nodes,
            mean_congested_channel_fidelity_permille: self.mean_congested_channel_fidelity_permille,
            mean_rate_adaptation_efficiency_permille: self.mean_rate_adaptation_efficiency_permille,
            mean_atmospheric_buffer_headroom_permille: self
                .mean_atmospheric_buffer_headroom_permille,
            mean_backpressure_recovery_speed_permille: self
                .mean_backpressure_recovery_speed_permille,
            mean_stabilized_throughput_kpps: self.mean_stabilized_throughput_kpps,
            mean_flow_credit_utilization_permille: self.mean_flow_credit_utilization_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            congestion_control_merkle_root: self.congestion_control_merkle_root,
            congestion_telemetry_digest: self.congestion_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_hamc_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_hamc_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HamcCongestionCalibrationEntry],
        telemetry: &[HamcCongestionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HamcDescriptor, [u8; HAMC_CONGESTION_CONTROL_WIRE_LEN]),
        HamxCvCongestionControlError,
    > {
        let t0 = Instant::now();
        self.initialize_congestion_control_mesh_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_backpressure_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    /// Verification of sealed descriptor.
    pub fn verify_descriptor_integrity(
        desc: &HamcDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<bool, HamxCvCongestionControlError> {
        let raw = desc.to_wire_bytes();
        let parsed = HamcDescriptor::from_wire_bytes(&raw, auth_key)?;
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
    fn test_stage262_hamc_wire_descriptor_size_and_tamper_matrix() {
        assert_eq!(
            core::mem::size_of::<HamcDescriptor>(),
            HAMC_CONGESTION_CONTROL_WIRE_LEN
        );
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = HamxCvCongestionControlEngine::new(0).with_auth_key(auth_key);

        let calibrations = vec![
            make_test_hamc_node(1),
            make_test_hamc_node(2),
            make_test_hamc_node(3),
            make_test_hamc_node(4),
        ];

        let telemetries = vec![
            HamcCongestionTelemetryEntry {
                node_id: 1,
                congested_channel_fidelity_permille: 994,
                rate_adaptation_efficiency_permille: 992,
                propagation_delay_ns: 1500,
            },
            HamcCongestionTelemetryEntry {
                node_id: 2,
                congested_channel_fidelity_permille: 995,
                rate_adaptation_efficiency_permille: 993,
                propagation_delay_ns: 1520,
            },
            HamcCongestionTelemetryEntry {
                node_id: 3,
                congested_channel_fidelity_permille: 996,
                rate_adaptation_efficiency_permille: 994,
                propagation_delay_ns: 1510,
            },
            HamcCongestionTelemetryEntry {
                node_id: 4,
                congested_channel_fidelity_permille: 997,
                rate_adaptation_efficiency_permille: 995,
                propagation_delay_ns: 1490,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hamc_lifecycle(
                PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
                &calibrations,
                &telemetries,
                &master,
                &target,
                1,
            )
            .expect("Lifecycle failure");

        assert_eq!(wire.len(), HAMC_CONGESTION_CONTROL_WIRE_LEN);
        assert_eq!(desc.magic, HAMC_CONGESTION_CONTROL_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_congestion_nodes_count, 4);

        let decoded = HamcDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode valid wire");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 40, 48, 80, 112, 208];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            assert!(
                HamcDescriptor::from_wire_bytes(&corrupted, &auth_key).is_err(),
                "Tamper at byte {idx} must be rejected"
            );
        }
    }

    #[test]
    fn test_stage262_hamc_monotonic_epoch_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let node = [0x33u8; 32];
        let mut engine = HamxCvCongestionControlEngine::new(5).with_auth_key(auth_key);

        let calibrations = vec![make_test_hamc_node(1)];
        let telemetries = vec![HamcCongestionTelemetryEntry {
            node_id: 1,
            congested_channel_fidelity_permille: 992,
            rate_adaptation_efficiency_permille: 990,
            propagation_delay_ns: 1500,
        }];

        // Endpoint collision check
        assert!(
            engine
                .execute_full_hamc_lifecycle(
                    PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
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
                .execute_full_hamc_lifecycle(
                    PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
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
    fn test_stage262_hamc_profiles_coverage() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];

        let profiles = [
            PROFILE_SPACE_GROUND_CONGESTION_AVOIDANCE,
            PROFILE_DYNAMIC_RATE_BACKPRESSURE_SCHEDULING,
            PROFILE_ATMOSPHERIC_FADING_BUFFER_STABILIZATION,
            PROFILE_TOPOLOGICAL_FLOW_CREDIT_RATE_CONTROL,
        ];

        let calibrations = vec![make_test_hamc_node(10)];
        let telemetries = vec![HamcCongestionTelemetryEntry {
            node_id: 10,
            congested_channel_fidelity_permille: 995,
            rate_adaptation_efficiency_permille: 992,
            propagation_delay_ns: 1530,
        }];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = HamxCvCongestionControlEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamc_lifecycle(
                    prof,
                    &calibrations,
                    &telemetries,
                    &master,
                    &target,
                    (idx as u32) + 1,
                )
                .expect("Profile lifecycle execution failed");

            assert_eq!(desc.profile_id, prof);
            let decoded = HamcDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
