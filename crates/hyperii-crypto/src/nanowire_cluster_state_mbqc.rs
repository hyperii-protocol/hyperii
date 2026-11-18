#![forbid(unsafe_code)]
//! # Stage 243: Cryogenic Superconducting Nanowire Multi-Mode Continuous-Variable Cluster State Generation & Fault-Tolerant Measurement-Based Quantum Computing (MBQC) Engine (`SNMB`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-474: Superconducting Nanowire Continuous-Variable Cluster State MBQC Engine (Stage 243)
//!
//! Conformance: CONF-225 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 243 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNMB" (0x53, 0x4E, 0x4D, 0x42).
pub const SNMB_CLUSTER_MBQC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x42];

/// Current Protocol Version for Stage 243.
pub const SNMB_CLUSTER_MBQC_VERSION: u8 = 1;

/// Canonical wire length for Stage 243: strictly 240 bytes.
pub const SNMB_CLUSTER_MBQC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNMB_CLUSTER_MBQC_STR: &str = "HYPERII-V3-SNMB-CLUSTER-MBQC-V1";

// ============================================================================
// STAGE 243 PROFILES
// ============================================================================

/// Profile 1: Continuous-Variable Grid Cluster State Generation & MBQC.
pub const PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC: u16 = 1;

/// Profile 2: Time-Domain Multiplexed CV Cluster Fabric.
pub const PROFILE_TIME_DOMAIN_MULTIPLEXED_CV_CLUSTER_FABRIC: u16 = 2;

/// Profile 3: Fault-Tolerant GKP-Encoded Cluster Teleportation.
pub const PROFILE_FAULT_TOLERANT_GKP_ENCODED_CLUSTER_TELEPORTATION: u16 = 3;

/// Profile 4: Distributed Measurement-Based Logical Gate Engine.
pub const PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE: u16 = 4;

// ============================================================================
// STAGE 243 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMB_CLUSTER_GRAPH_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMB_HOMODYNE_MEASUREMENT_RESOLVED: u8 = 0x02;
pub const FLAG_SNMB_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMB_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMB_STAGES: u8 = FLAG_SNMB_CLUSTER_GRAPH_INITIALIZED
    | FLAG_SNMB_HOMODYNE_MEASUREMENT_RESOLVED
    | FLAG_SNMB_STATE_LATCHED
    | FLAG_SNMB_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 243 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMB_CLUSTER_NODES: u32 = 1;
pub const MAX_SNMB_CLUSTER_NODES: u32 = 1024;
pub const MIN_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE: u32 = 1; // 0.001 SNU
pub const MAX_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE: u32 = 1000; // 1.000 SNU
pub const MIN_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE: u32 = 100; // 10.0%
pub const MAX_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE: u32 = 900; // 90.0%
pub const MIN_SNMB_LOGICAL_BELL_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNMB_LOGICAL_BELL_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMB_MBQC_CLOCK_RATE_MHZ: u32 = 10;
pub const MAX_SNMB_MBQC_CLOCK_RATE_MHZ: u32 = 10000;
pub const MIN_SNMB_TOPOLOGICAL_CORRECTION_MARGIN_PERMILLE: u32 = 10; // 1.0%
pub const MAX_SNMB_TOPOLOGICAL_CORRECTION_MARGIN_PERMILLE: u32 = 500; // 50.0%
pub const MAX_SNMB_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single continuous-variable cluster node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmbClusterNodeCalibrationEntry {
    pub node_id: u32,
    pub squeezing_parameter_scaled_100: u32,
    pub carrier_frequency_ghz: u32,
    pub optical_phase_offset_mrad: u32,
}

/// Telemetry entry for homodyne nullifier measurement and GKP syndrome extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmbHomodyneMeasurementTelemetryEntry {
    pub node_id: u32,
    pub nullifier_variance_sub_shot_noise_permille: u32,
    pub homodyne_detection_efficiency_permille: u32,
    pub gkp_error_syndrome_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 243 SNMB Cluster MBQC Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmbDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_cluster_nodes_count: u32,
    pub mean_nullifier_variance_sub_shot_noise_permille: u32,
    pub mean_homodyne_detection_efficiency_permille: u32,
    pub mean_gkp_error_syndrome_threshold_permille: u32,
    pub mean_logical_bell_fidelity_permille: u32,
    pub mean_mbqc_clock_rate_mhz: u32,
    pub mean_topological_correction_margin_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cluster_graph_merkle_root: [u8; 32],
    pub homodyne_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmbDescriptor>() == SNMB_CLUSTER_MBQC_WIRE_LEN);

impl SnmbDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMB_CLUSTER_MBQC_WIRE_LEN] {
        let mut bytes = [0u8; SNMB_CLUSTER_MBQC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_cluster_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_nullifier_variance_sub_shot_noise_permille
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_homodyne_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_gkp_error_syndrome_threshold_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_logical_bell_fidelity_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_mbqc_clock_rate_mhz.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_topological_correction_margin_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.cluster_graph_merkle_root);
        bytes[144..176].copy_from_slice(&self.homodyne_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_snmb_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNMB_CLUSTER_MBQC_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmbClusterMbqcError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNMB_CLUSTER_MBQC_MAGIC {
            return Err(SnmbClusterMbqcError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNMB_CLUSTER_MBQC_VERSION {
            return Err(SnmbClusterMbqcError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNMB_STAGES {
            return Err(SnmbClusterMbqcError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC
            ..=PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE)
            .contains(&profile_id)
        {
            return Err(SnmbClusterMbqcError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_cluster_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNMB_CLUSTER_NODES..=MAX_SNMB_CLUSTER_NODES)
            .contains(&evaluated_cluster_nodes_count)
        {
            return Err(SnmbClusterMbqcError::ClusterNodesOutOfBounds {
                count: evaluated_cluster_nodes_count,
            });
        }

        let mean_nullifier_variance_sub_shot_noise_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE
            ..=MAX_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE)
            .contains(&mean_nullifier_variance_sub_shot_noise_permille)
        {
            return Err(SnmbClusterMbqcError::NullifierVarianceOutOfBounds {
                variance_permille: mean_nullifier_variance_sub_shot_noise_permille,
            });
        }

        let mean_homodyne_detection_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE
            ..=MAX_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE)
            .contains(&mean_homodyne_detection_efficiency_permille)
        {
            return Err(SnmbClusterMbqcError::HomodyneEfficiencyOutOfBounds {
                efficiency_permille: mean_homodyne_detection_efficiency_permille,
            });
        }

        let mean_gkp_error_syndrome_threshold_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE
            ..=MAX_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE)
            .contains(&mean_gkp_error_syndrome_threshold_permille)
        {
            return Err(SnmbClusterMbqcError::GkpErrorSyndromeOutOfBounds {
                threshold_permille: mean_gkp_error_syndrome_threshold_permille,
            });
        }

        let mean_logical_bell_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNMB_LOGICAL_BELL_FIDELITY_PERMILLE..=MAX_SNMB_LOGICAL_BELL_FIDELITY_PERMILLE)
            .contains(&mean_logical_bell_fidelity_permille)
        {
            return Err(SnmbClusterMbqcError::LogicalBellFidelityOutOfBounds {
                fidelity_permille: mean_logical_bell_fidelity_permille,
            });
        }

        let mean_mbqc_clock_rate_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNMB_MBQC_CLOCK_RATE_MHZ..=MAX_SNMB_MBQC_CLOCK_RATE_MHZ)
            .contains(&mean_mbqc_clock_rate_mhz)
        {
            return Err(SnmbClusterMbqcError::ClockRateOutOfBounds {
                clock_rate_mhz: mean_mbqc_clock_rate_mhz,
            });
        }

        let mean_topological_correction_margin_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNMB_TOPOLOGICAL_CORRECTION_MARGIN_PERMILLE
            ..=MAX_SNMB_TOPOLOGICAL_CORRECTION_MARGIN_PERMILLE)
            .contains(&mean_topological_correction_margin_permille)
        {
            return Err(SnmbClusterMbqcError::TopologicalMarginOutOfBounds {
                margin_permille: mean_topological_correction_margin_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNMB_LATENCY_NS {
            return Err(SnmbClusterMbqcError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnmbClusterMbqcError::EndpointIdentityCollision);
        }

        let mut cluster_graph_merkle_root = [0u8; 32];
        cluster_graph_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut homodyne_telemetry_digest = [0u8; 32];
        homodyne_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_cluster_nodes_count,
            mean_nullifier_variance_sub_shot_noise_permille,
            mean_homodyne_detection_efficiency_permille,
            mean_gkp_error_syndrome_threshold_permille,
            mean_logical_bell_fidelity_permille,
            mean_mbqc_clock_rate_mhz,
            mean_topological_correction_margin_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cluster_graph_merkle_root,
            homodyne_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SnmbClusterMbqcError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 243 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmbClusterMbqcError {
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
    ClusterNodesOutOfBounds {
        count: u32,
    },
    NullifierVarianceOutOfBounds {
        variance_permille: u32,
    },
    HomodyneEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    GkpErrorSyndromeOutOfBounds {
        threshold_permille: u32,
    },
    LogicalBellFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    ClockRateOutOfBounds {
        clock_rate_mhz: u32,
    },
    TopologicalMarginOutOfBounds {
        margin_permille: u32,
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

impl fmt::Display for SnmbClusterMbqcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNMB magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNMB version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNMB flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNMB profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Cluster node calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Homodyne measurement telemetry entries cannot be empty")
            }
            Self::ClusterNodesOutOfBounds { count } => {
                write!(f, "Cluster node count out of bounds: {}", count)
            }
            Self::NullifierVarianceOutOfBounds { variance_permille } => {
                write!(
                    f,
                    "Nullifier variance out of bounds: {} permille",
                    variance_permille
                )
            }
            Self::HomodyneEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Homodyne efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::GkpErrorSyndromeOutOfBounds { threshold_permille } => {
                write!(
                    f,
                    "GKP error syndrome threshold out of bounds: {} permille",
                    threshold_permille
                )
            }
            Self::LogicalBellFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Logical Bell fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::ClockRateOutOfBounds { clock_rate_mhz } => {
                write!(f, "MBQC clock rate out of bounds: {} MHz", clock_rate_mhz)
            }
            Self::TopologicalMarginOutOfBounds { margin_permille } => {
                write!(
                    f,
                    "Topological correction margin out of bounds: {} permille",
                    margin_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Entry count mismatch: cal={}, telem={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current={}, next={}", current, next)
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Tx master and Rx target identities cannot be identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency exceeded SLO: {} ns", latency_ns)
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for SnmbClusterMbqcError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_snmb_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNMB_CLUSTER_MBQC_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNMB_CLUSTER_MBQC_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snmb_merkle_root(entries: &[SnmbClusterNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.squeezing_parameter_scaled_100.to_le_bytes());
            buf[8..12].copy_from_slice(&e.carrier_frequency_ghz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.optical_phase_offset_mrad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&combined));
            } else {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[0]);
                next_layer.push(blake3_hash(&combined));
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_snmb_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xFE;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 243 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 243 SNMB Cluster MBQC Engine.
pub struct SnmbClusterMbqcEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_cluster_nodes: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    cluster_graph_merkle_root: [u8; 32],
    homodyne_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_nullifier_variance_sub_shot_noise_permille: u32,
    pub mean_homodyne_detection_efficiency_permille: u32,
    pub mean_gkp_error_syndrome_threshold_permille: u32,
    pub mean_logical_bell_fidelity_permille: u32,
    pub mean_mbqc_clock_rate_mhz: u32,
    pub mean_topological_correction_margin_permille: u32,
}

impl SnmbClusterMbqcEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_cluster_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            cluster_graph_merkle_root: [0u8; 32],
            homodyne_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_nullifier_variance_sub_shot_noise_permille: 0,
            mean_homodyne_detection_efficiency_permille: 0,
            mean_gkp_error_syndrome_threshold_permille: 0,
            mean_logical_bell_fidelity_permille: 0,
            mean_mbqc_clock_rate_mhz: 0,
            mean_topological_correction_margin_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize cluster state graph calibration, node squeezing, and frequencies.
    pub fn initialize_cluster_graph_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnmbClusterNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmbClusterMbqcError> {
        if !(PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC
            ..=PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE)
            .contains(&profile_id)
        {
            return Err(SnmbClusterMbqcError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnmbClusterMbqcError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNMB_CLUSTER_NODES..=MAX_SNMB_CLUSTER_NODES).contains(&count) {
            return Err(SnmbClusterMbqcError::ClusterNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnmbClusterMbqcError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_cluster_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set logical fidelity, clock rate, and topological margin based on profile
        match profile_id {
            PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC => {
                self.mean_logical_bell_fidelity_permille = 982; // 98.2%
                self.mean_mbqc_clock_rate_mhz = 250; // 250 MHz
                self.mean_topological_correction_margin_permille = 120; // 12.0%
            }
            PROFILE_TIME_DOMAIN_MULTIPLEXED_CV_CLUSTER_FABRIC => {
                self.mean_logical_bell_fidelity_permille = 988; // 98.8%
                self.mean_mbqc_clock_rate_mhz = 1200; // 1.20 GHz
                self.mean_topological_correction_margin_permille = 160; // 16.0%
            }
            PROFILE_FAULT_TOLERANT_GKP_ENCODED_CLUSTER_TELEPORTATION => {
                self.mean_logical_bell_fidelity_permille = 994; // 99.4%
                self.mean_mbqc_clock_rate_mhz = 500; // 500 MHz
                self.mean_topological_correction_margin_permille = 280; // 28.0%
            }
            PROFILE_DISTRIBUTED_MEASUREMENT_BASED_LOGICAL_GATE_ENGINE => {
                self.mean_logical_bell_fidelity_permille = 999; // 99.9%
                self.mean_mbqc_clock_rate_mhz = 2500; // 2.50 GHz
                self.mean_topological_correction_margin_permille = 350; // 35.0%
            }
            _ => {
                self.mean_logical_bell_fidelity_permille = 950;
                self.mean_mbqc_clock_rate_mhz = 100;
                self.mean_topological_correction_margin_permille = 50;
            }
        }

        let root = compute_snmb_merkle_root(entries);
        self.cluster_graph_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNMB_CLUSTER_GRAPH_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce homodyne measurement telemetry, nullifier variance, detection efficiency, and GKP syndrome.
    pub fn resolve_homodyne_measurement_telemetry_and_mbqc(
        &mut self,
        telemetry: &[SnmbHomodyneMeasurementTelemetryEntry],
    ) -> Result<[u8; 32], SnmbClusterMbqcError> {
        if (self.lifecycle_flags & FLAG_SNMB_CLUSTER_GRAPH_INITIALIZED) == 0 {
            return Err(SnmbClusterMbqcError::InvalidLifecycleOrder {
                required: FLAG_SNMB_CLUSTER_GRAPH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnmbClusterMbqcError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_cluster_nodes {
            return Err(SnmbClusterMbqcError::MismatchedEntryCount {
                calibration_count: self.evaluated_cluster_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_var = 0u64;
        let mut sum_eff = 0u64;
        let mut sum_syn = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.nullifier_variance_sub_shot_noise_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.homodyne_detection_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.gkp_error_syndrome_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_var += t.nullifier_variance_sub_shot_noise_permille as u64;
            sum_eff += t.homodyne_detection_efficiency_permille as u64;
            sum_syn += t.gkp_error_syndrome_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_var = (sum_var / n) as u32;
        let avg_eff = (sum_eff / n) as u32;
        let avg_syn = (sum_syn / n) as u32;

        self.mean_nullifier_variance_sub_shot_noise_permille = avg_var.clamp(
            MIN_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE,
            MAX_SNMB_NULLIFIER_VARIANCE_SUB_SHOT_NOISE_PERMILLE,
        );
        self.mean_homodyne_detection_efficiency_permille = avg_eff.clamp(
            MIN_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE,
            MAX_SNMB_HOMODYNE_DETECTION_EFFICIENCY_PERMILLE,
        );
        self.mean_gkp_error_syndrome_threshold_permille = avg_syn.clamp(
            MIN_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE,
            MAX_SNMB_GKP_ERROR_SYNDROME_THRESHOLD_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.homodyne_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNMB_HOMODYNE_MEASUREMENT_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnmbDescriptor, [u8; SNMB_CLUSTER_MBQC_WIRE_LEN]), SnmbClusterMbqcError> {
        if (self.lifecycle_flags & FLAG_SNMB_HOMODYNE_MEASUREMENT_RESOLVED) == 0 {
            return Err(SnmbClusterMbqcError::InvalidLifecycleOrder {
                required: FLAG_SNMB_HOMODYNE_MEASUREMENT_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnmbClusterMbqcError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNMB_LATENCY_NS {
            return Err(SnmbClusterMbqcError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNMB_STATE_LATCHED | FLAG_SNMB_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and logical Bell fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.cluster_graph_merkle_root);
        state_buf[36..68].copy_from_slice(&self.homodyne_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_logical_bell_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SnmbDescriptor {
            magic: SNMB_CLUSTER_MBQC_MAGIC,
            version: SNMB_CLUSTER_MBQC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_cluster_nodes_count: self.evaluated_cluster_nodes,
            mean_nullifier_variance_sub_shot_noise_permille: self
                .mean_nullifier_variance_sub_shot_noise_permille,
            mean_homodyne_detection_efficiency_permille: self
                .mean_homodyne_detection_efficiency_permille,
            mean_gkp_error_syndrome_threshold_permille: self
                .mean_gkp_error_syndrome_threshold_permille,
            mean_logical_bell_fidelity_permille: self.mean_logical_bell_fidelity_permille,
            mean_mbqc_clock_rate_mhz: self.mean_mbqc_clock_rate_mhz,
            mean_topological_correction_margin_permille: self
                .mean_topological_correction_margin_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cluster_graph_merkle_root: self.cluster_graph_merkle_root,
            homodyne_telemetry_digest: self.homodyne_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_snmb_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmbClusterNodeCalibrationEntry],
        telemetry: &[SnmbHomodyneMeasurementTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SnmbDescriptor, [u8; SNMB_CLUSTER_MBQC_WIRE_LEN]), SnmbClusterMbqcError> {
        let t0 = Instant::now();
        self.initialize_cluster_graph_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_homodyne_measurement_telemetry_and_mbqc(telemetry)?;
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
    fn test_stage243_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<SnmbDescriptor>(),
            SNMB_CLUSTER_MBQC_WIRE_LEN,
            "SnmbDescriptor wire size must strictly be 240 bytes"
        );
        let desc = SnmbDescriptor {
            magic: SNMB_CLUSTER_MBQC_MAGIC,
            version: SNMB_CLUSTER_MBQC_VERSION,
            flags: FLAG_ALL_SNMB_STAGES,
            profile_id: PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
            epoch: 1,
            evaluated_cluster_nodes_count: 4,
            mean_nullifier_variance_sub_shot_noise_permille: 150,
            mean_homodyne_detection_efficiency_permille: 950,
            mean_gkp_error_syndrome_threshold_permille: 300,
            mean_logical_bell_fidelity_permille: 980,
            mean_mbqc_clock_rate_mhz: 250,
            mean_topological_correction_margin_permille: 120,
            execution_latency_ns: 1_000_000,
            tx_master_hgei: [0x11u8; 32],
            rx_target_hgei: [0x22u8; 32],
            cluster_graph_merkle_root: [0x33u8; 32],
            homodyne_telemetry_digest: [0x44u8; 32],
            latched_post_state_root: [0x55u8; 32],
            keyed_blake3_mac: [0x66u8; 32],
        };
        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), 240);
        assert_eq!(&wire[0..4], &SNMB_CLUSTER_MBQC_MAGIC);
    }

    #[test]
    fn test_stage243_merkle_root_single_and_odd() {
        let single = [SnmbClusterNodeCalibrationEntry {
            node_id: 1,
            squeezing_parameter_scaled_100: 1200,
            carrier_frequency_ghz: 193,
            optical_phase_offset_mrad: 50,
        }];
        let r1 = compute_snmb_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let triple = [
            SnmbClusterNodeCalibrationEntry {
                node_id: 1,
                squeezing_parameter_scaled_100: 1200,
                carrier_frequency_ghz: 193,
                optical_phase_offset_mrad: 50,
            },
            SnmbClusterNodeCalibrationEntry {
                node_id: 2,
                squeezing_parameter_scaled_100: 1300,
                carrier_frequency_ghz: 194,
                optical_phase_offset_mrad: 60,
            },
            SnmbClusterNodeCalibrationEntry {
                node_id: 3,
                squeezing_parameter_scaled_100: 1400,
                carrier_frequency_ghz: 195,
                optical_phase_offset_mrad: 70,
            },
        ];
        let r3 = compute_snmb_merkle_root(&triple);
        assert_ne!(r3, [0u8; 32]);
        assert_ne!(r1, r3);
    }

    #[test]
    fn test_stage243_lifecycle_and_tamper_rejection() {
        let auth_key = [0x42u8; 32];
        let mut engine = SnmbClusterMbqcEngine::new(0).with_auth_key(auth_key);

        let cal = vec![
            SnmbClusterNodeCalibrationEntry {
                node_id: 1,
                squeezing_parameter_scaled_100: 1250,
                carrier_frequency_ghz: 193,
                optical_phase_offset_mrad: 40,
            },
            SnmbClusterNodeCalibrationEntry {
                node_id: 2,
                squeezing_parameter_scaled_100: 1350,
                carrier_frequency_ghz: 194,
                optical_phase_offset_mrad: 50,
            },
        ];

        let telem = vec![
            SnmbHomodyneMeasurementTelemetryEntry {
                node_id: 1,
                nullifier_variance_sub_shot_noise_permille: 120,
                homodyne_detection_efficiency_permille: 960,
                gkp_error_syndrome_permille: 250,
            },
            SnmbHomodyneMeasurementTelemetryEntry {
                node_id: 2,
                nullifier_variance_sub_shot_noise_permille: 140,
                homodyne_detection_efficiency_permille: 970,
                gkp_error_syndrome_permille: 270,
            },
        ];

        let tx = make_test_snmb_node(0x01);
        let rx = make_test_snmb_node(0x02);

        let (desc, wire) = engine
            .execute_full_snmb_lifecycle(
                PROFILE_CONTINUOUS_VARIABLE_GRID_CLUSTER_STATE_MBQC,
                &cal,
                &telem,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_cluster_nodes_count, 2);

        let parsed =
            SnmbDescriptor::from_wire_bytes(&wire, &auth_key).expect("Parsing wire bytes failed");
        assert_eq!(parsed, desc);

        // Tamper test
        let mut tampered = wire;
        tampered[20] ^= 0xFF;
        assert!(SnmbDescriptor::from_wire_bytes(&tampered, &auth_key).is_err());
    }
}
