#![forbid(unsafe_code)]
//! # Stage 245: Cryogenic Superconducting Nanowire High-Dimensional Time-Frequency Hyper-Entangled Graph State Generation & Multi-Party Secret Sharing Engine (`SNHG`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-476: Superconducting Nanowire Time-Frequency Hyper-Entangled Graph State Multi-Party Secret Sharing Engine (Stage 245)
//!
//! Conformance: CONF-227 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 245 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNHG" (0x53, 0x4E, 0x48, 0x47).
pub const SNHG_HYPER_GRAPH_MAGIC: [u8; 4] = [0x53, 0x4E, 0x48, 0x47];

/// Current Protocol Version for Stage 245.
pub const SNHG_HYPER_GRAPH_VERSION: u8 = 1;

/// Canonical wire length for Stage 245: strictly 240 bytes.
pub const SNHG_HYPER_GRAPH_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNHG_HYPER_GRAPH_STR: &str = "HYPERII-V3-SNHG-HYPER-GRAPH-V1";

// ============================================================================
// STAGE 245 PROFILES
// ============================================================================

/// Profile 1: High-Dimensional Time-Frequency Hyper-Entangled Graph State Generation.
pub const PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH: u16 = 1;

/// Profile 2: Multi-Party Quantum Secret Sharing Threshold Scheme (k-of-n).
pub const PROFILE_MULTI_PARTY_QUANTUM_SECRET_SHARING_THRESHOLD_SCHEME: u16 = 2;

/// Profile 3: Cryogenic Nanowire Time-Bin Frequency-Comb Bipartite Cluster Mesh.
pub const PROFILE_CRYOGENIC_NANOWIRE_TIME_BIN_FREQUENCY_COMB_MESH: u16 = 3;

/// Profile 4: Fault-Tolerant High-Dimensional Graph Parity Transduction Engine.
pub const PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE: u16 = 4;

// ============================================================================
// STAGE 245 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNHG_GRAPH_STATE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNHG_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNHG_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNHG_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNHG_STAGES: u8 = FLAG_SNHG_GRAPH_STATE_INITIALIZED
    | FLAG_SNHG_TELEMETRY_RESOLVED
    | FLAG_SNHG_STATE_LATCHED
    | FLAG_SNHG_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 245 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNHG_HYPER_NODES: u32 = 1;
pub const MAX_SNHG_HYPER_NODES: u32 = 1024;
pub const MIN_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNHG_TIME_FREQUENCY_PURITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNHG_TIME_FREQUENCY_PURITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNHG_SECRET_SHARING_THRESHOLD_PERMILLE: u32 = 500; // 50.0%
pub const MAX_SNHG_SECRET_SHARING_THRESHOLD_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNHG_COINCIDENCE_RESOLVING_TIME_PS: u32 = 10; // 10 ps
pub const MAX_SNHG_COINCIDENCE_RESOLVING_TIME_PS: u32 = 5000; // 5000 ps
pub const MIN_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE: u32 = 1; // 0.1%
pub const MAX_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE: u32 = 150; // 15.0%
pub const MIN_SNHG_MULTI_PARTY_QUORUM_MARGIN_PERMILLE: u32 = 10; // 1.0%
pub const MAX_SNHG_MULTI_PARTY_QUORUM_MARGIN_PERMILLE: u32 = 500; // 50.0%
pub const MAX_SNHG_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single hyper-entangled graph node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnhgHyperNodeCalibrationEntry {
    pub node_id: u32,
    pub time_bin_delay_ps: u32,
    pub frequency_comb_channel_ghz: u32,
    pub squeezing_basis_mrad: u32,
}

/// Telemetry entry for hyper-entanglement visibility and error tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnhgTransductionTelemetryEntry {
    pub node_id: u32,
    pub entanglement_visibility_permille: u32,
    pub time_frequency_purity_permille: u32,
    pub qber_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 245 SNHG Hyper-Entangled Graph Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnhgDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_hyper_nodes_count: u32,
    pub mean_hyper_entanglement_visibility_permille: u32,
    pub mean_time_frequency_purity_permille: u32,
    pub mean_secret_sharing_threshold_permille: u32,
    pub mean_coincidence_resolving_time_ps: u32,
    pub mean_quantum_bit_error_rate_permille: u32,
    pub mean_multi_party_quorum_margin_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub hyper_graph_merkle_root: [u8; 32],
    pub transduction_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnhgDescriptor>() == SNHG_HYPER_GRAPH_WIRE_LEN);

impl SnhgDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNHG_HYPER_GRAPH_WIRE_LEN] {
        let mut bytes = [0u8; SNHG_HYPER_GRAPH_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_hyper_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_hyper_entanglement_visibility_permille
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(&self.mean_time_frequency_purity_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_secret_sharing_threshold_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_coincidence_resolving_time_ps.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_quantum_bit_error_rate_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_multi_party_quorum_margin_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.hyper_graph_merkle_root);
        bytes[144..176].copy_from_slice(&self.transduction_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_snhg_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNHG_HYPER_GRAPH_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnhgHyperGraphError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNHG_HYPER_GRAPH_MAGIC {
            return Err(SnhgHyperGraphError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNHG_HYPER_GRAPH_VERSION {
            return Err(SnhgHyperGraphError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNHG_STAGES {
            return Err(SnhgHyperGraphError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH
            ..=PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE)
            .contains(&profile_id)
        {
            return Err(SnhgHyperGraphError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_hyper_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNHG_HYPER_NODES..=MAX_SNHG_HYPER_NODES).contains(&evaluated_hyper_nodes_count) {
            return Err(SnhgHyperGraphError::HyperNodesOutOfBounds {
                count: evaluated_hyper_nodes_count,
            });
        }

        let mean_hyper_entanglement_visibility_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE
            ..=MAX_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE)
            .contains(&mean_hyper_entanglement_visibility_permille)
        {
            return Err(SnhgHyperGraphError::EntanglementVisibilityOutOfBounds {
                visibility_permille: mean_hyper_entanglement_visibility_permille,
            });
        }

        let mean_time_frequency_purity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNHG_TIME_FREQUENCY_PURITY_PERMILLE..=MAX_SNHG_TIME_FREQUENCY_PURITY_PERMILLE)
            .contains(&mean_time_frequency_purity_permille)
        {
            return Err(SnhgHyperGraphError::PurityOutOfBounds {
                purity_permille: mean_time_frequency_purity_permille,
            });
        }

        let mean_secret_sharing_threshold_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNHG_SECRET_SHARING_THRESHOLD_PERMILLE
            ..=MAX_SNHG_SECRET_SHARING_THRESHOLD_PERMILLE)
            .contains(&mean_secret_sharing_threshold_permille)
        {
            return Err(SnhgHyperGraphError::SecretSharingThresholdOutOfBounds {
                threshold_permille: mean_secret_sharing_threshold_permille,
            });
        }

        let mean_coincidence_resolving_time_ps =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNHG_COINCIDENCE_RESOLVING_TIME_PS..=MAX_SNHG_COINCIDENCE_RESOLVING_TIME_PS)
            .contains(&mean_coincidence_resolving_time_ps)
        {
            return Err(SnhgHyperGraphError::ResolvingTimeOutOfBounds {
                resolving_time_ps: mean_coincidence_resolving_time_ps,
            });
        }

        let mean_quantum_bit_error_rate_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE..=MAX_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE)
            .contains(&mean_quantum_bit_error_rate_permille)
        {
            return Err(SnhgHyperGraphError::QberOutOfBounds {
                qber_permille: mean_quantum_bit_error_rate_permille,
            });
        }

        let mean_multi_party_quorum_margin_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNHG_MULTI_PARTY_QUORUM_MARGIN_PERMILLE
            ..=MAX_SNHG_MULTI_PARTY_QUORUM_MARGIN_PERMILLE)
            .contains(&mean_multi_party_quorum_margin_permille)
        {
            return Err(SnhgHyperGraphError::QuorumMarginOutOfBounds {
                margin_permille: mean_multi_party_quorum_margin_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNHG_LATENCY_NS {
            return Err(SnhgHyperGraphError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnhgHyperGraphError::EndpointIdentityCollision);
        }

        let mut hyper_graph_merkle_root = [0u8; 32];
        hyper_graph_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut transduction_telemetry_digest = [0u8; 32];
        transduction_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_hyper_nodes_count,
            mean_hyper_entanglement_visibility_permille,
            mean_time_frequency_purity_permille,
            mean_secret_sharing_threshold_permille,
            mean_coincidence_resolving_time_ps,
            mean_quantum_bit_error_rate_permille,
            mean_multi_party_quorum_margin_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            hyper_graph_merkle_root,
            transduction_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SnhgHyperGraphError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 245 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnhgHyperGraphError {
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
    HyperNodesOutOfBounds {
        count: u32,
    },
    EntanglementVisibilityOutOfBounds {
        visibility_permille: u32,
    },
    PurityOutOfBounds {
        purity_permille: u32,
    },
    SecretSharingThresholdOutOfBounds {
        threshold_permille: u32,
    },
    ResolvingTimeOutOfBounds {
        resolving_time_ps: u32,
    },
    QberOutOfBounds {
        qber_permille: u32,
    },
    QuorumMarginOutOfBounds {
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

impl fmt::Display for SnhgHyperGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNHG magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNHG version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNHG flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNHG profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Hyper node calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Transduction telemetry entries cannot be empty")
            }
            Self::HyperNodesOutOfBounds { count } => {
                write!(f, "Hyper node count out of bounds: {}", count)
            }
            Self::EntanglementVisibilityOutOfBounds {
                visibility_permille,
            } => {
                write!(
                    f,
                    "Entanglement visibility out of bounds: {} permille",
                    visibility_permille
                )
            }
            Self::PurityOutOfBounds { purity_permille } => {
                write!(f, "Purity out of bounds: {} permille", purity_permille)
            }
            Self::SecretSharingThresholdOutOfBounds { threshold_permille } => {
                write!(
                    f,
                    "Secret sharing threshold out of bounds: {} permille",
                    threshold_permille
                )
            }
            Self::ResolvingTimeOutOfBounds { resolving_time_ps } => {
                write!(f, "Resolving time out of bounds: {} ps", resolving_time_ps)
            }
            Self::QberOutOfBounds { qber_permille } => {
                write!(f, "QBER out of bounds: {} permille", qber_permille)
            }
            Self::QuorumMarginOutOfBounds { margin_permille } => {
                write!(
                    f,
                    "Quorum margin out of bounds: {} permille",
                    margin_permille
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
                    latency_ns, MAX_SNHG_LATENCY_NS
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

impl std::error::Error for SnhgHyperGraphError {}

// ============================================================================
// STAGE 245 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_snhg_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNHG_HYPER_GRAPH_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNHG_HYPER_GRAPH_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snhg_merkle_root(nodes: &[SnhgHyperNodeCalibrationEntry]) -> [u8; 32] {
    if nodes.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = nodes
        .iter()
        .map(|node| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&node.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&node.time_bin_delay_ps.to_le_bytes());
            buf[8..12].copy_from_slice(&node.frequency_comb_channel_ghz.to_le_bytes());
            buf[12..16].copy_from_slice(&node.squeezing_basis_mrad.to_le_bytes());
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

pub fn make_test_snhg_node(id: u32) -> SnhgHyperNodeCalibrationEntry {
    SnhgHyperNodeCalibrationEntry {
        node_id: id,
        time_bin_delay_ps: 100 + (id % 50) * 10,
        frequency_comb_channel_ghz: 193_100 + (id % 40) * 50,
        squeezing_basis_mrad: 1570 + (id % 10) * 20,
    }
}

// ============================================================================
// STAGE 245 HYPER-ENTANGLED GRAPH ENGINE STATE MACHINE
// ============================================================================

pub struct SnhgHyperGraphEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_hyper_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub hyper_graph_merkle_root: [u8; 32],
    pub transduction_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_hyper_entanglement_visibility_permille: u32,
    pub mean_time_frequency_purity_permille: u32,
    pub mean_secret_sharing_threshold_permille: u32,
    pub mean_coincidence_resolving_time_ps: u32,
    pub mean_quantum_bit_error_rate_permille: u32,
    pub mean_multi_party_quorum_margin_permille: u32,
}

impl SnhgHyperGraphEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_hyper_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            hyper_graph_merkle_root: [0u8; 32],
            transduction_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_hyper_entanglement_visibility_permille: 0,
            mean_time_frequency_purity_permille: 0,
            mean_secret_sharing_threshold_permille: 0,
            mean_coincidence_resolving_time_ps: 0,
            mean_quantum_bit_error_rate_permille: 0,
            mean_multi_party_quorum_margin_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize hyper-entangled graph calibration, node time-bin delay, and comb channel.
    pub fn initialize_hyper_graph_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnhgHyperNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnhgHyperGraphError> {
        if !(PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH
            ..=PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE)
            .contains(&profile_id)
        {
            return Err(SnhgHyperGraphError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnhgHyperGraphError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNHG_HYPER_NODES..=MAX_SNHG_HYPER_NODES).contains(&count) {
            return Err(SnhgHyperGraphError::HyperNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnhgHyperGraphError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_hyper_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH => {
                self.mean_secret_sharing_threshold_permille = 750; // 75.0%
                self.mean_coincidence_resolving_time_ps = 35; // 35 ps
                self.mean_multi_party_quorum_margin_permille = 150; // 15.0%
            }
            PROFILE_MULTI_PARTY_QUANTUM_SECRET_SHARING_THRESHOLD_SCHEME => {
                self.mean_secret_sharing_threshold_permille = 667; // 66.7%
                self.mean_coincidence_resolving_time_ps = 45; // 45 ps
                self.mean_multi_party_quorum_margin_permille = 250; // 25.0%
            }
            PROFILE_CRYOGENIC_NANOWIRE_TIME_BIN_FREQUENCY_COMB_MESH => {
                self.mean_secret_sharing_threshold_permille = 800; // 80.0%
                self.mean_coincidence_resolving_time_ps = 25; // 25 ps
                self.mean_multi_party_quorum_margin_permille = 300; // 30.0%
            }
            PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE => {
                self.mean_secret_sharing_threshold_permille = 900; // 90.0%
                self.mean_coincidence_resolving_time_ps = 15; // 15 ps
                self.mean_multi_party_quorum_margin_permille = 400; // 40.0%
            }
            _ => {
                self.mean_secret_sharing_threshold_permille = 600;
                self.mean_coincidence_resolving_time_ps = 50;
                self.mean_multi_party_quorum_margin_permille = 100;
            }
        }

        let root = compute_snhg_merkle_root(entries);
        self.hyper_graph_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNHG_GRAPH_STATE_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce telemetry, visibility, purity, and quantum bit error rate.
    pub fn resolve_transduction_telemetry_and_secret_sharing(
        &mut self,
        telemetry: &[SnhgTransductionTelemetryEntry],
    ) -> Result<[u8; 32], SnhgHyperGraphError> {
        if (self.lifecycle_flags & FLAG_SNHG_GRAPH_STATE_INITIALIZED) == 0 {
            return Err(SnhgHyperGraphError::InvalidLifecycleOrder {
                required: FLAG_SNHG_GRAPH_STATE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnhgHyperGraphError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_hyper_nodes {
            return Err(SnhgHyperGraphError::MismatchedEntryCount {
                calibration_count: self.evaluated_hyper_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_vis = 0u64;
        let mut sum_pur = 0u64;
        let mut sum_qber = 0u64;

        for t in telemetry {
            if !(MIN_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE
                ..=MAX_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE)
                .contains(&t.entanglement_visibility_permille)
            {
                return Err(SnhgHyperGraphError::EntanglementVisibilityOutOfBounds {
                    visibility_permille: t.entanglement_visibility_permille,
                });
            }
            if !(MIN_SNHG_TIME_FREQUENCY_PURITY_PERMILLE..=MAX_SNHG_TIME_FREQUENCY_PURITY_PERMILLE)
                .contains(&t.time_frequency_purity_permille)
            {
                return Err(SnhgHyperGraphError::PurityOutOfBounds {
                    purity_permille: t.time_frequency_purity_permille,
                });
            }
            if !(MIN_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE
                ..=MAX_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE)
                .contains(&t.qber_permille)
            {
                return Err(SnhgHyperGraphError::QberOutOfBounds {
                    qber_permille: t.qber_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.entanglement_visibility_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.time_frequency_purity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.qber_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_vis += t.entanglement_visibility_permille as u64;
            sum_pur += t.time_frequency_purity_permille as u64;
            sum_qber += t.qber_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_vis = (sum_vis / n) as u32;
        let avg_pur = (sum_pur / n) as u32;
        let avg_qber = (sum_qber / n) as u32;

        self.mean_hyper_entanglement_visibility_permille = avg_vis.clamp(
            MIN_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE,
            MAX_SNHG_HYPER_ENTANGLEMENT_VISIBILITY_PERMILLE,
        );
        self.mean_time_frequency_purity_permille = avg_pur.clamp(
            MIN_SNHG_TIME_FREQUENCY_PURITY_PERMILLE,
            MAX_SNHG_TIME_FREQUENCY_PURITY_PERMILLE,
        );
        self.mean_quantum_bit_error_rate_permille = avg_qber.clamp(
            MIN_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE,
            MAX_SNHG_QUANTUM_BIT_ERROR_RATE_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.transduction_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNHG_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnhgDescriptor, [u8; SNHG_HYPER_GRAPH_WIRE_LEN]), SnhgHyperGraphError> {
        if (self.lifecycle_flags & FLAG_SNHG_TELEMETRY_RESOLVED) == 0 {
            return Err(SnhgHyperGraphError::InvalidLifecycleOrder {
                required: FLAG_SNHG_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnhgHyperGraphError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNHG_LATENCY_NS {
            return Err(SnhgHyperGraphError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNHG_STATE_LATCHED | FLAG_SNHG_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and threshold
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.hyper_graph_merkle_root);
        state_buf[36..68].copy_from_slice(&self.transduction_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_secret_sharing_threshold_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SnhgDescriptor {
            magic: SNHG_HYPER_GRAPH_MAGIC,
            version: SNHG_HYPER_GRAPH_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_hyper_nodes_count: self.evaluated_hyper_nodes,
            mean_hyper_entanglement_visibility_permille: self
                .mean_hyper_entanglement_visibility_permille,
            mean_time_frequency_purity_permille: self.mean_time_frequency_purity_permille,
            mean_secret_sharing_threshold_permille: self.mean_secret_sharing_threshold_permille,
            mean_coincidence_resolving_time_ps: self.mean_coincidence_resolving_time_ps,
            mean_quantum_bit_error_rate_permille: self.mean_quantum_bit_error_rate_permille,
            mean_multi_party_quorum_margin_permille: self.mean_multi_party_quorum_margin_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            hyper_graph_merkle_root: self.hyper_graph_merkle_root,
            transduction_telemetry_digest: self.transduction_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_snhg_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnhgHyperNodeCalibrationEntry],
        telemetry: &[SnhgTransductionTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SnhgDescriptor, [u8; SNHG_HYPER_GRAPH_WIRE_LEN]), SnhgHyperGraphError> {
        let t0 = Instant::now();
        self.initialize_hyper_graph_and_calibration(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_transduction_telemetry_and_secret_sharing(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    pub fn verify_descriptor(
        desc: &SnhgDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<(), SnhgHyperGraphError> {
        let wire_bytes = desc.to_wire_bytes();
        let parsed = SnhgDescriptor::from_wire_bytes(&wire_bytes, auth_key)?;
        if parsed != *desc {
            return Err(SnhgHyperGraphError::MacVerificationFailed);
        }
        Ok(())
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_auth_key() -> [u8; 32] {
        [0x5Au8; 32]
    }

    fn sample_tx_rx() -> ([u8; 32], [u8; 32]) {
        let mut tx = [0u8; 32];
        let mut rx = [0u8; 32];
        tx[0] = 0xAA;
        rx[0] = 0xBB;
        (tx, rx)
    }

    #[test]
    fn test_stage245_snhg_descriptor_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<SnhgDescriptor>(),
            SNHG_HYPER_GRAPH_WIRE_LEN
        );
        let (tx, rx) = sample_tx_rx();
        let mut engine = SnhgHyperGraphEngine::new(0).with_auth_key(sample_auth_key());

        let nodes = (0..8).map(make_test_snhg_node).collect::<Vec<_>>();
        let root = engine
            .initialize_hyper_graph_and_calibration(
                PROFILE_HIGH_DIMENSIONAL_TIME_FREQUENCY_HYPER_ENTANGLED_GRAPH,
                &nodes,
                &tx,
                &rx,
            )
            .expect("initialize calibration");
        assert_ne!(root, [0u8; 32]);

        let telemetry = (0..8)
            .map(|i| SnhgTransductionTelemetryEntry {
                node_id: i,
                entanglement_visibility_permille: 960,
                time_frequency_purity_permille: 980,
                qber_permille: 25,
            })
            .collect::<Vec<_>>();

        let tel_digest = engine
            .resolve_transduction_telemetry_and_secret_sharing(&telemetry)
            .expect("resolve telemetry");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine.latch_state(1, 100_000).expect("latch state");
        assert_eq!(desc.magic, SNHG_HYPER_GRAPH_MAGIC);
        assert_eq!(desc.version, SNHG_HYPER_GRAPH_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNHG_STAGES);
        assert!(desc.verify_mac(&sample_auth_key()));

        let parsed =
            SnhgDescriptor::from_wire_bytes(&wire, &sample_auth_key()).expect("parse wire");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage245_snhg_tamper_rejection() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = SnhgHyperGraphEngine::new(0).with_auth_key(sample_auth_key());

        let nodes = (0..4).map(make_test_snhg_node).collect::<Vec<_>>();
        engine
            .initialize_hyper_graph_and_calibration(
                PROFILE_MULTI_PARTY_QUANTUM_SECRET_SHARING_THRESHOLD_SCHEME,
                &nodes,
                &tx,
                &rx,
            )
            .expect("init");

        let telemetry = (0..4)
            .map(|i| SnhgTransductionTelemetryEntry {
                node_id: i,
                entanglement_visibility_permille: 950,
                time_frequency_purity_permille: 975,
                qber_permille: 30,
            })
            .collect::<Vec<_>>();
        engine
            .resolve_transduction_telemetry_and_secret_sharing(&telemetry)
            .expect("telemetry");

        let (desc, _) = engine.latch_state(1, 150_000).expect("latch");
        let mut wire = desc.to_wire_bytes();

        // Tamper magic
        wire[0] ^= 0xFF;
        assert!(SnhgDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[0] ^= 0xFF;

        // Tamper version
        wire[4] ^= 0xFF;
        assert!(SnhgDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[4] ^= 0xFF;

        // Tamper flags
        wire[5] ^= 0xFF;
        assert!(SnhgDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[5] ^= 0xFF;

        // Tamper MAC
        wire[239] ^= 0xFF;
        assert!(SnhgDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
    }

    #[test]
    fn test_stage245_snhg_lifecycle_order_and_bounds() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = SnhgHyperGraphEngine::new(1).with_auth_key(sample_auth_key());

        // Step 2 before Step 1 must fail
        let telemetry = vec![SnhgTransductionTelemetryEntry {
            node_id: 0,
            entanglement_visibility_permille: 950,
            time_frequency_purity_permille: 970,
            qber_permille: 20,
        }];
        assert!(engine
            .resolve_transduction_telemetry_and_secret_sharing(&telemetry)
            .is_err());

        // Step 3 before Step 2 must fail
        assert!(engine.latch_state(2, 50_000).is_err());

        // Endpoint collision must fail
        let nodes = (0..4).map(make_test_snhg_node).collect::<Vec<_>>();
        assert!(engine
            .initialize_hyper_graph_and_calibration(
                PROFILE_FAULT_TOLERANT_HIGH_DIMENSIONAL_GRAPH_PARITY_ENGINE,
                &nodes,
                &tx,
                &tx,
            )
            .is_err());

        // Non-monotonic epoch must fail
        let mut engine2 = SnhgHyperGraphEngine::new(5).with_auth_key(sample_auth_key());
        engine2
            .initialize_hyper_graph_and_calibration(
                PROFILE_CRYOGENIC_NANOWIRE_TIME_BIN_FREQUENCY_COMB_MESH,
                &nodes,
                &tx,
                &rx,
            )
            .unwrap();
        let tel4 = (0..4)
            .map(|i| SnhgTransductionTelemetryEntry {
                node_id: i,
                entanglement_visibility_permille: 960,
                time_frequency_purity_permille: 970,
                qber_permille: 20,
            })
            .collect::<Vec<_>>();
        engine2
            .resolve_transduction_telemetry_and_secret_sharing(&tel4)
            .unwrap();
        assert!(engine2.latch_state(4, 50_000).is_err()); // 4 <= 5
    }
}
