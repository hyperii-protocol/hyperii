#![forbid(unsafe_code)]

//! Stage 293: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Resiliency & Dynamic Multi-Path Backpressure Engine (SNMR)
//!
//! Standards & Frameworks:
//! - RFC 8439: ChaCha20 and Poly1305 / Keyed MAC
//! - BLAKE3 Cryptographic Hash Specification
//! - ADR-001: Cryptographic Primitives & Domain Separation
//! - ADR-004: Memory Safety & Zero-Copy Architecture
//! - ADR-005: Frame Encapsulation & Multiplexing
//! - ADR-011: Cryptographic Agility & Wire Encodings
//! - ADR-302: Post-Quantum Ephemeral Session Ratchets
//! - ADR-304: Domain Separation Catalogue
//! - ADR-309: Wire Formats & Zero-Copy Encoding
//! - ADR-397: Cryogenic Superconducting Nanowires & Anyonic Topological Braiding
//! - ADR-524: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Resiliency & Dynamic Multi-Path Backpressure Engine (Stage 293)
//!
//! Conformance: CONF-275 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 293 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'R' (0x53, 0x4E, 0x4D, 0x52).
pub const SNMR_BRAID_RESILIENCY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x52];

/// Canonical wire length: strictly 240 bytes.
pub const SNMR_BRAID_RESILIENCY_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMR_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMR-BRAID-RESILIENCY-BACKPRESSURE-V1";
pub const DOMAIN_SNMR_BRAID_RESILIENCY_BACKPRESSURE_STR: &str = SNMR_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 293 PROFILES
// ============================================================================

/// Profile 1: Dynamic Multi-Path Braid Routing Routine.
pub const PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING: u16 = 1;

/// Profile 2: Cryogenic Hotspot Suppression Routine.
pub const PROFILE_CRYOGENIC_HOTSPOT_SUPPRESSION: u16 = 2;

/// Profile 3: Adaptive Backpressure Mitigation Routine.
pub const PROFILE_ADAPTIVE_BACKPRESSURE_MITIGATION: u16 = 3;

/// Profile 4: Autonomous Braid Resiliency Director.
pub const PROFILE_AUTONOMOUS_BRAID_RESILIENCY_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 293 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMR_RESILIENCY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMR_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMR_STAGES: u8 = FLAG_SNMR_RESILIENCY_INITIALIZED
    | FLAG_SNMR_TELEMETRY_RESOLVED
    | FLAG_SNMR_STATE_LATCHED
    | FLAG_SNMR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 293 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMR_ROUTING_NODES: u32 = 1;
pub const MAX_SNMR_ROUTING_NODES: u32 = 1024;
pub const MIN_SNMR_RESILIENCY_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMR_RESILIENCY_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMR_BACKPRESSURE_SUPPRESSION_DB: u32 = 20; // 20 dB
pub const MAX_SNMR_BACKPRESSURE_SUPPRESSION_DB: u32 = 120; // 120 dB
pub const MIN_SNMR_MULTIPATH_REDUNDANCY_FACTOR: u32 = 1;
pub const MAX_SNMR_MULTIPATH_REDUNDANCY_FACTOR: u32 = 16;
pub const MIN_SNMR_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMR_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMR_FAILOVER_LATENCY_NS: u32 = 1;
pub const MAX_SNMR_FAILOVER_LATENCY_NS: u32 = 5_000;
pub const MIN_SNMR_COHERENCE_MARGIN_PPM: u32 = 1;
pub const MAX_SNMR_COHERENCE_MARGIN_PPM: u32 = 10_000;
pub const MAX_SNMR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single braiding resiliency node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmrResiliencyCalibrationEntry {
    pub node_id: u32,
    pub multipath_redundancy_factor: u32,
    pub cryogenic_temp_uk: u32,
    pub failover_latency_ns: u32,
}

/// Telemetry entry for resiliency fidelity, backpressure suppression, and coherence margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmrBackpressureTelemetryEntry {
    pub node_id: u32,
    pub resiliency_fidelity_permille: u32,
    pub backpressure_suppression_db: u32,
    pub coherence_margin_ppm: u32,
}

pub type SnmrCalibrationEntry = SnmrResiliencyCalibrationEntry;
pub type SnmrTelemetryEntry = SnmrBackpressureTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_resiliency_fidelity_permille: u32,
    pub mean_backpressure_suppression_db: u32,
    pub mean_multipath_redundancy_factor: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_failover_latency_ns: u32,
    pub mean_coherence_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resiliency_calibration_merkle_root: [u8; 32],
    pub backpressure_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmrDescriptor>() == SNMR_BRAID_RESILIENCY_WIRE_LEN);

impl SnmrDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMR_BRAID_RESILIENCY_WIRE_LEN] {
        let mut out = [0u8; SNMR_BRAID_RESILIENCY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_resiliency_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_backpressure_suppression_db.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_multipath_redundancy_factor.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_failover_latency_ns.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coherence_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.resiliency_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.backpressure_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMR_BRAID_RESILIENCY_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmrResiliencyError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMR_BRAID_RESILIENCY_MAGIC {
            return Err(SnmrResiliencyError::MagicMismatch {
                expected: SNMR_BRAID_RESILIENCY_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMR_WIRE_VERSION {
            return Err(SnmrResiliencyError::VersionMismatch {
                expected: SNMR_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_SNMR_STAGES) != FLAG_ALL_SNMR_STAGES {
            return Err(SnmrResiliencyError::MissingFlags {
                expected: FLAG_ALL_SNMR_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnmrResiliencyError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMR_ROUTING_NODES..=MAX_SNMR_ROUTING_NODES).contains(&evaluated_nodes_count) {
            return Err(SnmrResiliencyError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_resiliency_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMR_RESILIENCY_FIDELITY_PERMILLE..=MAX_SNMR_RESILIENCY_FIDELITY_PERMILLE)
            .contains(&mean_resiliency_fidelity_permille)
        {
            return Err(SnmrResiliencyError::OutOfBoundsResiliencyFidelity(
                mean_resiliency_fidelity_permille,
            ));
        }

        let mean_backpressure_suppression_db =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMR_BACKPRESSURE_SUPPRESSION_DB..=MAX_SNMR_BACKPRESSURE_SUPPRESSION_DB)
            .contains(&mean_backpressure_suppression_db)
        {
            return Err(SnmrResiliencyError::OutOfBoundsBackpressureSuppression(
                mean_backpressure_suppression_db,
            ));
        }

        let mean_multipath_redundancy_factor =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMR_MULTIPATH_REDUNDANCY_FACTOR..=MAX_SNMR_MULTIPATH_REDUNDANCY_FACTOR)
            .contains(&mean_multipath_redundancy_factor)
        {
            return Err(SnmrResiliencyError::OutOfBoundsMultipathRedundancy(
                mean_multipath_redundancy_factor,
            ));
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMR_CRYOGENIC_TEMP_UK..=MAX_SNMR_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmrResiliencyError::OutOfBoundsCryogenicTemp(
                mean_cryogenic_temp_uk,
            ));
        }

        let mean_failover_latency_ns = u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMR_FAILOVER_LATENCY_NS..=MAX_SNMR_FAILOVER_LATENCY_NS)
            .contains(&mean_failover_latency_ns)
        {
            return Err(SnmrResiliencyError::OutOfBoundsFailoverLatency(
                mean_failover_latency_ns,
            ));
        }

        let mean_coherence_margin_ppm =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNMR_COHERENCE_MARGIN_PPM..=MAX_SNMR_COHERENCE_MARGIN_PPM)
            .contains(&mean_coherence_margin_ppm)
        {
            return Err(SnmrResiliencyError::OutOfBoundsCoherenceMargin(
                mean_coherence_margin_ppm,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNMR_LATENCY_NS {
            return Err(SnmrResiliencyError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmrResiliencyError::IdenticalEndpoints);
        }

        let mut resiliency_calibration_merkle_root = [0u8; 32];
        resiliency_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut backpressure_telemetry_digest = [0u8; 32];
        backpressure_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snmr_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmrResiliencyError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_resiliency_fidelity_permille,
            mean_backpressure_suppression_db,
            mean_multipath_redundancy_factor,
            mean_cryogenic_temp_uk,
            mean_failover_latency_ns,
            mean_coherence_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resiliency_calibration_merkle_root,
            backpressure_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snmr_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(SNMR_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snmr_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while current_layer.len() > 1 {
        let parent_count = current_layer.len().div_ceil(2);
        let mut next_layer = Vec::with_capacity(parent_count);
        for chunk in current_layer.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&chunk[0]);
            if chunk.len() == 2 {
                buf[32..64].copy_from_slice(&chunk[1]);
            } else {
                buf[32..64].copy_from_slice(&chunk[0]);
            }
            next_layer.push(blake3_hash(&buf));
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_snmr_node(id: u32) -> SnmrResiliencyCalibrationEntry {
    SnmrResiliencyCalibrationEntry {
        node_id: id,
        multipath_redundancy_factor: 2 + (id % 4),
        cryogenic_temp_uk: 10_000 + (id % 20) * 500,
        failover_latency_ns: 50 + (id % 30) * 10,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmrResiliencyError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsResiliencyFidelity(u32),
    OutOfBoundsBackpressureSuppression(u32),
    OutOfBoundsMultipathRedundancy(u32),
    OutOfBoundsCryogenicTemp(u32),
    OutOfBoundsFailoverLatency(u32),
    OutOfBoundsCoherenceMargin(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for SnmrResiliencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::MissingFlags { expected, actual } => {
                write!(
                    f,
                    "Missing flags: expected 0x{expected:02X}, got 0x{actual:02X}"
                )
            }
            Self::InvalidProfile(id) => write!(f, "Invalid profile ID: {id}"),
            Self::NonMonotonicEpoch { current, attempted } => write!(
                f,
                "Non-monotonic epoch progression: current {current}, attempted {attempted}"
            ),
            Self::IdenticalEndpoints => write!(f, "Identical master and target endpoints"),
            Self::EmptyNodeList => write!(f, "Empty resiliency calibration node list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsResiliencyFidelity(rf) => {
                write!(f, "Out of bounds resiliency fidelity permille: {rf}")
            }
            Self::OutOfBoundsBackpressureSuppression(bs) => {
                write!(f, "Out of bounds backpressure suppression dB: {bs}")
            }
            Self::OutOfBoundsMultipathRedundancy(mr) => {
                write!(f, "Out of bounds multipath redundancy factor: {mr}")
            }
            Self::OutOfBoundsCryogenicTemp(ct) => {
                write!(f, "Out of bounds cryogenic temp uK: {ct}")
            }
            Self::OutOfBoundsFailoverLatency(fl) => {
                write!(f, "Out of bounds failover latency ns: {fl}")
            }
            Self::OutOfBoundsCoherenceMargin(cm) => {
                write!(f, "Out of bounds coherence margin ppm: {cm}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_SNMR_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for SnmrResiliencyError {}

// ============================================================================
// STAGE 293 ENGINE
// ============================================================================

pub struct SnmrResiliencyEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_resiliency_fidelity_permille: u32,
    pub mean_backpressure_suppression_db: u32,
    pub mean_multipath_redundancy_factor: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_failover_latency_ns: u32,
    pub mean_coherence_margin_ppm: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resiliency_calibration_merkle_root: [u8; 32],
    pub backpressure_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl SnmrResiliencyEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_resiliency_fidelity_permille: 0,
            mean_backpressure_suppression_db: 0,
            mean_multipath_redundancy_factor: 0,
            mean_cryogenic_temp_uk: 0,
            mean_failover_latency_ns: 0,
            mean_coherence_margin_ppm: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            resiliency_calibration_merkle_root: [0u8; 32],
            backpressure_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize resiliency mesh, validate calibration nodes, and derive Merkle Root.
    pub fn initialize_resiliency_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration_nodes: &[SnmrResiliencyCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmrResiliencyError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(SnmrResiliencyError::InvalidProfile(profile_id));
        }
        if calibration_nodes.is_empty() {
            return Err(SnmrResiliencyError::EmptyNodeList);
        }
        let count = calibration_nodes.len() as u32;
        if !(MIN_SNMR_ROUTING_NODES..=MAX_SNMR_ROUTING_NODES).contains(&count) {
            return Err(SnmrResiliencyError::OutOfBoundsEvaluatedNodes(count));
        }
        if tx_master == rx_target {
            return Err(SnmrResiliencyError::IdenticalEndpoints);
        }

        let mut sum_redundancy = 0u64;
        let mut sum_cryo = 0u64;
        let mut sum_latency = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration_nodes.len());
        for node in calibration_nodes {
            if !(MIN_SNMR_MULTIPATH_REDUNDANCY_FACTOR..=MAX_SNMR_MULTIPATH_REDUNDANCY_FACTOR)
                .contains(&node.multipath_redundancy_factor)
            {
                return Err(SnmrResiliencyError::OutOfBoundsMultipathRedundancy(
                    node.multipath_redundancy_factor,
                ));
            }
            if !(MIN_SNMR_CRYOGENIC_TEMP_UK..=MAX_SNMR_CRYOGENIC_TEMP_UK)
                .contains(&node.cryogenic_temp_uk)
            {
                return Err(SnmrResiliencyError::OutOfBoundsCryogenicTemp(
                    node.cryogenic_temp_uk,
                ));
            }
            if !(MIN_SNMR_FAILOVER_LATENCY_NS..=MAX_SNMR_FAILOVER_LATENCY_NS)
                .contains(&node.failover_latency_ns)
            {
                return Err(SnmrResiliencyError::OutOfBoundsFailoverLatency(
                    node.failover_latency_ns,
                ));
            }

            sum_redundancy += node.multipath_redundancy_factor as u64;
            sum_cryo += node.cryogenic_temp_uk as u64;
            sum_latency += node.failover_latency_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&node.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&node.multipath_redundancy_factor.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&node.cryogenic_temp_uk.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&node.failover_latency_ns.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        let root = compute_snmr_merkle_root(&leaf_hashes);

        self.profile_id = profile_id;
        self.evaluated_nodes_count = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.mean_multipath_redundancy_factor = (sum_redundancy / count as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_cryo / count as u64) as u32;
        self.mean_failover_latency_ns = (sum_latency / count as u64) as u32;
        self.resiliency_calibration_merkle_root = root;
        self.flags |= FLAG_SNMR_RESILIENCY_INITIALIZED;

        Ok(root)
    }

    /// Step 2: Record backpressure telemetry, validate fidelity/suppression bounds, and derive telemetry digest.
    pub fn record_backpressure_telemetry(
        &mut self,
        telemetry_entries: &[SnmrBackpressureTelemetryEntry],
    ) -> Result<[u8; 32], SnmrResiliencyError> {
        if (self.flags & FLAG_SNMR_RESILIENCY_INITIALIZED) == 0 {
            return Err(SnmrResiliencyError::LifecycleOrderViolation(
                "Must initialize resiliency mesh before recording backpressure telemetry",
            ));
        }
        if telemetry_entries.len() != self.evaluated_nodes_count as usize {
            return Err(SnmrResiliencyError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry_entries.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_suppression = 0u64;
        let mut sum_coherence = 0u64;

        let mut leaf_hashes = Vec::with_capacity(telemetry_entries.len());
        for t in telemetry_entries {
            if !(MIN_SNMR_RESILIENCY_FIDELITY_PERMILLE..=MAX_SNMR_RESILIENCY_FIDELITY_PERMILLE)
                .contains(&t.resiliency_fidelity_permille)
            {
                return Err(SnmrResiliencyError::OutOfBoundsResiliencyFidelity(
                    t.resiliency_fidelity_permille,
                ));
            }
            if !(MIN_SNMR_BACKPRESSURE_SUPPRESSION_DB..=MAX_SNMR_BACKPRESSURE_SUPPRESSION_DB)
                .contains(&t.backpressure_suppression_db)
            {
                return Err(SnmrResiliencyError::OutOfBoundsBackpressureSuppression(
                    t.backpressure_suppression_db,
                ));
            }
            if !(MIN_SNMR_COHERENCE_MARGIN_PPM..=MAX_SNMR_COHERENCE_MARGIN_PPM)
                .contains(&t.coherence_margin_ppm)
            {
                return Err(SnmrResiliencyError::OutOfBoundsCoherenceMargin(
                    t.coherence_margin_ppm,
                ));
            }

            sum_fidelity += t.resiliency_fidelity_permille as u64;
            sum_suppression += t.backpressure_suppression_db as u64;
            sum_coherence += t.coherence_margin_ppm as u64;

            let mut t_bytes = [0u8; 16];
            t_bytes[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            t_bytes[4..8].copy_from_slice(&t.resiliency_fidelity_permille.to_le_bytes());
            t_bytes[8..12].copy_from_slice(&t.backpressure_suppression_db.to_le_bytes());
            t_bytes[12..16].copy_from_slice(&t.coherence_margin_ppm.to_le_bytes());
            leaf_hashes.push(blake3_hash(&t_bytes));
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_resiliency_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_backpressure_suppression_db = (sum_suppression / count) as u32;
        self.mean_coherence_margin_ppm = (sum_coherence / count) as u32;

        let digest = compute_snmr_merkle_root(&leaf_hashes);
        self.backpressure_telemetry_digest = digest;
        self.flags |= FLAG_SNMR_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify strictly monotonic epoch progression, and seal canonical 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        new_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(SnmrDescriptor, [u8; SNMR_BRAID_RESILIENCY_WIRE_LEN]), SnmrResiliencyError> {
        if (self.flags & FLAG_SNMR_TELEMETRY_RESOLVED) == 0 {
            return Err(SnmrResiliencyError::LifecycleOrderViolation(
                "Must resolve backpressure telemetry before latching state",
            ));
        }
        if new_epoch <= self.current_epoch {
            return Err(SnmrResiliencyError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: new_epoch,
            });
        }
        if execution_latency_ns > MAX_SNMR_LATENCY_NS {
            return Err(SnmrResiliencyError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(execution_latency_ns);

        if elapsed_ns > MAX_SNMR_LATENCY_NS {
            return Err(SnmrResiliencyError::ExecutionLatencyBudgetExceeded(
                elapsed_ns,
            ));
        }

        self.current_epoch = new_epoch;
        self.flags |= FLAG_SNMR_STATE_LATCHED | FLAG_SNMR_DESCRIPTOR_SEALED;

        // Derive post-state root
        let mut state_bytes = Vec::with_capacity(128);
        state_bytes.extend_from_slice(&self.resiliency_calibration_merkle_root);
        state_bytes.extend_from_slice(&self.backpressure_telemetry_digest);
        state_bytes.extend_from_slice(&self.tx_master_hgei);
        state_bytes.extend_from_slice(&self.rx_target_hgei);
        state_bytes.extend_from_slice(&new_epoch.to_le_bytes());
        let post_state_root = blake3_hash(&state_bytes);
        self.latched_post_state_root = post_state_root;

        let mut desc = SnmrDescriptor {
            magic: SNMR_BRAID_RESILIENCY_MAGIC,
            version: SNMR_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: new_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_resiliency_fidelity_permille: self.mean_resiliency_fidelity_permille,
            mean_backpressure_suppression_db: self.mean_backpressure_suppression_db,
            mean_multipath_redundancy_factor: self.mean_multipath_redundancy_factor,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_failover_latency_ns: self.mean_failover_latency_ns,
            mean_coherence_margin_ppm: self.mean_coherence_margin_ppm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            resiliency_calibration_merkle_root: self.resiliency_calibration_merkle_root,
            backpressure_telemetry_digest: self.backpressure_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let partial_wire = desc.to_wire_bytes();
        let mac = compute_snmr_mac(&partial_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;
        let full_wire = desc.to_wire_bytes();

        Ok((desc, full_wire))
    }

    /// Complete 3-step lifecycle execution in a single atomic invocation.
    pub fn execute_full_snmr_lifecycle(
        &mut self,
        profile_id: u16,
        calibration_nodes: &[SnmrResiliencyCalibrationEntry],
        telemetry_entries: &[SnmrBackpressureTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        new_epoch: u32,
    ) -> Result<(SnmrDescriptor, [u8; SNMR_BRAID_RESILIENCY_WIRE_LEN]), SnmrResiliencyError> {
        self.initialize_resiliency_mesh_and_calibration(
            profile_id,
            calibration_nodes,
            tx_master,
            rx_target,
        )?;
        self.record_backpressure_telemetry(telemetry_entries)?;
        self.latch_state(new_epoch, 0)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snmr_descriptor_size_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmrResiliencyEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmr_node(1), make_test_snmr_node(2)];
        let telemetry = vec![
            SnmrBackpressureTelemetryEntry {
                node_id: 1,
                resiliency_fidelity_permille: 985,
                backpressure_suppression_db: 45,
                coherence_margin_ppm: 50,
            },
            SnmrBackpressureTelemetryEntry {
                node_id: 2,
                resiliency_fidelity_permille: 990,
                backpressure_suppression_db: 55,
                coherence_margin_ppm: 60,
            },
        ];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (desc, wire) = engine
            .execute_full_snmr_lifecycle(
                PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Full SNMR lifecycle execution must succeed");

        assert_eq!(wire.len(), SNMR_BRAID_RESILIENCY_WIRE_LEN);
        assert_eq!(desc.magic, SNMR_BRAID_RESILIENCY_MAGIC);
        assert_eq!(desc.version, SNMR_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNMR_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);

        let decoded = SnmrDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire bytes must succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_snmr_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmrResiliencyEngine::new(5).with_auth_key(auth_key);

        let calibration = vec![make_test_snmr_node(1)];
        let telemetry = vec![SnmrBackpressureTelemetryEntry {
            node_id: 1,
            resiliency_fidelity_permille: 995,
            backpressure_suppression_db: 40,
            coherence_margin_ppm: 30,
        }];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        // Stale epoch = 5 (must be > 5)
        let err = engine.execute_full_snmr_lifecycle(
            PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            5,
        );
        assert!(matches!(
            err,
            Err(SnmrResiliencyError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));
    }

    #[test]
    fn test_snmr_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmrResiliencyEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmr_node(1), make_test_snmr_node(2)];
        let telemetry = vec![
            SnmrBackpressureTelemetryEntry {
                node_id: 1,
                resiliency_fidelity_permille: 980,
                backpressure_suppression_db: 35,
                coherence_margin_ppm: 40,
            },
            SnmrBackpressureTelemetryEntry {
                node_id: 2,
                resiliency_fidelity_permille: 990,
                backpressure_suppression_db: 45,
                coherence_margin_ppm: 50,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (_desc, wire) = engine
            .execute_full_snmr_lifecycle(
                PROFILE_DYNAMIC_MULTIPATH_BRAID_ROUTING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = SnmrDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail validation"
            );
        }
    }
}
