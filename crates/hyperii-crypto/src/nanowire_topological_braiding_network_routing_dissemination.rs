#![forbid(unsafe_code)]

//! Stage 291: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Network Routing & Quantum State Dissemination Engine (SNMD)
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
//! - ADR-397: Cryogenic Superconducting Nanowire Quantum Processors
//! - ADR-522: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Network Routing & Quantum State Dissemination Engine (Stage 291)
//!
//! Conformance: CONF-273 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 291 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'D' (0x53, 0x4E, 0x4D, 0x44).
pub const SNMD_BRAID_ROUTING_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x44];

/// Canonical wire length: strictly 240 bytes.
pub const SNMD_BRAID_ROUTING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMD_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMD_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMD-BRAID-ROUTING-DISSEMINATION-V1";

// ============================================================================
// STAGE 291 PROFILES
// ============================================================================

/// Profile 1: Braid Network Routing Routine.
pub const PROFILE_BRAID_NETWORK_ROUTING: u16 = 1;

/// Profile 2: Quantum State Dissemination Routine.
pub const PROFILE_QUANTUM_STATE_DISSEMINATION: u16 = 2;

/// Profile 3: Multi-Qubit Braid Forwarding Routine.
pub const PROFILE_MULTI_QUBIT_BRAID_FORWARDING: u16 = 3;

/// Profile 4: Autonomous Topological Router.
pub const PROFILE_AUTONOMOUS_TOPOLOGICAL_ROUTER: u16 = 4;

// ============================================================================
// STAGE 291 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMD_ROUTING_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMD_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMD_STAGES: u8 = FLAG_SNMD_ROUTING_INITIALIZED
    | FLAG_SNMD_TELEMETRY_RESOLVED
    | FLAG_SNMD_STATE_LATCHED
    | FLAG_SNMD_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 291 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMD_ROUTING_NODES: u32 = 1;
pub const MAX_SNMD_ROUTING_NODES: u32 = 1024;
pub const MIN_SNMD_ROUTING_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMD_ROUTING_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMD_DISSEMINATION_THROUGHPUT_QPS: u32 = 100; // 100 QPS
pub const MAX_SNMD_DISSEMINATION_THROUGHPUT_QPS: u32 = 1_000_000; // 1M QPS
pub const MIN_SNMD_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMD_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMD_NETWORK_HOPS: u32 = 1;
pub const MAX_SNMD_NETWORK_HOPS: u32 = 64;
pub const MIN_SNMD_FORWARDING_LATENCY_NS: u32 = 1;
pub const MAX_SNMD_FORWARDING_LATENCY_NS: u32 = 5_000;
pub const MIN_SNMD_COHERENCE_MARGIN_PPM: u32 = 1;
pub const MAX_SNMD_COHERENCE_MARGIN_PPM: u32 = 10_000;
pub const MAX_SNMD_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single braiding network routing node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmdRoutingCalibrationEntry {
    pub node_id: u32,
    pub network_hops: u32,
    pub cryogenic_temp_uk: u32,
    pub forwarding_latency_ns: u32,
}

/// Telemetry entry for routing fidelity, dissemination throughput, and coherence margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmdDisseminationTelemetryEntry {
    pub node_id: u32,
    pub routing_fidelity_permille: u32,
    pub dissemination_throughput_qps: u32,
    pub coherence_margin_ppm: u32,
}

pub type SnmdCalibrationEntry = SnmdRoutingCalibrationEntry;
pub type SnmdTelemetryEntry = SnmdDisseminationTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_routing_fidelity_permille: u32,
    pub mean_dissemination_throughput_qps: u32,
    pub mean_network_hops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_forwarding_latency_ns: u32,
    pub mean_coherence_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub routing_calibration_merkle_root: [u8; 32],
    pub dissemination_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmdDescriptor>() == SNMD_BRAID_ROUTING_WIRE_LEN);

impl SnmdDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMD_BRAID_ROUTING_WIRE_LEN] {
        let mut out = [0u8; SNMD_BRAID_ROUTING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_routing_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_dissemination_throughput_qps.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_network_hops.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_forwarding_latency_ns.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coherence_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.routing_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.dissemination_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMD_BRAID_ROUTING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmdRoutingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMD_BRAID_ROUTING_MAGIC {
            return Err(SnmdRoutingError::MagicMismatch {
                expected: SNMD_BRAID_ROUTING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMD_WIRE_VERSION {
            return Err(SnmdRoutingError::VersionMismatch {
                expected: SNMD_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_SNMD_STAGES) != FLAG_ALL_SNMD_STAGES {
            return Err(SnmdRoutingError::MissingFlags {
                expected: FLAG_ALL_SNMD_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnmdRoutingError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMD_ROUTING_NODES..=MAX_SNMD_ROUTING_NODES).contains(&evaluated_nodes_count) {
            return Err(SnmdRoutingError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_routing_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMD_ROUTING_FIDELITY_PERMILLE..=MAX_SNMD_ROUTING_FIDELITY_PERMILLE)
            .contains(&mean_routing_fidelity_permille)
        {
            return Err(SnmdRoutingError::OutOfBoundsRoutingFidelity(
                mean_routing_fidelity_permille,
            ));
        }

        let mean_dissemination_throughput_qps =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMD_DISSEMINATION_THROUGHPUT_QPS..=MAX_SNMD_DISSEMINATION_THROUGHPUT_QPS)
            .contains(&mean_dissemination_throughput_qps)
        {
            return Err(SnmdRoutingError::OutOfBoundsDisseminationThroughput(
                mean_dissemination_throughput_qps,
            ));
        }

        let mean_network_hops = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMD_NETWORK_HOPS..=MAX_SNMD_NETWORK_HOPS).contains(&mean_network_hops) {
            return Err(SnmdRoutingError::OutOfBoundsNetworkHops(mean_network_hops));
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMD_CRYOGENIC_TEMP_UK..=MAX_SNMD_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmdRoutingError::OutOfBoundsCryogenicTemp(
                mean_cryogenic_temp_uk,
            ));
        }

        let mean_forwarding_latency_ns =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMD_FORWARDING_LATENCY_NS..=MAX_SNMD_FORWARDING_LATENCY_NS)
            .contains(&mean_forwarding_latency_ns)
        {
            return Err(SnmdRoutingError::OutOfBoundsForwardingLatency(
                mean_forwarding_latency_ns,
            ));
        }

        let mean_coherence_margin_ppm =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNMD_COHERENCE_MARGIN_PPM..=MAX_SNMD_COHERENCE_MARGIN_PPM)
            .contains(&mean_coherence_margin_ppm)
        {
            return Err(SnmdRoutingError::OutOfBoundsCoherenceMargin(
                mean_coherence_margin_ppm,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNMD_LATENCY_NS {
            return Err(SnmdRoutingError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmdRoutingError::IdenticalEndpoints);
        }

        let mut routing_calibration_merkle_root = [0u8; 32];
        routing_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut dissemination_telemetry_digest = [0u8; 32];
        dissemination_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snmd_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmdRoutingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_routing_fidelity_permille,
            mean_dissemination_throughput_qps,
            mean_network_hops,
            mean_cryogenic_temp_uk,
            mean_forwarding_latency_ns,
            mean_coherence_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            routing_calibration_merkle_root,
            dissemination_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snmd_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = crate::blake3_hash(SNMD_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    crate::blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snmd_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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
            next_layer.push(crate::blake3_hash(&buf));
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_snmd_node(id: u32) -> SnmdRoutingCalibrationEntry {
    SnmdRoutingCalibrationEntry {
        node_id: id,
        network_hops: 2 + (id % 10),
        cryogenic_temp_uk: 10_000 + (id % 20) * 1_000,
        forwarding_latency_ns: 50 + (id % 30) * 10,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmdRoutingError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsRoutingFidelity(u32),
    OutOfBoundsDisseminationThroughput(u32),
    OutOfBoundsNetworkHops(u32),
    OutOfBoundsCryogenicTemp(u32),
    OutOfBoundsForwardingLatency(u32),
    OutOfBoundsCoherenceMargin(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for SnmdRoutingError {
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
            Self::EmptyNodeList => write!(f, "Empty routing node calibration list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsRoutingFidelity(rf) => {
                write!(f, "Out of bounds routing fidelity permille: {rf}")
            }
            Self::OutOfBoundsDisseminationThroughput(tp) => {
                write!(f, "Out of bounds dissemination throughput QPS: {tp}")
            }
            Self::OutOfBoundsNetworkHops(hops) => write!(f, "Out of bounds network hops: {hops}"),
            Self::OutOfBoundsCryogenicTemp(t) => write!(f, "Out of bounds cryogenic temp uK: {t}"),
            Self::OutOfBoundsForwardingLatency(lat) => {
                write!(f, "Out of bounds forwarding latency ns: {lat}")
            }
            Self::OutOfBoundsCoherenceMargin(m) => {
                write!(f, "Out of bounds coherence margin ppm: {m}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_SNMD_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for SnmdRoutingError {}

// ============================================================================
// STAGE 291 ENGINE
// ============================================================================

pub struct SnmdRoutingEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_routing_fidelity_permille: u32,
    pub mean_dissemination_throughput_qps: u32,
    pub mean_network_hops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_forwarding_latency_ns: u32,
    pub mean_coherence_margin_ppm: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub routing_calibration_merkle_root: [u8; 32],
    pub dissemination_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl SnmdRoutingEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_routing_fidelity_permille: 0,
            mean_dissemination_throughput_qps: 0,
            mean_network_hops: 0,
            mean_cryogenic_temp_uk: 0,
            mean_forwarding_latency_ns: 0,
            mean_coherence_margin_ppm: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            routing_calibration_merkle_root: [0u8; 32],
            dissemination_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_routing_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmdRoutingCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmdRoutingError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(SnmdRoutingError::InvalidProfile(profile_id));
        }

        if tx_master == rx_target {
            return Err(SnmdRoutingError::IdenticalEndpoints);
        }

        if calibration.is_empty() {
            return Err(SnmdRoutingError::EmptyNodeList);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNMD_ROUTING_NODES..=MAX_SNMD_ROUTING_NODES).contains(&count) {
            return Err(SnmdRoutingError::OutOfBoundsEvaluatedNodes(count));
        }

        let mut sum_hops: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_lat: u64 = 0;
        let mut leaf_hashes = Vec::with_capacity(calibration.len());

        for c in calibration {
            if !(MIN_SNMD_NETWORK_HOPS..=MAX_SNMD_NETWORK_HOPS).contains(&c.network_hops) {
                return Err(SnmdRoutingError::OutOfBoundsNetworkHops(c.network_hops));
            }
            if !(MIN_SNMD_CRYOGENIC_TEMP_UK..=MAX_SNMD_CRYOGENIC_TEMP_UK)
                .contains(&c.cryogenic_temp_uk)
            {
                return Err(SnmdRoutingError::OutOfBoundsCryogenicTemp(
                    c.cryogenic_temp_uk,
                ));
            }
            if !(MIN_SNMD_FORWARDING_LATENCY_NS..=MAX_SNMD_FORWARDING_LATENCY_NS)
                .contains(&c.forwarding_latency_ns)
            {
                return Err(SnmdRoutingError::OutOfBoundsForwardingLatency(
                    c.forwarding_latency_ns,
                ));
            }

            sum_hops += c.network_hops as u64;
            sum_temp += c.cryogenic_temp_uk as u64;
            sum_lat += c.forwarding_latency_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&c.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&c.network_hops.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&c.cryogenic_temp_uk.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&c.forwarding_latency_ns.to_le_bytes());
            leaf_hashes.push(crate::blake3_hash(&node_bytes));
        }

        self.routing_calibration_merkle_root = compute_snmd_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_nodes_count = count;
        self.mean_network_hops = (sum_hops / count as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / count as u64) as u32;
        self.mean_forwarding_latency_ns = (sum_lat / count as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.flags |= FLAG_SNMD_ROUTING_INITIALIZED;

        Ok(self.routing_calibration_merkle_root)
    }

    pub fn record_dissemination_telemetry(
        &mut self,
        telemetry: &[SnmdDisseminationTelemetryEntry],
    ) -> Result<[u8; 32], SnmdRoutingError> {
        if (self.flags & FLAG_SNMD_ROUTING_INITIALIZED) == 0 {
            return Err(SnmdRoutingError::LifecycleOrderViolation(
                "Routing calibration must precede telemetry resolution",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(SnmdRoutingError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_throughput: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for t in telemetry {
            if !(MIN_SNMD_ROUTING_FIDELITY_PERMILLE..=MAX_SNMD_ROUTING_FIDELITY_PERMILLE)
                .contains(&t.routing_fidelity_permille)
            {
                return Err(SnmdRoutingError::OutOfBoundsRoutingFidelity(
                    t.routing_fidelity_permille,
                ));
            }
            if !(MIN_SNMD_DISSEMINATION_THROUGHPUT_QPS..=MAX_SNMD_DISSEMINATION_THROUGHPUT_QPS)
                .contains(&t.dissemination_throughput_qps)
            {
                return Err(SnmdRoutingError::OutOfBoundsDisseminationThroughput(
                    t.dissemination_throughput_qps,
                ));
            }
            if !(MIN_SNMD_COHERENCE_MARGIN_PPM..=MAX_SNMD_COHERENCE_MARGIN_PPM)
                .contains(&t.coherence_margin_ppm)
            {
                return Err(SnmdRoutingError::OutOfBoundsCoherenceMargin(
                    t.coherence_margin_ppm,
                ));
            }

            sum_fidelity += t.routing_fidelity_permille as u64;
            sum_throughput += t.dissemination_throughput_qps as u64;
            sum_margin += t.coherence_margin_ppm as u64;

            telem_bytes.extend_from_slice(&t.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&t.routing_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&t.dissemination_throughput_qps.to_le_bytes());
            telem_bytes.extend_from_slice(&t.coherence_margin_ppm.to_le_bytes());
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_routing_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_dissemination_throughput_qps = (sum_throughput / count) as u32;
        self.mean_coherence_margin_ppm = (sum_margin / count) as u32;
        self.dissemination_telemetry_digest = crate::blake3_hash(&telem_bytes);
        self.flags |= FLAG_SNMD_TELEMETRY_RESOLVED;

        Ok(self.dissemination_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnmdDescriptor), SnmdRoutingError> {
        if (self.flags & FLAG_SNMD_TELEMETRY_RESOLVED) == 0 {
            return Err(SnmdRoutingError::LifecycleOrderViolation(
                "Telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnmdRoutingError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.routing_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.dissemination_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        self.latched_post_state_root = crate::blake3_hash(&post_state_buf);

        self.flags |= FLAG_SNMD_STATE_LATCHED;
        self.flags |= FLAG_SNMD_DESCRIPTOR_SEALED;

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);

        if elapsed_ns > MAX_SNMD_LATENCY_NS {
            return Err(SnmdRoutingError::ExecutionLatencyBudgetExceeded(elapsed_ns));
        }

        let mut desc = SnmdDescriptor {
            magic: SNMD_BRAID_ROUTING_MAGIC,
            version: SNMD_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_routing_fidelity_permille: self.mean_routing_fidelity_permille,
            mean_dissemination_throughput_qps: self.mean_dissemination_throughput_qps,
            mean_network_hops: self.mean_network_hops,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_forwarding_latency_ns: self.mean_forwarding_latency_ns,
            mean_coherence_margin_ppm: self.mean_coherence_margin_ppm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            routing_calibration_merkle_root: self.routing_calibration_merkle_root,
            dissemination_telemetry_digest: self.dissemination_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snmd_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snmd_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmdRoutingCalibrationEntry],
        telemetry: &[SnmdDisseminationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnmdDescriptor, [u8; SNMD_BRAID_ROUTING_WIRE_LEN]), SnmdRoutingError> {
        let t0 = Instant::now();
        self.initialize_routing_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_dissemination_telemetry(telemetry)?;
        let (_state, mut desc) = self.latch_state(target_epoch)?;

        let execution_latency_ns = t0.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_SNMD_LATENCY_NS {
            return Err(SnmdRoutingError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snmd_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 291 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage291_snmd_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmdRoutingEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snmd_node(1),
            make_test_snmd_node(2),
            make_test_snmd_node(3),
        ];

        let telemetry = vec![
            SnmdDisseminationTelemetryEntry {
                node_id: 1,
                routing_fidelity_permille: 980,
                dissemination_throughput_qps: 50_000,
                coherence_margin_ppm: 64,
            },
            SnmdDisseminationTelemetryEntry {
                node_id: 2,
                routing_fidelity_permille: 990,
                dissemination_throughput_qps: 60_000,
                coherence_margin_ppm: 48,
            },
            SnmdDisseminationTelemetryEntry {
                node_id: 3,
                routing_fidelity_permille: 975,
                dissemination_throughput_qps: 45_000,
                coherence_margin_ppm: 72,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snmd_lifecycle(
                PROFILE_BRAID_NETWORK_ROUTING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), SNMD_BRAID_ROUTING_WIRE_LEN);
        let decoded = SnmdDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage291_snmd_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmdRoutingEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmd_node(1)];
        let telemetry = vec![SnmdDisseminationTelemetryEntry {
            node_id: 1,
            routing_fidelity_permille: 985,
            dissemination_throughput_qps: 55_000,
            coherence_margin_ppm: 50,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_snmd_lifecycle(
                PROFILE_QUANTUM_STATE_DISSEMINATION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Baseline execution should succeed");

        let offsets = [
            0, 4, 5, 7, 10, 15, 20, 25, 30, 35, 45, 60, 90, 120, 180, 230,
        ];
        for &offset in &offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnmdDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage291_snmd_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                crate::blake3_hash(&b)
            })
            .collect();
        let root = compute_snmd_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_snmd_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
