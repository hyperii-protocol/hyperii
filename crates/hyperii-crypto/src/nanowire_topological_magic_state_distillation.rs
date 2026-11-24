#![forbid(unsafe_code)]

//! Stage 283: Cryogenic Superconducting Nanowire Topological Anyonic Fault-Tolerant Magic State Distillation & Multi-Qubit Transversal Logical Clifford Synthesis Engine (SNMS)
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
//! - ADR-514: Cryogenic Superconducting Nanowire Topological Anyonic Fault-Tolerant Magic State Distillation & Multi-Qubit Transversal Logical Clifford Synthesis Engine (Stage 283)
//!
//! Conformance: CONF-265 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 283 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'S' (0x53, 0x4E, 0x4D, 0x53).
pub const SNMS_DISTILLATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x53];

/// Canonical wire length: strictly 240 bytes.
pub const SNMS_DISTILLATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMS_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMS_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMS-MAGIC-STATE-DISTILLATION-V1";

// ============================================================================
// STAGE 283 PROFILES
// ============================================================================

/// Profile 1: 15-to-1 Magic State Distillation Routine.
pub const PROFILE_FIFTEEN_TO_ONE_MAGIC_STATE_DISTILLATION: u16 = 1;

/// Profile 2: Bravyi-Kitaev Distillation Routine.
pub const PROFILE_BRAVYI_KITAEV_DISTILLATION_ROUTINE: u16 = 2;

/// Profile 3: Transversal Clifford Gate Synthesis Engine.
pub const PROFILE_TRANSVERSAL_CLIFFORD_GATE_SYNTHESIS: u16 = 3;

/// Profile 4: Fault-Tolerant Distillation Director.
pub const PROFILE_FAULT_TOLERANT_DISTILLATION_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 283 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMS_DISTILLATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMS_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMS_STAGES: u8 = FLAG_SNMS_DISTILLATION_INITIALIZED
    | FLAG_SNMS_TELEMETRY_RESOLVED
    | FLAG_SNMS_STATE_LATCHED
    | FLAG_SNMS_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 283 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMS_DISTILLATION_FACTORIES: u32 = 1;
pub const MAX_SNMS_DISTILLATION_FACTORIES: u32 = 1024;
pub const MIN_SNMS_OUTPUT_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMS_OUTPUT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMS_ERROR_SUPPRESSION_FACTOR: u32 = 10;
pub const MAX_SNMS_ERROR_SUPPRESSION_FACTOR: u32 = 100_000;
pub const MIN_SNMS_DISTILLATION_ROUNDS: u32 = 1;
pub const MAX_SNMS_DISTILLATION_ROUNDS: u32 = 16;
pub const MIN_SNMS_YIELD_RATE_PERMILLE: u32 = 100; // 10.0%
pub const MAX_SNMS_YIELD_RATE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMS_LOGICAL_GATE_DELAY_NS: u32 = 10;
pub const MAX_SNMS_LOGICAL_GATE_DELAY_NS: u32 = 5_000; // 5 us
pub const MAX_SNMS_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single magic state distillation factory node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmsFactoryCalibrationEntry {
    pub node_id: u32,
    pub distillation_rounds: u32,
    pub error_suppression_factor: u32,
    pub logical_gate_delay_ns: u32,
}

/// Telemetry entry for output fidelity, yield rate, and distilled state count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmsDistillationTelemetryEntry {
    pub node_id: u32,
    pub output_fidelity_permille: u32,
    pub yield_rate_permille: u32,
    pub distilled_state_count: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmsDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_factories_count: u32,
    pub mean_output_fidelity_permille: u32,
    pub mean_yield_rate_permille: u32,
    pub mean_distillation_rounds: u32,
    pub mean_error_suppression_factor: u32,
    pub mean_logical_gate_delay_ns: u32,
    pub mean_distilled_state_count: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub distillation_calibration_merkle_root: [u8; 32],
    pub distillation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmsDescriptor>() == SNMS_DISTILLATION_WIRE_LEN);

impl SnmsDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMS_DISTILLATION_WIRE_LEN] {
        let mut out = [0u8; SNMS_DISTILLATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_factories_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_output_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_yield_rate_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_distillation_rounds.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_error_suppression_factor.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_logical_gate_delay_ns.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_distilled_state_count.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.distillation_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.distillation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMS_DISTILLATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmsDistillationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMS_DISTILLATION_MAGIC {
            return Err(SnmsDistillationError::MagicMismatch {
                expected: SNMS_DISTILLATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMS_WIRE_VERSION {
            return Err(SnmsDistillationError::VersionMismatch {
                expected: SNMS_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_factories_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMS_DISTILLATION_FACTORIES..=MAX_SNMS_DISTILLATION_FACTORIES)
            .contains(&evaluated_factories_count)
        {
            return Err(SnmsDistillationError::InvalidFactoryCount {
                count: evaluated_factories_count,
            });
        }

        let mean_output_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMS_OUTPUT_FIDELITY_PERMILLE..=MAX_SNMS_OUTPUT_FIDELITY_PERMILLE)
            .contains(&mean_output_fidelity_permille)
        {
            return Err(SnmsDistillationError::OutputFidelityOutOfRange {
                fidelity: mean_output_fidelity_permille,
            });
        }

        let mean_yield_rate_permille = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMS_YIELD_RATE_PERMILLE..=MAX_SNMS_YIELD_RATE_PERMILLE)
            .contains(&mean_yield_rate_permille)
        {
            return Err(SnmsDistillationError::YieldRateOutOfRange {
                yield_rate: mean_yield_rate_permille,
            });
        }

        let mean_distillation_rounds = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMS_DISTILLATION_ROUNDS..=MAX_SNMS_DISTILLATION_ROUNDS)
            .contains(&mean_distillation_rounds)
        {
            return Err(SnmsDistillationError::DistillationRoundsOutOfRange {
                rounds: mean_distillation_rounds,
            });
        }

        let mean_error_suppression_factor =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMS_ERROR_SUPPRESSION_FACTOR..=MAX_SNMS_ERROR_SUPPRESSION_FACTOR)
            .contains(&mean_error_suppression_factor)
        {
            return Err(SnmsDistillationError::ErrorSuppressionOutOfRange {
                factor: mean_error_suppression_factor,
            });
        }

        let mean_logical_gate_delay_ns =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMS_LOGICAL_GATE_DELAY_NS..=MAX_SNMS_LOGICAL_GATE_DELAY_NS)
            .contains(&mean_logical_gate_delay_ns)
        {
            return Err(SnmsDistillationError::GateDelayOutOfRange {
                delay_ns: mean_logical_gate_delay_ns,
            });
        }

        let mean_distilled_state_count =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_SNMS_LATENCY_NS {
            return Err(SnmsDistillationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmsDistillationError::IdenticalEndpoints);
        }

        let mut distillation_calibration_merkle_root = [0u8; 32];
        distillation_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut distillation_telemetry_digest = [0u8; 32];
        distillation_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snms_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SnmsDistillationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_factories_count,
            mean_output_fidelity_permille,
            mean_yield_rate_permille,
            mean_distillation_rounds,
            mean_error_suppression_factor,
            mean_logical_gate_delay_ns,
            mean_distilled_state_count,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            distillation_calibration_merkle_root,
            distillation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snms_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = crate::blake3_hash(SNMS_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    crate::blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snms_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(crate::blake3_hash(&combined));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_snms_node(id: u32) -> SnmsFactoryCalibrationEntry {
    SnmsFactoryCalibrationEntry {
        node_id: id,
        distillation_rounds: 3 + (id % 4),
        error_suppression_factor: 100 + (id % 50) * 10,
        logical_gate_delay_ns: 20 + (id % 30) * 5,
    }
}

// ============================================================================
// STAGE 283 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum SnmsDistillationError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidFactoryCount { count: u32 },
    OutputFidelityOutOfRange { fidelity: u32 },
    YieldRateOutOfRange { yield_rate: u32 },
    DistillationRoundsOutOfRange { rounds: u32 },
    ErrorSuppressionOutOfRange { factor: u32 },
    GateDelayOutOfRange { delay_ns: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnmsDistillationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidFactoryCount { count } => {
                write!(f, "Invalid distillation factory count: {count}")
            }
            Self::OutputFidelityOutOfRange { fidelity } => {
                write!(f, "Output fidelity out of range: {fidelity} permille")
            }
            Self::YieldRateOutOfRange { yield_rate } => {
                write!(f, "Yield rate out of range: {yield_rate} permille")
            }
            Self::DistillationRoundsOutOfRange { rounds } => {
                write!(f, "Distillation rounds out of range: {rounds}")
            }
            Self::ErrorSuppressionOutOfRange { factor } => {
                write!(f, "Error suppression factor out of range: {factor}x")
            }
            Self::GateDelayOutOfRange { delay_ns } => {
                write!(f, "Logical gate delay out of range: {delay_ns} ns")
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "TX master and RX target endpoints must be strictly distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded { latency_ns } => {
                write!(f, "Latency SLO budget exceeded: {latency_ns} ns")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "Lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for SnmsDistillationError {}

// ============================================================================
// STAGE 283 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SnmsDistillationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_factories_count: u32,
    pub mean_output_fidelity_permille: u32,
    pub mean_yield_rate_permille: u32,
    pub mean_distillation_rounds: u32,
    pub mean_error_suppression_factor: u32,
    pub mean_logical_gate_delay_ns: u32,
    pub mean_distilled_state_count: u32,
    pub distillation_calibration_merkle_root: [u8; 32],
    pub distillation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnmsDistillationEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_FIFTEEN_TO_ONE_MAGIC_STATE_DISTILLATION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_factories_count: 0,
            mean_output_fidelity_permille: 0,
            mean_yield_rate_permille: 0,
            mean_distillation_rounds: 0,
            mean_error_suppression_factor: 0,
            mean_logical_gate_delay_ns: 0,
            mean_distilled_state_count: 0,
            distillation_calibration_merkle_root: [0u8; 32],
            distillation_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_factory_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmsFactoryCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmsDistillationError> {
        if tx_master == rx_target {
            return Err(SnmsDistillationError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNMS_DISTILLATION_FACTORIES..=MAX_SNMS_DISTILLATION_FACTORIES).contains(&count) {
            return Err(SnmsDistillationError::InvalidFactoryCount { count });
        }

        let mut sum_rounds = 0u64;
        let mut sum_factor = 0u64;
        let mut sum_delay = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_SNMS_DISTILLATION_ROUNDS..=MAX_SNMS_DISTILLATION_ROUNDS)
                .contains(&entry.distillation_rounds)
            {
                return Err(SnmsDistillationError::DistillationRoundsOutOfRange {
                    rounds: entry.distillation_rounds,
                });
            }
            if !(MIN_SNMS_ERROR_SUPPRESSION_FACTOR..=MAX_SNMS_ERROR_SUPPRESSION_FACTOR)
                .contains(&entry.error_suppression_factor)
            {
                return Err(SnmsDistillationError::ErrorSuppressionOutOfRange {
                    factor: entry.error_suppression_factor,
                });
            }
            if !(MIN_SNMS_LOGICAL_GATE_DELAY_NS..=MAX_SNMS_LOGICAL_GATE_DELAY_NS)
                .contains(&entry.logical_gate_delay_ns)
            {
                return Err(SnmsDistillationError::GateDelayOutOfRange {
                    delay_ns: entry.logical_gate_delay_ns,
                });
            }

            sum_rounds += entry.distillation_rounds as u64;
            sum_factor += entry.error_suppression_factor as u64;
            sum_delay += entry.logical_gate_delay_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&entry.distillation_rounds.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&entry.error_suppression_factor.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&entry.logical_gate_delay_ns.to_le_bytes());
            leaf_hashes.push(crate::blake3_hash(&node_bytes));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_factories_count = count;
        self.mean_distillation_rounds = (sum_rounds / count as u64) as u32;
        self.mean_error_suppression_factor = (sum_factor / count as u64) as u32;
        self.mean_logical_gate_delay_ns = (sum_delay / count as u64) as u32;

        self.distillation_calibration_merkle_root = compute_snms_merkle_root(&leaf_hashes);
        self.flags |= FLAG_SNMS_DISTILLATION_INITIALIZED;

        Ok(self.distillation_calibration_merkle_root)
    }

    pub fn record_distillation_telemetry(
        &mut self,
        telemetry: &[SnmsDistillationTelemetryEntry],
    ) -> Result<[u8; 32], SnmsDistillationError> {
        if self.flags & FLAG_SNMS_DISTILLATION_INITIALIZED == 0 {
            return Err(SnmsDistillationError::LifecyclePhaseViolation(
                "Factory mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_factories_count {
            return Err(SnmsDistillationError::InvalidFactoryCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_yield = 0u64;
        let mut sum_count = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_SNMS_OUTPUT_FIDELITY_PERMILLE..=MAX_SNMS_OUTPUT_FIDELITY_PERMILLE)
                .contains(&entry.output_fidelity_permille)
            {
                return Err(SnmsDistillationError::OutputFidelityOutOfRange {
                    fidelity: entry.output_fidelity_permille,
                });
            }
            if !(MIN_SNMS_YIELD_RATE_PERMILLE..=MAX_SNMS_YIELD_RATE_PERMILLE)
                .contains(&entry.yield_rate_permille)
            {
                return Err(SnmsDistillationError::YieldRateOutOfRange {
                    yield_rate: entry.yield_rate_permille,
                });
            }

            sum_fidelity += entry.output_fidelity_permille as u64;
            sum_yield += entry.yield_rate_permille as u64;
            sum_count += entry.distilled_state_count as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.output_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.yield_rate_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.distilled_state_count.to_le_bytes());
        }

        self.mean_output_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_yield_rate_permille = (sum_yield / count as u64) as u32;
        self.mean_distilled_state_count = (sum_count / count as u64) as u32;

        self.distillation_telemetry_digest = crate::blake3_hash(&digest_payload);
        self.flags |= FLAG_SNMS_TELEMETRY_RESOLVED;

        Ok(self.distillation_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnmsDescriptor), SnmsDistillationError> {
        if self.flags & (FLAG_SNMS_DISTILLATION_INITIALIZED | FLAG_SNMS_TELEMETRY_RESOLVED)
            != (FLAG_SNMS_DISTILLATION_INITIALIZED | FLAG_SNMS_TELEMETRY_RESOLVED)
        {
            return Err(SnmsDistillationError::LifecyclePhaseViolation(
                "Factory initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnmsDistillationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_SNMS_STATE_LATCHED | FLAG_SNMS_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.distillation_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.distillation_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_output_fidelity_permille.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_yield_rate_permille.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_distillation_rounds.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_error_suppression_factor.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_logical_gate_delay_ns.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_distilled_state_count.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_factories_count.to_le_bytes());

        self.latched_post_state_root = crate::blake3_hash(&latch_input);

        let mut desc = SnmsDescriptor {
            magic: SNMS_DISTILLATION_MAGIC,
            version: SNMS_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_factories_count: self.evaluated_factories_count,
            mean_output_fidelity_permille: self.mean_output_fidelity_permille,
            mean_yield_rate_permille: self.mean_yield_rate_permille,
            mean_distillation_rounds: self.mean_distillation_rounds,
            mean_error_suppression_factor: self.mean_error_suppression_factor,
            mean_logical_gate_delay_ns: self.mean_logical_gate_delay_ns,
            mean_distilled_state_count: self.mean_distilled_state_count,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            distillation_calibration_merkle_root: self.distillation_calibration_merkle_root,
            distillation_telemetry_digest: self.distillation_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snms_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snms_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmsFactoryCalibrationEntry],
        telemetry: &[SnmsDistillationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnmsDescriptor, [u8; SNMS_DISTILLATION_WIRE_LEN]), SnmsDistillationError> {
        let start = Instant::now();
        self.initialize_factory_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_distillation_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_SNMS_LATENCY_NS {
            return Err(SnmsDistillationError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snms_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 283 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage283_snms_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmsDistillationEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snms_node(1),
            make_test_snms_node(2),
            make_test_snms_node(3),
        ];

        let telemetry = vec![
            SnmsDistillationTelemetryEntry {
                node_id: 1,
                output_fidelity_permille: 980,
                yield_rate_permille: 750,
                distilled_state_count: 500,
            },
            SnmsDistillationTelemetryEntry {
                node_id: 2,
                output_fidelity_permille: 990,
                yield_rate_permille: 800,
                distilled_state_count: 600,
            },
            SnmsDistillationTelemetryEntry {
                node_id: 3,
                output_fidelity_permille: 975,
                yield_rate_permille: 720,
                distilled_state_count: 450,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snms_lifecycle(
                PROFILE_FIFTEEN_TO_ONE_MAGIC_STATE_DISTILLATION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), SNMS_DISTILLATION_WIRE_LEN);
        let decoded = SnmsDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage283_snms_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmsDistillationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snms_node(1)];
        let telemetry = vec![SnmsDistillationTelemetryEntry {
            node_id: 1,
            output_fidelity_permille: 985,
            yield_rate_permille: 850,
            distilled_state_count: 1000,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_snms_lifecycle(
                PROFILE_BRAVYI_KITAEV_DISTILLATION_ROUTINE,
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
                SnmsDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage283_snms_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                crate::blake3_hash(&b)
            })
            .collect();
        let root = compute_snms_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_snms_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
