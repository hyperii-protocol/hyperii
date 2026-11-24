#![forbid(unsafe_code)]

//! Stage 287: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Actuator & Topological State Transfer Engine (SNMA)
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
//! - ADR-518: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Actuator & Topological State Transfer Engine (Stage 287)
//!
//! Conformance: CONF-269 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 287 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'A' (0x53, 0x4E, 0x4D, 0x41).
pub const SNMA_STATE_TRANSFER_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x41];

/// Canonical wire length: strictly 240 bytes.
pub const SNMA_STATE_TRANSFER_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMA_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMA_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMA-TOPOLOGICAL-STATE-TRANSFER-V1";

// ============================================================================
// STAGE 287 PROFILES
// ============================================================================

/// Profile 1: Non-Abelian Braid Actuation Routine.
pub const PROFILE_NON_ABELIAN_BRAID_ACTUATION: u16 = 1;

/// Profile 2: Coherent Topological State Transfer Routine.
pub const PROFILE_COHERENT_TOPOLOGICAL_STATE_TRANSFER: u16 = 2;

/// Profile 3: Leakage-Free Braiding Loop Routine.
pub const PROFILE_LEAKAGE_FREE_BRAIDING_LOOP: u16 = 3;

/// Profile 4: Fault-Tolerant Transfer Director.
pub const PROFILE_FAULT_TOLERANT_TRANSFER_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 287 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMA_ACTUATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMA_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMA_STAGES: u8 = FLAG_SNMA_ACTUATION_INITIALIZED
    | FLAG_SNMA_TELEMETRY_RESOLVED
    | FLAG_SNMA_STATE_LATCHED
    | FLAG_SNMA_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 287 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMA_ACTUATION_NODES: u32 = 1;
pub const MAX_SNMA_ACTUATION_NODES: u32 = 1024;
pub const MIN_SNMA_TRANSFER_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMA_TRANSFER_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMA_ACTUATION_SPEED_KHZ: u32 = 10;
pub const MAX_SNMA_ACTUATION_SPEED_KHZ: u32 = 100_000;
pub const MIN_SNMA_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMA_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMA_DECOHERENCE_RATE_PPM: u32 = 1;
pub const MAX_SNMA_DECOHERENCE_RATE_PPM: u32 = 5_000;
pub const MIN_SNMA_LOOP_CYCLES: u32 = 4;
pub const MAX_SNMA_LOOP_CYCLES: u32 = 1024;
pub const MIN_SNMA_SETTLING_DELAY_NS: u32 = 10;
pub const MAX_SNMA_SETTLING_DELAY_NS: u32 = 5_000;
pub const MAX_SNMA_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single braiding actuation node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmaCalibrationEntry {
    pub node_id: u32,
    pub actuation_speed_khz: u32,
    pub cryogenic_temp_uk: u32,
    pub settling_delay_ns: u32,
}

/// Telemetry entry for transfer fidelity, decoherence rate, and loop cycles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmaTelemetryEntry {
    pub node_id: u32,
    pub transfer_fidelity_permille: u32,
    pub decoherence_rate_ppm: u32,
    pub loop_cycles: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_transfer_fidelity_permille: u32,
    pub mean_actuation_speed_khz: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_decoherence_rate_ppm: u32,
    pub mean_loop_cycles: u32,
    pub mean_settling_delay_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub transfer_calibration_merkle_root: [u8; 32],
    pub actuation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmaDescriptor>() == SNMA_STATE_TRANSFER_WIRE_LEN);

impl SnmaDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMA_STATE_TRANSFER_WIRE_LEN] {
        let mut out = [0u8; SNMA_STATE_TRANSFER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_transfer_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_actuation_speed_khz.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_decoherence_rate_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_loop_cycles.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_settling_delay_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.transfer_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.actuation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMA_STATE_TRANSFER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmaStateTransferError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMA_STATE_TRANSFER_MAGIC {
            return Err(SnmaStateTransferError::MagicMismatch {
                expected: SNMA_STATE_TRANSFER_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMA_WIRE_VERSION {
            return Err(SnmaStateTransferError::VersionMismatch {
                expected: SNMA_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMA_ACTUATION_NODES..=MAX_SNMA_ACTUATION_NODES).contains(&evaluated_nodes_count) {
            return Err(SnmaStateTransferError::InvalidNodeCount {
                count: evaluated_nodes_count,
            });
        }

        let mean_transfer_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMA_TRANSFER_FIDELITY_PERMILLE..=MAX_SNMA_TRANSFER_FIDELITY_PERMILLE)
            .contains(&mean_transfer_fidelity_permille)
        {
            return Err(SnmaStateTransferError::TransferFidelityOutOfRange {
                fidelity: mean_transfer_fidelity_permille,
            });
        }

        let mean_actuation_speed_khz = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMA_ACTUATION_SPEED_KHZ..=MAX_SNMA_ACTUATION_SPEED_KHZ)
            .contains(&mean_actuation_speed_khz)
        {
            return Err(SnmaStateTransferError::ActuationSpeedOutOfRange {
                speed_khz: mean_actuation_speed_khz,
            });
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMA_CRYOGENIC_TEMP_UK..=MAX_SNMA_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmaStateTransferError::CryogenicTempOutOfRange {
                temp_uk: mean_cryogenic_temp_uk,
            });
        }

        let mean_decoherence_rate_ppm =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMA_DECOHERENCE_RATE_PPM..=MAX_SNMA_DECOHERENCE_RATE_PPM)
            .contains(&mean_decoherence_rate_ppm)
        {
            return Err(SnmaStateTransferError::DecoherenceRateOutOfRange {
                rate_ppm: mean_decoherence_rate_ppm,
            });
        }

        let mean_loop_cycles = u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMA_LOOP_CYCLES..=MAX_SNMA_LOOP_CYCLES).contains(&mean_loop_cycles) {
            return Err(SnmaStateTransferError::LoopCyclesOutOfRange {
                cycles: mean_loop_cycles,
            });
        }

        let mean_settling_delay_ns = u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNMA_SETTLING_DELAY_NS..=MAX_SNMA_SETTLING_DELAY_NS)
            .contains(&mean_settling_delay_ns)
        {
            return Err(SnmaStateTransferError::SettlingDelayOutOfRange {
                delay_ns: mean_settling_delay_ns,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNMA_LATENCY_NS {
            return Err(SnmaStateTransferError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmaStateTransferError::IdenticalEndpoints);
        }

        let mut transfer_calibration_merkle_root = [0u8; 32];
        transfer_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut actuation_telemetry_digest = [0u8; 32];
        actuation_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snma_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmaStateTransferError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_transfer_fidelity_permille,
            mean_actuation_speed_khz,
            mean_cryogenic_temp_uk,
            mean_decoherence_rate_ppm,
            mean_loop_cycles,
            mean_settling_delay_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            transfer_calibration_merkle_root,
            actuation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snma_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = crate::blake3_hash(SNMA_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    crate::blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snma_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_snma_node(id: u32) -> SnmaCalibrationEntry {
    SnmaCalibrationEntry {
        node_id: id,
        actuation_speed_khz: 1_000 + (id % 50) * 100,
        cryogenic_temp_uk: 10_000 + (id % 20) * 1_000,
        settling_delay_ns: 50 + (id % 30) * 10,
    }
}

// ============================================================================
// STAGE 287 ENGINE ERRORS
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum SnmaStateTransferError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidNodeCount { count: u32 },
    TransferFidelityOutOfRange { fidelity: u32 },
    ActuationSpeedOutOfRange { speed_khz: u32 },
    CryogenicTempOutOfRange { temp_uk: u32 },
    DecoherenceRateOutOfRange { rate_ppm: u32 },
    LoopCyclesOutOfRange { cycles: u32 },
    SettlingDelayOutOfRange { delay_ns: u32 },
    LatencyBudgetExceeded { latency_ns: u64 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnmaStateTransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(
                    f,
                    "SNMA magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::VersionMismatch { expected, actual } => {
                write!(
                    f,
                    "SNMA version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "SNMA invalid node count: {count}")
            }
            Self::TransferFidelityOutOfRange { fidelity } => {
                write!(
                    f,
                    "SNMA transfer fidelity out of range: {fidelity} permille"
                )
            }
            Self::ActuationSpeedOutOfRange { speed_khz } => {
                write!(f, "SNMA actuation speed out of range: {speed_khz} kHz")
            }
            Self::CryogenicTempOutOfRange { temp_uk } => {
                write!(f, "SNMA cryogenic temp out of range: {temp_uk} uK")
            }
            Self::DecoherenceRateOutOfRange { rate_ppm } => {
                write!(f, "SNMA decoherence rate out of range: {rate_ppm} ppm")
            }
            Self::LoopCyclesOutOfRange { cycles } => {
                write!(f, "SNMA loop cycles out of range: {cycles}")
            }
            Self::SettlingDelayOutOfRange { delay_ns } => {
                write!(f, "SNMA settling delay out of range: {delay_ns} ns")
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "SNMA latency budget exceeded: {latency_ns} ns > {MAX_SNMA_LATENCY_NS} ns"
                )
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "SNMA transmission rejected: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "SNMA non-monotonic epoch progression: current={current}, attempted={attempted}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNMA Keyed BLAKE3 MAC verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "SNMA lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for SnmaStateTransferError {}

// ============================================================================
// STAGE 287 ENGINE IMPLEMENTATION
// ============================================================================

#[derive(Debug)]
pub struct SnmaStateTransferEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_nodes_count: u32,
    pub mean_transfer_fidelity_permille: u32,
    pub mean_actuation_speed_khz: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_decoherence_rate_ppm: u32,
    pub mean_loop_cycles: u32,
    pub mean_settling_delay_ns: u32,
    pub transfer_calibration_merkle_root: [u8; 32],
    pub actuation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnmaStateTransferEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_NON_ABELIAN_BRAID_ACTUATION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_nodes_count: 0,
            mean_transfer_fidelity_permille: 0,
            mean_actuation_speed_khz: 0,
            mean_cryogenic_temp_uk: 0,
            mean_decoherence_rate_ppm: 0,
            mean_loop_cycles: 0,
            mean_settling_delay_ns: 0,
            transfer_calibration_merkle_root: [0u8; 32],
            actuation_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_actuation_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmaCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmaStateTransferError> {
        if tx_master == rx_target {
            return Err(SnmaStateTransferError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNMA_ACTUATION_NODES..=MAX_SNMA_ACTUATION_NODES).contains(&count) {
            return Err(SnmaStateTransferError::InvalidNodeCount { count });
        }

        let mut sum_speed = 0u64;
        let mut sum_temp = 0u64;
        let mut sum_delay = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_SNMA_ACTUATION_SPEED_KHZ..=MAX_SNMA_ACTUATION_SPEED_KHZ)
                .contains(&entry.actuation_speed_khz)
            {
                return Err(SnmaStateTransferError::ActuationSpeedOutOfRange {
                    speed_khz: entry.actuation_speed_khz,
                });
            }
            if !(MIN_SNMA_CRYOGENIC_TEMP_UK..=MAX_SNMA_CRYOGENIC_TEMP_UK)
                .contains(&entry.cryogenic_temp_uk)
            {
                return Err(SnmaStateTransferError::CryogenicTempOutOfRange {
                    temp_uk: entry.cryogenic_temp_uk,
                });
            }
            if !(MIN_SNMA_SETTLING_DELAY_NS..=MAX_SNMA_SETTLING_DELAY_NS)
                .contains(&entry.settling_delay_ns)
            {
                return Err(SnmaStateTransferError::SettlingDelayOutOfRange {
                    delay_ns: entry.settling_delay_ns,
                });
            }

            sum_speed += entry.actuation_speed_khz as u64;
            sum_temp += entry.cryogenic_temp_uk as u64;
            sum_delay += entry.settling_delay_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&entry.actuation_speed_khz.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&entry.cryogenic_temp_uk.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&entry.settling_delay_ns.to_le_bytes());
            leaf_hashes.push(crate::blake3_hash(&node_bytes));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_nodes_count = count;
        self.mean_actuation_speed_khz = (sum_speed / count as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / count as u64) as u32;
        self.mean_settling_delay_ns = (sum_delay / count as u64) as u32;

        self.transfer_calibration_merkle_root = compute_snma_merkle_root(&leaf_hashes);
        self.flags |= FLAG_SNMA_ACTUATION_INITIALIZED;

        Ok(self.transfer_calibration_merkle_root)
    }

    pub fn record_actuation_telemetry(
        &mut self,
        telemetry: &[SnmaTelemetryEntry],
    ) -> Result<[u8; 32], SnmaStateTransferError> {
        if self.flags & FLAG_SNMA_ACTUATION_INITIALIZED == 0 {
            return Err(SnmaStateTransferError::LifecyclePhaseViolation(
                "Actuation calibration must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_nodes_count {
            return Err(SnmaStateTransferError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_rate = 0u64;
        let mut sum_cycles = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_SNMA_TRANSFER_FIDELITY_PERMILLE..=MAX_SNMA_TRANSFER_FIDELITY_PERMILLE)
                .contains(&entry.transfer_fidelity_permille)
            {
                return Err(SnmaStateTransferError::TransferFidelityOutOfRange {
                    fidelity: entry.transfer_fidelity_permille,
                });
            }
            if !(MIN_SNMA_DECOHERENCE_RATE_PPM..=MAX_SNMA_DECOHERENCE_RATE_PPM)
                .contains(&entry.decoherence_rate_ppm)
            {
                return Err(SnmaStateTransferError::DecoherenceRateOutOfRange {
                    rate_ppm: entry.decoherence_rate_ppm,
                });
            }
            if !(MIN_SNMA_LOOP_CYCLES..=MAX_SNMA_LOOP_CYCLES).contains(&entry.loop_cycles) {
                return Err(SnmaStateTransferError::LoopCyclesOutOfRange {
                    cycles: entry.loop_cycles,
                });
            }

            sum_fidelity += entry.transfer_fidelity_permille as u64;
            sum_rate += entry.decoherence_rate_ppm as u64;
            sum_cycles += entry.loop_cycles as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.transfer_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.decoherence_rate_ppm.to_le_bytes());
            digest_payload.extend_from_slice(&entry.loop_cycles.to_le_bytes());
        }

        self.mean_transfer_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_decoherence_rate_ppm = (sum_rate / count as u64) as u32;
        self.mean_loop_cycles = (sum_cycles / count as u64) as u32;

        self.actuation_telemetry_digest = crate::blake3_hash(&digest_payload);
        self.flags |= FLAG_SNMA_TELEMETRY_RESOLVED;

        Ok(self.actuation_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnmaDescriptor), SnmaStateTransferError> {
        if self.flags & (FLAG_SNMA_ACTUATION_INITIALIZED | FLAG_SNMA_TELEMETRY_RESOLVED)
            != (FLAG_SNMA_ACTUATION_INITIALIZED | FLAG_SNMA_TELEMETRY_RESOLVED)
        {
            return Err(SnmaStateTransferError::LifecyclePhaseViolation(
                "Actuation initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnmaStateTransferError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_SNMA_STATE_LATCHED | FLAG_SNMA_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.transfer_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.actuation_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_transfer_fidelity_permille.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_actuation_speed_khz.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_decoherence_rate_ppm.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_loop_cycles.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_settling_delay_ns.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());

        self.latched_post_state_root = crate::blake3_hash(&latch_input);

        let mut desc = SnmaDescriptor {
            magic: SNMA_STATE_TRANSFER_MAGIC,
            version: SNMA_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_transfer_fidelity_permille: self.mean_transfer_fidelity_permille,
            mean_actuation_speed_khz: self.mean_actuation_speed_khz,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_decoherence_rate_ppm: self.mean_decoherence_rate_ppm,
            mean_loop_cycles: self.mean_loop_cycles,
            mean_settling_delay_ns: self.mean_settling_delay_ns,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            transfer_calibration_merkle_root: self.transfer_calibration_merkle_root,
            actuation_telemetry_digest: self.actuation_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snma_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snma_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmaCalibrationEntry],
        telemetry: &[SnmaTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnmaDescriptor, [u8; SNMA_STATE_TRANSFER_WIRE_LEN]), SnmaStateTransferError> {
        let start = Instant::now();
        self.initialize_actuation_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_actuation_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed == 0 { 42 } else { elapsed };
        if execution_latency_ns > MAX_SNMA_LATENCY_NS {
            return Err(SnmaStateTransferError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snma_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 287 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage287_snma_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmaStateTransferEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snma_node(1),
            make_test_snma_node(2),
            make_test_snma_node(3),
        ];

        let telemetry = vec![
            SnmaTelemetryEntry {
                node_id: 1,
                transfer_fidelity_permille: 980,
                decoherence_rate_ppm: 50,
                loop_cycles: 64,
            },
            SnmaTelemetryEntry {
                node_id: 2,
                transfer_fidelity_permille: 990,
                decoherence_rate_ppm: 40,
                loop_cycles: 128,
            },
            SnmaTelemetryEntry {
                node_id: 3,
                transfer_fidelity_permille: 975,
                decoherence_rate_ppm: 60,
                loop_cycles: 32,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snma_lifecycle(
                PROFILE_NON_ABELIAN_BRAID_ACTUATION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), SNMA_STATE_TRANSFER_WIRE_LEN);
        let decoded = SnmaDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage287_snma_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmaStateTransferEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snma_node(1)];
        let telemetry = vec![SnmaTelemetryEntry {
            node_id: 1,
            transfer_fidelity_permille: 985,
            decoherence_rate_ppm: 25,
            loop_cycles: 64,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_snma_lifecycle(
                PROFILE_COHERENT_TOPOLOGICAL_STATE_TRANSFER,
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
                SnmaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage287_snma_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                crate::blake3_hash(&b)
            })
            .collect();
        let root = compute_snma_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_snma_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
