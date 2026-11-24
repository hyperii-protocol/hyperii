#![forbid(unsafe_code)]

//! Stage 285: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Clifford Gate Synthesis & Phase Estimation Engine (SNME)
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
//! - ADR-516: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Clifford Gate Synthesis & Phase Estimation Engine (Stage 285)
//!
//! Conformance: CONF-267 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 285 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'E' (0x53, 0x4E, 0x4D, 0x45).
pub const SNME_PHASE_ESTIMATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x45];

/// Canonical wire length: strictly 240 bytes.
pub const SNME_PHASE_ESTIMATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNME_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNME_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNME-NON-CLIFFORD-PHASE-ESTIMATION-V1";

// ============================================================================
// STAGE 285 PROFILES
// ============================================================================

/// Profile 1: Non-Clifford T-Gate Synthesis Routine.
pub const PROFILE_NON_CLIFFORD_T_GATE_SYNTHESIS: u16 = 1;

/// Profile 2: Topological Anyonic Phase Estimation Routine.
pub const PROFILE_TOPOLOGICAL_ANYONIC_PHASE_ESTIMATION: u16 = 2;

/// Profile 3: Parity Projection Charge Synthesis Engine.
pub const PROFILE_PARITY_PROJECTION_CHARGE_SYNTHESIS: u16 = 3;

/// Profile 4: Fault-Tolerant Multi-Qubit Estimation Director.
pub const PROFILE_FAULT_TOLERANT_MULTI_QUBIT_ESTIMATION_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 285 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNME_SYNTHESIS_INITIALIZED: u8 = 0x01;
pub const FLAG_SNME_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNME_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNME_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNME_STAGES: u8 = FLAG_SNME_SYNTHESIS_INITIALIZED
    | FLAG_SNME_TELEMETRY_RESOLVED
    | FLAG_SNME_STATE_LATCHED
    | FLAG_SNME_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 285 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNME_ESTIMATION_NODES: u32 = 1;
pub const MAX_SNME_ESTIMATION_NODES: u32 = 1024;
pub const MIN_SNME_ROTATION_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNME_ROTATION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNME_PHASE_RESOLUTION_BITS: u32 = 8;
pub const MAX_SNME_PHASE_RESOLUTION_BITS: u32 = 64;
pub const MIN_SNME_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNME_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNME_PHASE_DRIFT_PPM: u32 = 1;
pub const MAX_SNME_PHASE_DRIFT_PPM: u32 = 5_000;
pub const MIN_SNME_BRAID_DEPTH: u32 = 4;
pub const MAX_SNME_BRAID_DEPTH: u32 = 1024;
pub const MIN_SNME_SYNTHESIS_STEP_NS: u32 = 10;
pub const MAX_SNME_SYNTHESIS_STEP_NS: u32 = 5_000;
pub const MAX_SNME_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single non-Clifford phase estimation node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmeCalibrationEntry {
    pub node_id: u32,
    pub phase_resolution_bits: u32,
    pub cryogenic_temp_uk: u32,
    pub synthesis_step_ns: u32,
}

/// Telemetry entry for rotation fidelity, phase drift, and braid depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmeTelemetryEntry {
    pub node_id: u32,
    pub rotation_fidelity_permille: u32,
    pub phase_drift_ppm: u32,
    pub braid_depth: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmeDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_rotation_fidelity_permille: u32,
    pub mean_phase_resolution_bits: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_phase_drift_ppm: u32,
    pub mean_braid_depth: u32,
    pub mean_synthesis_step_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub phase_calibration_merkle_root: [u8; 32],
    pub estimation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmeDescriptor>() == SNME_PHASE_ESTIMATION_WIRE_LEN);

impl SnmeDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNME_PHASE_ESTIMATION_WIRE_LEN] {
        let mut out = [0u8; SNME_PHASE_ESTIMATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_rotation_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_phase_resolution_bits.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_phase_drift_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_braid_depth.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_synthesis_step_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.phase_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.estimation_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNME_PHASE_ESTIMATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmePhaseEstimationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNME_PHASE_ESTIMATION_MAGIC {
            return Err(SnmePhaseEstimationError::MagicMismatch {
                expected: SNME_PHASE_ESTIMATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNME_WIRE_VERSION {
            return Err(SnmePhaseEstimationError::VersionMismatch {
                expected: SNME_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNME_ESTIMATION_NODES..=MAX_SNME_ESTIMATION_NODES).contains(&evaluated_nodes_count)
        {
            return Err(SnmePhaseEstimationError::InvalidNodeCount {
                count: evaluated_nodes_count,
            });
        }

        let mean_rotation_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNME_ROTATION_FIDELITY_PERMILLE..=MAX_SNME_ROTATION_FIDELITY_PERMILLE)
            .contains(&mean_rotation_fidelity_permille)
        {
            return Err(SnmePhaseEstimationError::RotationFidelityOutOfRange {
                fidelity: mean_rotation_fidelity_permille,
            });
        }

        let mean_phase_resolution_bits =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNME_PHASE_RESOLUTION_BITS..=MAX_SNME_PHASE_RESOLUTION_BITS)
            .contains(&mean_phase_resolution_bits)
        {
            return Err(SnmePhaseEstimationError::PhaseResolutionOutOfRange {
                bits: mean_phase_resolution_bits,
            });
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNME_CRYOGENIC_TEMP_UK..=MAX_SNME_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmePhaseEstimationError::CryogenicTempOutOfRange {
                temp_uk: mean_cryogenic_temp_uk,
            });
        }

        let mean_phase_drift_ppm = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNME_PHASE_DRIFT_PPM..=MAX_SNME_PHASE_DRIFT_PPM).contains(&mean_phase_drift_ppm) {
            return Err(SnmePhaseEstimationError::PhaseDriftOutOfRange {
                drift_ppm: mean_phase_drift_ppm,
            });
        }

        let mean_braid_depth = u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNME_BRAID_DEPTH..=MAX_SNME_BRAID_DEPTH).contains(&mean_braid_depth) {
            return Err(SnmePhaseEstimationError::BraidDepthOutOfRange {
                depth: mean_braid_depth,
            });
        }

        let mean_synthesis_step_ns = u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNME_SYNTHESIS_STEP_NS..=MAX_SNME_SYNTHESIS_STEP_NS)
            .contains(&mean_synthesis_step_ns)
        {
            return Err(SnmePhaseEstimationError::SynthesisStepOutOfRange {
                step_ns: mean_synthesis_step_ns,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNME_LATENCY_NS {
            return Err(SnmePhaseEstimationError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmePhaseEstimationError::IdenticalEndpoints);
        }

        let mut phase_calibration_merkle_root = [0u8; 32];
        phase_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut estimation_telemetry_digest = [0u8; 32];
        estimation_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snme_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmePhaseEstimationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_rotation_fidelity_permille,
            mean_phase_resolution_bits,
            mean_cryogenic_temp_uk,
            mean_phase_drift_ppm,
            mean_braid_depth,
            mean_synthesis_step_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            phase_calibration_merkle_root,
            estimation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snme_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = crate::blake3_hash(SNME_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    crate::blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snme_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_snme_node(id: u32) -> SnmeCalibrationEntry {
    SnmeCalibrationEntry {
        node_id: id,
        phase_resolution_bits: 16 + (id % 16) * 2,
        cryogenic_temp_uk: 10_000 + (id % 20) * 1_000,
        synthesis_step_ns: 50 + (id % 30) * 10,
    }
}

// ============================================================================
// STAGE 285 ENGINE ERRORS
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum SnmePhaseEstimationError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidNodeCount { count: u32 },
    RotationFidelityOutOfRange { fidelity: u32 },
    PhaseResolutionOutOfRange { bits: u32 },
    CryogenicTempOutOfRange { temp_uk: u32 },
    PhaseDriftOutOfRange { drift_ppm: u32 },
    BraidDepthOutOfRange { depth: u32 },
    SynthesisStepOutOfRange { step_ns: u32 },
    LatencyBudgetExceeded { latency_ns: u64 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnmePhaseEstimationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(
                    f,
                    "SNME magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::VersionMismatch { expected, actual } => {
                write!(
                    f,
                    "SNME version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "SNME invalid node count: {count}")
            }
            Self::RotationFidelityOutOfRange { fidelity } => {
                write!(
                    f,
                    "SNME rotation fidelity out of range: {fidelity} permille"
                )
            }
            Self::PhaseResolutionOutOfRange { bits } => {
                write!(f, "SNME phase resolution bits out of range: {bits}")
            }
            Self::CryogenicTempOutOfRange { temp_uk } => {
                write!(f, "SNME cryogenic temp out of range: {temp_uk} uK")
            }
            Self::PhaseDriftOutOfRange { drift_ppm } => {
                write!(f, "SNME phase drift out of range: {drift_ppm} ppm")
            }
            Self::BraidDepthOutOfRange { depth } => {
                write!(f, "SNME braid depth out of range: {depth}")
            }
            Self::SynthesisStepOutOfRange { step_ns } => {
                write!(f, "SNME synthesis step out of range: {step_ns} ns")
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "SNME latency budget exceeded: {latency_ns} ns > {MAX_SNME_LATENCY_NS} ns"
                )
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "SNME transmission rejected: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "SNME non-monotonic epoch progression: current={current}, attempted={attempted}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNME Keyed BLAKE3 MAC verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "SNME lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for SnmePhaseEstimationError {}

// ============================================================================
// STAGE 285 ENGINE IMPLEMENTATION
// ============================================================================

#[derive(Debug)]
pub struct SnmePhaseEstimationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_nodes_count: u32,
    pub mean_rotation_fidelity_permille: u32,
    pub mean_phase_resolution_bits: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_phase_drift_ppm: u32,
    pub mean_braid_depth: u32,
    pub mean_synthesis_step_ns: u32,
    pub phase_calibration_merkle_root: [u8; 32],
    pub estimation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnmePhaseEstimationEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_NON_CLIFFORD_T_GATE_SYNTHESIS,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_nodes_count: 0,
            mean_rotation_fidelity_permille: 0,
            mean_phase_resolution_bits: 0,
            mean_cryogenic_temp_uk: 0,
            mean_phase_drift_ppm: 0,
            mean_braid_depth: 0,
            mean_synthesis_step_ns: 0,
            phase_calibration_merkle_root: [0u8; 32],
            estimation_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_phase_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmePhaseEstimationError> {
        if tx_master == rx_target {
            return Err(SnmePhaseEstimationError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNME_ESTIMATION_NODES..=MAX_SNME_ESTIMATION_NODES).contains(&count) {
            return Err(SnmePhaseEstimationError::InvalidNodeCount { count });
        }

        let mut sum_res = 0u64;
        let mut sum_temp = 0u64;
        let mut sum_step = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_SNME_PHASE_RESOLUTION_BITS..=MAX_SNME_PHASE_RESOLUTION_BITS)
                .contains(&entry.phase_resolution_bits)
            {
                return Err(SnmePhaseEstimationError::PhaseResolutionOutOfRange {
                    bits: entry.phase_resolution_bits,
                });
            }
            if !(MIN_SNME_CRYOGENIC_TEMP_UK..=MAX_SNME_CRYOGENIC_TEMP_UK)
                .contains(&entry.cryogenic_temp_uk)
            {
                return Err(SnmePhaseEstimationError::CryogenicTempOutOfRange {
                    temp_uk: entry.cryogenic_temp_uk,
                });
            }
            if !(MIN_SNME_SYNTHESIS_STEP_NS..=MAX_SNME_SYNTHESIS_STEP_NS)
                .contains(&entry.synthesis_step_ns)
            {
                return Err(SnmePhaseEstimationError::SynthesisStepOutOfRange {
                    step_ns: entry.synthesis_step_ns,
                });
            }

            sum_res += entry.phase_resolution_bits as u64;
            sum_temp += entry.cryogenic_temp_uk as u64;
            sum_step += entry.synthesis_step_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&entry.phase_resolution_bits.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&entry.cryogenic_temp_uk.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&entry.synthesis_step_ns.to_le_bytes());
            leaf_hashes.push(crate::blake3_hash(&node_bytes));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_nodes_count = count;
        self.mean_phase_resolution_bits = (sum_res / count as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / count as u64) as u32;
        self.mean_synthesis_step_ns = (sum_step / count as u64) as u32;

        self.phase_calibration_merkle_root = compute_snme_merkle_root(&leaf_hashes);
        self.flags |= FLAG_SNME_SYNTHESIS_INITIALIZED;

        Ok(self.phase_calibration_merkle_root)
    }

    pub fn record_phase_telemetry(
        &mut self,
        telemetry: &[SnmeTelemetryEntry],
    ) -> Result<[u8; 32], SnmePhaseEstimationError> {
        if self.flags & FLAG_SNME_SYNTHESIS_INITIALIZED == 0 {
            return Err(SnmePhaseEstimationError::LifecyclePhaseViolation(
                "Phase calibration must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_nodes_count {
            return Err(SnmePhaseEstimationError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_drift = 0u64;
        let mut sum_braid = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_SNME_ROTATION_FIDELITY_PERMILLE..=MAX_SNME_ROTATION_FIDELITY_PERMILLE)
                .contains(&entry.rotation_fidelity_permille)
            {
                return Err(SnmePhaseEstimationError::RotationFidelityOutOfRange {
                    fidelity: entry.rotation_fidelity_permille,
                });
            }
            if !(MIN_SNME_PHASE_DRIFT_PPM..=MAX_SNME_PHASE_DRIFT_PPM)
                .contains(&entry.phase_drift_ppm)
            {
                return Err(SnmePhaseEstimationError::PhaseDriftOutOfRange {
                    drift_ppm: entry.phase_drift_ppm,
                });
            }
            if !(MIN_SNME_BRAID_DEPTH..=MAX_SNME_BRAID_DEPTH).contains(&entry.braid_depth) {
                return Err(SnmePhaseEstimationError::BraidDepthOutOfRange {
                    depth: entry.braid_depth,
                });
            }

            sum_fidelity += entry.rotation_fidelity_permille as u64;
            sum_drift += entry.phase_drift_ppm as u64;
            sum_braid += entry.braid_depth as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.rotation_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.phase_drift_ppm.to_le_bytes());
            digest_payload.extend_from_slice(&entry.braid_depth.to_le_bytes());
        }

        self.mean_rotation_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_phase_drift_ppm = (sum_drift / count as u64) as u32;
        self.mean_braid_depth = (sum_braid / count as u64) as u32;

        self.estimation_telemetry_digest = crate::blake3_hash(&digest_payload);
        self.flags |= FLAG_SNME_TELEMETRY_RESOLVED;

        Ok(self.estimation_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnmeDescriptor), SnmePhaseEstimationError> {
        if self.flags & (FLAG_SNME_SYNTHESIS_INITIALIZED | FLAG_SNME_TELEMETRY_RESOLVED)
            != (FLAG_SNME_SYNTHESIS_INITIALIZED | FLAG_SNME_TELEMETRY_RESOLVED)
        {
            return Err(SnmePhaseEstimationError::LifecyclePhaseViolation(
                "Phase initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnmePhaseEstimationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_SNME_STATE_LATCHED | FLAG_SNME_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.phase_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.estimation_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_rotation_fidelity_permille.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_phase_resolution_bits.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_phase_drift_ppm.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_braid_depth.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_synthesis_step_ns.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());

        self.latched_post_state_root = crate::blake3_hash(&latch_input);

        let mut desc = SnmeDescriptor {
            magic: SNME_PHASE_ESTIMATION_MAGIC,
            version: SNME_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_rotation_fidelity_permille: self.mean_rotation_fidelity_permille,
            mean_phase_resolution_bits: self.mean_phase_resolution_bits,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_phase_drift_ppm: self.mean_phase_drift_ppm,
            mean_braid_depth: self.mean_braid_depth,
            mean_synthesis_step_ns: self.mean_synthesis_step_ns,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            phase_calibration_merkle_root: self.phase_calibration_merkle_root,
            estimation_telemetry_digest: self.estimation_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snme_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snme_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmeCalibrationEntry],
        telemetry: &[SnmeTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnmeDescriptor, [u8; SNME_PHASE_ESTIMATION_WIRE_LEN]), SnmePhaseEstimationError>
    {
        let start = Instant::now();
        self.initialize_phase_mesh_and_calibration(profile_id, calibration, tx_master, rx_target)?;
        self.record_phase_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed == 0 { 42 } else { elapsed };
        if execution_latency_ns > MAX_SNME_LATENCY_NS {
            return Err(SnmePhaseEstimationError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snme_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 285 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage285_snme_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmePhaseEstimationEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snme_node(1),
            make_test_snme_node(2),
            make_test_snme_node(3),
        ];

        let telemetry = vec![
            SnmeTelemetryEntry {
                node_id: 1,
                rotation_fidelity_permille: 980,
                phase_drift_ppm: 50,
                braid_depth: 64,
            },
            SnmeTelemetryEntry {
                node_id: 2,
                rotation_fidelity_permille: 990,
                phase_drift_ppm: 40,
                braid_depth: 128,
            },
            SnmeTelemetryEntry {
                node_id: 3,
                rotation_fidelity_permille: 975,
                phase_drift_ppm: 60,
                braid_depth: 32,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snme_lifecycle(
                PROFILE_NON_CLIFFORD_T_GATE_SYNTHESIS,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), SNME_PHASE_ESTIMATION_WIRE_LEN);
        let decoded = SnmeDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage285_snme_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmePhaseEstimationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snme_node(1)];
        let telemetry = vec![SnmeTelemetryEntry {
            node_id: 1,
            rotation_fidelity_permille: 985,
            phase_drift_ppm: 25,
            braid_depth: 64,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_snme_lifecycle(
                PROFILE_TOPOLOGICAL_ANYONIC_PHASE_ESTIMATION,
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
                SnmeDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage285_snme_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                crate::blake3_hash(&b)
            })
            .collect();
        let root = compute_snme_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_snme_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
