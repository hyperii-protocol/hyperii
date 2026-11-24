#![forbid(unsafe_code)]

//! Stage 289: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Sequence Verification & Leakage Compensation Engine (SNMC)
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
//! - ADR-520: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Sequence Verification & Leakage Compensation Engine (Stage 289)
//!
//! Conformance: CONF-271 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 289 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'C' (0x53, 0x4E, 0x4D, 0x43).
pub const SNMC_BRAID_VERIFICATION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x43];

/// Canonical wire length: strictly 240 bytes.
pub const SNMC_BRAID_VERIFICATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMC_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMC-BRAID-VERIFICATION-LEAKAGE-COMPENSATION-V1";

// ============================================================================
// STAGE 289 PROFILES
// ============================================================================

/// Profile 1: Braid Sequence Verification Routine.
pub const PROFILE_BRAID_SEQUENCE_VERIFICATION: u16 = 1;

/// Profile 2: Leakage State Compensation Routine.
pub const PROFILE_LEAKAGE_STATE_COMPENSATION: u16 = 2;

/// Profile 3: Closed-Loop Topological Stabilization Routine.
pub const PROFILE_CLOSED_LOOP_TOPOLOGICAL_STABILIZATION: u16 = 3;

/// Profile 4: Autonomous Multi-Qubit Braid Director.
pub const PROFILE_AUTONOMOUS_MULTI_QUBIT_BRAID_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 289 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMC_VERIFICATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMC_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMC_STAGES: u8 = FLAG_SNMC_VERIFICATION_INITIALIZED
    | FLAG_SNMC_TELEMETRY_RESOLVED
    | FLAG_SNMC_STATE_LATCHED
    | FLAG_SNMC_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 289 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMC_VERIFICATION_NODES: u32 = 1;
pub const MAX_SNMC_VERIFICATION_NODES: u32 = 1024;
pub const MIN_SNMC_BRAID_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMC_BRAID_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMC_LEAKAGE_SUPPRESSION_DB: u32 = 20; // 20 dB
pub const MAX_SNMC_LEAKAGE_SUPPRESSION_DB: u32 = 120; // 120 dB
pub const MIN_SNMC_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMC_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMC_BRAID_LENGTH: u32 = 4;
pub const MAX_SNMC_BRAID_LENGTH: u32 = 4096;
pub const MIN_SNMC_COMPENSATION_PULSE_NS: u32 = 1;
pub const MAX_SNMC_COMPENSATION_PULSE_NS: u32 = 500;
pub const MIN_SNMC_VERIFICATION_MARGIN_PPM: u32 = 1;
pub const MAX_SNMC_VERIFICATION_MARGIN_PPM: u32 = 10_000;
pub const MAX_SNMC_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single braiding verification node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmcCalibrationEntry {
    pub node_id: u32,
    pub braid_length: u32,
    pub cryogenic_temp_uk: u32,
    pub compensation_pulse_ns: u32,
}

/// Telemetry entry for braid fidelity, leakage suppression, and verification margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmcTelemetryEntry {
    pub node_id: u32,
    pub braid_fidelity_permille: u32,
    pub leakage_suppression_db: u32,
    pub verification_margin_ppm: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_braid_fidelity_permille: u32,
    pub mean_leakage_suppression_db: u32,
    pub mean_braid_length: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_compensation_pulse_ns: u32,
    pub mean_verification_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub verification_calibration_merkle_root: [u8; 32],
    pub leakage_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmcDescriptor>() == SNMC_BRAID_VERIFICATION_WIRE_LEN);

impl SnmcDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMC_BRAID_VERIFICATION_WIRE_LEN] {
        let mut out = [0u8; SNMC_BRAID_VERIFICATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_braid_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_leakage_suppression_db.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_braid_length.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_compensation_pulse_ns.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_verification_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.verification_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.leakage_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMC_BRAID_VERIFICATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmcVerificationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMC_BRAID_VERIFICATION_MAGIC {
            return Err(SnmcVerificationError::MagicMismatch {
                expected: SNMC_BRAID_VERIFICATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMC_WIRE_VERSION {
            return Err(SnmcVerificationError::VersionMismatch {
                expected: SNMC_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_SNMC_STAGES) != FLAG_ALL_SNMC_STAGES {
            return Err(SnmcVerificationError::MissingFlags {
                expected: FLAG_ALL_SNMC_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnmcVerificationError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMC_VERIFICATION_NODES..=MAX_SNMC_VERIFICATION_NODES)
            .contains(&evaluated_nodes_count)
        {
            return Err(SnmcVerificationError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_braid_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMC_BRAID_FIDELITY_PERMILLE..=MAX_SNMC_BRAID_FIDELITY_PERMILLE)
            .contains(&mean_braid_fidelity_permille)
        {
            return Err(SnmcVerificationError::OutOfBoundsBraidFidelity(
                mean_braid_fidelity_permille,
            ));
        }

        let mean_leakage_suppression_db =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMC_LEAKAGE_SUPPRESSION_DB..=MAX_SNMC_LEAKAGE_SUPPRESSION_DB)
            .contains(&mean_leakage_suppression_db)
        {
            return Err(SnmcVerificationError::OutOfBoundsLeakageSuppression(
                mean_leakage_suppression_db,
            ));
        }

        let mean_braid_length = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMC_BRAID_LENGTH..=MAX_SNMC_BRAID_LENGTH).contains(&mean_braid_length) {
            return Err(SnmcVerificationError::OutOfBoundsBraidLength(
                mean_braid_length,
            ));
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMC_CRYOGENIC_TEMP_UK..=MAX_SNMC_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmcVerificationError::OutOfBoundsCryogenicTemp(
                mean_cryogenic_temp_uk,
            ));
        }

        let mean_compensation_pulse_ns =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMC_COMPENSATION_PULSE_NS..=MAX_SNMC_COMPENSATION_PULSE_NS)
            .contains(&mean_compensation_pulse_ns)
        {
            return Err(SnmcVerificationError::OutOfBoundsCompensationPulse(
                mean_compensation_pulse_ns,
            ));
        }

        let mean_verification_margin_ppm =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNMC_VERIFICATION_MARGIN_PPM..=MAX_SNMC_VERIFICATION_MARGIN_PPM)
            .contains(&mean_verification_margin_ppm)
        {
            return Err(SnmcVerificationError::OutOfBoundsVerificationMargin(
                mean_verification_margin_ppm,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNMC_LATENCY_NS {
            return Err(SnmcVerificationError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmcVerificationError::IdenticalEndpoints);
        }

        let mut verification_calibration_merkle_root = [0u8; 32];
        verification_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut leakage_telemetry_digest = [0u8; 32];
        leakage_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snmc_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmcVerificationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_braid_fidelity_permille,
            mean_leakage_suppression_db,
            mean_braid_length,
            mean_cryogenic_temp_uk,
            mean_compensation_pulse_ns,
            mean_verification_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            verification_calibration_merkle_root,
            leakage_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_snmc_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = crate::blake3_hash(SNMC_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    crate::blake3_keyed_hash(&context_key, payload)
}

pub fn compute_snmc_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_snmc_node(id: u32) -> SnmcCalibrationEntry {
    SnmcCalibrationEntry {
        node_id: id,
        braid_length: 64 + (id % 30) * 16,
        cryogenic_temp_uk: 10_000 + (id % 20) * 1_000,
        compensation_pulse_ns: 20 + (id % 25) * 5,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmcVerificationError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsBraidFidelity(u32),
    OutOfBoundsLeakageSuppression(u32),
    OutOfBoundsBraidLength(u32),
    OutOfBoundsCryogenicTemp(u32),
    OutOfBoundsCompensationPulse(u32),
    OutOfBoundsVerificationMargin(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for SnmcVerificationError {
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
            Self::EmptyNodeList => write!(f, "Empty verification node calibration list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsBraidFidelity(bf) => {
                write!(f, "Out of bounds braid fidelity permille: {bf}")
            }
            Self::OutOfBoundsLeakageSuppression(ls) => {
                write!(f, "Out of bounds leakage suppression dB: {ls}")
            }
            Self::OutOfBoundsBraidLength(bl) => write!(f, "Out of bounds braid length: {bl}"),
            Self::OutOfBoundsCryogenicTemp(t) => write!(f, "Out of bounds cryogenic temp uK: {t}"),
            Self::OutOfBoundsCompensationPulse(p) => {
                write!(f, "Out of bounds compensation pulse ns: {p}")
            }
            Self::OutOfBoundsVerificationMargin(m) => {
                write!(f, "Out of bounds verification margin ppm: {m}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_SNMC_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for SnmcVerificationError {}

// ============================================================================
// STAGE 289 ENGINE
// ============================================================================

pub struct SnmcVerificationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_braid_fidelity_permille: u32,
    pub mean_leakage_suppression_db: u32,
    pub mean_braid_length: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_compensation_pulse_ns: u32,
    pub mean_verification_margin_ppm: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub verification_calibration_merkle_root: [u8; 32],
    pub leakage_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl SnmcVerificationEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_braid_fidelity_permille: 0,
            mean_leakage_suppression_db: 0,
            mean_braid_length: 0,
            mean_cryogenic_temp_uk: 0,
            mean_compensation_pulse_ns: 0,
            mean_verification_margin_ppm: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            verification_calibration_merkle_root: [0u8; 32],
            leakage_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_verification_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmcCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmcVerificationError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(SnmcVerificationError::InvalidProfile(profile_id));
        }

        if tx_master == rx_target {
            return Err(SnmcVerificationError::IdenticalEndpoints);
        }

        if calibration.is_empty() {
            return Err(SnmcVerificationError::EmptyNodeList);
        }

        let count = calibration.len() as u32;
        if !(MIN_SNMC_VERIFICATION_NODES..=MAX_SNMC_VERIFICATION_NODES).contains(&count) {
            return Err(SnmcVerificationError::OutOfBoundsEvaluatedNodes(count));
        }

        let mut sum_length: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_pulse: u64 = 0;
        let mut leaf_hashes = Vec::with_capacity(calibration.len());

        for c in calibration {
            if !(MIN_SNMC_BRAID_LENGTH..=MAX_SNMC_BRAID_LENGTH).contains(&c.braid_length) {
                return Err(SnmcVerificationError::OutOfBoundsBraidLength(
                    c.braid_length,
                ));
            }
            if !(MIN_SNMC_CRYOGENIC_TEMP_UK..=MAX_SNMC_CRYOGENIC_TEMP_UK)
                .contains(&c.cryogenic_temp_uk)
            {
                return Err(SnmcVerificationError::OutOfBoundsCryogenicTemp(
                    c.cryogenic_temp_uk,
                ));
            }
            if !(MIN_SNMC_COMPENSATION_PULSE_NS..=MAX_SNMC_COMPENSATION_PULSE_NS)
                .contains(&c.compensation_pulse_ns)
            {
                return Err(SnmcVerificationError::OutOfBoundsCompensationPulse(
                    c.compensation_pulse_ns,
                ));
            }

            sum_length += c.braid_length as u64;
            sum_temp += c.cryogenic_temp_uk as u64;
            sum_pulse += c.compensation_pulse_ns as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&c.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&c.braid_length.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&c.cryogenic_temp_uk.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&c.compensation_pulse_ns.to_le_bytes());
            leaf_hashes.push(crate::blake3_hash(&node_bytes));
        }

        self.verification_calibration_merkle_root = compute_snmc_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_nodes_count = count;
        self.mean_braid_length = (sum_length / count as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / count as u64) as u32;
        self.mean_compensation_pulse_ns = (sum_pulse / count as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.flags |= FLAG_SNMC_VERIFICATION_INITIALIZED;

        Ok(self.verification_calibration_merkle_root)
    }

    pub fn record_leakage_telemetry(
        &mut self,
        telemetry: &[SnmcTelemetryEntry],
    ) -> Result<[u8; 32], SnmcVerificationError> {
        if (self.flags & FLAG_SNMC_VERIFICATION_INITIALIZED) == 0 {
            return Err(SnmcVerificationError::LifecycleOrderViolation(
                "Verification calibration must precede telemetry resolution",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(SnmcVerificationError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_leakage: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for t in telemetry {
            if !(MIN_SNMC_BRAID_FIDELITY_PERMILLE..=MAX_SNMC_BRAID_FIDELITY_PERMILLE)
                .contains(&t.braid_fidelity_permille)
            {
                return Err(SnmcVerificationError::OutOfBoundsBraidFidelity(
                    t.braid_fidelity_permille,
                ));
            }
            if !(MIN_SNMC_LEAKAGE_SUPPRESSION_DB..=MAX_SNMC_LEAKAGE_SUPPRESSION_DB)
                .contains(&t.leakage_suppression_db)
            {
                return Err(SnmcVerificationError::OutOfBoundsLeakageSuppression(
                    t.leakage_suppression_db,
                ));
            }
            if !(MIN_SNMC_VERIFICATION_MARGIN_PPM..=MAX_SNMC_VERIFICATION_MARGIN_PPM)
                .contains(&t.verification_margin_ppm)
            {
                return Err(SnmcVerificationError::OutOfBoundsVerificationMargin(
                    t.verification_margin_ppm,
                ));
            }

            sum_fidelity += t.braid_fidelity_permille as u64;
            sum_leakage += t.leakage_suppression_db as u64;
            sum_margin += t.verification_margin_ppm as u64;

            telem_bytes.extend_from_slice(&t.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&t.braid_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&t.leakage_suppression_db.to_le_bytes());
            telem_bytes.extend_from_slice(&t.verification_margin_ppm.to_le_bytes());
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_braid_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_leakage_suppression_db = (sum_leakage / count) as u32;
        self.mean_verification_margin_ppm = (sum_margin / count) as u32;
        self.leakage_telemetry_digest = crate::blake3_hash(&telem_bytes);
        self.flags |= FLAG_SNMC_TELEMETRY_RESOLVED;

        Ok(self.leakage_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], SnmcDescriptor), SnmcVerificationError> {
        if (self.flags & FLAG_SNMC_TELEMETRY_RESOLVED) == 0 {
            return Err(SnmcVerificationError::LifecycleOrderViolation(
                "Telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(SnmcVerificationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.verification_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.leakage_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        self.latched_post_state_root = crate::blake3_hash(&post_state_buf);

        self.flags |= FLAG_SNMC_STATE_LATCHED;
        self.flags |= FLAG_SNMC_DESCRIPTOR_SEALED;

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);

        if elapsed_ns > MAX_SNMC_LATENCY_NS {
            return Err(SnmcVerificationError::ExecutionLatencyBudgetExceeded(
                elapsed_ns,
            ));
        }

        let mut desc = SnmcDescriptor {
            magic: SNMC_BRAID_VERIFICATION_MAGIC,
            version: SNMC_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_braid_fidelity_permille: self.mean_braid_fidelity_permille,
            mean_leakage_suppression_db: self.mean_leakage_suppression_db,
            mean_braid_length: self.mean_braid_length,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_compensation_pulse_ns: self.mean_compensation_pulse_ns,
            mean_verification_margin_ppm: self.mean_verification_margin_ppm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            verification_calibration_merkle_root: self.verification_calibration_merkle_root,
            leakage_telemetry_digest: self.leakage_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snmc_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_snmc_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmcCalibrationEntry],
        telemetry: &[SnmcTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(SnmcDescriptor, [u8; SNMC_BRAID_VERIFICATION_WIRE_LEN]), SnmcVerificationError>
    {
        let t0 = Instant::now();
        self.initialize_verification_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_leakage_telemetry(telemetry)?;
        let (_state, mut desc) = self.latch_state(target_epoch)?;

        let execution_latency_ns = t0.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_SNMC_LATENCY_NS {
            return Err(SnmcVerificationError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_snmc_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 289 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage289_snmc_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmcVerificationEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snmc_node(1),
            make_test_snmc_node(2),
            make_test_snmc_node(3),
        ];

        let telemetry = vec![
            SnmcTelemetryEntry {
                node_id: 1,
                braid_fidelity_permille: 980,
                leakage_suppression_db: 50,
                verification_margin_ppm: 64,
            },
            SnmcTelemetryEntry {
                node_id: 2,
                braid_fidelity_permille: 990,
                leakage_suppression_db: 60,
                verification_margin_ppm: 48,
            },
            SnmcTelemetryEntry {
                node_id: 3,
                braid_fidelity_permille: 975,
                leakage_suppression_db: 45,
                verification_margin_ppm: 72,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snmc_lifecycle(
                PROFILE_BRAID_SEQUENCE_VERIFICATION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), SNMC_BRAID_VERIFICATION_WIRE_LEN);
        let decoded = SnmcDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage289_snmc_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = SnmcVerificationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmc_node(1)];
        let telemetry = vec![SnmcTelemetryEntry {
            node_id: 1,
            braid_fidelity_permille: 985,
            leakage_suppression_db: 55,
            verification_margin_ppm: 50,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_snmc_lifecycle(
                PROFILE_LEAKAGE_STATE_COMPENSATION,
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
                SnmcDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage289_snmc_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                crate::blake3_hash(&b)
            })
            .collect();
        let root = compute_snmc_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_snmc_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
