#![forbid(unsafe_code)]

//! Stage 295: Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian Braiding Topological Charge Fusion & Anyonic Interferometry Engine (SNMF)
//!
//! Standard: Master Specification Chapter 279; ADR-001, ADR-004, ADR-005, ADR-011, ADR-302, ADR-304, ADR-309, ADR-397, ADR-526.
//! Conformance: CONF-277 (IETF draft-hyperii-core-protocol-03)
//!
//! Realizes deterministic topological charge fusion rule evaluation and anyonic interferometry readout
//! across cryogenic superconducting nanowire arrays. Enforces strict zero-unsafe memory safety,
//! monotonic epoch progressions, $< 10.0\text{ ms}$ latency budget, 16-point adversarial bit-tamper
//! resistance, and keyed BLAKE3 MAC verification.

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 295 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'M', 'F' (0x53, 0x4E, 0x4D, 0x46).
pub const SNMF_BRAID_FUSION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x46];

/// Canonical wire length: strictly 240 bytes.
pub const SNMF_BRAID_FUSION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNMF_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNMF_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMF-BRAID-FUSION-INTERFEROMETRY-V1";
pub const DOMAIN_SNMF_BRAID_FUSION_INTERFEROMETRY_STR: &str = SNMF_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 295 PROFILES
// ============================================================================

/// Profile 1: Topological Charge Fusion Rule Validation Routine.
pub const PROFILE_TOPOLOGICAL_CHARGE_FUSION: u16 = 1;

/// Profile 2: Anyonic Interferometry Phase Readout Routine.
pub const PROFILE_ANYONIC_INTERFEROMETRY_READOUT: u16 = 2;

/// Profile 3: Fibonacci Braid Fusion Sector Collapse Routine.
pub const PROFILE_FIBONACCI_BRAID_FUSION_COLLAPSE: u16 = 3;

/// Profile 4: Autonomous Parity Projection Fusion Director.
pub const PROFILE_AUTONOMOUS_PARITY_PROJECTION_FUSION: u16 = 4;

// ============================================================================
// STAGE 295 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMF_FUSION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMF_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMF_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMF_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMF_STAGES: u8 = FLAG_SNMF_FUSION_INITIALIZED
    | FLAG_SNMF_TELEMETRY_RESOLVED
    | FLAG_SNMF_STATE_LATCHED
    | FLAG_SNMF_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 295 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMF_FUSION_NODES: u32 = 1;
pub const MAX_SNMF_FUSION_NODES: u32 = 1024;
pub const MIN_SNMF_FUSION_FIDELITY_PERMILLE: u32 = 950; // 95.0%
pub const MAX_SNMF_FUSION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMF_CHARGE_CONTRAST_RATIO_DB: u32 = 20; // 20 dB
pub const MAX_SNMF_CHARGE_CONTRAST_RATIO_DB: u32 = 120; // 120 dB
pub const MIN_SNMF_INTERFEROMETER_LOOPS: u32 = 1;
pub const MAX_SNMF_INTERFEROMETER_LOOPS: u32 = 16;
pub const MIN_SNMF_CRYOGENIC_TEMP_UK: u32 = 5_000; // 5 mK
pub const MAX_SNMF_CRYOGENIC_TEMP_UK: u32 = 50_000; // 50 mK
pub const MIN_SNMF_TUNNELING_COUPLING_KHZ: u32 = 10;
pub const MAX_SNMF_TUNNELING_COUPLING_KHZ: u32 = 100_000;
pub const MIN_SNMF_COHERENCE_MARGIN_PPM: u32 = 1;
pub const MAX_SNMF_COHERENCE_MARGIN_PPM: u32 = 10_000;
pub const MAX_SNMF_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyon fusion / interferometry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmfFusionCalibrationEntry {
    pub node_id: u32,
    pub interferometer_loops: u32,
    pub cryogenic_temp_uk: u32,
    pub tunneling_coupling_khz: u32,
}

/// Telemetry entry for fusion fidelity, charge contrast ratio, and coherence margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmfInterferometryTelemetryEntry {
    pub node_id: u32,
    pub fusion_fidelity_permille: u32,
    pub charge_contrast_ratio_db: u32,
    pub coherence_margin_ppm: u32,
}

pub type SnmfCalibrationEntry = SnmfFusionCalibrationEntry;
pub type SnmfTelemetryEntry = SnmfInterferometryTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_fusion_fidelity_permille: u32,
    pub mean_charge_contrast_ratio_db: u32,
    pub mean_interferometer_loops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_tunneling_coupling_khz: u32,
    pub mean_coherence_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fusion_calibration_merkle_root: [u8; 32],
    pub interferometry_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmfDescriptor>() == SNMF_BRAID_FUSION_WIRE_LEN);

impl SnmfDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMF_BRAID_FUSION_WIRE_LEN] {
        let mut out = [0u8; SNMF_BRAID_FUSION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_fusion_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_charge_contrast_ratio_db.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_interferometer_loops.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryogenic_temp_uk.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_tunneling_coupling_khz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_coherence_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.fusion_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.interferometry_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNMF_BRAID_FUSION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmfFusionError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNMF_BRAID_FUSION_MAGIC {
            return Err(SnmfFusionError::MagicMismatch {
                expected: SNMF_BRAID_FUSION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNMF_WIRE_VERSION {
            return Err(SnmfFusionError::VersionMismatch {
                expected: SNMF_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_SNMF_STAGES) != FLAG_ALL_SNMF_STAGES {
            return Err(SnmfFusionError::MissingFlags {
                expected: FLAG_ALL_SNMF_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnmfFusionError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNMF_FUSION_NODES..=MAX_SNMF_FUSION_NODES).contains(&evaluated_nodes_count) {
            return Err(SnmfFusionError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_fusion_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNMF_FUSION_FIDELITY_PERMILLE..=MAX_SNMF_FUSION_FIDELITY_PERMILLE)
            .contains(&mean_fusion_fidelity_permille)
        {
            return Err(SnmfFusionError::OutOfBoundsFusionFidelity(
                mean_fusion_fidelity_permille,
            ));
        }

        let mean_charge_contrast_ratio_db =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNMF_CHARGE_CONTRAST_RATIO_DB..=MAX_SNMF_CHARGE_CONTRAST_RATIO_DB)
            .contains(&mean_charge_contrast_ratio_db)
        {
            return Err(SnmfFusionError::OutOfBoundsChargeContrast(
                mean_charge_contrast_ratio_db,
            ));
        }

        let mean_interferometer_loops =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNMF_INTERFEROMETER_LOOPS..=MAX_SNMF_INTERFEROMETER_LOOPS)
            .contains(&mean_interferometer_loops)
        {
            return Err(SnmfFusionError::OutOfBoundsInterferometerLoops(
                mean_interferometer_loops,
            ));
        }

        let mean_cryogenic_temp_uk = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNMF_CRYOGENIC_TEMP_UK..=MAX_SNMF_CRYOGENIC_TEMP_UK)
            .contains(&mean_cryogenic_temp_uk)
        {
            return Err(SnmfFusionError::OutOfBoundsCryogenicTemp(
                mean_cryogenic_temp_uk,
            ));
        }

        let mean_tunneling_coupling_khz =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNMF_TUNNELING_COUPLING_KHZ..=MAX_SNMF_TUNNELING_COUPLING_KHZ)
            .contains(&mean_tunneling_coupling_khz)
        {
            return Err(SnmfFusionError::OutOfBoundsTunnelingCoupling(
                mean_tunneling_coupling_khz,
            ));
        }

        let mean_coherence_margin_ppm =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNMF_COHERENCE_MARGIN_PPM..=MAX_SNMF_COHERENCE_MARGIN_PPM)
            .contains(&mean_coherence_margin_ppm)
        {
            return Err(SnmfFusionError::OutOfBoundsCoherenceMargin(
                mean_coherence_margin_ppm,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNMF_LATENCY_NS {
            return Err(SnmfFusionError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnmfFusionError::IdenticalEndpoints);
        }

        let mut fusion_calibration_merkle_root = [0u8; 32];
        fusion_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut interferometry_telemetry_digest = [0u8; 32];
        interferometry_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snmf_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnmfFusionError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_fusion_fidelity_permille,
            mean_charge_contrast_ratio_db,
            mean_interferometer_loops,
            mean_cryogenic_temp_uk,
            mean_tunneling_coupling_khz,
            mean_coherence_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            fusion_calibration_merkle_root,
            interferometry_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmfFusionError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsFusionFidelity(u32),
    OutOfBoundsChargeContrast(u32),
    OutOfBoundsInterferometerLoops(u32),
    OutOfBoundsCryogenicTemp(u32),
    OutOfBoundsTunnelingCoupling(u32),
    OutOfBoundsCoherenceMargin(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for SnmfFusionError {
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
            Self::EmptyNodeList => write!(f, "Empty fusion calibration node list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsFusionFidelity(ff) => {
                write!(f, "Out of bounds fusion fidelity permille: {ff}")
            }
            Self::OutOfBoundsChargeContrast(cc) => {
                write!(f, "Out of bounds charge contrast ratio dB: {cc}")
            }
            Self::OutOfBoundsInterferometerLoops(il) => {
                write!(f, "Out of bounds interferometer loops: {il}")
            }
            Self::OutOfBoundsCryogenicTemp(ct) => {
                write!(f, "Out of bounds cryogenic temp uK: {ct}")
            }
            Self::OutOfBoundsTunnelingCoupling(tc) => {
                write!(f, "Out of bounds tunneling coupling kHz: {tc}")
            }
            Self::OutOfBoundsCoherenceMargin(cm) => {
                write!(f, "Out of bounds coherence margin ppm: {cm}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency budget exceeded: {lat} ns > {MAX_SNMF_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(step) => {
                write!(f, "Lifecycle ordering violation at step: {step}")
            }
        }
    }
}

impl std::error::Error for SnmfFusionError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a binary Merkle tree root over calibration nodes using .div_ceil(2) pairwise hashing.
pub fn compute_snmf_merkle_root(entries: &[SnmfFusionCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_level: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.interferometer_loops.to_le_bytes());
            buf[8..12].copy_from_slice(&e.cryogenic_temp_uk.to_le_bytes());
            buf[12..16].copy_from_slice(&e.tunneling_coupling_khz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_level.len() > 1 {
        let parent_count = current_level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(parent_count);

        for chunk in current_level.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&combined));
            } else {
                next_level.push(chunk[0]);
            }
        }

        current_level = next_level;
    }

    current_level[0]
}

/// Computes keyed BLAKE3 MAC over bytes `0..208` under domain separation context.
pub fn compute_snmf_mac(data: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNMF_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNMF_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(key, &payload)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

pub struct SnmfFusionEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_fusion_fidelity_permille: u32,
    pub mean_charge_contrast_ratio_db: u32,
    pub mean_interferometer_loops: u32,
    pub mean_cryogenic_temp_uk: u32,
    pub mean_tunneling_coupling_khz: u32,
    pub mean_coherence_margin_ppm: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fusion_calibration_merkle_root: [u8; 32],
    pub interferometry_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnmfFusionEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_fusion_fidelity_permille: 0,
            mean_charge_contrast_ratio_db: 0,
            mean_interferometer_loops: 0,
            mean_cryogenic_temp_uk: 0,
            mean_tunneling_coupling_khz: 0,
            mean_coherence_margin_ppm: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            fusion_calibration_merkle_root: [0u8; 32],
            interferometry_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize anyonic fusion mesh and derive calibration Merkle root.
    pub fn initialize_fusion_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnmfFusionCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmfFusionError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnmfFusionError::InvalidProfile(profile_id));
        }

        if calibration.is_empty() {
            return Err(SnmfFusionError::EmptyNodeList);
        }

        let n = calibration.len() as u32;
        if !(MIN_SNMF_FUSION_NODES..=MAX_SNMF_FUSION_NODES).contains(&n) {
            return Err(SnmfFusionError::OutOfBoundsEvaluatedNodes(n));
        }

        if tx_master == rx_target {
            return Err(SnmfFusionError::IdenticalEndpoints);
        }

        let mut sum_loops: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_coupling: u64 = 0;

        for entry in calibration {
            if !(MIN_SNMF_INTERFEROMETER_LOOPS..=MAX_SNMF_INTERFEROMETER_LOOPS)
                .contains(&entry.interferometer_loops)
            {
                return Err(SnmfFusionError::OutOfBoundsInterferometerLoops(
                    entry.interferometer_loops,
                ));
            }
            if !(MIN_SNMF_CRYOGENIC_TEMP_UK..=MAX_SNMF_CRYOGENIC_TEMP_UK)
                .contains(&entry.cryogenic_temp_uk)
            {
                return Err(SnmfFusionError::OutOfBoundsCryogenicTemp(
                    entry.cryogenic_temp_uk,
                ));
            }
            if !(MIN_SNMF_TUNNELING_COUPLING_KHZ..=MAX_SNMF_TUNNELING_COUPLING_KHZ)
                .contains(&entry.tunneling_coupling_khz)
            {
                return Err(SnmfFusionError::OutOfBoundsTunnelingCoupling(
                    entry.tunneling_coupling_khz,
                ));
            }

            sum_loops += entry.interferometer_loops as u64;
            sum_temp += entry.cryogenic_temp_uk as u64;
            sum_coupling += entry.tunneling_coupling_khz as u64;
        }

        self.profile_id = profile_id;
        self.evaluated_nodes_count = n;
        self.mean_interferometer_loops = (sum_loops / n as u64) as u32;
        self.mean_cryogenic_temp_uk = (sum_temp / n as u64) as u32;
        self.mean_tunneling_coupling_khz = (sum_coupling / n as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let root = compute_snmf_merkle_root(calibration);
        self.fusion_calibration_merkle_root = root;
        self.flags |= FLAG_SNMF_FUSION_INITIALIZED;

        Ok(root)
    }

    /// Step 2: Record interferometry telemetry and derive telemetry state digest.
    pub fn record_interferometry_telemetry(
        &mut self,
        telemetry: &[SnmfInterferometryTelemetryEntry],
    ) -> Result<[u8; 32], SnmfFusionError> {
        if (self.flags & FLAG_SNMF_FUSION_INITIALIZED) == 0 {
            return Err(SnmfFusionError::LifecycleOrderViolation(
                "Must initialize fusion mesh before recording telemetry",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(SnmfFusionError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let n = telemetry.len() as u64;
        let mut sum_fidelity: u64 = 0;
        let mut sum_contrast: u64 = 0;
        let mut sum_margin: u64 = 0;

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_SNMF_FUSION_FIDELITY_PERMILLE..=MAX_SNMF_FUSION_FIDELITY_PERMILLE)
                .contains(&entry.fusion_fidelity_permille)
            {
                return Err(SnmfFusionError::OutOfBoundsFusionFidelity(
                    entry.fusion_fidelity_permille,
                ));
            }
            if !(MIN_SNMF_CHARGE_CONTRAST_RATIO_DB..=MAX_SNMF_CHARGE_CONTRAST_RATIO_DB)
                .contains(&entry.charge_contrast_ratio_db)
            {
                return Err(SnmfFusionError::OutOfBoundsChargeContrast(
                    entry.charge_contrast_ratio_db,
                ));
            }
            if !(MIN_SNMF_COHERENCE_MARGIN_PPM..=MAX_SNMF_COHERENCE_MARGIN_PPM)
                .contains(&entry.coherence_margin_ppm)
            {
                return Err(SnmfFusionError::OutOfBoundsCoherenceMargin(
                    entry.coherence_margin_ppm,
                ));
            }

            sum_fidelity += entry.fusion_fidelity_permille as u64;
            sum_contrast += entry.charge_contrast_ratio_db as u64;
            sum_margin += entry.coherence_margin_ppm as u64;

            telem_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.fusion_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.charge_contrast_ratio_db.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.coherence_margin_ppm.to_le_bytes());
        }

        self.mean_fusion_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_charge_contrast_ratio_db = (sum_contrast / n) as u32;
        self.mean_coherence_margin_ppm = (sum_margin / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.interferometry_telemetry_digest = digest;
        self.flags |= FLAG_SNMF_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root and enforce strictly monotonic epoch progression.
    pub fn latch_fusion_state(&mut self, new_epoch: u32) -> Result<[u8; 32], SnmfFusionError> {
        if (self.flags & FLAG_SNMF_TELEMETRY_RESOLVED) == 0 {
            return Err(SnmfFusionError::LifecycleOrderViolation(
                "Must resolve telemetry before latching fusion state",
            ));
        }

        if new_epoch <= self.current_epoch {
            return Err(SnmfFusionError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: new_epoch,
            });
        }

        let mut latch_preimage = [0u8; 72];
        latch_preimage[0..32].copy_from_slice(&self.fusion_calibration_merkle_root);
        latch_preimage[32..64].copy_from_slice(&self.interferometry_telemetry_digest);
        latch_preimage[64..68].copy_from_slice(&new_epoch.to_le_bytes());
        latch_preimage[68..70].copy_from_slice(&self.profile_id.to_le_bytes());
        latch_preimage[70..72].copy_from_slice(&[0x53, 0x4E]);

        let state_root = blake3_hash(&latch_preimage);
        self.latched_post_state_root = state_root;
        self.current_epoch = new_epoch;
        self.flags |= FLAG_SNMF_STATE_LATCHED;

        Ok(state_root)
    }

    /// Complete automated 3-step lifecycle execution.
    pub fn execute_full_snmf_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmfFusionCalibrationEntry],
        telemetry: &[SnmfInterferometryTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        new_epoch: u32,
    ) -> Result<(SnmfDescriptor, [u8; SNMF_BRAID_FUSION_WIRE_LEN]), SnmfFusionError> {
        let t0 = Instant::now();

        self.initialize_fusion_mesh_and_calibration(profile_id, calibration, tx_master, rx_target)?;
        self.record_interferometry_telemetry(telemetry)?;
        self.latch_fusion_state(new_epoch)?;

        self.flags |= FLAG_SNMF_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        if execution_latency_ns > MAX_SNMF_LATENCY_NS {
            return Err(SnmfFusionError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut desc = SnmfDescriptor {
            magic: SNMF_BRAID_FUSION_MAGIC,
            version: SNMF_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_fusion_fidelity_permille: self.mean_fusion_fidelity_permille,
            mean_charge_contrast_ratio_db: self.mean_charge_contrast_ratio_db,
            mean_interferometer_loops: self.mean_interferometer_loops,
            mean_cryogenic_temp_uk: self.mean_cryogenic_temp_uk,
            mean_tunneling_coupling_khz: self.mean_tunneling_coupling_khz,
            mean_coherence_margin_ppm: self.mean_coherence_margin_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            fusion_calibration_merkle_root: self.fusion_calibration_merkle_root,
            interferometry_telemetry_digest: self.interferometry_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_snmf_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }
}

// ============================================================================
// TEST HELPER
// ============================================================================

pub fn make_test_snmf_node(id: u32) -> SnmfFusionCalibrationEntry {
    SnmfFusionCalibrationEntry {
        node_id: id,
        interferometer_loops: 2 + (id % 6),
        cryogenic_temp_uk: 10_000 + id * 500,
        tunneling_coupling_khz: 1_000 + id * 100,
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage295_snmf_full_lifecycle_success() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = SnmfFusionEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            make_test_snmf_node(1),
            make_test_snmf_node(2),
            make_test_snmf_node(3),
            make_test_snmf_node(4),
        ];

        let telemetry = vec![
            SnmfInterferometryTelemetryEntry {
                node_id: 1,
                fusion_fidelity_permille: 980,
                charge_contrast_ratio_db: 40,
                coherence_margin_ppm: 50,
            },
            SnmfInterferometryTelemetryEntry {
                node_id: 2,
                fusion_fidelity_permille: 990,
                charge_contrast_ratio_db: 45,
                coherence_margin_ppm: 60,
            },
            SnmfInterferometryTelemetryEntry {
                node_id: 3,
                fusion_fidelity_permille: 975,
                charge_contrast_ratio_db: 35,
                coherence_margin_ppm: 45,
            },
            SnmfInterferometryTelemetryEntry {
                node_id: 4,
                fusion_fidelity_permille: 985,
                charge_contrast_ratio_db: 50,
                coherence_margin_ppm: 70,
            },
        ];

        let (desc, wire) = engine
            .execute_full_snmf_lifecycle(
                PROFILE_TOPOLOGICAL_CHARGE_FUSION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 295 SNMF lifecycle execution failed");

        assert_eq!(wire.len(), SNMF_BRAID_FUSION_WIRE_LEN);
        assert_eq!(desc.magic, SNMF_BRAID_FUSION_MAGIC);
        assert_eq!(desc.version, SNMF_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNMF_STAGES);
        assert_eq!(desc.profile_id, PROFILE_TOPOLOGICAL_CHARGE_FUSION);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 4);
        assert!(desc.mean_fusion_fidelity_permille >= 950);
        assert!(desc.mean_charge_contrast_ratio_db >= 20);
        assert!(desc.execution_latency_ns <= MAX_SNMF_LATENCY_NS);

        let decoded = SnmfDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding SNMF descriptor from wire failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage295_snmf_epoch_regression_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];

        let mut engine = SnmfFusionEngine::new(5).with_auth_key(auth_key);

        let calib = vec![make_test_snmf_node(1)];
        let telem = vec![SnmfInterferometryTelemetryEntry {
            node_id: 1,
            fusion_fidelity_permille: 980,
            charge_contrast_ratio_db: 30,
            coherence_margin_ppm: 50,
        }];

        // Epoch regression test
        let res = engine.execute_full_snmf_lifecycle(
            PROFILE_TOPOLOGICAL_CHARGE_FUSION,
            &calib,
            &telem,
            &tx,
            &[0x22u8; 32],
            5, // Same as initial epoch -> must fail
        );
        assert!(matches!(
            res,
            Err(SnmfFusionError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision test
        let res_col = engine.execute_full_snmf_lifecycle(
            PROFILE_TOPOLOGICAL_CHARGE_FUSION,
            &calib,
            &telem,
            &tx,
            &tx, // tx == rx -> must fail
            6,
        );
        assert!(matches!(res_col, Err(SnmfFusionError::IdenticalEndpoints)));
    }

    #[test]
    fn test_stage295_snmf_16_point_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = SnmfFusionEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_snmf_node(1), make_test_snmf_node(2)];
        let telemetry = vec![
            SnmfInterferometryTelemetryEntry {
                node_id: 1,
                fusion_fidelity_permille: 980,
                charge_contrast_ratio_db: 35,
                coherence_margin_ppm: 50,
            },
            SnmfInterferometryTelemetryEntry {
                node_id: 2,
                fusion_fidelity_permille: 985,
                charge_contrast_ratio_db: 40,
                coherence_margin_ppm: 55,
            },
        ];

        let (_desc, wire) = engine
            .execute_full_snmf_lifecycle(
                PROFILE_TOPOLOGICAL_CHARGE_FUSION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = SnmfDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail verification"
            );
        }
    }
}
