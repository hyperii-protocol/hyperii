#![forbid(unsafe_code)]
//! # Stage 271: Cryogenic Superconducting Nanowire Topological Anyonic Resilient Multi-Qubit Non-Local Parity Entanglement Transduction Engine (`SNAP`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-502: Cryogenic Superconducting Nanowire Topological Anyonic Resilient Multi-Qubit Non-Local Parity Entanglement Transduction Engine (Stage 271)
//!
//! Conformance: CONF-253 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 271 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'P' (0x53, 0x4E, 0x41, 0x50).
pub const SNAP_NON_LOCAL_PARITY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x50];

/// Canonical wire length: strictly 240 bytes.
pub const SNAP_NON_LOCAL_PARITY_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAP_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAP_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAP-NON-LOCAL-PARITY-V1";

// ============================================================================
// STAGE 271 PROFILES
// ============================================================================

/// Profile 1: Non-Local Parity Entanglement Transduction Engine.
pub const PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION: u16 = 1;

/// Profile 2: Multi-Qubit Stabilizer State Teleportation Engine.
pub const PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION: u16 = 2;

/// Profile 3: Cryogenic Photonic Anyonic Quantum Conversion Engine.
pub const PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION: u16 = 3;

/// Profile 4: Fault-Tolerant Topological Braid Distribution Engine.
pub const PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION: u16 = 4;

// ============================================================================
// STAGE 271 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAP_PARITY_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAP_STAGES: u8 = FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED
    | FLAG_SNAP_PARITY_TELEMETRY_RESOLVED
    | FLAG_SNAP_STATE_LATCHED
    | FLAG_SNAP_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 271 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAP_TRANSDUCTION_NODES: u32 = 1;
pub const MAX_SNAP_TRANSDUCTION_NODES: u32 = 1024;
pub const MIN_SNAP_PARITY_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAP_PARITY_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAP_ENTANGLEMENT_RATE_KHZ: u32 = 1;
pub const MAX_SNAP_ENTANGLEMENT_RATE_KHZ: u32 = 50_000; // 50 MHz
pub const MIN_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE: u32 = 750; // 75.0%
pub const MAX_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAP_PHASE_STABILITY_URAD: u32 = 1;
pub const MAX_SNAP_PHASE_STABILITY_URAD: u32 = 5_000;
pub const MIN_SNAP_LOGICAL_BELL_PURITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAP_LOGICAL_BELL_PURITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAP_CROSSTALK_SUPPRESSION_DB: u32 = 20;
pub const MAX_SNAP_CROSSTALK_SUPPRESSION_DB: u32 = 120;
pub const MAX_SNAP_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single parity transduction node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapParityCalibrationEntry {
    pub node_id: u32,
    pub transduction_efficiency_permille: u32,
    pub phase_stability_urad: u32,
    pub crosstalk_suppression_db: u32,
}

/// Telemetry entry for non-local parity fidelity, entanglement rate, and Bell state purity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapParityTelemetryEntry {
    pub node_id: u32,
    pub non_local_parity_fidelity_permille: u32,
    pub entanglement_rate_khz: u32,
    pub logical_bell_purity_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_transduction_nodes_count: u32,
    pub mean_non_local_parity_fidelity_permille: u32,
    pub mean_entanglement_rate_khz: u32,
    pub mean_transduction_efficiency_permille: u32,
    pub mean_phase_stability_urad: u32,
    pub mean_logical_bell_purity_permille: u32,
    pub mean_crosstalk_suppression_db: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub parity_calibration_merkle_root: [u8; 32],
    pub parity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnapDescriptor>() == SNAP_NON_LOCAL_PARITY_WIRE_LEN);

impl SnapDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAP_NON_LOCAL_PARITY_WIRE_LEN] {
        let mut out = [0u8; SNAP_NON_LOCAL_PARITY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_transduction_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_non_local_parity_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_entanglement_rate_khz.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_transduction_efficiency_permille.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_phase_stability_urad.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_logical_bell_purity_permille.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_crosstalk_suppression_db.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.parity_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.parity_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnapNonLocalParityError> {
        if bytes.len() != SNAP_NON_LOCAL_PARITY_WIRE_LEN {
            return Err(SnapNonLocalParityError::InvalidWireLength {
                expected: SNAP_NON_LOCAL_PARITY_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAP_NON_LOCAL_PARITY_MAGIC {
            return Err(SnapNonLocalParityError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != SNAP_WIRE_VERSION {
            return Err(SnapNonLocalParityError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_SNAP_STAGES {
            return Err(SnapNonLocalParityError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION
            ..=PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION)
            .contains(&profile_id)
        {
            return Err(SnapNonLocalParityError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_snap_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(SnapNonLocalParityError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_transduction_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_non_local_parity_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_entanglement_rate_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_transduction_efficiency_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_phase_stability_urad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_logical_bell_purity_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_crosstalk_suppression_db =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAP_LATENCY_NS {
            return Err(SnapNonLocalParityError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_SNAP_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnapNonLocalParityError::IdenticalEndpointIdentities);
        }

        let mut parity_calibration_merkle_root = [0u8; 32];
        parity_calibration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut parity_telemetry_digest = [0u8; 32];
        parity_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_transduction_nodes_count,
            mean_non_local_parity_fidelity_permille,
            mean_entanglement_rate_khz,
            mean_transduction_efficiency_permille,
            mean_phase_stability_urad,
            mean_logical_bell_purity_permille,
            mean_crosstalk_suppression_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            parity_calibration_merkle_root,
            parity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical SNAP descriptor prefix.
pub fn compute_snap_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAP_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAP_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over parity calibration entries.
pub fn compute_snap_merkle_root(entries: &[SnapParityCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-SNAP-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 16];
            leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.transduction_efficiency_permille.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.phase_stability_urad.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.crosstalk_suppression_db.to_le_bytes());
            blake3_hash(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(&buf));
        }
        level = next;
    }

    level[0]
}

/// Deterministic parity calibration node generator for testing & verification sweeps.
pub fn make_test_snap_node(id: u32) -> SnapParityCalibrationEntry {
    SnapParityCalibrationEntry {
        node_id: id,
        transduction_efficiency_permille: 850 + (id % 15) * 10,
        phase_stability_urad: 100 + (id % 20) * 10,
        crosstalk_suppression_db: 60 + (id % 10) * 5,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapNonLocalParityError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    TransductionEfficiencyOutOfBounds { efficiency_permille: u32 },
    PhaseStabilityOutOfBounds { stability_urad: u32 },
    CrosstalkSuppressionOutOfBounds { suppression_db: u32 },
    ParityFidelityOutOfBounds { fidelity_permille: u32 },
    EntanglementRateOutOfBounds { rate_khz: u32 },
    BellPurityOutOfBounds { purity_permille: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for SnapNonLocalParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNAP wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid SNAP wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SNAP wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid SNAP lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAP profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid SNAP transduction node count: {count}")
            }
            Self::TransductionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Transduction efficiency {efficiency_permille} permille out of bounds ({MIN_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE}..={MAX_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE})"
                )
            }
            Self::PhaseStabilityOutOfBounds { stability_urad } => {
                write!(
                    f,
                    "Phase stability {stability_urad} urad out of bounds ({MIN_SNAP_PHASE_STABILITY_URAD}..={MAX_SNAP_PHASE_STABILITY_URAD})"
                )
            }
            Self::CrosstalkSuppressionOutOfBounds { suppression_db } => {
                write!(
                    f,
                    "Crosstalk suppression {suppression_db} dB out of bounds ({MIN_SNAP_CROSSTALK_SUPPRESSION_DB}..={MAX_SNAP_CROSSTALK_SUPPRESSION_DB})"
                )
            }
            Self::ParityFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Non-local parity fidelity {fidelity_permille} permille out of bounds ({MIN_SNAP_PARITY_FIDELITY_PERMILLE}..={MAX_SNAP_PARITY_FIDELITY_PERMILLE})"
                )
            }
            Self::EntanglementRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "Entanglement rate {rate_khz} kHz out of bounds ({MIN_SNAP_ENTANGLEMENT_RATE_KHZ}..={MAX_SNAP_ENTANGLEMENT_RATE_KHZ})"
                )
            }
            Self::BellPurityOutOfBounds { purity_permille } => {
                write!(
                    f,
                    "Logical Bell purity {purity_permille} permille out of bounds ({MIN_SNAP_LOGICAL_BELL_PURITY_PERMILLE}..={MAX_SNAP_LOGICAL_BELL_PURITY_PERMILLE})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Source master HGEI and target HGEI must be distinct identities"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic SNAP epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "SNAP execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNAP Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid SNAP lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnapNonLocalParityError {}

// ============================================================================
// STAGE 271 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Resilient Multi-Qubit Non-Local Parity Entanglement Transduction Engine.
#[derive(Debug, Clone)]
pub struct SnapNonLocalParityTransductionEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_transduction_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub parity_calibration_merkle_root: [u8; 32],
    pub parity_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_non_local_parity_fidelity_permille: u32,
    pub mean_entanglement_rate_khz: u32,
    pub mean_transduction_efficiency_permille: u32,
    pub mean_phase_stability_urad: u32,
    pub mean_logical_bell_purity_permille: u32,
    pub mean_crosstalk_suppression_db: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl SnapNonLocalParityTransductionEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION,
            evaluated_transduction_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            parity_calibration_merkle_root: [0u8; 32],
            parity_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_non_local_parity_fidelity_permille: 0,
            mean_entanglement_rate_khz: 0,
            mean_transduction_efficiency_permille: 0,
            mean_phase_stability_urad: 0,
            mean_logical_bell_purity_permille: 0,
            mean_crosstalk_suppression_db: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize parity transduction lattice & compute calibration Merkle root.
    pub fn initialize_parity_transduction_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnapParityCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnapNonLocalParityError> {
        if !(PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION
            ..=PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION)
            .contains(&profile_id)
        {
            return Err(SnapNonLocalParityError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnapNonLocalParityError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_SNAP_TRANSDUCTION_NODES as usize..=MAX_SNAP_TRANSDUCTION_NODES as usize)
            .contains(&count)
        {
            return Err(SnapNonLocalParityError::InvalidNodeCount { count });
        }

        let mut sum_eff = 0u64;
        let mut sum_phase = 0u64;
        let mut sum_crosstalk = 0u64;

        for entry in calibration {
            if !(MIN_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE
                ..=MAX_SNAP_TRANSDUCTION_EFFICIENCY_PERMILLE)
                .contains(&entry.transduction_efficiency_permille)
            {
                return Err(SnapNonLocalParityError::TransductionEfficiencyOutOfBounds {
                    efficiency_permille: entry.transduction_efficiency_permille,
                });
            }
            if !(MIN_SNAP_PHASE_STABILITY_URAD..=MAX_SNAP_PHASE_STABILITY_URAD)
                .contains(&entry.phase_stability_urad)
            {
                return Err(SnapNonLocalParityError::PhaseStabilityOutOfBounds {
                    stability_urad: entry.phase_stability_urad,
                });
            }
            if !(MIN_SNAP_CROSSTALK_SUPPRESSION_DB..=MAX_SNAP_CROSSTALK_SUPPRESSION_DB)
                .contains(&entry.crosstalk_suppression_db)
            {
                return Err(SnapNonLocalParityError::CrosstalkSuppressionOutOfBounds {
                    suppression_db: entry.crosstalk_suppression_db,
                });
            }
            sum_eff += entry.transduction_efficiency_permille as u64;
            sum_phase += entry.phase_stability_urad as u64;
            sum_crosstalk += entry.crosstalk_suppression_db as u64;
        }

        let merkle_root = compute_snap_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_transduction_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.parity_calibration_merkle_root = merkle_root;
        self.mean_transduction_efficiency_permille = (sum_eff / count as u64) as u32;
        self.mean_phase_stability_urad = (sum_phase / count as u64) as u32;
        self.mean_crosstalk_suppression_db = (sum_crosstalk / count as u64) as u32;
        self.lifecycle_flags = FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve parity telemetry & non-local entanglement metrics.
    pub fn resolve_parity_telemetry(
        &mut self,
        telemetry: &[SnapParityTelemetryEntry],
    ) -> Result<[u8; 32], SnapNonLocalParityError> {
        if (self.lifecycle_flags & FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED) == 0 {
            return Err(SnapNonLocalParityError::InvalidLifecycleOrder {
                required: FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_transduction_nodes as usize {
            return Err(SnapNonLocalParityError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_rate = 0u64;
        let mut sum_purity = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.parity_calibration_merkle_root);

        for entry in telemetry {
            if !(MIN_SNAP_PARITY_FIDELITY_PERMILLE..=MAX_SNAP_PARITY_FIDELITY_PERMILLE)
                .contains(&entry.non_local_parity_fidelity_permille)
            {
                return Err(SnapNonLocalParityError::ParityFidelityOutOfBounds {
                    fidelity_permille: entry.non_local_parity_fidelity_permille,
                });
            }
            if !(MIN_SNAP_ENTANGLEMENT_RATE_KHZ..=MAX_SNAP_ENTANGLEMENT_RATE_KHZ)
                .contains(&entry.entanglement_rate_khz)
            {
                return Err(SnapNonLocalParityError::EntanglementRateOutOfBounds {
                    rate_khz: entry.entanglement_rate_khz,
                });
            }
            if !(MIN_SNAP_LOGICAL_BELL_PURITY_PERMILLE..=MAX_SNAP_LOGICAL_BELL_PURITY_PERMILLE)
                .contains(&entry.logical_bell_purity_permille)
            {
                return Err(SnapNonLocalParityError::BellPurityOutOfBounds {
                    purity_permille: entry.logical_bell_purity_permille,
                });
            }

            sum_fidelity += entry.non_local_parity_fidelity_permille as u64;
            sum_rate += entry.entanglement_rate_khz as u64;
            sum_purity += entry.logical_bell_purity_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.non_local_parity_fidelity_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.entanglement_rate_khz.to_le_bytes());
            hash_input.extend_from_slice(&entry.logical_bell_purity_permille.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_non_local_parity_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_entanglement_rate_khz = (sum_rate / count as u64) as u32;
        self.mean_logical_bell_purity_permille = (sum_purity / count as u64) as u32;
        self.parity_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAP_PARITY_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnapDescriptor, [u8; SNAP_NON_LOCAL_PARITY_WIRE_LEN]), SnapNonLocalParityError>
    {
        let required =
            FLAG_SNAP_PARITY_TRANSDUCTION_INITIALIZED | FLAG_SNAP_PARITY_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnapNonLocalParityError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnapNonLocalParityError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_SNAP_LATENCY_NS {
            return Err(SnapNonLocalParityError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_SNAP_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(SNAP_DOMAIN_CONTEXT.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.parity_calibration_merkle_root);
        post_input.extend_from_slice(&self.parity_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_transduction_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_non_local_parity_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_entanglement_rate_khz.to_le_bytes());
        post_input.extend_from_slice(&self.mean_transduction_efficiency_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_phase_stability_urad.to_le_bytes());
        post_input.extend_from_slice(&self.mean_logical_bell_purity_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_crosstalk_suppression_db.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_SNAP_STAGES;

        let mut descriptor = SnapDescriptor {
            magic: SNAP_NON_LOCAL_PARITY_MAGIC,
            version: SNAP_WIRE_VERSION,
            flags: FLAG_ALL_SNAP_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_transduction_nodes_count: self.evaluated_transduction_nodes,
            mean_non_local_parity_fidelity_permille: self.mean_non_local_parity_fidelity_permille,
            mean_entanglement_rate_khz: self.mean_entanglement_rate_khz,
            mean_transduction_efficiency_permille: self.mean_transduction_efficiency_permille,
            mean_phase_stability_urad: self.mean_phase_stability_urad,
            mean_logical_bell_purity_permille: self.mean_logical_bell_purity_permille,
            mean_crosstalk_suppression_db: self.mean_crosstalk_suppression_db,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            parity_calibration_merkle_root: self.parity_calibration_merkle_root,
            parity_telemetry_digest: self.parity_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_snap_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step SNAP lifecycle atomically with execution latency measurement.
    pub fn execute_full_snap_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnapParityCalibrationEntry],
        telemetry: &[SnapParityTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnapDescriptor, [u8; SNAP_NON_LOCAL_PARITY_WIRE_LEN]), SnapNonLocalParityError>
    {
        let t0 = Instant::now();
        self.initialize_parity_transduction_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_parity_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage271_snap_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnapNonLocalParityTransductionEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnapParityCalibrationEntry> =
            (1..=16).map(make_test_snap_node).collect();
        let telemetry: Vec<SnapParityTelemetryEntry> = (1..=16)
            .map(|id| SnapParityTelemetryEntry {
                node_id: id,
                non_local_parity_fidelity_permille: 980 + (id % 7) * 2,
                entanglement_rate_khz: 1200 + (id % 15) * 50,
                logical_bell_purity_permille: 960 + (id % 8) * 4,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snap_lifecycle(
                PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 271 SNAP lifecycle failed");

        assert_eq!(wire.len(), SNAP_NON_LOCAL_PARITY_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAP_NON_LOCAL_PARITY_MAGIC);
        let decoded = SnapDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnapDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage271_snap_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snap_node(1), make_test_snap_node(2)];
        let telemetry = vec![
            SnapParityTelemetryEntry {
                node_id: 1,
                non_local_parity_fidelity_permille: 985,
                entanglement_rate_khz: 1500,
                logical_bell_purity_permille: 970,
            },
            SnapParityTelemetryEntry {
                node_id: 2,
                non_local_parity_fidelity_permille: 988,
                entanglement_rate_khz: 1600,
                logical_bell_purity_permille: 975,
            },
        ];

        let mut engine = SnapNonLocalParityTransductionEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_parity_transduction_and_calibration(
                PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION,
                &calibration,
                &tx,
                &tx,
            ),
            Err(SnapNonLocalParityError::IdenticalEndpointIdentities)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_snap_lifecycle(
                PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(SnapNonLocalParityError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNAP_LATENCY_NS + 1),
            Err(SnapNonLocalParityError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage271_snap_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_NON_LOCAL_PARITY_ENTANGLEMENT_TRANSDUCTION,
            PROFILE_MULTI_QUBIT_STABILIZER_TELEPORTATION,
            PROFILE_CRYOGENIC_PHOTONIC_ANYONIC_CONVERSION,
            PROFILE_FAULT_TOLERANT_BRAID_DISTRIBUTION,
        ];

        let calibration: Vec<SnapParityCalibrationEntry> =
            (1..=8).map(make_test_snap_node).collect();
        let telemetry: Vec<SnapParityTelemetryEntry> = (1..=8)
            .map(|id| SnapParityTelemetryEntry {
                node_id: id,
                non_local_parity_fidelity_permille: 975 + id * 2,
                entanglement_rate_khz: 1000 + id * 100,
                logical_bell_purity_permille: 950 + id * 5,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine =
                SnapNonLocalParityTransductionEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snap_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_transduction_nodes_count, 8);
            assert!(desc.mean_non_local_parity_fidelity_permille >= 975);
            assert!(desc.mean_entanglement_rate_khz >= 1000);
            assert!(desc.mean_logical_bell_purity_permille >= 950);
            assert!(desc.execution_latency_ns <= MAX_SNAP_LATENCY_NS);

            let decoded = SnapDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
