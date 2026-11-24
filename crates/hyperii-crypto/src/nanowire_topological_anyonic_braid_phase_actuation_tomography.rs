#![forbid(unsafe_code)]
//! # Stage 275: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Braid-Phase Actuation & Real-Time Quantum State Tomography Engine (`SNBA`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-506: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Braid-Phase Actuation & Real-Time Quantum State Tomography Engine (Stage 275)
//!
//! Conformance: CONF-257 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 275 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'B', 'A' (0x53, 0x4E, 0x42, 0x41).
pub const SNBA_BRAID_TOMOGRAPHY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x41];

/// Canonical wire length: strictly 240 bytes.
pub const SNBA_BRAID_TOMOGRAPHY_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNBA_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNBA_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBA-BRAID-TOMOGRAPHY-V1";

// ============================================================================
// STAGE 275 PROFILES
// ============================================================================

/// Profile 1: Non-Abelian Braid Phase Actuation Engine.
pub const PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION: u16 = 1;

/// Profile 2: Quantum State Density Matrix Tomography Engine.
pub const PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY: u16 = 2;

/// Profile 3: Topological Clifford+T Synthesis Verification Engine.
pub const PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION: u16 = 3;

/// Profile 4: Real-Time Purity Reconstruction Mesh Engine.
pub const PROFILE_REAL_TIME_PURITY_RECONSTRUCTION_MESH: u16 = 4;

// ============================================================================
// STAGE 275 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNBA_BRAID_ACTUATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNBA_TOMOGRAPHY_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNBA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNBA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNBA_STAGES: u8 = FLAG_SNBA_BRAID_ACTUATION_INITIALIZED
    | FLAG_SNBA_TOMOGRAPHY_TELEMETRY_RESOLVED
    | FLAG_SNBA_STATE_LATCHED
    | FLAG_SNBA_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 275 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNBA_BRAID_NODES: u32 = 1;
pub const MAX_SNBA_BRAID_NODES: u32 = 1024;
pub const MIN_SNBA_STATE_PURITY_PERMILLE: u32 = 920; // 92.0%
pub const MAX_SNBA_STATE_PURITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNBA_BRAID_PHASE_PRECISION_URAD: u32 = 1;
pub const MAX_SNBA_BRAID_PHASE_PRECISION_URAD: u32 = 1_500; // 1500 urad
pub const MIN_SNBA_ACTUATION_BANDWIDTH_KHZ: u32 = 50; // 50 kHz
pub const MAX_SNBA_ACTUATION_BANDWIDTH_KHZ: u32 = 200_000; // 200 MHz
pub const MIN_SNBA_FISHER_INFO_DENSITY: u32 = 100;
pub const MAX_SNBA_FISHER_INFO_DENSITY: u32 = 50_000;
pub const MIN_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNBA_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single braid actuation & tomography node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbaBraidCalibrationEntry {
    pub node_id: u32,
    pub actuation_bandwidth_khz: u32,
    pub fisher_information_density: u32,
    pub braid_phase_precision_urad: u32,
}

/// Telemetry entry for state purity, reconstruction fidelity, and phase tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbaBraidTelemetryEntry {
    pub node_id: u32,
    pub state_purity_permille: u32,
    pub reconstruction_fidelity_permille: u32,
    pub braid_phase_tracking_urad: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_braid_nodes_count: u32,
    pub mean_state_purity_permille: u32,
    pub mean_reconstruction_fidelity_permille: u32,
    pub mean_actuation_bandwidth_khz: u32,
    pub mean_fisher_information_density: u32,
    pub mean_braid_phase_precision_urad: u32,
    pub mean_braid_phase_tracking_urad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub braid_calibration_merkle_root: [u8; 32],
    pub braid_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnbaDescriptor>() == SNBA_BRAID_TOMOGRAPHY_WIRE_LEN);

impl SnbaDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNBA_BRAID_TOMOGRAPHY_WIRE_LEN] {
        let mut out = [0u8; SNBA_BRAID_TOMOGRAPHY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_state_purity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_reconstruction_fidelity_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_actuation_bandwidth_khz.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_fisher_information_density.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_braid_phase_precision_urad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_braid_phase_tracking_urad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.braid_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.braid_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNBA_BRAID_TOMOGRAPHY_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnbaBraidTomographyError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNBA_BRAID_TOMOGRAPHY_MAGIC {
            return Err(SnbaBraidTomographyError::InvalidMagic {
                expected: SNBA_BRAID_TOMOGRAPHY_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNBA_WIRE_VERSION {
            return Err(SnbaBraidTomographyError::UnsupportedVersion {
                expected: SNBA_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_SNBA_STAGES != FLAG_ALL_SNBA_STAGES {
            return Err(SnbaBraidTomographyError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnbaBraidTomographyError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_braid_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNBA_BRAID_NODES..=MAX_SNBA_BRAID_NODES).contains(&evaluated_braid_nodes_count) {
            return Err(SnbaBraidTomographyError::NodeCountOutOfBounds {
                count: evaluated_braid_nodes_count,
            });
        }

        let mean_state_purity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNBA_STATE_PURITY_PERMILLE..=MAX_SNBA_STATE_PURITY_PERMILLE)
            .contains(&mean_state_purity_permille)
        {
            return Err(SnbaBraidTomographyError::StatePurityOutOfBounds {
                purity_permille: mean_state_purity_permille,
            });
        }

        let mean_reconstruction_fidelity_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE..=MAX_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE)
            .contains(&mean_reconstruction_fidelity_permille)
        {
            return Err(
                SnbaBraidTomographyError::ReconstructionFidelityOutOfBounds {
                    fidelity_permille: mean_reconstruction_fidelity_permille,
                },
            );
        }

        let mean_actuation_bandwidth_khz =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNBA_ACTUATION_BANDWIDTH_KHZ..=MAX_SNBA_ACTUATION_BANDWIDTH_KHZ)
            .contains(&mean_actuation_bandwidth_khz)
        {
            return Err(SnbaBraidTomographyError::ActuationBandwidthOutOfBounds {
                bandwidth_khz: mean_actuation_bandwidth_khz,
            });
        }

        let mean_fisher_information_density =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNBA_FISHER_INFO_DENSITY..=MAX_SNBA_FISHER_INFO_DENSITY)
            .contains(&mean_fisher_information_density)
        {
            return Err(SnbaBraidTomographyError::FisherInformationOutOfBounds {
                density: mean_fisher_information_density,
            });
        }

        let mean_braid_phase_precision_urad =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNBA_BRAID_PHASE_PRECISION_URAD..=MAX_SNBA_BRAID_PHASE_PRECISION_URAD)
            .contains(&mean_braid_phase_precision_urad)
        {
            return Err(SnbaBraidTomographyError::PhasePrecisionOutOfBounds {
                precision_urad: mean_braid_phase_precision_urad,
            });
        }

        let mean_braid_phase_tracking_urad =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNBA_BRAID_PHASE_PRECISION_URAD..=MAX_SNBA_BRAID_PHASE_PRECISION_URAD)
            .contains(&mean_braid_phase_tracking_urad)
        {
            return Err(SnbaBraidTomographyError::PhaseTrackingOutOfBounds {
                tracking_urad: mean_braid_phase_tracking_urad,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNBA_LATENCY_NS {
            return Err(SnbaBraidTomographyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnbaBraidTomographyError::IdenticalEndpoints);
        }

        let mut braid_calibration_merkle_root = [0u8; 32];
        braid_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut braid_telemetry_digest = [0u8; 32];
        braid_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let computed_mac = compute_snba_mac(&wire[0..208], auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(SnbaBraidTomographyError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_braid_nodes_count,
            mean_state_purity_permille,
            mean_reconstruction_fidelity_permille,
            mean_actuation_bandwidth_khz,
            mean_fisher_information_density,
            mean_braid_phase_precision_urad,
            mean_braid_phase_tracking_urad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            braid_calibration_merkle_root,
            braid_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HASH & MERKLE FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes 0..208 with domain separation.
pub fn compute_snba_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNBA_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNBA_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Derives domain-separated Merkle root over calibration entries using pairwise BLAKE3 reduction.
pub fn compute_snba_merkle_root(entries: &[SnbaBraidCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-V3-SNBA-EMPTY-CALIBRATION-ROOT");
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.actuation_bandwidth_khz.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.fisher_information_density.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.braid_phase_precision_urad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let next_capacity = current_layer.len().div_ceil(2);
        let mut next_layer = Vec::with_capacity(next_capacity);

        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&concat));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        current_layer = next_layer;
    }

    current_layer[0]
}

/// Generates standard test braid calibration node.
pub fn make_test_snba_node(id: u32) -> SnbaBraidCalibrationEntry {
    SnbaBraidCalibrationEntry {
        node_id: id,
        actuation_bandwidth_khz: 1000 + (id % 50) * 100,
        fisher_information_density: 5000 + (id % 20) * 150,
        braid_phase_precision_urad: 100 + (id % 15) * 10,
    }
}

// ============================================================================
// STAGE 275 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnbaBraidTomographyError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    StatePurityOutOfBounds { purity_permille: u32 },
    ReconstructionFidelityOutOfBounds { fidelity_permille: u32 },
    ActuationBandwidthOutOfBounds { bandwidth_khz: u32 },
    FisherInformationOutOfBounds { density: u32 },
    PhasePrecisionOutOfBounds { precision_urad: u32 },
    PhaseTrackingOutOfBounds { tracking_urad: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnbaBraidTomographyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(f, "Invalid magic: expected {expected:?}, got {actual:?}")
            }
            Self::UnsupportedVersion { expected, actual } => {
                write!(f, "Unsupported version: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycleFlags { actual } => {
                write!(f, "Incomplete lifecycle flags: 0x{actual:02X}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile ID: {profile_id}")
            }
            Self::NodeCountOutOfBounds { count } => {
                write!(f, "Node count out of bounds: {count}")
            }
            Self::StatePurityOutOfBounds { purity_permille } => {
                write!(f, "State purity out of bounds: {purity_permille} permille")
            }
            Self::ReconstructionFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Reconstruction fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::ActuationBandwidthOutOfBounds { bandwidth_khz } => {
                write!(f, "Actuation bandwidth out of bounds: {bandwidth_khz} kHz")
            }
            Self::FisherInformationOutOfBounds { density } => {
                write!(f, "Fisher information density out of bounds: {density}")
            }
            Self::PhasePrecisionOutOfBounds { precision_urad } => {
                write!(f, "Phase precision out of bounds: {precision_urad} urad")
            }
            Self::PhaseTrackingOutOfBounds { tracking_urad } => {
                write!(f, "Phase tracking out of bounds: {tracking_urad} urad")
            }
            Self::IdenticalEndpoints => {
                write!(f, "TX master and RX target identities cannot be identical")
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch regression: current {current}, attempted {attempted}"
                )
            }
            Self::LatencySloExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency SLO breached: {latency_ns} ns > max {MAX_SNBA_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Cryptographic MAC verification failed")
            }
            Self::LifecyclePhaseViolation(step) => {
                write!(f, "Lifecycle phase violation: {step}")
            }
        }
    }
}

impl std::error::Error for SnbaBraidTomographyError {}

// ============================================================================
// STAGE 275 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SnbaBraidTomographyEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_braid_nodes_count: u32,
    pub mean_state_purity_permille: u32,
    pub mean_reconstruction_fidelity_permille: u32,
    pub mean_actuation_bandwidth_khz: u32,
    pub mean_fisher_information_density: u32,
    pub mean_braid_phase_precision_urad: u32,
    pub mean_braid_phase_tracking_urad: u32,
    pub braid_calibration_merkle_root: [u8; 32],
    pub braid_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnbaBraidTomographyEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_braid_nodes_count: 0,
            mean_state_purity_permille: 0,
            mean_reconstruction_fidelity_permille: 0,
            mean_actuation_bandwidth_khz: 0,
            mean_fisher_information_density: 0,
            mean_braid_phase_precision_urad: 0,
            mean_braid_phase_tracking_urad: 0,
            braid_calibration_merkle_root: [0u8; 32],
            braid_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize braid actuation mesh and verify calibration parameters.
    pub fn initialize_braid_actuation_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnbaBraidCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnbaBraidTomographyError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnbaBraidTomographyError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnbaBraidTomographyError::IdenticalEndpoints);
        }
        let count = calibration.len() as u32;
        if !(MIN_SNBA_BRAID_NODES..=MAX_SNBA_BRAID_NODES).contains(&count) {
            return Err(SnbaBraidTomographyError::NodeCountOutOfBounds { count });
        }

        let mut sum_bandwidth = 0u64;
        let mut sum_fisher = 0u64;
        let mut sum_precision = 0u64;

        for entry in calibration {
            if !(MIN_SNBA_ACTUATION_BANDWIDTH_KHZ..=MAX_SNBA_ACTUATION_BANDWIDTH_KHZ)
                .contains(&entry.actuation_bandwidth_khz)
            {
                return Err(SnbaBraidTomographyError::ActuationBandwidthOutOfBounds {
                    bandwidth_khz: entry.actuation_bandwidth_khz,
                });
            }
            if !(MIN_SNBA_FISHER_INFO_DENSITY..=MAX_SNBA_FISHER_INFO_DENSITY)
                .contains(&entry.fisher_information_density)
            {
                return Err(SnbaBraidTomographyError::FisherInformationOutOfBounds {
                    density: entry.fisher_information_density,
                });
            }
            if !(MIN_SNBA_BRAID_PHASE_PRECISION_URAD..=MAX_SNBA_BRAID_PHASE_PRECISION_URAD)
                .contains(&entry.braid_phase_precision_urad)
            {
                return Err(SnbaBraidTomographyError::PhasePrecisionOutOfBounds {
                    precision_urad: entry.braid_phase_precision_urad,
                });
            }
            sum_bandwidth += entry.actuation_bandwidth_khz as u64;
            sum_fisher += entry.fisher_information_density as u64;
            sum_precision += entry.braid_phase_precision_urad as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_braid_nodes_count = count;
        self.mean_actuation_bandwidth_khz = (sum_bandwidth / count as u64) as u32;
        self.mean_fisher_information_density = (sum_fisher / count as u64) as u32;
        self.mean_braid_phase_precision_urad = (sum_precision / count as u64) as u32;

        let root = compute_snba_merkle_root(calibration);
        self.braid_calibration_merkle_root = root;
        self.flags |= FLAG_SNBA_BRAID_ACTUATION_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time state purity, reconstruction fidelity, and phase tracking telemetry.
    pub fn resolve_tomography_telemetry(
        &mut self,
        telemetry: &[SnbaBraidTelemetryEntry],
    ) -> Result<[u8; 32], SnbaBraidTomographyError> {
        if self.flags & FLAG_SNBA_BRAID_ACTUATION_INITIALIZED == 0 {
            return Err(SnbaBraidTomographyError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_braid_nodes_count {
            return Err(SnbaBraidTomographyError::NodeCountOutOfBounds { count });
        }

        let mut sum_purity = 0u64;
        let mut sum_fidelity = 0u64;
        let mut sum_tracking = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_SNBA_STATE_PURITY_PERMILLE..=MAX_SNBA_STATE_PURITY_PERMILLE)
                .contains(&entry.state_purity_permille)
            {
                return Err(SnbaBraidTomographyError::StatePurityOutOfBounds {
                    purity_permille: entry.state_purity_permille,
                });
            }
            if !(MIN_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE
                ..=MAX_SNBA_RECONSTRUCTION_FIDELITY_PERMILLE)
                .contains(&entry.reconstruction_fidelity_permille)
            {
                return Err(
                    SnbaBraidTomographyError::ReconstructionFidelityOutOfBounds {
                        fidelity_permille: entry.reconstruction_fidelity_permille,
                    },
                );
            }
            if !(MIN_SNBA_BRAID_PHASE_PRECISION_URAD..=MAX_SNBA_BRAID_PHASE_PRECISION_URAD)
                .contains(&entry.braid_phase_tracking_urad)
            {
                return Err(SnbaBraidTomographyError::PhaseTrackingOutOfBounds {
                    tracking_urad: entry.braid_phase_tracking_urad,
                });
            }
            sum_purity += entry.state_purity_permille as u64;
            sum_fidelity += entry.reconstruction_fidelity_permille as u64;
            sum_tracking += entry.braid_phase_tracking_urad as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.state_purity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.reconstruction_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.braid_phase_tracking_urad.to_le_bytes());
        }

        self.mean_state_purity_permille = (sum_purity / count as u64) as u32;
        self.mean_reconstruction_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_braid_phase_tracking_urad = (sum_tracking / count as u64) as u32;

        let digest = blake3_hash(&digest_payload);
        self.braid_telemetry_digest = digest;
        self.flags |= FLAG_SNBA_TOMOGRAPHY_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(SnbaDescriptor, [u8; SNBA_BRAID_TOMOGRAPHY_WIRE_LEN]), SnbaBraidTomographyError>
    {
        if self.flags & FLAG_SNBA_TOMOGRAPHY_TELEMETRY_RESOLVED == 0 {
            return Err(SnbaBraidTomographyError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(SnbaBraidTomographyError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_SNBA_LATENCY_NS {
            return Err(SnbaBraidTomographyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_SNBA_STATE_LATCHED | FLAG_SNBA_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 104];
        latch_input[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[4..8].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());
        latch_input[8..40].copy_from_slice(&self.braid_calibration_merkle_root);
        latch_input[40..72].copy_from_slice(&self.braid_telemetry_digest);
        latch_input[72..104].copy_from_slice(&self.tx_master_hgei);

        let post_state_root = blake3_hash(&latch_input);
        self.latched_post_state_root = post_state_root;

        let mut desc = SnbaDescriptor {
            magic: SNBA_BRAID_TOMOGRAPHY_MAGIC,
            version: SNBA_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_braid_nodes_count: self.evaluated_braid_nodes_count,
            mean_state_purity_permille: self.mean_state_purity_permille,
            mean_reconstruction_fidelity_permille: self.mean_reconstruction_fidelity_permille,
            mean_actuation_bandwidth_khz: self.mean_actuation_bandwidth_khz,
            mean_fisher_information_density: self.mean_fisher_information_density,
            mean_braid_phase_precision_urad: self.mean_braid_phase_precision_urad,
            mean_braid_phase_tracking_urad: self.mean_braid_phase_tracking_urad,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            braid_calibration_merkle_root: self.braid_calibration_merkle_root,
            braid_telemetry_digest: self.braid_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let partial_wire = desc.to_wire_bytes();
        let mac = compute_snba_mac(&partial_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Execute complete 3-step SNBA lifecycle atomically with execution latency measurement.
    pub fn execute_full_snba_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnbaBraidCalibrationEntry],
        telemetry: &[SnbaBraidTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnbaDescriptor, [u8; SNBA_BRAID_TOMOGRAPHY_WIRE_LEN]), SnbaBraidTomographyError>
    {
        let t0 = Instant::now();
        self.initialize_braid_actuation_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_tomography_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns == 0 { 100 } else { elapsed_ns };
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 275 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage275_snba_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnbaBraidTomographyEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnbaBraidCalibrationEntry> =
            (1..=16).map(make_test_snba_node).collect();
        let telemetry: Vec<SnbaBraidTelemetryEntry> = (1..=16)
            .map(|id| SnbaBraidTelemetryEntry {
                node_id: id,
                state_purity_permille: 940 + id * 3,
                reconstruction_fidelity_permille: 920 + id * 4,
                braid_phase_tracking_urad: 120 + id * 5,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snba_lifecycle(
                PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle failed");

        assert_eq!(wire.len(), SNBA_BRAID_TOMOGRAPHY_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBA_BRAID_TOMOGRAPHY_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_state_purity_permille >= 940);

        let decoded = SnbaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        // 16-point tamper matrix
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            assert!(
                SnbaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage275_snba_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snba_node(1), make_test_snba_node(2)];
        let telemetry = vec![
            SnbaBraidTelemetryEntry {
                node_id: 1,
                state_purity_permille: 950,
                reconstruction_fidelity_permille: 930,
                braid_phase_tracking_urad: 100,
            },
            SnbaBraidTelemetryEntry {
                node_id: 2,
                state_purity_permille: 955,
                reconstruction_fidelity_permille: 935,
                braid_phase_tracking_urad: 95,
            },
        ];

        let mut engine = SnbaBraidTomographyEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_braid_actuation_and_calibration(
                PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY,
                &calibration,
                &tx,
                &tx,
            ),
            Err(SnbaBraidTomographyError::IdenticalEndpoints)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_snba_lifecycle(
                PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(SnbaBraidTomographyError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNBA_LATENCY_NS + 1),
            Err(SnbaBraidTomographyError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage275_snba_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_NON_ABELIAN_BRAID_PHASE_ACTUATION,
            PROFILE_QUANTUM_STATE_DENSITY_MATRIX_TOMOGRAPHY,
            PROFILE_TOPOLOGICAL_CLIFFORD_T_SYNTHESIS_VERIFICATION,
            PROFILE_REAL_TIME_PURITY_RECONSTRUCTION_MESH,
        ];

        let calibration: Vec<SnbaBraidCalibrationEntry> =
            (1..=8).map(make_test_snba_node).collect();
        let telemetry: Vec<SnbaBraidTelemetryEntry> = (1..=8)
            .map(|id| SnbaBraidTelemetryEntry {
                node_id: id,
                state_purity_permille: 930 + id * 5,
                reconstruction_fidelity_permille: 910 + id * 6,
                braid_phase_tracking_urad: 110 + id * 8,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine = SnbaBraidTomographyEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snba_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_braid_nodes_count, 8);
            assert!(desc.mean_state_purity_permille >= 930);
            assert!(desc.execution_latency_ns <= MAX_SNBA_LATENCY_NS);

            let decoded = SnbaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
