#![forbid(unsafe_code)]
//! # Stage 266: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Orbital Constellation Ephemeris & Doppler Phase Synchronization Fabric (`HAME`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-397: Free-Space Optical High-Precision Quantum Entanglement & Atmospheric Channel Correction
//! - ADR-497: Continuous-Variable Topological Anyonic Orbital Constellation Ephemeris & Doppler Phase Synchronization Fabric (Stage 266)
//!
//! Conformance: CONF-248 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 266 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAME" (0x48, 0x41, 0x4D, 0x45).
pub const HAME_EPHEMERIS_SYNC_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x45];

/// Current Protocol Version for Stage 266.
pub const HAME_EPHEMERIS_SYNC_VERSION: u8 = 1;

/// Canonical wire length for Stage 266: strictly 240 bytes.
pub const HAME_EPHEMERIS_SYNC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAME_EPHEMERIS_SYNC_STR: &str = "HYPERII-V3-HAME-EPHEMERIS-SYNC-V1";

// ============================================================================
// STAGE 266 PROFILES
// ============================================================================

/// Profile 1: LEO/MEO Doppler Frequency & Phase Compensation Fabric.
pub const PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION: u16 = 1;

/// Profile 2: Relativistic Shapiro Delay & Time-Dilation Tracking Mesh.
pub const PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING: u16 = 2;

/// Profile 3: Multi-Shell Orbital Handover Phase Synchronization Relay.
pub const PROFILE_MULTI_SHELL_ORBITAL_HANDOVER_SYNC: u16 = 3;

/// Profile 4: Coherent Optical Carrier Lock & Ephemeris Prediction Fabric.
pub const PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC: u16 = 4;

// ============================================================================
// STAGE 266 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAME_EPHEMERIS_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAME_DOPPLER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAME_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAME_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAME_STAGES: u8 = FLAG_HAME_EPHEMERIS_MESH_INITIALIZED
    | FLAG_HAME_DOPPLER_TELEMETRY_RESOLVED
    | FLAG_HAME_STATE_LATCHED
    | FLAG_HAME_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 266 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAME_ORBITAL_NODES: u32 = 1;
pub const MAX_HAME_ORBITAL_NODES: u32 = 1024;
pub const MIN_HAME_PHASE_LOCKED_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAME_PHASE_LOCKED_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAME_CARRIER_SYNC_STABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAME_CARRIER_SYNC_STABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAME_DOPPLER_COMPENSATION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAME_DOPPLER_COMPENSATION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAME_POINTING_PRECISION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAME_POINTING_PRECISION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAME_COHERENT_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HAME_COHERENT_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HAME_EPHEMERIS_LOCK_CONTINUITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAME_EPHEMERIS_LOCK_CONTINUITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAME_RESIDUAL_JITTER_URAD: u32 = 1;
pub const MAX_HAME_RESIDUAL_JITTER_URAD: u32 = 5_000;
pub const MAX_HAME_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single space-ground orbital constellation ephemeris node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HameEphemerisCalibrationEntry {
    pub node_id: u32,
    pub doppler_compensation_accuracy_permille: u32,
    pub ephemeris_pointing_precision_permille: u32,
    pub orbital_pass_window_ms: u32,
}

/// Telemetry entry for phase-locked channel fidelity, carrier sync stability, and residual phase jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HameEphemerisTelemetryEntry {
    pub node_id: u32,
    pub phase_locked_channel_fidelity_permille: u32,
    pub carrier_sync_stability_permille: u32,
    pub residual_phase_jitter_urad: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HameDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_orbital_nodes_count: u32,
    pub mean_phase_locked_channel_fidelity_permille: u32,
    pub mean_carrier_sync_stability_permille: u32,
    pub mean_doppler_compensation_accuracy_permille: u32,
    pub mean_ephemeris_pointing_precision_permille: u32,
    pub mean_coherent_link_throughput_kpps: u32,
    pub mean_ephemeris_lock_continuity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_sync_merkle_root: [u8; 32],
    pub doppler_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HameDescriptor>() == HAME_EPHEMERIS_SYNC_WIRE_LEN);

impl HameDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAME_EPHEMERIS_SYNC_WIRE_LEN] {
        let mut out = [0u8; HAME_EPHEMERIS_SYNC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_orbital_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(
            &self
                .mean_phase_locked_channel_fidelity_permille
                .to_le_bytes(),
        );
        out[20..24].copy_from_slice(&self.mean_carrier_sync_stability_permille.to_le_bytes());
        out[24..28].copy_from_slice(
            &self
                .mean_doppler_compensation_accuracy_permille
                .to_le_bytes(),
        );
        out[28..32].copy_from_slice(
            &self
                .mean_ephemeris_pointing_precision_permille
                .to_le_bytes(),
        );
        out[32..36].copy_from_slice(&self.mean_coherent_link_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_ephemeris_lock_continuity_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ephemeris_sync_merkle_root);
        out[144..176].copy_from_slice(&self.doppler_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HameCvEphemerisSyncError> {
        if bytes.len() != HAME_EPHEMERIS_SYNC_WIRE_LEN {
            return Err(HameCvEphemerisSyncError::InvalidWireLength {
                expected: HAME_EPHEMERIS_SYNC_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAME_EPHEMERIS_SYNC_MAGIC {
            return Err(HameCvEphemerisSyncError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != HAME_EPHEMERIS_SYNC_VERSION {
            return Err(HameCvEphemerisSyncError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_HAME_STAGES {
            return Err(HameCvEphemerisSyncError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION
            ..=PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC)
            .contains(&profile_id)
        {
            return Err(HameCvEphemerisSyncError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_hame_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(HameCvEphemerisSyncError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_orbital_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_phase_locked_channel_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_carrier_sync_stability_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_doppler_compensation_accuracy_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ephemeris_pointing_precision_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_coherent_link_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_ephemeris_lock_continuity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAME_LATENCY_NS {
            return Err(HameCvEphemerisSyncError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_HAME_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HameCvEphemerisSyncError::IdenticalEndpointIdentities);
        }

        let mut ephemeris_sync_merkle_root = [0u8; 32];
        ephemeris_sync_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut doppler_telemetry_digest = [0u8; 32];
        doppler_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_orbital_nodes_count,
            mean_phase_locked_channel_fidelity_permille,
            mean_carrier_sync_stability_permille,
            mean_doppler_compensation_accuracy_permille,
            mean_ephemeris_pointing_precision_permille,
            mean_coherent_link_throughput_kpps,
            mean_ephemeris_lock_continuity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ephemeris_sync_merkle_root,
            doppler_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical HAME descriptor prefix.
pub fn compute_hame_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAME_EPHEMERIS_SYNC_STR.len() + data.len());
    payload.extend_from_slice(DOMAIN_HAME_EPHEMERIS_SYNC_STR.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over HAME ephemeris calibration entries.
pub fn compute_hame_merkle_root(entries: &[HameEphemerisCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-HAME-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"HAME");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12]
                .copy_from_slice(&entry.doppler_compensation_accuracy_permille.to_le_bytes());
            leaf[12..16]
                .copy_from_slice(&entry.ephemeris_pointing_precision_permille.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.orbital_pass_window_ms.to_le_bytes());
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

/// Deterministic orbital ephemeris node generator for testing & verification sweeps.
pub fn make_test_hame_node(id: u32) -> HameEphemerisCalibrationEntry {
    HameEphemerisCalibrationEntry {
        node_id: id,
        doppler_compensation_accuracy_permille: 920 + (id % 10) * 7,
        ephemeris_pointing_precision_permille: 915 + (id % 10) * 8,
        orbital_pass_window_ms: 1600 + (id % 25) * 20,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HameCvEphemerisSyncError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    DopplerCompensationOutOfBounds { accuracy_permille: u32 },
    PointingPrecisionOutOfBounds { precision_permille: u32 },
    PhaseLockedFidelityOutOfBounds { fidelity_permille: u32 },
    CarrierSyncStabilityOutOfBounds { stability_permille: u32 },
    ResidualJitterOutOfBounds { jitter_urad: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for HameCvEphemerisSyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAME wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid HAME wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported HAME wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid HAME lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAME profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid HAME orbital node count: {count}")
            }
            Self::DopplerCompensationOutOfBounds { accuracy_permille } => {
                write!(
                    f,
                    "Doppler compensation accuracy {accuracy_permille} permille out of bounds ({MIN_HAME_DOPPLER_COMPENSATION_PERMILLE}..={MAX_HAME_DOPPLER_COMPENSATION_PERMILLE})"
                )
            }
            Self::PointingPrecisionOutOfBounds { precision_permille } => {
                write!(
                    f,
                    "Ephemeris pointing precision {precision_permille} permille out of bounds ({MIN_HAME_POINTING_PRECISION_PERMILLE}..={MAX_HAME_POINTING_PRECISION_PERMILLE})"
                )
            }
            Self::PhaseLockedFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Phase-locked channel fidelity {fidelity_permille} permille out of bounds ({MIN_HAME_PHASE_LOCKED_FIDELITY_PERMILLE}..={MAX_HAME_PHASE_LOCKED_FIDELITY_PERMILLE})"
                )
            }
            Self::CarrierSyncStabilityOutOfBounds { stability_permille } => {
                write!(
                    f,
                    "Carrier sync stability {stability_permille} permille out of bounds ({MIN_HAME_CARRIER_SYNC_STABILITY_PERMILLE}..={MAX_HAME_CARRIER_SYNC_STABILITY_PERMILLE})"
                )
            }
            Self::ResidualJitterOutOfBounds { jitter_urad } => {
                write!(
                    f,
                    "Residual phase jitter {jitter_urad} urad out of bounds ({MIN_HAME_RESIDUAL_JITTER_URAD}..={MAX_HAME_RESIDUAL_JITTER_URAD})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Transmitter master HGEI and receiver target HGEI must be distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic HAME epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "HAME execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HAME Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid HAME lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HameCvEphemerisSyncError {}

// ============================================================================
// STAGE 266 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Orbital Constellation Ephemeris & Doppler Phase Synchronization Fabric.
#[derive(Debug, Clone)]
pub struct HameCvEphemerisSyncEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_orbital_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_sync_merkle_root: [u8; 32],
    pub doppler_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_phase_locked_channel_fidelity_permille: u32,
    pub mean_carrier_sync_stability_permille: u32,
    pub mean_doppler_compensation_accuracy_permille: u32,
    pub mean_ephemeris_pointing_precision_permille: u32,
    pub mean_coherent_link_throughput_kpps: u32,
    pub mean_ephemeris_lock_continuity_permille: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl HameCvEphemerisSyncEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
            evaluated_orbital_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            ephemeris_sync_merkle_root: [0u8; 32],
            doppler_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_phase_locked_channel_fidelity_permille: 0,
            mean_carrier_sync_stability_permille: 0,
            mean_doppler_compensation_accuracy_permille: 0,
            mean_ephemeris_pointing_precision_permille: 0,
            mean_coherent_link_throughput_kpps: 0,
            mean_ephemeris_lock_continuity_permille: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize orbital ephemeris sync mesh & compute calibration Merkle root.
    pub fn initialize_ephemeris_sync_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HameEphemerisCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HameCvEphemerisSyncError> {
        if !(PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION
            ..=PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC)
            .contains(&profile_id)
        {
            return Err(HameCvEphemerisSyncError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HameCvEphemerisSyncError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_HAME_ORBITAL_NODES as usize..=MAX_HAME_ORBITAL_NODES as usize).contains(&count) {
            return Err(HameCvEphemerisSyncError::InvalidNodeCount { count });
        }

        let mut sum_doppler = 0u64;
        let mut sum_pointing = 0u64;
        let mut sum_window = 0u64;

        for entry in calibration {
            if !(MIN_HAME_DOPPLER_COMPENSATION_PERMILLE..=MAX_HAME_DOPPLER_COMPENSATION_PERMILLE)
                .contains(&entry.doppler_compensation_accuracy_permille)
            {
                return Err(HameCvEphemerisSyncError::DopplerCompensationOutOfBounds {
                    accuracy_permille: entry.doppler_compensation_accuracy_permille,
                });
            }
            if !(MIN_HAME_POINTING_PRECISION_PERMILLE..=MAX_HAME_POINTING_PRECISION_PERMILLE)
                .contains(&entry.ephemeris_pointing_precision_permille)
            {
                return Err(HameCvEphemerisSyncError::PointingPrecisionOutOfBounds {
                    precision_permille: entry.ephemeris_pointing_precision_permille,
                });
            }
            sum_doppler += entry.doppler_compensation_accuracy_permille as u64;
            sum_pointing += entry.ephemeris_pointing_precision_permille as u64;
            sum_window += entry.orbital_pass_window_ms as u64;
        }

        let merkle_root = compute_hame_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_orbital_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.ephemeris_sync_merkle_root = merkle_root;
        self.mean_doppler_compensation_accuracy_permille = (sum_doppler / count as u64) as u32;
        self.mean_ephemeris_pointing_precision_permille = (sum_pointing / count as u64) as u32;
        let mean_window = (sum_window / count as u64) as u32;
        self.mean_coherent_link_throughput_kpps = mean_window.clamp(
            MIN_HAME_COHERENT_THROUGHPUT_KPPS,
            MAX_HAME_COHERENT_THROUGHPUT_KPPS,
        );
        self.lifecycle_flags = FLAG_HAME_EPHEMERIS_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve Doppler phase-lock telemetry & compute telemetry digest.
    pub fn resolve_doppler_telemetry(
        &mut self,
        telemetry: &[HameEphemerisTelemetryEntry],
    ) -> Result<[u8; 32], HameCvEphemerisSyncError> {
        if (self.lifecycle_flags & FLAG_HAME_EPHEMERIS_MESH_INITIALIZED) == 0 {
            return Err(HameCvEphemerisSyncError::InvalidLifecycleOrder {
                required: FLAG_HAME_EPHEMERIS_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_orbital_nodes as usize {
            return Err(HameCvEphemerisSyncError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_stability = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.ephemeris_sync_merkle_root);

        for entry in telemetry {
            if !(MIN_HAME_PHASE_LOCKED_FIDELITY_PERMILLE..=MAX_HAME_PHASE_LOCKED_FIDELITY_PERMILLE)
                .contains(&entry.phase_locked_channel_fidelity_permille)
            {
                return Err(HameCvEphemerisSyncError::PhaseLockedFidelityOutOfBounds {
                    fidelity_permille: entry.phase_locked_channel_fidelity_permille,
                });
            }
            if !(MIN_HAME_CARRIER_SYNC_STABILITY_PERMILLE
                ..=MAX_HAME_CARRIER_SYNC_STABILITY_PERMILLE)
                .contains(&entry.carrier_sync_stability_permille)
            {
                return Err(HameCvEphemerisSyncError::CarrierSyncStabilityOutOfBounds {
                    stability_permille: entry.carrier_sync_stability_permille,
                });
            }
            if !(MIN_HAME_RESIDUAL_JITTER_URAD..=MAX_HAME_RESIDUAL_JITTER_URAD)
                .contains(&entry.residual_phase_jitter_urad)
            {
                return Err(HameCvEphemerisSyncError::ResidualJitterOutOfBounds {
                    jitter_urad: entry.residual_phase_jitter_urad,
                });
            }

            sum_fidelity += entry.phase_locked_channel_fidelity_permille as u64;
            sum_stability += entry.carrier_sync_stability_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input
                .extend_from_slice(&entry.phase_locked_channel_fidelity_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.carrier_sync_stability_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.residual_phase_jitter_urad.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        let mean_fid = (sum_fidelity / count as u64) as u32;
        let mean_stab = (sum_stability / count as u64) as u32;
        self.mean_phase_locked_channel_fidelity_permille = mean_fid;
        self.mean_carrier_sync_stability_permille = mean_stab;
        self.mean_ephemeris_lock_continuity_permille =
            ((mean_fid + mean_stab + self.mean_doppler_compensation_accuracy_permille) / 3).clamp(
                MIN_HAME_EPHEMERIS_LOCK_CONTINUITY_PERMILLE,
                MAX_HAME_EPHEMERIS_LOCK_CONTINUITY_PERMILLE,
            );
        self.doppler_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAME_DOPPLER_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HameDescriptor, [u8; HAME_EPHEMERIS_SYNC_WIRE_LEN]), HameCvEphemerisSyncError>
    {
        let required = FLAG_HAME_EPHEMERIS_MESH_INITIALIZED | FLAG_HAME_DOPPLER_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HameCvEphemerisSyncError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HameCvEphemerisSyncError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_HAME_LATENCY_NS {
            return Err(HameCvEphemerisSyncError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_HAME_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(DOMAIN_HAME_EPHEMERIS_SYNC_STR.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.ephemeris_sync_merkle_root);
        post_input.extend_from_slice(&self.doppler_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_orbital_nodes.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_phase_locked_channel_fidelity_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_carrier_sync_stability_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_doppler_compensation_accuracy_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(
            &self
                .mean_ephemeris_pointing_precision_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_coherent_link_throughput_kpps.to_le_bytes());
        post_input.extend_from_slice(&self.mean_ephemeris_lock_continuity_permille.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_HAME_STAGES;

        let mut descriptor = HameDescriptor {
            magic: HAME_EPHEMERIS_SYNC_MAGIC,
            version: HAME_EPHEMERIS_SYNC_VERSION,
            flags: FLAG_ALL_HAME_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_orbital_nodes_count: self.evaluated_orbital_nodes,
            mean_phase_locked_channel_fidelity_permille: self
                .mean_phase_locked_channel_fidelity_permille,
            mean_carrier_sync_stability_permille: self.mean_carrier_sync_stability_permille,
            mean_doppler_compensation_accuracy_permille: self
                .mean_doppler_compensation_accuracy_permille,
            mean_ephemeris_pointing_precision_permille: self
                .mean_ephemeris_pointing_precision_permille,
            mean_coherent_link_throughput_kpps: self.mean_coherent_link_throughput_kpps,
            mean_ephemeris_lock_continuity_permille: self.mean_ephemeris_lock_continuity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ephemeris_sync_merkle_root: self.ephemeris_sync_merkle_root,
            doppler_telemetry_digest: self.doppler_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_hame_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step HAME lifecycle atomically with execution latency measurement.
    pub fn execute_full_hame_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HameEphemerisCalibrationEntry],
        telemetry: &[HameEphemerisTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HameDescriptor, [u8; HAME_EPHEMERIS_SYNC_WIRE_LEN]), HameCvEphemerisSyncError>
    {
        let t0 = Instant::now();
        self.initialize_ephemeris_sync_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_doppler_telemetry(telemetry)?;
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
    fn test_stage266_hame_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x55u8; 32];
        let rx = [0x66u8; 32];
        let mut engine = HameCvEphemerisSyncEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HameEphemerisCalibrationEntry> =
            (1..=16).map(make_test_hame_node).collect();
        let telemetry: Vec<HameEphemerisTelemetryEntry> = (1..=16)
            .map(|id| HameEphemerisTelemetryEntry {
                node_id: id,
                phase_locked_channel_fidelity_permille: 991 + (id % 9),
                carrier_sync_stability_permille: 989 + (id % 9),
                residual_phase_jitter_urad: 15 + (id % 20) * 2,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hame_lifecycle(
                PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 266 HAME lifecycle failed");

        assert_eq!(wire.len(), HAME_EPHEMERIS_SYNC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAME_EPHEMERIS_SYNC_MAGIC);
        let decoded = HameDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HameDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage266_hame_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x77u8; 32];
        let rx = [0x88u8; 32];
        let calibration = vec![make_test_hame_node(1), make_test_hame_node(2)];
        let telemetry = vec![
            HameEphemerisTelemetryEntry {
                node_id: 1,
                phase_locked_channel_fidelity_permille: 994,
                carrier_sync_stability_permille: 992,
                residual_phase_jitter_urad: 20,
            },
            HameEphemerisTelemetryEntry {
                node_id: 2,
                phase_locked_channel_fidelity_permille: 995,
                carrier_sync_stability_permille: 993,
                residual_phase_jitter_urad: 22,
            },
        ];

        let mut engine = HameCvEphemerisSyncEngine::new(5).with_auth_key(auth_key);

        assert!(matches!(
            engine.resolve_doppler_telemetry(&telemetry),
            Err(HameCvEphemerisSyncError::InvalidLifecycleOrder { .. })
        ));

        assert!(matches!(
            engine.initialize_ephemeris_sync_mesh_and_calibration(
                PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HameCvEphemerisSyncError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_ephemeris_sync_mesh_and_calibration(
                PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_doppler_telemetry(&telemetry)
            .expect("Telemetry failed");

        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(HameCvEphemerisSyncError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        assert!(matches!(
            engine.latch_state(6, MAX_HAME_LATENCY_NS + 1),
            Err(HameCvEphemerisSyncError::LatencySloExceeded { .. })
        ));

        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage266_hame_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xC1u8; 32];
        let rx = [0xD2u8; 32];
        let calibration: Vec<HameEphemerisCalibrationEntry> =
            (1..=8).map(make_test_hame_node).collect();
        let telemetry: Vec<HameEphemerisTelemetryEntry> = (1..=8)
            .map(|id| HameEphemerisTelemetryEntry {
                node_id: id,
                phase_locked_channel_fidelity_permille: 992 + (id % 7),
                carrier_sync_stability_permille: 990 + (id % 8),
                residual_phase_jitter_urad: 18 + (id % 10) * 2,
            })
            .collect();

        let profiles = [
            PROFILE_LEO_MEO_DOPPLER_PHASE_COMPENSATION,
            PROFILE_RELATIVISTIC_SHAPIRO_DELAY_TRACKING,
            PROFILE_MULTI_SHELL_ORBITAL_HANDOVER_SYNC,
            PROFILE_COHERENT_OPTICAL_CARRIER_LOCK_FABRIC,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = HameCvEphemerisSyncEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hame_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = HameDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
