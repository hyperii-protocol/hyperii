#![forbid(unsafe_code)]
//! # Stage 274: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Optical Phased Array Multi-Aperture Coherent Beam Combining & Planetary Deep-Space Uplink Fabric (`HAMZ`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes (< 10.00 ms)
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-397: Free-Space Optical High-Precision Quantum Entanglement & Atmospheric Channel Correction
//! - ADR-505: Continuous-Variable Topological Anyonic Optical Phased Array Multi-Aperture Coherent Beam Combining & Planetary Deep-Space Uplink Fabric (Stage 274)
//!
//! Conformance: CONF-256 (IETF draft-hyperii-core-protocol-03) — THE 8-BIT BINARY BOUNDARY GATE

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 274 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMZ" (0x48, 0x41, 0x4D, 0x5A).
pub const HAMZ_BEAM_COMBINING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x5A];

/// Current Protocol Version for Stage 274.
pub const HAMZ_BEAM_COMBINING_VERSION: u8 = 1;

/// Canonical wire length for Stage 274: strictly 240 bytes.
pub const HAMZ_BEAM_COMBINING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMZ_BEAM_COMBINING_STR: &str = "HYPERII-V3-HAMZ-COHERENT-BEAM-COMBINING-V1";

// ============================================================================
// STAGE 274 PROFILES
// ============================================================================

/// Profile 1: Multi-Aperture Coherent Beam Combining Engine.
pub const PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING: u16 = 1;

/// Profile 2: Continuous-Variable Anyonic Phased Array Synthesis Engine.
pub const PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS: u16 = 2;

/// Profile 3: Trans-Atmospheric Deep-Space Uplink Fabric.
pub const PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK: u16 = 3;

/// Profile 4: Planetary Coherent Optical Feeder Link Engine.
pub const PROFILE_PLANETARY_COHERENT_OPTICAL_FEEDER_LINK: u16 = 4;

// ============================================================================
// STAGE 274 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMZ_BEAM_COMBINING_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMZ_BEAM_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMZ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMZ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMZ_STAGES: u8 = FLAG_HAMZ_BEAM_COMBINING_INITIALIZED
    | FLAG_HAMZ_BEAM_TELEMETRY_RESOLVED
    | FLAG_HAMZ_STATE_LATCHED
    | FLAG_HAMZ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 274 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMZ_APERTURE_NODES: u32 = 1;
pub const MAX_HAMZ_APERTURE_NODES: u32 = 1024;
pub const MIN_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE: u32 = 750; // 75.0%
pub const MAX_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMZ_PHASE_LOCKING_RESIDUAL_URAD: u32 = 1;
pub const MAX_HAMZ_PHASE_LOCKING_RESIDUAL_URAD: u32 = 500; // 500 urad
pub const MIN_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ: u32 = 1;
pub const MAX_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ: u32 = 200; // 200 kHz
pub const MIN_HAMZ_SYNTHETIC_APERTURE_GAIN_DB: u32 = 10;
pub const MAX_HAMZ_SYNTHETIC_APERTURE_GAIN_DB: u32 = 80; // 80 dB
pub const MIN_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE: u32 = 700; // 70.0%
pub const MAX_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB: u32 = 3;
pub const MAX_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB: u32 = 50; // 50 dB
pub const MAX_HAMZ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single optical phased array aperture node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamzBeamCalibrationEntry {
    pub node_id: u32,
    pub aperture_phase_tracking_bandwidth_khz: u32,
    pub synthetic_aperture_gain_db: u32,
    pub trans_atmospheric_coupling_permille: u32,
}

/// Telemetry entry for combining efficiency, phase residual, and channel margin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamzBeamTelemetryEntry {
    pub node_id: u32,
    pub beam_combining_efficiency_permille: u32,
    pub phase_locking_residual_urad: u32,
    pub deep_space_channel_margin_db: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamzDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_aperture_nodes_count: u32,
    pub mean_beam_combining_efficiency_permille: u32,
    pub mean_phase_locking_residual_urad: u32,
    pub mean_aperture_phase_tracking_bandwidth_khz: u32,
    pub mean_synthetic_aperture_gain_db: u32,
    pub mean_trans_atmospheric_coupling_permille: u32,
    pub mean_deep_space_channel_margin_db: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub beam_calibration_merkle_root: [u8; 32],
    pub beam_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamzDescriptor>() == HAMZ_BEAM_COMBINING_WIRE_LEN);

impl HamzDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMZ_BEAM_COMBINING_WIRE_LEN] {
        let mut out = [0u8; HAMZ_BEAM_COMBINING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_aperture_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_beam_combining_efficiency_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_phase_locking_residual_urad.to_le_bytes());
        out[24..28].copy_from_slice(
            &self
                .mean_aperture_phase_tracking_bandwidth_khz
                .to_le_bytes(),
        );
        out[28..32].copy_from_slice(&self.mean_synthetic_aperture_gain_db.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_trans_atmospheric_coupling_permille.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_deep_space_channel_margin_db.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.beam_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.beam_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMZ_BEAM_COMBINING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamzBeamCombiningError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMZ_BEAM_COMBINING_MAGIC {
            return Err(HamzBeamCombiningError::InvalidMagic {
                expected: HAMZ_BEAM_COMBINING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMZ_BEAM_COMBINING_VERSION {
            return Err(HamzBeamCombiningError::UnsupportedVersion {
                expected: HAMZ_BEAM_COMBINING_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_HAMZ_STAGES != FLAG_ALL_HAMZ_STAGES {
            return Err(HamzBeamCombiningError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamzBeamCombiningError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_aperture_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMZ_APERTURE_NODES..=MAX_HAMZ_APERTURE_NODES)
            .contains(&evaluated_aperture_nodes_count)
        {
            return Err(HamzBeamCombiningError::NodeCountOutOfBounds {
                count: evaluated_aperture_nodes_count,
            });
        }

        let mean_beam_combining_efficiency_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE
            ..=MAX_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE)
            .contains(&mean_beam_combining_efficiency_permille)
        {
            return Err(HamzBeamCombiningError::CombiningEfficiencyOutOfBounds {
                efficiency_permille: mean_beam_combining_efficiency_permille,
            });
        }

        let mean_phase_locking_residual_urad =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMZ_PHASE_LOCKING_RESIDUAL_URAD..=MAX_HAMZ_PHASE_LOCKING_RESIDUAL_URAD)
            .contains(&mean_phase_locking_residual_urad)
        {
            return Err(HamzBeamCombiningError::PhaseLockingResidualOutOfBounds {
                residual_urad: mean_phase_locking_residual_urad,
            });
        }

        let mean_aperture_phase_tracking_bandwidth_khz =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ..=MAX_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ)
            .contains(&mean_aperture_phase_tracking_bandwidth_khz)
        {
            return Err(HamzBeamCombiningError::TrackingBandwidthOutOfBounds {
                bandwidth_khz: mean_aperture_phase_tracking_bandwidth_khz,
            });
        }

        let mean_synthetic_aperture_gain_db =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMZ_SYNTHETIC_APERTURE_GAIN_DB..=MAX_HAMZ_SYNTHETIC_APERTURE_GAIN_DB)
            .contains(&mean_synthetic_aperture_gain_db)
        {
            return Err(HamzBeamCombiningError::SyntheticGainOutOfBounds {
                gain_db: mean_synthetic_aperture_gain_db,
            });
        }

        let mean_trans_atmospheric_coupling_permille =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE
            ..=MAX_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE)
            .contains(&mean_trans_atmospheric_coupling_permille)
        {
            return Err(
                HamzBeamCombiningError::TransAtmosphericCouplingOutOfBounds {
                    coupling_permille: mean_trans_atmospheric_coupling_permille,
                },
            );
        }

        let mean_deep_space_channel_margin_db =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB..=MAX_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB)
            .contains(&mean_deep_space_channel_margin_db)
        {
            return Err(HamzBeamCombiningError::ChannelMarginOutOfBounds {
                margin_db: mean_deep_space_channel_margin_db,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMZ_LATENCY_NS {
            return Err(HamzBeamCombiningError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamzBeamCombiningError::IdenticalEndpointIdentities);
        }

        let mut beam_calibration_merkle_root = [0u8; 32];
        beam_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut beam_telemetry_digest = [0u8; 32];
        beam_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamz_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HamzBeamCombiningError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_aperture_nodes_count,
            mean_beam_combining_efficiency_permille,
            mean_phase_locking_residual_urad,
            mean_aperture_phase_tracking_bandwidth_khz,
            mean_synthetic_aperture_gain_db,
            mean_trans_atmospheric_coupling_permille,
            mean_deep_space_channel_margin_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            beam_calibration_merkle_root,
            beam_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HASH & MERKLE FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes 0..208 of the wire descriptor.
pub fn compute_hamz_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAMZ_BEAM_COMBINING_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAMZ_BEAM_COMBINING_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

/// Computes pairwise recursive Merkle root of aperture calibration entries.
pub fn compute_hamz_merkle_root(entries: &[HamzBeamCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.aperture_phase_tracking_bandwidth_khz.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.synthetic_aperture_gain_db.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.trans_atmospheric_coupling_permille.to_le_bytes());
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

/// Generates standard test beam calibration node.
pub fn make_test_hamz_node(id: u32) -> HamzBeamCalibrationEntry {
    HamzBeamCalibrationEntry {
        node_id: id,
        aperture_phase_tracking_bandwidth_khz: 20 + (id % 15) * 5,
        synthetic_aperture_gain_db: 35 + (id % 10) * 2,
        trans_atmospheric_coupling_permille: 820 + (id % 12) * 10,
    }
}

// ============================================================================
// STAGE 274 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamzBeamCombiningError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    CombiningEfficiencyOutOfBounds { efficiency_permille: u32 },
    PhaseLockingResidualOutOfBounds { residual_urad: u32 },
    TrackingBandwidthOutOfBounds { bandwidth_khz: u32 },
    SyntheticGainOutOfBounds { gain_db: u32 },
    TransAtmosphericCouplingOutOfBounds { coupling_permille: u32 },
    ChannelMarginOutOfBounds { margin_db: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamzBeamCombiningError {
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
            Self::CombiningEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Beam combining efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::PhaseLockingResidualOutOfBounds { residual_urad } => {
                write!(
                    f,
                    "Phase locking residual out of bounds: {residual_urad} urad"
                )
            }
            Self::TrackingBandwidthOutOfBounds { bandwidth_khz } => {
                write!(
                    f,
                    "Aperture phase tracking bandwidth out of bounds: {bandwidth_khz} kHz"
                )
            }
            Self::SyntheticGainOutOfBounds { gain_db } => {
                write!(f, "Synthetic aperture gain out of bounds: {gain_db} dB")
            }
            Self::TransAtmosphericCouplingOutOfBounds { coupling_permille } => {
                write!(
                    f,
                    "Trans-atmospheric coupling out of bounds: {coupling_permille} permille"
                )
            }
            Self::ChannelMarginOutOfBounds { margin_db } => {
                write!(f, "Deep-space channel margin out of bounds: {margin_db} dB")
            }
            Self::IdenticalEndpointIdentities => {
                write!(f, "TX and RX endpoint identities must be strictly distinct")
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch transition: current={current}, attempted={attempted}"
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

impl std::error::Error for HamzBeamCombiningError {}

// ============================================================================
// STAGE 274 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamzBeamCombiningEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_aperture_nodes_count: u32,
    pub mean_beam_combining_efficiency_permille: u32,
    pub mean_phase_locking_residual_urad: u32,
    pub mean_aperture_phase_tracking_bandwidth_khz: u32,
    pub mean_synthetic_aperture_gain_db: u32,
    pub mean_trans_atmospheric_coupling_permille: u32,
    pub mean_deep_space_channel_margin_db: u32,
    pub beam_calibration_merkle_root: [u8; 32],
    pub beam_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamzBeamCombiningEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_aperture_nodes_count: 0,
            mean_beam_combining_efficiency_permille: 0,
            mean_phase_locking_residual_urad: 0,
            mean_aperture_phase_tracking_bandwidth_khz: 0,
            mean_synthetic_aperture_gain_db: 0,
            mean_trans_atmospheric_coupling_permille: 0,
            mean_deep_space_channel_margin_db: 0,
            beam_calibration_merkle_root: [0u8; 32],
            beam_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize aperture mesh and verify calibration parameters.
    pub fn initialize_beam_combining_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamzBeamCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamzBeamCombiningError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HamzBeamCombiningError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamzBeamCombiningError::IdenticalEndpointIdentities);
        }
        let count = calibration.len() as u32;
        if !(MIN_HAMZ_APERTURE_NODES..=MAX_HAMZ_APERTURE_NODES).contains(&count) {
            return Err(HamzBeamCombiningError::NodeCountOutOfBounds { count });
        }

        let mut sum_bandwidth = 0u64;
        let mut sum_gain = 0u64;
        let mut sum_coupling = 0u64;

        for entry in calibration {
            if !(MIN_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ
                ..=MAX_HAMZ_APERTURE_TRACKING_BANDWIDTH_KHZ)
                .contains(&entry.aperture_phase_tracking_bandwidth_khz)
            {
                return Err(HamzBeamCombiningError::TrackingBandwidthOutOfBounds {
                    bandwidth_khz: entry.aperture_phase_tracking_bandwidth_khz,
                });
            }
            if !(MIN_HAMZ_SYNTHETIC_APERTURE_GAIN_DB..=MAX_HAMZ_SYNTHETIC_APERTURE_GAIN_DB)
                .contains(&entry.synthetic_aperture_gain_db)
            {
                return Err(HamzBeamCombiningError::SyntheticGainOutOfBounds {
                    gain_db: entry.synthetic_aperture_gain_db,
                });
            }
            if !(MIN_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE
                ..=MAX_HAMZ_TRANS_ATMOSPHERIC_COUPLING_PERMILLE)
                .contains(&entry.trans_atmospheric_coupling_permille)
            {
                return Err(
                    HamzBeamCombiningError::TransAtmosphericCouplingOutOfBounds {
                        coupling_permille: entry.trans_atmospheric_coupling_permille,
                    },
                );
            }
            sum_bandwidth += entry.aperture_phase_tracking_bandwidth_khz as u64;
            sum_gain += entry.synthetic_aperture_gain_db as u64;
            sum_coupling += entry.trans_atmospheric_coupling_permille as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_aperture_nodes_count = count;
        self.mean_aperture_phase_tracking_bandwidth_khz = (sum_bandwidth / count as u64) as u32;
        self.mean_synthetic_aperture_gain_db = (sum_gain / count as u64) as u32;
        self.mean_trans_atmospheric_coupling_permille = (sum_coupling / count as u64) as u32;

        let root = compute_hamz_merkle_root(calibration);
        self.beam_calibration_merkle_root = root;
        self.flags |= FLAG_HAMZ_BEAM_COMBINING_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time beam combining efficiency, phase locking, and channel margin telemetry.
    pub fn resolve_beam_telemetry(
        &mut self,
        telemetry: &[HamzBeamTelemetryEntry],
    ) -> Result<[u8; 32], HamzBeamCombiningError> {
        if self.flags & FLAG_HAMZ_BEAM_COMBINING_INITIALIZED == 0 {
            return Err(HamzBeamCombiningError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_aperture_nodes_count {
            return Err(HamzBeamCombiningError::NodeCountOutOfBounds { count });
        }

        let mut sum_combining = 0u64;
        let mut sum_residual = 0u64;
        let mut sum_margin = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE
                ..=MAX_HAMZ_BEAM_COMBINING_EFFICIENCY_PERMILLE)
                .contains(&entry.beam_combining_efficiency_permille)
            {
                return Err(HamzBeamCombiningError::CombiningEfficiencyOutOfBounds {
                    efficiency_permille: entry.beam_combining_efficiency_permille,
                });
            }
            if !(MIN_HAMZ_PHASE_LOCKING_RESIDUAL_URAD..=MAX_HAMZ_PHASE_LOCKING_RESIDUAL_URAD)
                .contains(&entry.phase_locking_residual_urad)
            {
                return Err(HamzBeamCombiningError::PhaseLockingResidualOutOfBounds {
                    residual_urad: entry.phase_locking_residual_urad,
                });
            }
            if !(MIN_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB..=MAX_HAMZ_DEEP_SPACE_CHANNEL_MARGIN_DB)
                .contains(&entry.deep_space_channel_margin_db)
            {
                return Err(HamzBeamCombiningError::ChannelMarginOutOfBounds {
                    margin_db: entry.deep_space_channel_margin_db,
                });
            }
            sum_combining += entry.beam_combining_efficiency_permille as u64;
            sum_residual += entry.phase_locking_residual_urad as u64;
            sum_margin += entry.deep_space_channel_margin_db as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.beam_combining_efficiency_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.phase_locking_residual_urad.to_le_bytes());
            digest_payload.extend_from_slice(&entry.deep_space_channel_margin_db.to_le_bytes());
        }

        self.mean_beam_combining_efficiency_permille = (sum_combining / count as u64) as u32;
        self.mean_phase_locking_residual_urad = (sum_residual / count as u64) as u32;
        self.mean_deep_space_channel_margin_db = (sum_margin / count as u64) as u32;

        let digest = blake3_hash(&digest_payload);
        self.beam_telemetry_digest = digest;
        self.flags |= FLAG_HAMZ_BEAM_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(HamzDescriptor, [u8; HAMZ_BEAM_COMBINING_WIRE_LEN]), HamzBeamCombiningError> {
        if self.flags & FLAG_HAMZ_BEAM_TELEMETRY_RESOLVED == 0 {
            return Err(HamzBeamCombiningError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(HamzBeamCombiningError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_HAMZ_LATENCY_NS {
            return Err(HamzBeamCombiningError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_HAMZ_STATE_LATCHED | FLAG_HAMZ_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 104];
        latch_input[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[4..8].copy_from_slice(&self.evaluated_aperture_nodes_count.to_le_bytes());
        latch_input[8..40].copy_from_slice(&self.beam_calibration_merkle_root);
        latch_input[40..72].copy_from_slice(&self.beam_telemetry_digest);
        latch_input[72..104].copy_from_slice(&self.tx_master_hgei);

        let post_state_root = blake3_hash(&latch_input);
        self.latched_post_state_root = post_state_root;

        let mut partial = HamzDescriptor {
            magic: HAMZ_BEAM_COMBINING_MAGIC,
            version: HAMZ_BEAM_COMBINING_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_aperture_nodes_count: self.evaluated_aperture_nodes_count,
            mean_beam_combining_efficiency_permille: self.mean_beam_combining_efficiency_permille,
            mean_phase_locking_residual_urad: self.mean_phase_locking_residual_urad,
            mean_aperture_phase_tracking_bandwidth_khz: self
                .mean_aperture_phase_tracking_bandwidth_khz,
            mean_synthetic_aperture_gain_db: self.mean_synthetic_aperture_gain_db,
            mean_trans_atmospheric_coupling_permille: self.mean_trans_atmospheric_coupling_permille,
            mean_deep_space_channel_margin_db: self.mean_deep_space_channel_margin_db,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            beam_calibration_merkle_root: self.beam_calibration_merkle_root,
            beam_telemetry_digest: self.beam_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire_partial = partial.to_wire_bytes();
        let mac = compute_hamz_mac(&self.auth_key, &wire_partial[0..208]);
        partial.keyed_blake3_mac = mac;

        let mut final_wire = wire_partial;
        final_wire[208..240].copy_from_slice(&mac);

        Ok((partial, final_wire))
    }

    /// Full lifecycle convenience execution: Init -> Resolve -> Latch -> Seal.
    pub fn execute_full_hamz_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamzBeamCalibrationEntry],
        telemetry: &[HamzBeamTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamzDescriptor, [u8; HAMZ_BEAM_COMBINING_WIRE_LEN]), HamzBeamCombiningError> {
        let t0 = Instant::now();
        self.initialize_beam_combining_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_beam_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns == 0 { 100 } else { elapsed_ns };
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 274 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage274_hamz_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = HamzBeamCombiningEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamzBeamCalibrationEntry> =
            (1..=16).map(make_test_hamz_node).collect();
        let telemetry: Vec<HamzBeamTelemetryEntry> = (1..=16)
            .map(|id| HamzBeamTelemetryEntry {
                node_id: id,
                beam_combining_efficiency_permille: 920 + id * 3,
                phase_locking_residual_urad: 100 + id * 5,
                deep_space_channel_margin_db: 20 + id,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamz_lifecycle(
                PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle failed");

        assert_eq!(wire.len(), HAMZ_BEAM_COMBINING_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMZ_BEAM_COMBINING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_aperture_nodes_count, 16);
        assert!(desc.mean_beam_combining_efficiency_permille >= 920);

        let decoded = HamzDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        // 16-point tamper matrix
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            assert!(
                HamzDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage274_hamz_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_hamz_node(1), make_test_hamz_node(2)];
        let telemetry = vec![
            HamzBeamTelemetryEntry {
                node_id: 1,
                beam_combining_efficiency_permille: 940,
                phase_locking_residual_urad: 80,
                deep_space_channel_margin_db: 25,
            },
            HamzBeamTelemetryEntry {
                node_id: 2,
                beam_combining_efficiency_permille: 945,
                phase_locking_residual_urad: 75,
                deep_space_channel_margin_db: 26,
            },
        ];

        let mut engine = HamzBeamCombiningEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_beam_combining_mesh_and_calibration(
                PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamzBeamCombiningError::IdenticalEndpointIdentities)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_hamz_lifecycle(
                PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(HamzBeamCombiningError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_HAMZ_LATENCY_NS + 1),
            Err(HamzBeamCombiningError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage274_hamz_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_MULTI_APERTURE_COHERENT_BEAM_COMBINING,
            PROFILE_CV_ANYONIC_PHASED_ARRAY_SYNTHESIS,
            PROFILE_TRANS_ATMOSPHERIC_DEEP_SPACE_UPLINK,
            PROFILE_PLANETARY_COHERENT_OPTICAL_FEEDER_LINK,
        ];

        let calibration: Vec<HamzBeamCalibrationEntry> = (1..=8).map(make_test_hamz_node).collect();
        let telemetry: Vec<HamzBeamTelemetryEntry> = (1..=8)
            .map(|id| HamzBeamTelemetryEntry {
                node_id: id,
                beam_combining_efficiency_permille: 910 + id * 5,
                phase_locking_residual_urad: 90 + id * 4,
                deep_space_channel_margin_db: 15 + id * 2,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine = HamzBeamCombiningEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamz_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_aperture_nodes_count, 8);
            assert!(desc.mean_beam_combining_efficiency_permille >= 910);
            assert!(desc.execution_latency_ns <= MAX_HAMZ_LATENCY_NS);

            let decoded = HamzDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
