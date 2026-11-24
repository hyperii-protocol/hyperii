#![forbid(unsafe_code)]
//! # Stage 276: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic High-Capacity Multi-Beam Optical Crosslink & Deep-Space Planetary Relay Fabric (`HAMB`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes (< 10.00 ms)
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-398: Trans-Atmospheric Optical Crosslink & Multi-Beam Relay Fabric
//! - ADR-507: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic High-Capacity Multi-Beam Optical Crosslink & Deep-Space Planetary Relay Fabric (Stage 276)
//!
//! Conformance: CONF-258 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 276 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMB" (0x48, 0x41, 0x4D, 0x42).
pub const HAMB_CROSSLINK_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x42];

/// Current Protocol Version for Stage 276.
pub const HAMB_CROSSLINK_VERSION: u8 = 1;

/// Canonical wire length for Stage 276: strictly 240 bytes.
pub const HAMB_CROSSLINK_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMB_CROSSLINK_STR: &str = "HYPERII-V3-HAMB-MULTI-BEAM-CROSSLINK-V1";

// ============================================================================
// STAGE 276 PROFILES
// ============================================================================

/// Profile 1: Multi-Beam Optical Crosslink Engine.
pub const PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK: u16 = 1;

/// Profile 2: Planetary Relay Routing Fabric Engine.
pub const PROFILE_PLANETARY_RELAY_ROUTING_FABRIC: u16 = 2;

/// Profile 3: High-Capacity Coherent Beam Director Engine.
pub const PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR: u16 = 3;

/// Profile 4: Deep-Space Interplanetary Optical Mesh Engine.
pub const PROFILE_DEEP_SPACE_INTERPLANETARY_OPTICAL_MESH: u16 = 4;

// ============================================================================
// STAGE 276 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMB_CROSSLINK_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMB_BEAM_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMB_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMB_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMB_STAGES: u8 = FLAG_HAMB_CROSSLINK_INITIALIZED
    | FLAG_HAMB_BEAM_TELEMETRY_RESOLVED
    | FLAG_HAMB_STATE_LATCHED
    | FLAG_HAMB_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 276 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMB_BEAM_NODES: u32 = 1;
pub const MAX_HAMB_BEAM_NODES: u32 = 1024;
pub const MIN_HAMB_OPTICAL_THROUGHPUT_GBPS: u32 = 10; // 10 Gbps
pub const MAX_HAMB_OPTICAL_THROUGHPUT_GBPS: u32 = 10_000; // 10 Tbps
pub const MIN_HAMB_POINTING_ACCURACY_NRAD: u32 = 5; // 5 nrad
pub const MAX_HAMB_POINTING_ACCURACY_NRAD: u32 = 500; // 500 nrad
pub const MIN_HAMB_BEAM_DIVERGENCE_URAD: u32 = 2; // 2 urad
pub const MAX_HAMB_BEAM_DIVERGENCE_URAD: u32 = 100; // 100 urad
pub const MIN_HAMB_RELAY_SWITCHING_LATENCY_US: u32 = 1; // 1 us
pub const MAX_HAMB_RELAY_SWITCHING_LATENCY_US: u32 = 2_000; // 2000 us
pub const MIN_HAMB_INTERSATELLITE_LINK_MARGIN_DB: u32 = 3; // 3 dB
pub const MAX_HAMB_INTERSATELLITE_LINK_MARGIN_DB: u32 = 45; // 45 dB
pub const MIN_HAMB_RELAY_HOP_COUNT: u32 = 1;
pub const MAX_HAMB_RELAY_HOP_COUNT: u32 = 64;
pub const MAX_HAMB_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single optical crosslink beam director node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HambBeamCalibrationEntry {
    pub node_id: u32,
    pub beam_divergence_urad: u32,
    pub relay_switching_latency_us: u32,
    pub intersatellite_link_margin_db: u32,
}

/// Telemetry entry for throughput, pointing accuracy, and relay hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HambBeamTelemetryEntry {
    pub node_id: u32,
    pub optical_throughput_gbps: u32,
    pub pointing_accuracy_nrad: u32,
    pub relay_hop_count: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HambDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_beam_nodes_count: u32,
    pub mean_optical_throughput_gbps: u32,
    pub mean_pointing_accuracy_nrad: u32,
    pub mean_beam_divergence_urad: u32,
    pub mean_relay_switching_latency_us: u32,
    pub mean_intersatellite_link_margin_db: u32,
    pub total_relay_hop_count: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub beam_calibration_merkle_root: [u8; 32],
    pub beam_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HambDescriptor>() == HAMB_CROSSLINK_WIRE_LEN);

impl HambDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMB_CROSSLINK_WIRE_LEN] {
        let mut out = [0u8; HAMB_CROSSLINK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_beam_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_optical_throughput_gbps.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_pointing_accuracy_nrad.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_beam_divergence_urad.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_relay_switching_latency_us.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_intersatellite_link_margin_db.to_le_bytes());
        out[36..40].copy_from_slice(&self.total_relay_hop_count.to_le_bytes());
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
        wire: &[u8; HAMB_CROSSLINK_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HambMultiBeamCrosslinkError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMB_CROSSLINK_MAGIC {
            return Err(HambMultiBeamCrosslinkError::InvalidMagic {
                expected: HAMB_CROSSLINK_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMB_CROSSLINK_VERSION {
            return Err(HambMultiBeamCrosslinkError::UnsupportedVersion {
                expected: HAMB_CROSSLINK_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_HAMB_STAGES != FLAG_ALL_HAMB_STAGES {
            return Err(HambMultiBeamCrosslinkError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HambMultiBeamCrosslinkError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_beam_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMB_BEAM_NODES..=MAX_HAMB_BEAM_NODES).contains(&evaluated_beam_nodes_count) {
            return Err(HambMultiBeamCrosslinkError::NodeCountOutOfBounds {
                count: evaluated_beam_nodes_count,
            });
        }

        let mean_optical_throughput_gbps =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMB_OPTICAL_THROUGHPUT_GBPS..=MAX_HAMB_OPTICAL_THROUGHPUT_GBPS)
            .contains(&mean_optical_throughput_gbps)
        {
            return Err(HambMultiBeamCrosslinkError::OpticalThroughputOutOfBounds {
                throughput_gbps: mean_optical_throughput_gbps,
            });
        }

        let mean_pointing_accuracy_nrad =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMB_POINTING_ACCURACY_NRAD..=MAX_HAMB_POINTING_ACCURACY_NRAD)
            .contains(&mean_pointing_accuracy_nrad)
        {
            return Err(HambMultiBeamCrosslinkError::PointingAccuracyOutOfBounds {
                accuracy_nrad: mean_pointing_accuracy_nrad,
            });
        }

        let mean_beam_divergence_urad =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMB_BEAM_DIVERGENCE_URAD..=MAX_HAMB_BEAM_DIVERGENCE_URAD)
            .contains(&mean_beam_divergence_urad)
        {
            return Err(HambMultiBeamCrosslinkError::BeamDivergenceOutOfBounds {
                divergence_urad: mean_beam_divergence_urad,
            });
        }

        let mean_relay_switching_latency_us =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMB_RELAY_SWITCHING_LATENCY_US..=MAX_HAMB_RELAY_SWITCHING_LATENCY_US)
            .contains(&mean_relay_switching_latency_us)
        {
            return Err(HambMultiBeamCrosslinkError::SwitchingLatencyOutOfBounds {
                latency_us: mean_relay_switching_latency_us,
            });
        }

        let mean_intersatellite_link_margin_db =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMB_INTERSATELLITE_LINK_MARGIN_DB..=MAX_HAMB_INTERSATELLITE_LINK_MARGIN_DB)
            .contains(&mean_intersatellite_link_margin_db)
        {
            return Err(HambMultiBeamCrosslinkError::LinkMarginOutOfBounds {
                margin_db: mean_intersatellite_link_margin_db,
            });
        }

        let total_relay_hop_count = u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if total_relay_hop_count == 0 {
            return Err(HambMultiBeamCrosslinkError::RelayHopCountOutOfBounds { hop_count: 0 });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMB_LATENCY_NS {
            return Err(HambMultiBeamCrosslinkError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HambMultiBeamCrosslinkError::IdenticalEndpointIdentities);
        }

        let mut beam_calibration_merkle_root = [0u8; 32];
        beam_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut beam_telemetry_digest = [0u8; 32];
        beam_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamb_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HambMultiBeamCrosslinkError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_beam_nodes_count,
            mean_optical_throughput_gbps,
            mean_pointing_accuracy_nrad,
            mean_beam_divergence_urad,
            mean_relay_switching_latency_us,
            mean_intersatellite_link_margin_db,
            total_relay_hop_count,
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
pub fn compute_hamb_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAMB_CROSSLINK_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAMB_CROSSLINK_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

/// Computes pairwise recursive Merkle root of crosslink beam calibration entries.
pub fn compute_hamb_merkle_root(entries: &[HambBeamCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.beam_divergence_urad.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.relay_switching_latency_us.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.intersatellite_link_margin_db.to_le_bytes());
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
pub fn make_test_hamb_node(id: u32) -> HambBeamCalibrationEntry {
    HambBeamCalibrationEntry {
        node_id: id,
        beam_divergence_urad: 10 + (id % 15) * 2,
        relay_switching_latency_us: 15 + (id % 20) * 3,
        intersatellite_link_margin_db: 15 + (id % 12) * 2,
    }
}

// ============================================================================
// STAGE 276 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HambMultiBeamCrosslinkError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    OpticalThroughputOutOfBounds { throughput_gbps: u32 },
    PointingAccuracyOutOfBounds { accuracy_nrad: u32 },
    BeamDivergenceOutOfBounds { divergence_urad: u32 },
    SwitchingLatencyOutOfBounds { latency_us: u32 },
    LinkMarginOutOfBounds { margin_db: u32 },
    RelayHopCountOutOfBounds { hop_count: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HambMultiBeamCrosslinkError {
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
            Self::OpticalThroughputOutOfBounds { throughput_gbps } => {
                write!(
                    f,
                    "Optical throughput out of bounds: {throughput_gbps} Gbps"
                )
            }
            Self::PointingAccuracyOutOfBounds { accuracy_nrad } => {
                write!(f, "Pointing accuracy out of bounds: {accuracy_nrad} nrad")
            }
            Self::BeamDivergenceOutOfBounds { divergence_urad } => {
                write!(f, "Beam divergence out of bounds: {divergence_urad} urad")
            }
            Self::SwitchingLatencyOutOfBounds { latency_us } => {
                write!(f, "Relay switching latency out of bounds: {latency_us} us")
            }
            Self::LinkMarginOutOfBounds { margin_db } => {
                write!(
                    f,
                    "Intersatellite link margin out of bounds: {margin_db} dB"
                )
            }
            Self::RelayHopCountOutOfBounds { hop_count } => {
                write!(f, "Relay hop count out of bounds: {hop_count}")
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

impl std::error::Error for HambMultiBeamCrosslinkError {}

// ============================================================================
// STAGE 276 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HambMultiBeamCrosslinkEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_beam_nodes_count: u32,
    pub mean_optical_throughput_gbps: u32,
    pub mean_pointing_accuracy_nrad: u32,
    pub mean_beam_divergence_urad: u32,
    pub mean_relay_switching_latency_us: u32,
    pub mean_intersatellite_link_margin_db: u32,
    pub total_relay_hop_count: u32,
    pub beam_calibration_merkle_root: [u8; 32],
    pub beam_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HambMultiBeamCrosslinkEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_beam_nodes_count: 0,
            mean_optical_throughput_gbps: 0,
            mean_pointing_accuracy_nrad: 0,
            mean_beam_divergence_urad: 0,
            mean_relay_switching_latency_us: 0,
            mean_intersatellite_link_margin_db: 0,
            total_relay_hop_count: 0,
            beam_calibration_merkle_root: [0u8; 32],
            beam_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize multibeam crosslink mesh and verify calibration parameters.
    pub fn initialize_multibeam_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HambBeamCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HambMultiBeamCrosslinkError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HambMultiBeamCrosslinkError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HambMultiBeamCrosslinkError::IdenticalEndpointIdentities);
        }
        let count = calibration.len() as u32;
        if !(MIN_HAMB_BEAM_NODES..=MAX_HAMB_BEAM_NODES).contains(&count) {
            return Err(HambMultiBeamCrosslinkError::NodeCountOutOfBounds { count });
        }

        let mut sum_divergence = 0u64;
        let mut sum_switching = 0u64;
        let mut sum_margin = 0u64;

        for entry in calibration {
            if !(MIN_HAMB_BEAM_DIVERGENCE_URAD..=MAX_HAMB_BEAM_DIVERGENCE_URAD)
                .contains(&entry.beam_divergence_urad)
            {
                return Err(HambMultiBeamCrosslinkError::BeamDivergenceOutOfBounds {
                    divergence_urad: entry.beam_divergence_urad,
                });
            }
            if !(MIN_HAMB_RELAY_SWITCHING_LATENCY_US..=MAX_HAMB_RELAY_SWITCHING_LATENCY_US)
                .contains(&entry.relay_switching_latency_us)
            {
                return Err(HambMultiBeamCrosslinkError::SwitchingLatencyOutOfBounds {
                    latency_us: entry.relay_switching_latency_us,
                });
            }
            if !(MIN_HAMB_INTERSATELLITE_LINK_MARGIN_DB..=MAX_HAMB_INTERSATELLITE_LINK_MARGIN_DB)
                .contains(&entry.intersatellite_link_margin_db)
            {
                return Err(HambMultiBeamCrosslinkError::LinkMarginOutOfBounds {
                    margin_db: entry.intersatellite_link_margin_db,
                });
            }
            sum_divergence += entry.beam_divergence_urad as u64;
            sum_switching += entry.relay_switching_latency_us as u64;
            sum_margin += entry.intersatellite_link_margin_db as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_beam_nodes_count = count;
        self.mean_beam_divergence_urad = (sum_divergence / count as u64) as u32;
        self.mean_relay_switching_latency_us = (sum_switching / count as u64) as u32;
        self.mean_intersatellite_link_margin_db = (sum_margin / count as u64) as u32;

        let root = compute_hamb_merkle_root(calibration);
        self.beam_calibration_merkle_root = root;
        self.flags |= FLAG_HAMB_CROSSLINK_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time optical throughput, pointing accuracy, and relay hops telemetry.
    pub fn resolve_beam_telemetry(
        &mut self,
        telemetry: &[HambBeamTelemetryEntry],
    ) -> Result<[u8; 32], HambMultiBeamCrosslinkError> {
        if self.flags & FLAG_HAMB_CROSSLINK_INITIALIZED == 0 {
            return Err(HambMultiBeamCrosslinkError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_beam_nodes_count {
            return Err(HambMultiBeamCrosslinkError::NodeCountOutOfBounds { count });
        }

        let mut sum_throughput = 0u64;
        let mut sum_accuracy = 0u64;
        let mut sum_hops = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_HAMB_OPTICAL_THROUGHPUT_GBPS..=MAX_HAMB_OPTICAL_THROUGHPUT_GBPS)
                .contains(&entry.optical_throughput_gbps)
            {
                return Err(HambMultiBeamCrosslinkError::OpticalThroughputOutOfBounds {
                    throughput_gbps: entry.optical_throughput_gbps,
                });
            }
            if !(MIN_HAMB_POINTING_ACCURACY_NRAD..=MAX_HAMB_POINTING_ACCURACY_NRAD)
                .contains(&entry.pointing_accuracy_nrad)
            {
                return Err(HambMultiBeamCrosslinkError::PointingAccuracyOutOfBounds {
                    accuracy_nrad: entry.pointing_accuracy_nrad,
                });
            }
            if !(MIN_HAMB_RELAY_HOP_COUNT..=MAX_HAMB_RELAY_HOP_COUNT)
                .contains(&entry.relay_hop_count)
            {
                return Err(HambMultiBeamCrosslinkError::RelayHopCountOutOfBounds {
                    hop_count: entry.relay_hop_count,
                });
            }
            sum_throughput += entry.optical_throughput_gbps as u64;
            sum_accuracy += entry.pointing_accuracy_nrad as u64;
            sum_hops += entry.relay_hop_count as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.optical_throughput_gbps.to_le_bytes());
            digest_payload.extend_from_slice(&entry.pointing_accuracy_nrad.to_le_bytes());
            digest_payload.extend_from_slice(&entry.relay_hop_count.to_le_bytes());
        }

        self.mean_optical_throughput_gbps = (sum_throughput / count as u64) as u32;
        self.mean_pointing_accuracy_nrad = (sum_accuracy / count as u64) as u32;
        self.total_relay_hop_count = sum_hops as u32;

        let digest = blake3_hash(&digest_payload);
        self.beam_telemetry_digest = digest;
        self.flags |= FLAG_HAMB_BEAM_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(HambDescriptor, [u8; HAMB_CROSSLINK_WIRE_LEN]), HambMultiBeamCrosslinkError> {
        if self.flags & FLAG_HAMB_BEAM_TELEMETRY_RESOLVED == 0 {
            return Err(HambMultiBeamCrosslinkError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(HambMultiBeamCrosslinkError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_HAMB_LATENCY_NS {
            return Err(HambMultiBeamCrosslinkError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_HAMB_STATE_LATCHED | FLAG_HAMB_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 104];
        latch_input[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[4..8].copy_from_slice(&self.evaluated_beam_nodes_count.to_le_bytes());
        latch_input[8..40].copy_from_slice(&self.beam_calibration_merkle_root);
        latch_input[40..72].copy_from_slice(&self.beam_telemetry_digest);
        latch_input[72..104].copy_from_slice(&self.tx_master_hgei);

        let post_state_root = blake3_hash(&latch_input);
        self.latched_post_state_root = post_state_root;

        let mut partial = HambDescriptor {
            magic: HAMB_CROSSLINK_MAGIC,
            version: HAMB_CROSSLINK_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_beam_nodes_count: self.evaluated_beam_nodes_count,
            mean_optical_throughput_gbps: self.mean_optical_throughput_gbps,
            mean_pointing_accuracy_nrad: self.mean_pointing_accuracy_nrad,
            mean_beam_divergence_urad: self.mean_beam_divergence_urad,
            mean_relay_switching_latency_us: self.mean_relay_switching_latency_us,
            mean_intersatellite_link_margin_db: self.mean_intersatellite_link_margin_db,
            total_relay_hop_count: self.total_relay_hop_count,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            beam_calibration_merkle_root: self.beam_calibration_merkle_root,
            beam_telemetry_digest: self.beam_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire_partial = partial.to_wire_bytes();
        let mac = compute_hamb_mac(&self.auth_key, &wire_partial[0..208]);
        partial.keyed_blake3_mac = mac;

        let mut final_wire = wire_partial;
        final_wire[208..240].copy_from_slice(&mac);

        Ok((partial, final_wire))
    }

    /// Full lifecycle convenience execution: Init -> Resolve -> Latch -> Seal.
    pub fn execute_full_hamb_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HambBeamCalibrationEntry],
        telemetry: &[HambBeamTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HambDescriptor, [u8; HAMB_CROSSLINK_WIRE_LEN]), HambMultiBeamCrosslinkError> {
        let t0 = Instant::now();
        self.initialize_multibeam_mesh_and_calibration(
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
// STAGE 276 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage276_hamb_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = HambMultiBeamCrosslinkEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HambBeamCalibrationEntry> =
            (1..=16).map(make_test_hamb_node).collect();
        let telemetry: Vec<HambBeamTelemetryEntry> = (1..=16)
            .map(|id| HambBeamTelemetryEntry {
                node_id: id,
                optical_throughput_gbps: 500 + id * 20,
                pointing_accuracy_nrad: 50 + id * 5,
                relay_hop_count: 1 + (id % 4),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamb_lifecycle(
                PROFILE_SPACE_GROUND_CV_ANYONIC_MULTIBEAM_CROSSLINK,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle failed");

        assert_eq!(wire.len(), HAMB_CROSSLINK_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMB_CROSSLINK_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_beam_nodes_count, 16);
        assert!(desc.mean_optical_throughput_gbps >= 500);

        let decoded = HambDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        // 16-point tamper matrix
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            assert!(
                HambDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage276_hamb_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_hamb_node(1), make_test_hamb_node(2)];
        let telemetry = vec![
            HambBeamTelemetryEntry {
                node_id: 1,
                optical_throughput_gbps: 1200,
                pointing_accuracy_nrad: 40,
                relay_hop_count: 2,
            },
            HambBeamTelemetryEntry {
                node_id: 2,
                optical_throughput_gbps: 1250,
                pointing_accuracy_nrad: 38,
                relay_hop_count: 3,
            },
        ];

        let mut engine = HambMultiBeamCrosslinkEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_multibeam_mesh_and_calibration(
                PROFILE_PLANETARY_RELAY_ROUTING_FABRIC,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HambMultiBeamCrosslinkError::IdenticalEndpointIdentities)
        ));

        // Valid init & resolve
        engine
            .initialize_multibeam_mesh_and_calibration(
                PROFILE_PLANETARY_RELAY_ROUTING_FABRIC,
                &calibration,
                &tx,
                &rx,
            )
            .unwrap();
        engine.resolve_beam_telemetry(&telemetry).unwrap();

        // Non-monotonic epoch rejected (attempted 5 <= current 5)
        assert!(matches!(
            engine.latch_state(5, 500),
            Err(HambMultiBeamCrosslinkError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // Latency SLO violation rejected (> 10 ms)
        assert!(matches!(
            engine.latch_state(6, 10_000_001),
            Err(HambMultiBeamCrosslinkError::LatencySloExceeded {
                latency_ns: 10_000_001
            })
        ));

        // Successful latch
        let (desc, _wire) = engine.latch_state(6, 1200).unwrap();
        assert_eq!(desc.epoch, 6);
        assert_eq!(desc.total_relay_hop_count, 5);
    }

    #[test]
    fn test_stage276_hamb_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x55u8; 32];
        let rx = [0x66u8; 32];

        // Empty calibration nodes rejected
        let mut engine = HambMultiBeamCrosslinkEngine::new(0).with_auth_key(auth_key);
        assert!(matches!(
            engine.initialize_multibeam_mesh_and_calibration(
                PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR,
                &[],
                &tx,
                &rx
            ),
            Err(HambMultiBeamCrosslinkError::NodeCountOutOfBounds { count: 0 })
        ));

        // Latching before telemetry resolution rejected
        let cal = vec![make_test_hamb_node(1)];
        engine
            .initialize_multibeam_mesh_and_calibration(
                PROFILE_HIGH_CAPACITY_COHERENT_BEAM_DIRECTOR,
                &cal,
                &tx,
                &rx,
            )
            .unwrap();
        assert!(matches!(
            engine.latch_state(1, 1000),
            Err(HambMultiBeamCrosslinkError::LifecyclePhaseViolation(_))
        ));

        // Merkle root reduction consistency across odd and even counts
        let nodes_odd: Vec<HambBeamCalibrationEntry> = (1..=7).map(make_test_hamb_node).collect();
        let root_odd = compute_hamb_merkle_root(&nodes_odd);
        assert_ne!(root_odd, [0u8; 32]);

        let nodes_even: Vec<HambBeamCalibrationEntry> = (1..=8).map(make_test_hamb_node).collect();
        let root_even = compute_hamb_merkle_root(&nodes_even);
        assert_ne!(root_even, [0u8; 32]);
        assert_ne!(root_odd, root_even);
    }
}
