#![forbid(unsafe_code)]
//! # Stage 270: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Constellation Inter-Orbit Quantum Key Relay & Entanglement Accounting Fabric (`HAMR`)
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
//! - ADR-501: Continuous-Variable Topological Anyonic Multi-Constellation Inter-Orbit Quantum Key Relay & Entanglement Accounting Fabric (Stage 270)
//!
//! Conformance: CONF-252 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 270 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMR" (0x48, 0x41, 0x4D, 0x52).
pub const HAMR_INTER_ORBIT_RELAY_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x52];

/// Current Protocol Version for Stage 270.
pub const HAMR_INTER_ORBIT_RELAY_VERSION: u8 = 1;

/// Canonical wire length for Stage 270: strictly 240 bytes.
pub const HAMR_INTER_ORBIT_RELAY_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMR_INTER_ORBIT_RELAY_STR: &str =
    "HYPERII-V3-HAMR-INTER-ORBIT-RELAY-ACCOUNTING-V1";

// ============================================================================
// STAGE 270 PROFILES
// ============================================================================

/// Profile 1: Multi-Constellation Inter-Orbit Quantum Key Relay Fabric.
pub const PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY: u16 = 1;

/// Profile 2: Entanglement Accounting Credit Settlement Fabric.
pub const PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT: u16 = 2;

/// Profile 3: Crosslink Doppler Routing Coordination Fabric.
pub const PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION: u16 = 3;

/// Profile 4: Space-Ground Secure Relay Finality Fabric.
pub const PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY: u16 = 4;

// ============================================================================
// STAGE 270 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMR_RELAY_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMR_RELAY_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMR_STAGES: u8 = FLAG_HAMR_RELAY_MESH_INITIALIZED
    | FLAG_HAMR_RELAY_TELEMETRY_RESOLVED
    | FLAG_HAMR_STATE_LATCHED
    | FLAG_HAMR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 270 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMR_INTER_ORBIT_NODES: u32 = 1;
pub const MAX_HAMR_INTER_ORBIT_NODES: u32 = 1024;
pub const MIN_HAMR_RELAY_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HAMR_RELAY_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMR_ACCOUNTING_BALANCE_KUNITS: u32 = 1;
pub const MAX_HAMR_ACCOUNTING_BALANCE_KUNITS: u32 = 1_000_000;
pub const MIN_HAMR_RELAY_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMR_RELAY_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMR_TRACKING_PRECISION_URAD: u32 = 1;
pub const MAX_HAMR_TRACKING_PRECISION_URAD: u32 = 5_000;
pub const MIN_HAMR_KEY_ROUTING_KPPS: u32 = 100;
pub const MAX_HAMR_KEY_ROUTING_KPPS: u32 = 20_000;
pub const MIN_HAMR_SETTLEMENT_FINALITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMR_SETTLEMENT_FINALITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single inter-orbit quantum relay node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamrRelayCalibrationEntry {
    pub node_id: u32,
    pub relay_link_availability_permille: u32,
    pub inter_satellite_tracking_precision_urad: u32,
    pub key_routing_capacity_kpps: u32,
}

/// Telemetry entry for inter-orbit relay fidelity, entanglement accounting balance, and settlement finality score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamrRelayTelemetryEntry {
    pub node_id: u32,
    pub inter_orbit_relay_fidelity_permille: u32,
    pub entanglement_accounting_balance_kunits: u32,
    pub settlement_finality_score_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_inter_orbit_nodes_count: u32,
    pub mean_inter_orbit_relay_fidelity_permille: u32,
    pub mean_entanglement_accounting_balance_kunits: u32,
    pub mean_relay_link_availability_permille: u32,
    pub mean_inter_satellite_tracking_precision_urad: u32,
    pub mean_key_routing_throughput_kpps: u32,
    pub mean_settlement_finality_score_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub inter_orbit_relay_merkle_root: [u8; 32],
    pub relay_accounting_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamrDescriptor>() == HAMR_INTER_ORBIT_RELAY_WIRE_LEN);

impl HamrDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMR_INTER_ORBIT_RELAY_WIRE_LEN] {
        let mut out = [0u8; HAMR_INTER_ORBIT_RELAY_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_inter_orbit_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_inter_orbit_relay_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(
            &self
                .mean_entanglement_accounting_balance_kunits
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_relay_link_availability_permille.to_le_bytes());
        out[28..32].copy_from_slice(
            &self
                .mean_inter_satellite_tracking_precision_urad
                .to_le_bytes(),
        );
        out[32..36].copy_from_slice(&self.mean_key_routing_throughput_kpps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_settlement_finality_score_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.inter_orbit_relay_merkle_root);
        out[144..176].copy_from_slice(&self.relay_accounting_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamrCvInterOrbitRelayError> {
        if bytes.len() != HAMR_INTER_ORBIT_RELAY_WIRE_LEN {
            return Err(HamrCvInterOrbitRelayError::InvalidWireLength {
                expected: HAMR_INTER_ORBIT_RELAY_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMR_INTER_ORBIT_RELAY_MAGIC {
            return Err(HamrCvInterOrbitRelayError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != HAMR_INTER_ORBIT_RELAY_VERSION {
            return Err(HamrCvInterOrbitRelayError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_HAMR_STAGES {
            return Err(HamrCvInterOrbitRelayError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY
            ..=PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY)
            .contains(&profile_id)
        {
            return Err(HamrCvInterOrbitRelayError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_hamr_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(HamrCvInterOrbitRelayError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_inter_orbit_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_inter_orbit_relay_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_entanglement_accounting_balance_kunits =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_relay_link_availability_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_inter_satellite_tracking_precision_urad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_key_routing_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_settlement_finality_score_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAMR_LATENCY_NS {
            return Err(HamrCvInterOrbitRelayError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_HAMR_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HamrCvInterOrbitRelayError::IdenticalEndpointIdentities);
        }

        let mut inter_orbit_relay_merkle_root = [0u8; 32];
        inter_orbit_relay_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut relay_accounting_telemetry_digest = [0u8; 32];
        relay_accounting_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_inter_orbit_nodes_count,
            mean_inter_orbit_relay_fidelity_permille,
            mean_entanglement_accounting_balance_kunits,
            mean_relay_link_availability_permille,
            mean_inter_satellite_tracking_precision_urad,
            mean_key_routing_throughput_kpps,
            mean_settlement_finality_score_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            inter_orbit_relay_merkle_root,
            relay_accounting_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical HAMR descriptor prefix.
pub fn compute_hamr_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(DOMAIN_HAMR_INTER_ORBIT_RELAY_STR.len() + data.len());
    payload.extend_from_slice(DOMAIN_HAMR_INTER_ORBIT_RELAY_STR.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over inter-orbit relay calibration entries.
pub fn compute_hamr_merkle_root(entries: &[HamrRelayCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-HAMR-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 16];
            leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.relay_link_availability_permille.to_le_bytes());
            leaf[8..12]
                .copy_from_slice(&entry.inter_satellite_tracking_precision_urad.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.key_routing_capacity_kpps.to_le_bytes());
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

/// Deterministic relay calibration node generator for testing & verification sweeps.
pub fn make_test_hamr_node(id: u32) -> HamrRelayCalibrationEntry {
    HamrRelayCalibrationEntry {
        node_id: id,
        relay_link_availability_permille: 920 + (id % 15) * 5,
        inter_satellite_tracking_precision_urad: 120 + (id % 20) * 10,
        key_routing_capacity_kpps: 2000 + (id % 25) * 50,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamrCvInterOrbitRelayError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    RelayAvailabilityOutOfBounds { availability_permille: u32 },
    TrackingPrecisionOutOfBounds { precision_urad: u32 },
    KeyRoutingCapacityOutOfBounds { capacity_kpps: u32 },
    RelayFidelityOutOfBounds { fidelity_permille: u32 },
    AccountingBalanceOutOfBounds { balance_kunits: u32 },
    SettlementFinalityOutOfBounds { finality_permille: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for HamrCvInterOrbitRelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMR wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid HAMR wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported HAMR wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid HAMR lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAMR profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid HAMR inter-orbit node count: {count}")
            }
            Self::RelayAvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Relay link availability {availability_permille} permille out of bounds ({MIN_HAMR_RELAY_AVAILABILITY_PERMILLE}..={MAX_HAMR_RELAY_AVAILABILITY_PERMILLE})"
                )
            }
            Self::TrackingPrecisionOutOfBounds { precision_urad } => {
                write!(
                    f,
                    "Inter-satellite tracking precision {precision_urad} urad out of bounds ({MIN_HAMR_TRACKING_PRECISION_URAD}..={MAX_HAMR_TRACKING_PRECISION_URAD})"
                )
            }
            Self::KeyRoutingCapacityOutOfBounds { capacity_kpps } => {
                write!(
                    f,
                    "Key routing capacity {capacity_kpps} kpps out of bounds ({MIN_HAMR_KEY_ROUTING_KPPS}..={MAX_HAMR_KEY_ROUTING_KPPS})"
                )
            }
            Self::RelayFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Inter-orbit relay fidelity {fidelity_permille} permille out of bounds ({MIN_HAMR_RELAY_FIDELITY_PERMILLE}..={MAX_HAMR_RELAY_FIDELITY_PERMILLE})"
                )
            }
            Self::AccountingBalanceOutOfBounds { balance_kunits } => {
                write!(
                    f,
                    "Entanglement accounting balance {balance_kunits} kunits out of bounds ({MIN_HAMR_ACCOUNTING_BALANCE_KUNITS}..={MAX_HAMR_ACCOUNTING_BALANCE_KUNITS})"
                )
            }
            Self::SettlementFinalityOutOfBounds { finality_permille } => {
                write!(
                    f,
                    "Settlement finality score {finality_permille} permille out of bounds ({MIN_HAMR_SETTLEMENT_FINALITY_PERMILLE}..={MAX_HAMR_SETTLEMENT_FINALITY_PERMILLE})"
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
                    "Non-monotonic HAMR epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "HAMR execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HAMR Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid HAMR lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HamrCvInterOrbitRelayError {}

// ============================================================================
// STAGE 270 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Multi-Constellation Inter-Orbit Quantum Key Relay & Entanglement Accounting Fabric.
#[derive(Debug, Clone)]
pub struct HamrCvInterOrbitRelayAccountingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_inter_orbit_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub inter_orbit_relay_merkle_root: [u8; 32],
    pub relay_accounting_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_inter_orbit_relay_fidelity_permille: u32,
    pub mean_entanglement_accounting_balance_kunits: u32,
    pub mean_relay_link_availability_permille: u32,
    pub mean_inter_satellite_tracking_precision_urad: u32,
    pub mean_key_routing_throughput_kpps: u32,
    pub mean_settlement_finality_score_permille: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl HamrCvInterOrbitRelayAccountingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY,
            evaluated_inter_orbit_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            inter_orbit_relay_merkle_root: [0u8; 32],
            relay_accounting_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_inter_orbit_relay_fidelity_permille: 0,
            mean_entanglement_accounting_balance_kunits: 0,
            mean_relay_link_availability_permille: 0,
            mean_inter_satellite_tracking_precision_urad: 0,
            mean_key_routing_throughput_kpps: 0,
            mean_settlement_finality_score_permille: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize relay mesh topology & compute calibration Merkle root.
    pub fn initialize_relay_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamrRelayCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamrCvInterOrbitRelayError> {
        if !(PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY
            ..=PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY)
            .contains(&profile_id)
        {
            return Err(HamrCvInterOrbitRelayError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamrCvInterOrbitRelayError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_HAMR_INTER_ORBIT_NODES as usize..=MAX_HAMR_INTER_ORBIT_NODES as usize)
            .contains(&count)
        {
            return Err(HamrCvInterOrbitRelayError::InvalidNodeCount { count });
        }

        let mut sum_availability = 0u64;
        let mut sum_tracking = 0u64;
        let mut sum_capacity = 0u64;

        for entry in calibration {
            if !(MIN_HAMR_RELAY_AVAILABILITY_PERMILLE..=MAX_HAMR_RELAY_AVAILABILITY_PERMILLE)
                .contains(&entry.relay_link_availability_permille)
            {
                return Err(HamrCvInterOrbitRelayError::RelayAvailabilityOutOfBounds {
                    availability_permille: entry.relay_link_availability_permille,
                });
            }
            if !(MIN_HAMR_TRACKING_PRECISION_URAD..=MAX_HAMR_TRACKING_PRECISION_URAD)
                .contains(&entry.inter_satellite_tracking_precision_urad)
            {
                return Err(HamrCvInterOrbitRelayError::TrackingPrecisionOutOfBounds {
                    precision_urad: entry.inter_satellite_tracking_precision_urad,
                });
            }
            if !(MIN_HAMR_KEY_ROUTING_KPPS..=MAX_HAMR_KEY_ROUTING_KPPS)
                .contains(&entry.key_routing_capacity_kpps)
            {
                return Err(HamrCvInterOrbitRelayError::KeyRoutingCapacityOutOfBounds {
                    capacity_kpps: entry.key_routing_capacity_kpps,
                });
            }
            sum_availability += entry.relay_link_availability_permille as u64;
            sum_tracking += entry.inter_satellite_tracking_precision_urad as u64;
            sum_capacity += entry.key_routing_capacity_kpps as u64;
        }

        let merkle_root = compute_hamr_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_inter_orbit_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.inter_orbit_relay_merkle_root = merkle_root;
        self.mean_relay_link_availability_permille = (sum_availability / count as u64) as u32;
        self.mean_inter_satellite_tracking_precision_urad = (sum_tracking / count as u64) as u32;
        self.mean_key_routing_throughput_kpps = (sum_capacity / count as u64) as u32;
        self.lifecycle_flags = FLAG_HAMR_RELAY_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve relay telemetry & entanglement accounting metrics.
    pub fn resolve_relay_telemetry(
        &mut self,
        telemetry: &[HamrRelayTelemetryEntry],
    ) -> Result<[u8; 32], HamrCvInterOrbitRelayError> {
        if (self.lifecycle_flags & FLAG_HAMR_RELAY_MESH_INITIALIZED) == 0 {
            return Err(HamrCvInterOrbitRelayError::InvalidLifecycleOrder {
                required: FLAG_HAMR_RELAY_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_inter_orbit_nodes as usize {
            return Err(HamrCvInterOrbitRelayError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_balance = 0u64;
        let mut sum_finality = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.inter_orbit_relay_merkle_root);

        for entry in telemetry {
            if !(MIN_HAMR_RELAY_FIDELITY_PERMILLE..=MAX_HAMR_RELAY_FIDELITY_PERMILLE)
                .contains(&entry.inter_orbit_relay_fidelity_permille)
            {
                return Err(HamrCvInterOrbitRelayError::RelayFidelityOutOfBounds {
                    fidelity_permille: entry.inter_orbit_relay_fidelity_permille,
                });
            }
            if !(MIN_HAMR_ACCOUNTING_BALANCE_KUNITS..=MAX_HAMR_ACCOUNTING_BALANCE_KUNITS)
                .contains(&entry.entanglement_accounting_balance_kunits)
            {
                return Err(HamrCvInterOrbitRelayError::AccountingBalanceOutOfBounds {
                    balance_kunits: entry.entanglement_accounting_balance_kunits,
                });
            }
            if !(MIN_HAMR_SETTLEMENT_FINALITY_PERMILLE..=MAX_HAMR_SETTLEMENT_FINALITY_PERMILLE)
                .contains(&entry.settlement_finality_score_permille)
            {
                return Err(HamrCvInterOrbitRelayError::SettlementFinalityOutOfBounds {
                    finality_permille: entry.settlement_finality_score_permille,
                });
            }

            sum_fidelity += entry.inter_orbit_relay_fidelity_permille as u64;
            sum_balance += entry.entanglement_accounting_balance_kunits as u64;
            sum_finality += entry.settlement_finality_score_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.inter_orbit_relay_fidelity_permille.to_le_bytes());
            hash_input
                .extend_from_slice(&entry.entanglement_accounting_balance_kunits.to_le_bytes());
            hash_input.extend_from_slice(&entry.settlement_finality_score_permille.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_inter_orbit_relay_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_entanglement_accounting_balance_kunits = (sum_balance / count as u64) as u32;
        self.mean_settlement_finality_score_permille = (sum_finality / count as u64) as u32;
        self.relay_accounting_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMR_RELAY_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HamrDescriptor, [u8; HAMR_INTER_ORBIT_RELAY_WIRE_LEN]), HamrCvInterOrbitRelayError>
    {
        let required = FLAG_HAMR_RELAY_MESH_INITIALIZED | FLAG_HAMR_RELAY_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamrCvInterOrbitRelayError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamrCvInterOrbitRelayError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_HAMR_LATENCY_NS {
            return Err(HamrCvInterOrbitRelayError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_HAMR_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(DOMAIN_HAMR_INTER_ORBIT_RELAY_STR.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.inter_orbit_relay_merkle_root);
        post_input.extend_from_slice(&self.relay_accounting_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_inter_orbit_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_inter_orbit_relay_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_entanglement_accounting_balance_kunits
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_relay_link_availability_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_inter_satellite_tracking_precision_urad
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_key_routing_throughput_kpps.to_le_bytes());
        post_input.extend_from_slice(&self.mean_settlement_finality_score_permille.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_HAMR_STAGES;

        let mut descriptor = HamrDescriptor {
            magic: HAMR_INTER_ORBIT_RELAY_MAGIC,
            version: HAMR_INTER_ORBIT_RELAY_VERSION,
            flags: FLAG_ALL_HAMR_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_inter_orbit_nodes_count: self.evaluated_inter_orbit_nodes,
            mean_inter_orbit_relay_fidelity_permille: self.mean_inter_orbit_relay_fidelity_permille,
            mean_entanglement_accounting_balance_kunits: self
                .mean_entanglement_accounting_balance_kunits,
            mean_relay_link_availability_permille: self.mean_relay_link_availability_permille,
            mean_inter_satellite_tracking_precision_urad: self
                .mean_inter_satellite_tracking_precision_urad,
            mean_key_routing_throughput_kpps: self.mean_key_routing_throughput_kpps,
            mean_settlement_finality_score_permille: self.mean_settlement_finality_score_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            inter_orbit_relay_merkle_root: self.inter_orbit_relay_merkle_root,
            relay_accounting_telemetry_digest: self.relay_accounting_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_hamr_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step HAMR lifecycle atomically with execution latency measurement.
    pub fn execute_full_hamr_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamrRelayCalibrationEntry],
        telemetry: &[HamrRelayTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamrDescriptor, [u8; HAMR_INTER_ORBIT_RELAY_WIRE_LEN]), HamrCvInterOrbitRelayError>
    {
        let t0 = Instant::now();
        self.initialize_relay_mesh_and_calibration(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_relay_telemetry(telemetry)?;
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
    fn test_stage270_hamr_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = HamrCvInterOrbitRelayAccountingEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamrRelayCalibrationEntry> =
            (1..=16).map(make_test_hamr_node).collect();
        let telemetry: Vec<HamrRelayTelemetryEntry> = (1..=16)
            .map(|id| HamrRelayTelemetryEntry {
                node_id: id,
                inter_orbit_relay_fidelity_permille: 980 + (id % 7) * 2,
                entanglement_accounting_balance_kunits: 5000 + (id % 20) * 250,
                settlement_finality_score_permille: 950 + (id % 10) * 4,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamr_lifecycle(
                PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 270 HAMR lifecycle failed");

        assert_eq!(wire.len(), HAMR_INTER_ORBIT_RELAY_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMR_INTER_ORBIT_RELAY_MAGIC);
        let decoded = HamrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HamrDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage270_hamr_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_hamr_node(1), make_test_hamr_node(2)];
        let telemetry = vec![
            HamrRelayTelemetryEntry {
                node_id: 1,
                inter_orbit_relay_fidelity_permille: 985,
                entanglement_accounting_balance_kunits: 6000,
                settlement_finality_score_permille: 960,
            },
            HamrRelayTelemetryEntry {
                node_id: 2,
                inter_orbit_relay_fidelity_permille: 988,
                entanglement_accounting_balance_kunits: 6500,
                settlement_finality_score_permille: 965,
            },
        ];

        let mut engine = HamrCvInterOrbitRelayAccountingEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_relay_mesh_and_calibration(
                PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamrCvInterOrbitRelayError::IdenticalEndpointIdentities)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_hamr_lifecycle(
                PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(HamrCvInterOrbitRelayError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_HAMR_LATENCY_NS + 1),
            Err(HamrCvInterOrbitRelayError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage270_hamr_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_MULTI_CONSTELLATION_INTER_ORBIT_KEY_RELAY,
            PROFILE_ENTANGLEMENT_ACCOUNTING_CREDIT_SETTLEMENT,
            PROFILE_CROSSLINK_DOPPLER_ROUTING_COORDINATION,
            PROFILE_SPACE_GROUND_SECURE_RELAY_FINALITY,
        ];

        let calibration: Vec<HamrRelayCalibrationEntry> =
            (1..=8).map(make_test_hamr_node).collect();
        let telemetry: Vec<HamrRelayTelemetryEntry> = (1..=8)
            .map(|id| HamrRelayTelemetryEntry {
                node_id: id,
                inter_orbit_relay_fidelity_permille: 975 + id * 2,
                entanglement_accounting_balance_kunits: 4000 + id * 500,
                settlement_finality_score_permille: 940 + id * 6,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine =
                HamrCvInterOrbitRelayAccountingEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamr_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_inter_orbit_nodes_count, 8);
            assert!(desc.mean_inter_orbit_relay_fidelity_permille >= 975);
            assert!(desc.mean_entanglement_accounting_balance_kunits >= 4000);
            assert!(desc.mean_settlement_finality_score_permille >= 940);
            assert!(desc.execution_latency_ns <= MAX_HAMR_LATENCY_NS);

            let decoded = HamrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
