#![forbid(unsafe_code)]
//! # Stage 277: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Majorana Braiding Leakage Reduction & Real-Time Coherence Preservation Engine (`SNBL`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-508: Cryogenic Superconducting Nanowire Topological Anyonic Non-Abelian Majorana Braiding Leakage Reduction & Real-Time Coherence Preservation Engine (Stage 277)
//!
//! Conformance: CONF-259 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 277 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'B', 'L' (0x53, 0x4E, 0x42, 0x4C).
pub const SNBL_BRAIDING_LEAKAGE_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x4C];

/// Canonical wire length: strictly 240 bytes.
pub const SNBL_BRAIDING_LEAKAGE_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNBL_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNBL_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBL-BRAIDING-LEAKAGE-REDUCTION-V1";

// ============================================================================
// STAGE 277 PROFILES
// ============================================================================

/// Profile 1: Majorana Zero Mode Leakage Suppression Engine.
pub const PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION: u16 = 1;

/// Profile 2: Quasiparticle Poisoning Mitigation Engine.
pub const PROFILE_QUASIPARTICLE_POISONING_MITIGATION: u16 = 2;

/// Profile 3: Topological Charge Parity Preservation Engine.
pub const PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION: u16 = 3;

/// Profile 4: Real-Time Coherence Tracking Mesh Engine.
pub const PROFILE_REAL_TIME_COHERENCE_TRACKING_MESH: u16 = 4;

// ============================================================================
// STAGE 277 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNBL_LEAKAGE_SUPPRESSION_INITIALIZED: u8 = 0x01;
pub const FLAG_SNBL_COHERENCE_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNBL_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNBL_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNBL_STAGES: u8 = FLAG_SNBL_LEAKAGE_SUPPRESSION_INITIALIZED
    | FLAG_SNBL_COHERENCE_TELEMETRY_RESOLVED
    | FLAG_SNBL_STATE_LATCHED
    | FLAG_SNBL_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 277 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNBL_BRAID_NODES: u32 = 1;
pub const MAX_SNBL_BRAID_NODES: u32 = 1024;
pub const MIN_SNBL_COHERENCE_PRESERVATION_PERMILLE: u32 = 920; // 92.0%
pub const MAX_SNBL_COHERENCE_PRESERVATION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNBL_LEAKAGE_SUPPRESSION_DB: u32 = 30; // 30 dB
pub const MAX_SNBL_LEAKAGE_SUPPRESSION_DB: u32 = 120; // 120 dB
pub const MIN_SNBL_QUASIPARTICLE_POISONING_RATE_HZ: u32 = 1;
pub const MAX_SNBL_QUASIPARTICLE_POISONING_RATE_HZ: u32 = 10_000; // 10 kHz
pub const MIN_SNBL_CHARGE_PARITY_LIFETIME_MS: u32 = 10; // 10 ms
pub const MAX_SNBL_CHARGE_PARITY_LIFETIME_MS: u32 = 500_000; // 500 s
pub const MIN_SNBL_BRAIDING_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNBL_BRAIDING_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNBL_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single Majorana braid leakage suppression node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnblCalibrationEntry {
    pub node_id: u32,
    pub leakage_suppression_db: u32,
    pub quasiparticle_poisoning_rate_hz: u32,
    pub charge_parity_lifetime_ms: u32,
}

/// Telemetry entry for coherence preservation, fidelity, and recombination rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnblTelemetryEntry {
    pub node_id: u32,
    pub coherence_preservation_permille: u32,
    pub braiding_fidelity_permille: u32,
    pub quasiparticle_recombination_rate_khz: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnblDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_braid_nodes_count: u32,
    pub mean_coherence_preservation_permille: u32,
    pub mean_braiding_fidelity_permille: u32,
    pub mean_leakage_suppression_db: u32,
    pub mean_quasiparticle_poisoning_rate_hz: u32,
    pub mean_charge_parity_lifetime_ms: u32,
    pub mean_quasiparticle_recombination_rate_khz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub braid_calibration_merkle_root: [u8; 32],
    pub braid_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnblDescriptor>() == SNBL_BRAIDING_LEAKAGE_WIRE_LEN);

impl SnblDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNBL_BRAIDING_LEAKAGE_WIRE_LEN] {
        let mut out = [0u8; SNBL_BRAIDING_LEAKAGE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_coherence_preservation_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_braiding_fidelity_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_leakage_suppression_db.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quasiparticle_poisoning_rate_hz.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_charge_parity_lifetime_ms.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_quasiparticle_recombination_rate_khz.to_le_bytes());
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
        wire: &[u8; SNBL_BRAIDING_LEAKAGE_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnblBraidingLeakageError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNBL_BRAIDING_LEAKAGE_MAGIC {
            return Err(SnblBraidingLeakageError::InvalidMagic {
                expected: SNBL_BRAIDING_LEAKAGE_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNBL_WIRE_VERSION {
            return Err(SnblBraidingLeakageError::UnsupportedVersion {
                expected: SNBL_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_SNBL_STAGES != FLAG_ALL_SNBL_STAGES {
            return Err(SnblBraidingLeakageError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnblBraidingLeakageError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_braid_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNBL_BRAID_NODES..=MAX_SNBL_BRAID_NODES).contains(&evaluated_braid_nodes_count) {
            return Err(SnblBraidingLeakageError::NodeCountOutOfBounds {
                count: evaluated_braid_nodes_count,
            });
        }

        let mean_coherence_preservation_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNBL_COHERENCE_PRESERVATION_PERMILLE..=MAX_SNBL_COHERENCE_PRESERVATION_PERMILLE)
            .contains(&mean_coherence_preservation_permille)
        {
            return Err(SnblBraidingLeakageError::CoherencePreservationOutOfBounds {
                coherence_permille: mean_coherence_preservation_permille,
            });
        }

        let mean_braiding_fidelity_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNBL_BRAIDING_FIDELITY_PERMILLE..=MAX_SNBL_BRAIDING_FIDELITY_PERMILLE)
            .contains(&mean_braiding_fidelity_permille)
        {
            return Err(SnblBraidingLeakageError::BraidingFidelityOutOfBounds {
                fidelity_permille: mean_braiding_fidelity_permille,
            });
        }

        let mean_leakage_suppression_db =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNBL_LEAKAGE_SUPPRESSION_DB..=MAX_SNBL_LEAKAGE_SUPPRESSION_DB)
            .contains(&mean_leakage_suppression_db)
        {
            return Err(SnblBraidingLeakageError::LeakageSuppressionOutOfBounds {
                suppression_db: mean_leakage_suppression_db,
            });
        }

        let mean_quasiparticle_poisoning_rate_hz =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNBL_QUASIPARTICLE_POISONING_RATE_HZ..=MAX_SNBL_QUASIPARTICLE_POISONING_RATE_HZ)
            .contains(&mean_quasiparticle_poisoning_rate_hz)
        {
            return Err(
                SnblBraidingLeakageError::QuasiparticlePoisoningRateOutOfBounds {
                    rate_hz: mean_quasiparticle_poisoning_rate_hz,
                },
            );
        }

        let mean_charge_parity_lifetime_ms =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNBL_CHARGE_PARITY_LIFETIME_MS..=MAX_SNBL_CHARGE_PARITY_LIFETIME_MS)
            .contains(&mean_charge_parity_lifetime_ms)
        {
            return Err(SnblBraidingLeakageError::ChargeParityLifetimeOutOfBounds {
                lifetime_ms: mean_charge_parity_lifetime_ms,
            });
        }

        let mean_quasiparticle_recombination_rate_khz =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if mean_quasiparticle_recombination_rate_khz == 0 {
            return Err(
                SnblBraidingLeakageError::QuasiparticleRecombinationRateOutOfBounds { rate_khz: 0 },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNBL_LATENCY_NS {
            return Err(SnblBraidingLeakageError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnblBraidingLeakageError::IdenticalEndpoints);
        }

        let mut braid_calibration_merkle_root = [0u8; 32];
        braid_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut braid_telemetry_digest = [0u8; 32];
        braid_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_snbl_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SnblBraidingLeakageError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_braid_nodes_count,
            mean_coherence_preservation_permille,
            mean_braiding_fidelity_permille,
            mean_leakage_suppression_db,
            mean_quasiparticle_poisoning_rate_hz,
            mean_charge_parity_lifetime_ms,
            mean_quasiparticle_recombination_rate_khz,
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

/// Computes keyed BLAKE3 MAC over bytes 0..208 of the wire descriptor with domain separation.
pub fn compute_snbl_mac(payload_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNBL_DOMAIN_CONTEXT.len() + payload_208.len());
    payload.extend_from_slice(SNBL_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

/// Computes pairwise recursive Merkle root of leakage calibration entries.
pub fn compute_snbl_merkle_root(entries: &[SnblCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.leakage_suppression_db.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.quasiparticle_poisoning_rate_hz.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.charge_parity_lifetime_ms.to_le_bytes());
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

/// Generates standard test leakage calibration node.
pub fn make_test_snbl_node(id: u32) -> SnblCalibrationEntry {
    SnblCalibrationEntry {
        node_id: id,
        leakage_suppression_db: 40 + (id % 30) * 2,
        quasiparticle_poisoning_rate_hz: 50 + (id % 20) * 10,
        charge_parity_lifetime_ms: 1000 + (id % 50) * 100,
    }
}

// ============================================================================
// STAGE 277 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnblBraidingLeakageError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    CoherencePreservationOutOfBounds { coherence_permille: u32 },
    BraidingFidelityOutOfBounds { fidelity_permille: u32 },
    LeakageSuppressionOutOfBounds { suppression_db: u32 },
    QuasiparticlePoisoningRateOutOfBounds { rate_hz: u32 },
    ChargeParityLifetimeOutOfBounds { lifetime_ms: u32 },
    QuasiparticleRecombinationRateOutOfBounds { rate_khz: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnblBraidingLeakageError {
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
            Self::CoherencePreservationOutOfBounds { coherence_permille } => {
                write!(
                    f,
                    "Coherence preservation out of bounds: {coherence_permille} permille"
                )
            }
            Self::BraidingFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Braiding fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::LeakageSuppressionOutOfBounds { suppression_db } => {
                write!(f, "Leakage suppression out of bounds: {suppression_db} dB")
            }
            Self::QuasiparticlePoisoningRateOutOfBounds { rate_hz } => {
                write!(
                    f,
                    "Quasiparticle poisoning rate out of bounds: {rate_hz} Hz"
                )
            }
            Self::ChargeParityLifetimeOutOfBounds { lifetime_ms } => {
                write!(f, "Charge-parity lifetime out of bounds: {lifetime_ms} ms")
            }
            Self::QuasiparticleRecombinationRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "Quasiparticle recombination rate out of bounds: {rate_khz} kHz"
                )
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "TX master and RX target identities must be strictly distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: current={current}, attempted={attempted}"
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

impl std::error::Error for SnblBraidingLeakageError {}

// ============================================================================
// STAGE 277 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct SnblBraidingLeakageEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_braid_nodes_count: u32,
    pub mean_coherence_preservation_permille: u32,
    pub mean_braiding_fidelity_permille: u32,
    pub mean_leakage_suppression_db: u32,
    pub mean_quasiparticle_poisoning_rate_hz: u32,
    pub mean_charge_parity_lifetime_ms: u32,
    pub mean_quasiparticle_recombination_rate_khz: u32,
    pub braid_calibration_merkle_root: [u8; 32],
    pub braid_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnblBraidingLeakageEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_braid_nodes_count: 0,
            mean_coherence_preservation_permille: 0,
            mean_braiding_fidelity_permille: 0,
            mean_leakage_suppression_db: 0,
            mean_quasiparticle_poisoning_rate_hz: 0,
            mean_charge_parity_lifetime_ms: 0,
            mean_quasiparticle_recombination_rate_khz: 0,
            braid_calibration_merkle_root: [0u8; 32],
            braid_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize leakage suppression mesh and derive calibration Merkle root.
    pub fn initialize_leakage_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnblCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnblBraidingLeakageError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnblBraidingLeakageError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnblBraidingLeakageError::IdenticalEndpoints);
        }
        let count = calibration.len() as u32;
        if !(MIN_SNBL_BRAID_NODES..=MAX_SNBL_BRAID_NODES).contains(&count) {
            return Err(SnblBraidingLeakageError::NodeCountOutOfBounds { count });
        }

        let mut sum_suppression = 0u64;
        let mut sum_poisoning = 0u64;
        let mut sum_lifetime = 0u64;

        for entry in calibration {
            if !(MIN_SNBL_LEAKAGE_SUPPRESSION_DB..=MAX_SNBL_LEAKAGE_SUPPRESSION_DB)
                .contains(&entry.leakage_suppression_db)
            {
                return Err(SnblBraidingLeakageError::LeakageSuppressionOutOfBounds {
                    suppression_db: entry.leakage_suppression_db,
                });
            }
            if !(MIN_SNBL_QUASIPARTICLE_POISONING_RATE_HZ
                ..=MAX_SNBL_QUASIPARTICLE_POISONING_RATE_HZ)
                .contains(&entry.quasiparticle_poisoning_rate_hz)
            {
                return Err(
                    SnblBraidingLeakageError::QuasiparticlePoisoningRateOutOfBounds {
                        rate_hz: entry.quasiparticle_poisoning_rate_hz,
                    },
                );
            }
            if !(MIN_SNBL_CHARGE_PARITY_LIFETIME_MS..=MAX_SNBL_CHARGE_PARITY_LIFETIME_MS)
                .contains(&entry.charge_parity_lifetime_ms)
            {
                return Err(SnblBraidingLeakageError::ChargeParityLifetimeOutOfBounds {
                    lifetime_ms: entry.charge_parity_lifetime_ms,
                });
            }
            sum_suppression += entry.leakage_suppression_db as u64;
            sum_poisoning += entry.quasiparticle_poisoning_rate_hz as u64;
            sum_lifetime += entry.charge_parity_lifetime_ms as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_braid_nodes_count = count;
        self.mean_leakage_suppression_db = (sum_suppression / count as u64) as u32;
        self.mean_quasiparticle_poisoning_rate_hz = (sum_poisoning / count as u64) as u32;
        self.mean_charge_parity_lifetime_ms = (sum_lifetime / count as u64) as u32;

        let root = compute_snbl_merkle_root(calibration);
        self.braid_calibration_merkle_root = root;
        self.flags |= FLAG_SNBL_LEAKAGE_SUPPRESSION_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time coherence preservation, braiding fidelity, and recombination telemetry.
    pub fn resolve_coherence_telemetry(
        &mut self,
        telemetry: &[SnblTelemetryEntry],
    ) -> Result<[u8; 32], SnblBraidingLeakageError> {
        if self.flags & FLAG_SNBL_LEAKAGE_SUPPRESSION_INITIALIZED == 0 {
            return Err(SnblBraidingLeakageError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_braid_nodes_count {
            return Err(SnblBraidingLeakageError::NodeCountOutOfBounds { count });
        }

        let mut sum_coherence = 0u64;
        let mut sum_fidelity = 0u64;
        let mut sum_recomb = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_SNBL_COHERENCE_PRESERVATION_PERMILLE
                ..=MAX_SNBL_COHERENCE_PRESERVATION_PERMILLE)
                .contains(&entry.coherence_preservation_permille)
            {
                return Err(SnblBraidingLeakageError::CoherencePreservationOutOfBounds {
                    coherence_permille: entry.coherence_preservation_permille,
                });
            }
            if !(MIN_SNBL_BRAIDING_FIDELITY_PERMILLE..=MAX_SNBL_BRAIDING_FIDELITY_PERMILLE)
                .contains(&entry.braiding_fidelity_permille)
            {
                return Err(SnblBraidingLeakageError::BraidingFidelityOutOfBounds {
                    fidelity_permille: entry.braiding_fidelity_permille,
                });
            }
            if entry.quasiparticle_recombination_rate_khz == 0 {
                return Err(
                    SnblBraidingLeakageError::QuasiparticleRecombinationRateOutOfBounds {
                        rate_khz: 0,
                    },
                );
            }
            sum_coherence += entry.coherence_preservation_permille as u64;
            sum_fidelity += entry.braiding_fidelity_permille as u64;
            sum_recomb += entry.quasiparticle_recombination_rate_khz as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.coherence_preservation_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.braiding_fidelity_permille.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.quasiparticle_recombination_rate_khz.to_le_bytes());
        }

        self.mean_coherence_preservation_permille = (sum_coherence / count as u64) as u32;
        self.mean_braiding_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_quasiparticle_recombination_rate_khz = (sum_recomb / count as u64) as u32;

        let digest = blake3_hash(&digest_payload);
        self.braid_telemetry_digest = digest;
        self.flags |= FLAG_SNBL_COHERENCE_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(SnblDescriptor, [u8; SNBL_BRAIDING_LEAKAGE_WIRE_LEN]), SnblBraidingLeakageError>
    {
        if self.flags & FLAG_SNBL_COHERENCE_TELEMETRY_RESOLVED == 0 {
            return Err(SnblBraidingLeakageError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(SnblBraidingLeakageError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_SNBL_LATENCY_NS {
            return Err(SnblBraidingLeakageError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_SNBL_STATE_LATCHED | FLAG_SNBL_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 104];
        latch_input[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[4..8].copy_from_slice(&self.evaluated_braid_nodes_count.to_le_bytes());
        latch_input[8..40].copy_from_slice(&self.braid_calibration_merkle_root);
        latch_input[40..72].copy_from_slice(&self.braid_telemetry_digest);
        latch_input[72..104].copy_from_slice(&self.tx_master_hgei);

        let post_state_root = blake3_hash(&latch_input);
        self.latched_post_state_root = post_state_root;

        let mut desc = SnblDescriptor {
            magic: SNBL_BRAIDING_LEAKAGE_MAGIC,
            version: SNBL_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_braid_nodes_count: self.evaluated_braid_nodes_count,
            mean_coherence_preservation_permille: self.mean_coherence_preservation_permille,
            mean_braiding_fidelity_permille: self.mean_braiding_fidelity_permille,
            mean_leakage_suppression_db: self.mean_leakage_suppression_db,
            mean_quasiparticle_poisoning_rate_hz: self.mean_quasiparticle_poisoning_rate_hz,
            mean_charge_parity_lifetime_ms: self.mean_charge_parity_lifetime_ms,
            mean_quasiparticle_recombination_rate_khz: self
                .mean_quasiparticle_recombination_rate_khz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            braid_calibration_merkle_root: self.braid_calibration_merkle_root,
            braid_telemetry_digest: self.braid_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let partial_wire = desc.to_wire_bytes();
        let mac = compute_snbl_mac(&partial_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Execute complete 3-step SNBL lifecycle atomically with execution latency measurement.
    pub fn execute_full_snbl_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnblCalibrationEntry],
        telemetry: &[SnblTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnblDescriptor, [u8; SNBL_BRAIDING_LEAKAGE_WIRE_LEN]), SnblBraidingLeakageError>
    {
        let t0 = Instant::now();
        self.initialize_leakage_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_coherence_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns == 0 { 100 } else { elapsed_ns };
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 277 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage277_snbl_canonical_wire_roundtrip_and_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnblBraidingLeakageEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnblCalibrationEntry> = (1..=16).map(make_test_snbl_node).collect();
        let telemetry: Vec<SnblTelemetryEntry> = (1..=16)
            .map(|id| SnblTelemetryEntry {
                node_id: id,
                coherence_preservation_permille: 950 + id * 2,
                braiding_fidelity_permille: 960 + id * 2,
                quasiparticle_recombination_rate_khz: 100 + id * 10,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snbl_lifecycle(
                PROFILE_MAJORANA_ZERO_MODE_LEAKAGE_SUPPRESSION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 277 lifecycle failed");

        assert_eq!(wire.len(), SNBL_BRAIDING_LEAKAGE_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNBL_BRAIDING_LEAKAGE_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_braid_nodes_count, 16);
        assert!(desc.mean_coherence_preservation_permille >= 950);
        assert!(desc.mean_braiding_fidelity_permille >= 960);

        let decoded = SnblDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        // 16-point tamper matrix
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            assert!(
                SnblDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage277_snbl_monotonic_epoch_and_endpoint_guards() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let cal = vec![make_test_snbl_node(1)];
        let tel = vec![SnblTelemetryEntry {
            node_id: 1,
            coherence_preservation_permille: 960,
            braiding_fidelity_permille: 950,
            quasiparticle_recombination_rate_khz: 200,
        }];

        let mut engine = SnblBraidingLeakageEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_leakage_mesh_and_calibration(
                PROFILE_QUASIPARTICLE_POISONING_MITIGATION,
                &cal,
                &tx,
                &tx,
            ),
            Err(SnblBraidingLeakageError::IdenticalEndpoints)
        ));

        // Valid init & resolve
        engine
            .initialize_leakage_mesh_and_calibration(
                PROFILE_QUASIPARTICLE_POISONING_MITIGATION,
                &cal,
                &tx,
                &rx,
            )
            .unwrap();
        engine.resolve_coherence_telemetry(&tel).unwrap();

        // Non-monotonic epoch rejected (attempted 5 <= current 5)
        assert!(matches!(
            engine.latch_state(5, 500),
            Err(SnblBraidingLeakageError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // Latency SLO violation rejected (> 10 ms)
        assert!(matches!(
            engine.latch_state(6, 10_000_001),
            Err(SnblBraidingLeakageError::LatencySloExceeded {
                latency_ns: 10_000_001
            })
        ));

        // Valid latch
        let (desc, wire) = engine.latch_state(6, 1200).unwrap();
        assert_eq!(desc.epoch, 6);
        assert_eq!(wire.len(), SNBL_BRAIDING_LEAKAGE_WIRE_LEN);
    }

    #[test]
    fn test_stage277_snbl_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x77u8; 32];
        let rx = [0x88u8; 32];

        let mut engine = SnblBraidingLeakageEngine::new(0).with_auth_key(auth_key);

        // Empty calibration rejected
        assert!(matches!(
            engine.initialize_leakage_mesh_and_calibration(
                PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
                &[],
                &tx,
                &rx
            ),
            Err(SnblBraidingLeakageError::NodeCountOutOfBounds { count: 0 })
        ));

        // Latching before telemetry resolution rejected
        let cal = vec![make_test_snbl_node(1)];
        engine
            .initialize_leakage_mesh_and_calibration(
                PROFILE_TOPOLOGICAL_CHARGE_PARITY_PRESERVATION,
                &cal,
                &tx,
                &rx,
            )
            .unwrap();
        assert!(matches!(
            engine.latch_state(1, 1000),
            Err(SnblBraidingLeakageError::LifecyclePhaseViolation(_))
        ));

        // Merkle root reduction consistency across odd and even counts
        let nodes_odd: Vec<SnblCalibrationEntry> = (1..=7).map(make_test_snbl_node).collect();
        let root_odd = compute_snbl_merkle_root(&nodes_odd);
        assert_ne!(root_odd, [0u8; 32]);

        let nodes_even: Vec<SnblCalibrationEntry> = (1..=8).map(make_test_snbl_node).collect();
        let root_even = compute_snbl_merkle_root(&nodes_even);
        assert_ne!(root_even, [0u8; 32]);
        assert_ne!(root_odd, root_even);
    }
}
