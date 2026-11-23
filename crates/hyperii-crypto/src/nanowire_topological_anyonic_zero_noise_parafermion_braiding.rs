#![forbid(unsafe_code)]
//! # Stage 273: Cryogenic Superconducting Nanowire Topological Anyonic Zero-Noise Parafermion Fractional Mode Resonant Braiding & High-Fidelity Entanglement Transduction Engine (`SNAZ`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-504: Cryogenic Superconducting Nanowire Topological Anyonic Zero-Noise Parafermion Fractional Mode Resonant Braiding Engine (Stage 273)
//!
//! Conformance: CONF-255 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 273 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'Z' (0x53, 0x4E, 0x41, 0x5A).
pub const SNAZ_PARAFERMION_BRAIDING_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x5A];

/// Canonical wire length: strictly 240 bytes.
pub const SNAZ_PARAFERMION_BRAIDING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAZ_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAZ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAZ-PARAFERMION-ZERO-MODE-V1";

// ============================================================================
// STAGE 273 PROFILES
// ============================================================================

/// Profile 1: Fractional Parafermion Zero-Mode Braiding Engine.
pub const PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING: u16 = 1;

/// Profile 2: Resonant Fractional Phase Gate Synthesis Engine.
pub const PROFILE_RESONANT_FRACTIONAL_PHASE_GATE_SYNTHESIS: u16 = 2;

/// Profile 3: Topological Charge Parity Protection Engine.
pub const PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION: u16 = 3;

/// Profile 4: Fault-Tolerant Non-Abelian Parafermion Mesh Engine.
pub const PROFILE_FAULT_TOLERANT_NON_ABELIAN_PARAFERMION_MESH: u16 = 4;

// ============================================================================
// STAGE 273 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAZ_PARAFERMION_BRAIDING_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAZ_PARAFERMION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAZ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAZ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAZ_STAGES: u8 = FLAG_SNAZ_PARAFERMION_BRAIDING_INITIALIZED
    | FLAG_SNAZ_PARAFERMION_TELEMETRY_RESOLVED
    | FLAG_SNAZ_STATE_LATCHED
    | FLAG_SNAZ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 273 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAZ_PARAFERMION_NODES: u32 = 1;
pub const MAX_SNAZ_PARAFERMION_NODES: u32 = 1024;
pub const MIN_SNAZ_ZERO_MODE_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNAZ_ZERO_MODE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAZ_BRAIDING_PHASE_COHERENCE_URAD: u32 = 1;
pub const MAX_SNAZ_BRAIDING_PHASE_COHERENCE_URAD: u32 = 2_000;
pub const MIN_SNAZ_CHARGE_PARITY_PROTECTION_DB: u32 = 30;
pub const MAX_SNAZ_CHARGE_PARITY_PROTECTION_DB: u32 = 120;
pub const MIN_SNAZ_FRACTIONAL_MODE_ORDER: u32 = 3; // e.g. Z_3
pub const MAX_SNAZ_FRACTIONAL_MODE_ORDER: u32 = 12; // up to Z_12
pub const MIN_SNAZ_RESONANT_BRAIDING_FREQ_KHZ: u32 = 10;
pub const MAX_SNAZ_RESONANT_BRAIDING_FREQ_KHZ: u32 = 50_000; // 50 MHz
pub const MIN_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV: u32 = 100;
pub const MAX_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV: u32 = 10_000; // 10 meV
pub const MAX_SNAZ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single parafermion zero-mode braiding node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnazParafermionCalibrationEntry {
    pub node_id: u32,
    pub fractional_mode_order: u32,
    pub resonant_braiding_frequency_khz: u32,
    pub topological_energy_gap_uev: u32,
}

/// Telemetry entry for zero-mode fidelity, phase coherence, and charge parity protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnazParafermionTelemetryEntry {
    pub node_id: u32,
    pub parafermion_zero_mode_fidelity_permille: u32,
    pub braiding_phase_coherence_urad: u32,
    pub charge_parity_protection_db: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnazDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_parafermion_nodes_count: u32,
    pub mean_parafermion_zero_mode_fidelity_permille: u32,
    pub mean_braiding_phase_coherence_urad: u32,
    pub mean_charge_parity_protection_db: u32,
    pub mean_fractional_mode_order: u32,
    pub mean_resonant_braiding_frequency_khz: u32,
    pub mean_topological_energy_gap_uev: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub parafermion_calibration_merkle_root: [u8; 32],
    pub parafermion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnazDescriptor>() == SNAZ_PARAFERMION_BRAIDING_WIRE_LEN);

impl SnazDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAZ_PARAFERMION_BRAIDING_WIRE_LEN] {
        let mut out = [0u8; SNAZ_PARAFERMION_BRAIDING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_parafermion_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(
            &self
                .mean_parafermion_zero_mode_fidelity_permille
                .to_le_bytes(),
        );
        out[20..24].copy_from_slice(&self.mean_braiding_phase_coherence_urad.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_charge_parity_protection_db.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_fractional_mode_order.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_resonant_braiding_frequency_khz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_topological_energy_gap_uev.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.parafermion_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.parafermion_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; SNAZ_PARAFERMION_BRAIDING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnazParafermionBraidingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != SNAZ_PARAFERMION_BRAIDING_MAGIC {
            return Err(SnazParafermionBraidingError::InvalidMagic {
                expected: SNAZ_PARAFERMION_BRAIDING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != SNAZ_WIRE_VERSION {
            return Err(SnazParafermionBraidingError::UnsupportedVersion {
                expected: SNAZ_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_SNAZ_STAGES != FLAG_ALL_SNAZ_STAGES {
            return Err(SnazParafermionBraidingError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnazParafermionBraidingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_parafermion_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_SNAZ_PARAFERMION_NODES..=MAX_SNAZ_PARAFERMION_NODES)
            .contains(&evaluated_parafermion_nodes_count)
        {
            return Err(SnazParafermionBraidingError::NodeCountOutOfBounds {
                count: evaluated_parafermion_nodes_count,
            });
        }

        let mean_parafermion_zero_mode_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_SNAZ_ZERO_MODE_FIDELITY_PERMILLE..=MAX_SNAZ_ZERO_MODE_FIDELITY_PERMILLE)
            .contains(&mean_parafermion_zero_mode_fidelity_permille)
        {
            return Err(SnazParafermionBraidingError::ZeroModeFidelityOutOfBounds {
                fidelity_permille: mean_parafermion_zero_mode_fidelity_permille,
            });
        }

        let mean_braiding_phase_coherence_urad =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_SNAZ_BRAIDING_PHASE_COHERENCE_URAD..=MAX_SNAZ_BRAIDING_PHASE_COHERENCE_URAD)
            .contains(&mean_braiding_phase_coherence_urad)
        {
            return Err(SnazParafermionBraidingError::PhaseCoherenceOutOfBounds {
                coherence_urad: mean_braiding_phase_coherence_urad,
            });
        }

        let mean_charge_parity_protection_db =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_SNAZ_CHARGE_PARITY_PROTECTION_DB..=MAX_SNAZ_CHARGE_PARITY_PROTECTION_DB)
            .contains(&mean_charge_parity_protection_db)
        {
            return Err(
                SnazParafermionBraidingError::ChargeParityProtectionOutOfBounds {
                    protection_db: mean_charge_parity_protection_db,
                },
            );
        }

        let mean_fractional_mode_order =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_SNAZ_FRACTIONAL_MODE_ORDER..=MAX_SNAZ_FRACTIONAL_MODE_ORDER)
            .contains(&mean_fractional_mode_order)
        {
            return Err(
                SnazParafermionBraidingError::FractionalModeOrderOutOfBounds {
                    order: mean_fractional_mode_order,
                },
            );
        }

        let mean_resonant_braiding_frequency_khz =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_SNAZ_RESONANT_BRAIDING_FREQ_KHZ..=MAX_SNAZ_RESONANT_BRAIDING_FREQ_KHZ)
            .contains(&mean_resonant_braiding_frequency_khz)
        {
            return Err(SnazParafermionBraidingError::ResonantFrequencyOutOfBounds {
                frequency_khz: mean_resonant_braiding_frequency_khz,
            });
        }

        let mean_topological_energy_gap_uev =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV..=MAX_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV)
            .contains(&mean_topological_energy_gap_uev)
        {
            return Err(
                SnazParafermionBraidingError::TopologicalEnergyGapOutOfBounds {
                    gap_uev: mean_topological_energy_gap_uev,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_SNAZ_LATENCY_NS {
            return Err(SnazParafermionBraidingError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnazParafermionBraidingError::IdenticalEndpoints);
        }

        let mut parafermion_calibration_merkle_root = [0u8; 32];
        parafermion_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut parafermion_telemetry_digest = [0u8; 32];
        parafermion_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let computed_mac = compute_snaz_mac(&wire[0..208], auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(SnazParafermionBraidingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_parafermion_nodes_count,
            mean_parafermion_zero_mode_fidelity_permille,
            mean_braiding_phase_coherence_urad,
            mean_charge_parity_protection_db,
            mean_fractional_mode_order,
            mean_resonant_braiding_frequency_khz,
            mean_topological_energy_gap_uev,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            parafermion_calibration_merkle_root,
            parafermion_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes 0..208 with domain separation.
pub fn compute_snaz_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAZ_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAZ_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Derives domain-separated Merkle root over parafermion calibration entries using pairwise BLAKE3 reduction.
pub fn compute_snaz_merkle_root(entries: &[SnazParafermionCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-V3-SNAZ-EMPTY-CALIBRATION-ROOT");
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.fractional_mode_order.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.resonant_braiding_frequency_khz.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.topological_energy_gap_uev.to_le_bytes());
            let mut payload = Vec::with_capacity(SNAZ_DOMAIN_CONTEXT.len() + 16);
            payload.extend_from_slice(SNAZ_DOMAIN_CONTEXT.as_bytes());
            payload.extend_from_slice(&buf);
            blake3_hash(&payload)
        })
        .collect();

    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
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

/// Generates standard test parafermion calibration node.
pub fn make_test_snaz_node(id: u32) -> SnazParafermionCalibrationEntry {
    SnazParafermionCalibrationEntry {
        node_id: id,
        fractional_mode_order: 4 + (id % 3) * 2, // Z_4, Z_6, Z_8
        resonant_braiding_frequency_khz: 1000 + (id % 20) * 50,
        topological_energy_gap_uev: 500 + (id % 15) * 50,
    }
}

// ============================================================================
// STAGE 273 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnazParafermionBraidingError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    ZeroModeFidelityOutOfBounds { fidelity_permille: u32 },
    PhaseCoherenceOutOfBounds { coherence_urad: u32 },
    ChargeParityProtectionOutOfBounds { protection_db: u32 },
    FractionalModeOrderOutOfBounds { order: u32 },
    ResonantFrequencyOutOfBounds { frequency_khz: u32 },
    TopologicalEnergyGapOutOfBounds { gap_uev: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for SnazParafermionBraidingError {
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
            Self::ZeroModeFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Zero-mode fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::PhaseCoherenceOutOfBounds { coherence_urad } => {
                write!(
                    f,
                    "Braiding phase coherence out of bounds: {coherence_urad} urad"
                )
            }
            Self::ChargeParityProtectionOutOfBounds { protection_db } => {
                write!(
                    f,
                    "Charge parity protection out of bounds: {protection_db} dB"
                )
            }
            Self::FractionalModeOrderOutOfBounds { order } => {
                write!(f, "Fractional mode order out of bounds: {order}")
            }
            Self::ResonantFrequencyOutOfBounds { frequency_khz } => {
                write!(
                    f,
                    "Resonant braiding frequency out of bounds: {frequency_khz} kHz"
                )
            }
            Self::TopologicalEnergyGapOutOfBounds { gap_uev } => {
                write!(f, "Topological energy gap out of bounds: {gap_uev} ueV")
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "Ingress master and egress target HGEI endpoints cannot be identical"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch transition: current {current}, attempted {attempted}"
                )
            }
            Self::LatencySloExceeded { latency_ns } => {
                write!(f, "Execution latency SLO budget exceeded: {latency_ns} ns")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC attestation verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "Lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for SnazParafermionBraidingError {}

// ============================================================================
// STAGE 273 ENGINE STRUCT
// ============================================================================

#[derive(Debug, Clone)]
pub struct SnazParafermionBraidingEngine {
    pub current_epoch: u32,
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub auth_key: [u8; 32],
    pub evaluated_parafermion_nodes_count: u32,
    pub mean_parafermion_zero_mode_fidelity_permille: u32,
    pub mean_braiding_phase_coherence_urad: u32,
    pub mean_charge_parity_protection_db: u32,
    pub mean_fractional_mode_order: u32,
    pub mean_resonant_braiding_frequency_khz: u32,
    pub mean_topological_energy_gap_uev: u32,
    pub parafermion_calibration_merkle_root: [u8; 32],
    pub parafermion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl SnazParafermionBraidingEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            auth_key: [0x5Au8; 32],
            evaluated_parafermion_nodes_count: 0,
            mean_parafermion_zero_mode_fidelity_permille: 0,
            mean_braiding_phase_coherence_urad: 0,
            mean_charge_parity_protection_db: 0,
            mean_fractional_mode_order: 0,
            mean_resonant_braiding_frequency_khz: 0,
            mean_topological_energy_gap_uev: 0,
            parafermion_calibration_merkle_root: [0u8; 32],
            parafermion_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize parafermion zero-mode braiding mesh and verify calibration parameters.
    pub fn initialize_parafermion_braiding_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnazParafermionCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnazParafermionBraidingError> {
        if !(1..=4).contains(&profile_id) {
            return Err(SnazParafermionBraidingError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnazParafermionBraidingError::IdenticalEndpoints);
        }
        let count = calibration.len() as u32;
        if !(MIN_SNAZ_PARAFERMION_NODES..=MAX_SNAZ_PARAFERMION_NODES).contains(&count) {
            return Err(SnazParafermionBraidingError::NodeCountOutOfBounds { count });
        }

        let mut sum_order = 0u64;
        let mut sum_freq = 0u64;
        let mut sum_gap = 0u64;

        for entry in calibration {
            if !(MIN_SNAZ_FRACTIONAL_MODE_ORDER..=MAX_SNAZ_FRACTIONAL_MODE_ORDER)
                .contains(&entry.fractional_mode_order)
            {
                return Err(
                    SnazParafermionBraidingError::FractionalModeOrderOutOfBounds {
                        order: entry.fractional_mode_order,
                    },
                );
            }
            if !(MIN_SNAZ_RESONANT_BRAIDING_FREQ_KHZ..=MAX_SNAZ_RESONANT_BRAIDING_FREQ_KHZ)
                .contains(&entry.resonant_braiding_frequency_khz)
            {
                return Err(SnazParafermionBraidingError::ResonantFrequencyOutOfBounds {
                    frequency_khz: entry.resonant_braiding_frequency_khz,
                });
            }
            if !(MIN_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV..=MAX_SNAZ_TOPOLOGICAL_ENERGY_GAP_UEV)
                .contains(&entry.topological_energy_gap_uev)
            {
                return Err(
                    SnazParafermionBraidingError::TopologicalEnergyGapOutOfBounds {
                        gap_uev: entry.topological_energy_gap_uev,
                    },
                );
            }
            sum_order += entry.fractional_mode_order as u64;
            sum_freq += entry.resonant_braiding_frequency_khz as u64;
            sum_gap += entry.topological_energy_gap_uev as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_parafermion_nodes_count = count;
        self.mean_fractional_mode_order = (sum_order / count as u64) as u32;
        self.mean_resonant_braiding_frequency_khz = (sum_freq / count as u64) as u32;
        self.mean_topological_energy_gap_uev = (sum_gap / count as u64) as u32;

        let root = compute_snaz_merkle_root(calibration);
        self.parafermion_calibration_merkle_root = root;
        self.flags |= FLAG_SNAZ_PARAFERMION_BRAIDING_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time zero-mode fidelity, phase coherence, and charge parity protection telemetry.
    pub fn resolve_parafermion_telemetry(
        &mut self,
        telemetry: &[SnazParafermionTelemetryEntry],
    ) -> Result<[u8; 32], SnazParafermionBraidingError> {
        if self.flags & FLAG_SNAZ_PARAFERMION_BRAIDING_INITIALIZED == 0 {
            return Err(SnazParafermionBraidingError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_parafermion_nodes_count {
            return Err(SnazParafermionBraidingError::NodeCountOutOfBounds { count });
        }

        let mut sum_fid = 0u64;
        let mut sum_coh = 0u64;
        let mut sum_prot = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_SNAZ_ZERO_MODE_FIDELITY_PERMILLE..=MAX_SNAZ_ZERO_MODE_FIDELITY_PERMILLE)
                .contains(&entry.parafermion_zero_mode_fidelity_permille)
            {
                return Err(SnazParafermionBraidingError::ZeroModeFidelityOutOfBounds {
                    fidelity_permille: entry.parafermion_zero_mode_fidelity_permille,
                });
            }
            if !(MIN_SNAZ_BRAIDING_PHASE_COHERENCE_URAD..=MAX_SNAZ_BRAIDING_PHASE_COHERENCE_URAD)
                .contains(&entry.braiding_phase_coherence_urad)
            {
                return Err(SnazParafermionBraidingError::PhaseCoherenceOutOfBounds {
                    coherence_urad: entry.braiding_phase_coherence_urad,
                });
            }
            if !(MIN_SNAZ_CHARGE_PARITY_PROTECTION_DB..=MAX_SNAZ_CHARGE_PARITY_PROTECTION_DB)
                .contains(&entry.charge_parity_protection_db)
            {
                return Err(
                    SnazParafermionBraidingError::ChargeParityProtectionOutOfBounds {
                        protection_db: entry.charge_parity_protection_db,
                    },
                );
            }
            sum_fid += entry.parafermion_zero_mode_fidelity_permille as u64;
            sum_coh += entry.braiding_phase_coherence_urad as u64;
            sum_prot += entry.charge_parity_protection_db as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.parafermion_zero_mode_fidelity_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.braiding_phase_coherence_urad.to_le_bytes());
            digest_payload.extend_from_slice(&entry.charge_parity_protection_db.to_le_bytes());
        }

        self.mean_parafermion_zero_mode_fidelity_permille = (sum_fid / count as u64) as u32;
        self.mean_braiding_phase_coherence_urad = (sum_coh / count as u64) as u32;
        self.mean_charge_parity_protection_db = (sum_prot / count as u64) as u32;

        let digest = blake3_hash(&digest_payload);
        self.parafermion_telemetry_digest = digest;
        self.flags |= FLAG_SNAZ_PARAFERMION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<
        (SnazDescriptor, [u8; SNAZ_PARAFERMION_BRAIDING_WIRE_LEN]),
        SnazParafermionBraidingError,
    > {
        if self.flags & FLAG_SNAZ_PARAFERMION_TELEMETRY_RESOLVED == 0 {
            return Err(SnazParafermionBraidingError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(SnazParafermionBraidingError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_SNAZ_LATENCY_NS {
            return Err(SnazParafermionBraidingError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_SNAZ_STATE_LATCHED | FLAG_SNAZ_DESCRIPTOR_SEALED;

        // Derive post-state root anchoring calibration root, telemetry digest, epoch, and latency
        let mut post_state_buf = Vec::with_capacity(32 + 32 + 4 + 8 + 32);
        post_state_buf.extend_from_slice(&self.parafermion_calibration_merkle_root);
        post_state_buf.extend_from_slice(&self.parafermion_telemetry_digest);
        post_state_buf.extend_from_slice(&self.current_epoch.to_le_bytes());
        post_state_buf.extend_from_slice(&execution_latency_ns.to_le_bytes());
        post_state_buf.extend_from_slice(SNAZ_DOMAIN_CONTEXT.as_bytes());
        let post_state_root = blake3_hash(&post_state_buf);
        self.latched_post_state_root = post_state_root;

        let mut desc = SnazDescriptor {
            magic: SNAZ_PARAFERMION_BRAIDING_MAGIC,
            version: SNAZ_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_parafermion_nodes_count: self.evaluated_parafermion_nodes_count,
            mean_parafermion_zero_mode_fidelity_permille: self
                .mean_parafermion_zero_mode_fidelity_permille,
            mean_braiding_phase_coherence_urad: self.mean_braiding_phase_coherence_urad,
            mean_charge_parity_protection_db: self.mean_charge_parity_protection_db,
            mean_fractional_mode_order: self.mean_fractional_mode_order,
            mean_resonant_braiding_frequency_khz: self.mean_resonant_braiding_frequency_khz,
            mean_topological_energy_gap_uev: self.mean_topological_energy_gap_uev,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            parafermion_calibration_merkle_root: self.parafermion_calibration_merkle_root,
            parafermion_telemetry_digest: self.parafermion_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let partial_wire = desc.to_wire_bytes();
        let mac = compute_snaz_mac(&partial_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Execute complete 3-step SNAZ lifecycle atomically with execution latency measurement.
    pub fn execute_full_snaz_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnazParafermionCalibrationEntry],
        telemetry: &[SnazParafermionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (SnazDescriptor, [u8; SNAZ_PARAFERMION_BRAIDING_WIRE_LEN]),
        SnazParafermionBraidingError,
    > {
        let t0 = Instant::now();
        self.initialize_parafermion_braiding_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_parafermion_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 273 UNIT TESTS (3 Unit Tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage273_snaz_wire_descriptor_exact_layout_and_mac_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = SnazParafermionBraidingEngine::new(0).with_auth_key(auth_key);
        let calibration: Vec<SnazParafermionCalibrationEntry> =
            (1..=16).map(make_test_snaz_node).collect();
        let telemetry: Vec<SnazParafermionTelemetryEntry> = (1..=16)
            .map(|id| SnazParafermionTelemetryEntry {
                node_id: id,
                parafermion_zero_mode_fidelity_permille: 950 + (id % 10) * 4,
                braiding_phase_coherence_urad: 100 + (id % 20) * 15,
                charge_parity_protection_db: 50 + (id % 15) * 4,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snaz_lifecycle(
                PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle failed");

        assert_eq!(wire.len(), SNAZ_PARAFERMION_BRAIDING_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAZ_PARAFERMION_BRAIDING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_parafermion_nodes_count, 16);
        assert!(desc.mean_parafermion_zero_mode_fidelity_permille >= 950);
        assert!(desc.execution_latency_ns <= MAX_SNAZ_LATENCY_NS);

        let decoded = SnazDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage273_snaz_monotonic_epoch_and_slo_budget_rejection() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];

        let mut engine = SnazParafermionBraidingEngine::new(5).with_auth_key(auth_key);
        let calibration: Vec<SnazParafermionCalibrationEntry> =
            (1..=4).map(make_test_snaz_node).collect();
        let telemetry: Vec<SnazParafermionTelemetryEntry> = (1..=4)
            .map(|id| SnazParafermionTelemetryEntry {
                node_id: id,
                parafermion_zero_mode_fidelity_permille: 960,
                braiding_phase_coherence_urad: 200,
                charge_parity_protection_db: 60,
            })
            .collect();

        engine
            .initialize_parafermion_braiding_and_calibration(
                PROFILE_RESONANT_FRACTIONAL_PHASE_GATE_SYNTHESIS,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_parafermion_telemetry(&telemetry)
            .expect("Telemetry failed");

        // Regressive epoch rejected
        assert!(matches!(
            engine.latch_state(5, 1_000_000),
            Err(SnazParafermionBraidingError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNAZ_LATENCY_NS + 1),
            Err(SnazParafermionBraidingError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage273_snaz_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_FRACTIONAL_PARAFERMION_ZERO_MODE_BRAIDING,
            PROFILE_RESONANT_FRACTIONAL_PHASE_GATE_SYNTHESIS,
            PROFILE_TOPOLOGICAL_CHARGE_PARITY_PROTECTION,
            PROFILE_FAULT_TOLERANT_NON_ABELIAN_PARAFERMION_MESH,
        ];

        let calibration: Vec<SnazParafermionCalibrationEntry> =
            (1..=8).map(make_test_snaz_node).collect();
        let telemetry: Vec<SnazParafermionTelemetryEntry> = (1..=8)
            .map(|id| SnazParafermionTelemetryEntry {
                node_id: id,
                parafermion_zero_mode_fidelity_permille: 955 + id * 2,
                braiding_phase_coherence_urad: 120 + id * 10,
                charge_parity_protection_db: 55 + id * 3,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine = SnazParafermionBraidingEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snaz_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_parafermion_nodes_count, 8);
            assert!(desc.mean_parafermion_zero_mode_fidelity_permille >= 955);
            assert!(desc.execution_latency_ns <= MAX_SNAZ_LATENCY_NS);

            let decoded = SnazDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
