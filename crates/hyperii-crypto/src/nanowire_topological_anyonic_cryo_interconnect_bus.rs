#![forbid(unsafe_code)]
//! # Stage 265: Cryogenic Superconducting Nanowire Topological Anyonic Cross-Chip Photonic Interconnect & Modular Cryostat Entanglement Bus Engine (`SNAI`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: End-to-End Latency Budgets & Execution Constraints (< 10.00 ms)
//! - ADR-011: Strict Monotonic Epoch Progression & Fencing Guard
//! - ADR-302: Forward-Secure Past Epoch Zeroization & Cryptographic Erasure
//! - ADR-304: 9-Domain Cryptographic Separation & Context Hardening
//! - ADR-338: Topological Fault-Tolerant Quantum Computing & Nanowire Memory
//! - ADR-381: Cryogenic Superconducting Nanowire Qubit Control & Error Correction
//! - ADR-496: Topological Anyonic Cross-Chip Photonic Interconnect & Modular Cryostat Entanglement Bus Engine (Stage 265)
//!
//! Conformance: CONF-247 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 265 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'S', 'N', 'A', 'I' (0x53, 0x4E, 0x41, 0x49).
pub const SNAI_CRYO_INTERCONNECT_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x49];

/// Canonical wire length: strictly 240 bytes.
pub const SNAI_CRYO_INTERCONNECT_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const SNAI_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const SNAI_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNAI-CRYO-INTERCONNECT-BUS-V1";

// ============================================================================
// STAGE 265 PROFILES
// ============================================================================

/// Profile 1: Cryostat Microwave-to-Optical Transduction Bus.
pub const PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS: u16 = 1;

/// Profile 2: Modular Chip-to-Chip Topological Anyonic Entanglement Link.
pub const PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK: u16 = 2;

/// Profile 3: Low-Loss Superconducting Coaxial Waveguide Interconnect.
pub const PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE: u16 = 3;

/// Profile 4: Multi-Fridge Teleported Logical Gate Fabric.
pub const PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC: u16 = 4;

// ============================================================================
// STAGE 265 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAI_INTERCONNECT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAI_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAI_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAI_STAGES: u8 = FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED
    | FLAG_SNAI_INTERCONNECT_TELEMETRY_RESOLVED
    | FLAG_SNAI_STATE_LATCHED
    | FLAG_SNAI_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 265 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAI_INTERCONNECT_NODES: u32 = 1;
pub const MAX_SNAI_INTERCONNECT_NODES: u32 = 1024;
pub const MIN_SNAI_BELL_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_SNAI_BELL_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAI_TRANSFER_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAI_TRANSFER_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAI_CRYO_TEMP_MK: u32 = 5;
pub const MAX_SNAI_CRYO_TEMP_MK: u32 = 100;
pub const MIN_SNAI_INSERTION_LOSS_MDB: u32 = 1;
pub const MAX_SNAI_INSERTION_LOSS_MDB: u32 = 500;
pub const MIN_SNAI_TRANSDUCTION_BW_MHZ: u32 = 10;
pub const MAX_SNAI_TRANSDUCTION_BW_MHZ: u32 = 10_000;
pub const MIN_SNAI_ENTANGLEMENT_RATE_KHZ: u32 = 1;
pub const MAX_SNAI_ENTANGLEMENT_RATE_KHZ: u32 = 10_000;
pub const MAX_SNAI_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single modular cryogenic photonic interconnect bus node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaiInterconnectCalibrationEntry {
    pub node_id: u32,
    pub cryo_stage_temperature_mk: u32,
    pub waveguide_insertion_loss_md_b: u32,
    pub transduction_bandwidth_mhz: u32,
}

/// Telemetry entry for cross-chip Bell fidelity, transfer efficiency, and entanglement generation rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaiInterconnectTelemetryEntry {
    pub node_id: u32,
    pub cross_chip_bell_fidelity_permille: u32,
    pub interconnect_transfer_efficiency_permille: u32,
    pub entanglement_generation_rate_khz: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnaiDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_interconnect_nodes_count: u32,
    pub mean_cross_chip_bell_fidelity_permille: u32,
    pub mean_interconnect_transfer_efficiency_permille: u32,
    pub mean_cryo_stage_temperature_mk: u32,
    pub mean_waveguide_insertion_loss_md_b: u32,
    pub mean_transduction_bandwidth_mhz: u32,
    pub mean_entanglement_generation_rate_khz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub interconnect_bus_merkle_root: [u8; 32],
    pub interconnect_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnaiDescriptor>() == SNAI_CRYO_INTERCONNECT_WIRE_LEN);

impl SnaiDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAI_CRYO_INTERCONNECT_WIRE_LEN] {
        let mut out = [0u8; SNAI_CRYO_INTERCONNECT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_interconnect_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cross_chip_bell_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(
            &self
                .mean_interconnect_transfer_efficiency_permille
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_cryo_stage_temperature_mk.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_waveguide_insertion_loss_md_b.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_transduction_bandwidth_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_entanglement_generation_rate_khz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.interconnect_bus_merkle_root);
        out[144..176].copy_from_slice(&self.interconnect_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnaiCryoInterconnectError> {
        if bytes.len() != SNAI_CRYO_INTERCONNECT_WIRE_LEN {
            return Err(SnaiCryoInterconnectError::InvalidWireLength {
                expected: SNAI_CRYO_INTERCONNECT_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAI_CRYO_INTERCONNECT_MAGIC {
            return Err(SnaiCryoInterconnectError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != SNAI_WIRE_VERSION {
            return Err(SnaiCryoInterconnectError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_SNAI_STAGES {
            return Err(SnaiCryoInterconnectError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS..=PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC)
            .contains(&profile_id)
        {
            return Err(SnaiCryoInterconnectError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_snai_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(SnaiCryoInterconnectError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_interconnect_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_cross_chip_bell_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_interconnect_transfer_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cryo_stage_temperature_mk =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_waveguide_insertion_loss_md_b =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_transduction_bandwidth_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_entanglement_generation_rate_khz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAI_LATENCY_NS {
            return Err(SnaiCryoInterconnectError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_SNAI_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnaiCryoInterconnectError::IdenticalEndpointIdentities);
        }

        let mut interconnect_bus_merkle_root = [0u8; 32];
        interconnect_bus_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut interconnect_telemetry_digest = [0u8; 32];
        interconnect_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_interconnect_nodes_count,
            mean_cross_chip_bell_fidelity_permille,
            mean_interconnect_transfer_efficiency_permille,
            mean_cryo_stage_temperature_mk,
            mean_waveguide_insertion_loss_md_b,
            mean_transduction_bandwidth_mhz,
            mean_entanglement_generation_rate_khz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            interconnect_bus_merkle_root,
            interconnect_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical SNAI descriptor prefix.
pub fn compute_snai_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(SNAI_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(SNAI_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over interconnect bus calibration entries.
pub fn compute_snai_merkle_root(entries: &[SnaiInterconnectCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-SNAI-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 20];
            leaf[0..4].copy_from_slice(b"SNAI");
            leaf[4..8].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.cryo_stage_temperature_mk.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.waveguide_insertion_loss_md_b.to_le_bytes());
            leaf[16..20].copy_from_slice(&entry.transduction_bandwidth_mhz.to_le_bytes());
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

/// Deterministic calibration node generator for testing & verification sweeps.
pub fn make_test_snai_node(id: u32) -> SnaiInterconnectCalibrationEntry {
    SnaiInterconnectCalibrationEntry {
        node_id: id,
        cryo_stage_temperature_mk: 12 + (id % 10),
        waveguide_insertion_loss_md_b: 15 + (id % 20) * 2,
        transduction_bandwidth_mhz: 450 + (id % 16) * 25,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnaiCryoInterconnectError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    CryoTempOutOfBounds { temp_mk: u32 },
    InsertionLossOutOfBounds { loss_md_b: u32 },
    TransductionBwOutOfBounds { bw_mhz: u32 },
    BellFidelityOutOfBounds { fidelity_permille: u32 },
    TransferEfficiencyOutOfBounds { efficiency_permille: u32 },
    EntanglementRateOutOfBounds { rate_khz: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for SnaiCryoInterconnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid SNAI wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid SNAI wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported SNAI wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid SNAI lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAI profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid SNAI interconnect node count: {count}")
            }
            Self::CryoTempOutOfBounds { temp_mk } => {
                write!(
                    f,
                    "Cryo stage temperature {temp_mk} mK out of bounds ({MIN_SNAI_CRYO_TEMP_MK}..={MAX_SNAI_CRYO_TEMP_MK})"
                )
            }
            Self::InsertionLossOutOfBounds { loss_md_b } => {
                write!(
                    f,
                    "Waveguide insertion loss {loss_md_b} mdB out of bounds ({MIN_SNAI_INSERTION_LOSS_MDB}..={MAX_SNAI_INSERTION_LOSS_MDB})"
                )
            }
            Self::TransductionBwOutOfBounds { bw_mhz } => {
                write!(
                    f,
                    "Transduction bandwidth {bw_mhz} MHz out of bounds ({MIN_SNAI_TRANSDUCTION_BW_MHZ}..={MAX_SNAI_TRANSDUCTION_BW_MHZ})"
                )
            }
            Self::BellFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Cross-chip Bell fidelity {fidelity_permille} permille out of bounds ({MIN_SNAI_BELL_FIDELITY_PERMILLE}..={MAX_SNAI_BELL_FIDELITY_PERMILLE})"
                )
            }
            Self::TransferEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Interconnect transfer efficiency {efficiency_permille} permille out of bounds ({MIN_SNAI_TRANSFER_EFFICIENCY_PERMILLE}..={MAX_SNAI_TRANSFER_EFFICIENCY_PERMILLE})"
                )
            }
            Self::EntanglementRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "Entanglement generation rate {rate_khz} kHz out of bounds ({MIN_SNAI_ENTANGLEMENT_RATE_KHZ}..={MAX_SNAI_ENTANGLEMENT_RATE_KHZ})"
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
                    "Non-monotonic SNAI epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "SNAI execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "SNAI Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid SNAI lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for SnaiCryoInterconnectError {}

// ============================================================================
// STAGE 265 STATE MACHINE ENGINE
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Cross-Chip Photonic Interconnect & Modular Cryostat Entanglement Bus Engine.
#[derive(Debug, Clone)]
pub struct SnaiCryoInterconnectBusEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_interconnect_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub interconnect_bus_merkle_root: [u8; 32],
    pub interconnect_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_cross_chip_bell_fidelity_permille: u32,
    pub mean_interconnect_transfer_efficiency_permille: u32,
    pub mean_cryo_stage_temperature_mk: u32,
    pub mean_waveguide_insertion_loss_md_b: u32,
    pub mean_transduction_bandwidth_mhz: u32,
    pub mean_entanglement_generation_rate_khz: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl SnaiCryoInterconnectBusEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS,
            evaluated_interconnect_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            interconnect_bus_merkle_root: [0u8; 32],
            interconnect_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_cross_chip_bell_fidelity_permille: 0,
            mean_interconnect_transfer_efficiency_permille: 0,
            mean_cryo_stage_temperature_mk: 0,
            mean_waveguide_insertion_loss_md_b: 0,
            mean_transduction_bandwidth_mhz: 0,
            mean_entanglement_generation_rate_khz: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize cryogenic interconnect bus & compute calibration Merkle root.
    pub fn initialize_interconnect_bus_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[SnaiInterconnectCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnaiCryoInterconnectError> {
        if !(PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS..=PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC)
            .contains(&profile_id)
        {
            return Err(SnaiCryoInterconnectError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(SnaiCryoInterconnectError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_SNAI_INTERCONNECT_NODES as usize..=MAX_SNAI_INTERCONNECT_NODES as usize)
            .contains(&count)
        {
            return Err(SnaiCryoInterconnectError::InvalidNodeCount { count });
        }

        let mut sum_temp = 0u64;
        let mut sum_loss = 0u64;
        let mut sum_bw = 0u64;

        for entry in calibration {
            if !(MIN_SNAI_CRYO_TEMP_MK..=MAX_SNAI_CRYO_TEMP_MK)
                .contains(&entry.cryo_stage_temperature_mk)
            {
                return Err(SnaiCryoInterconnectError::CryoTempOutOfBounds {
                    temp_mk: entry.cryo_stage_temperature_mk,
                });
            }
            if !(MIN_SNAI_INSERTION_LOSS_MDB..=MAX_SNAI_INSERTION_LOSS_MDB)
                .contains(&entry.waveguide_insertion_loss_md_b)
            {
                return Err(SnaiCryoInterconnectError::InsertionLossOutOfBounds {
                    loss_md_b: entry.waveguide_insertion_loss_md_b,
                });
            }
            if !(MIN_SNAI_TRANSDUCTION_BW_MHZ..=MAX_SNAI_TRANSDUCTION_BW_MHZ)
                .contains(&entry.transduction_bandwidth_mhz)
            {
                return Err(SnaiCryoInterconnectError::TransductionBwOutOfBounds {
                    bw_mhz: entry.transduction_bandwidth_mhz,
                });
            }
            sum_temp += entry.cryo_stage_temperature_mk as u64;
            sum_loss += entry.waveguide_insertion_loss_md_b as u64;
            sum_bw += entry.transduction_bandwidth_mhz as u64;
        }

        let merkle_root = compute_snai_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_interconnect_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.interconnect_bus_merkle_root = merkle_root;
        self.mean_cryo_stage_temperature_mk = (sum_temp / count as u64) as u32;
        self.mean_waveguide_insertion_loss_md_b = (sum_loss / count as u64) as u32;
        self.mean_transduction_bandwidth_mhz = (sum_bw / count as u64) as u32;
        self.lifecycle_flags = FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve cross-chip entanglement interconnect telemetry & compute state digest.
    pub fn resolve_interconnect_telemetry(
        &mut self,
        telemetry: &[SnaiInterconnectTelemetryEntry],
    ) -> Result<[u8; 32], SnaiCryoInterconnectError> {
        if (self.lifecycle_flags & FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED) == 0 {
            return Err(SnaiCryoInterconnectError::InvalidLifecycleOrder {
                required: FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_interconnect_nodes as usize {
            return Err(SnaiCryoInterconnectError::InvalidNodeCount { count });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_efficiency = 0u64;
        let mut sum_rate = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.interconnect_bus_merkle_root);

        for entry in telemetry {
            if !(MIN_SNAI_BELL_FIDELITY_PERMILLE..=MAX_SNAI_BELL_FIDELITY_PERMILLE)
                .contains(&entry.cross_chip_bell_fidelity_permille)
            {
                return Err(SnaiCryoInterconnectError::BellFidelityOutOfBounds {
                    fidelity_permille: entry.cross_chip_bell_fidelity_permille,
                });
            }
            if !(MIN_SNAI_TRANSFER_EFFICIENCY_PERMILLE..=MAX_SNAI_TRANSFER_EFFICIENCY_PERMILLE)
                .contains(&entry.interconnect_transfer_efficiency_permille)
            {
                return Err(SnaiCryoInterconnectError::TransferEfficiencyOutOfBounds {
                    efficiency_permille: entry.interconnect_transfer_efficiency_permille,
                });
            }
            if !(MIN_SNAI_ENTANGLEMENT_RATE_KHZ..=MAX_SNAI_ENTANGLEMENT_RATE_KHZ)
                .contains(&entry.entanglement_generation_rate_khz)
            {
                return Err(SnaiCryoInterconnectError::EntanglementRateOutOfBounds {
                    rate_khz: entry.entanglement_generation_rate_khz,
                });
            }

            sum_fidelity += entry.cross_chip_bell_fidelity_permille as u64;
            sum_efficiency += entry.interconnect_transfer_efficiency_permille as u64;
            sum_rate += entry.entanglement_generation_rate_khz as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.cross_chip_bell_fidelity_permille.to_le_bytes());
            hash_input.extend_from_slice(
                &entry
                    .interconnect_transfer_efficiency_permille
                    .to_le_bytes(),
            );
            hash_input.extend_from_slice(&entry.entanglement_generation_rate_khz.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_cross_chip_bell_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_interconnect_transfer_efficiency_permille =
            (sum_efficiency / count as u64) as u32;
        self.mean_entanglement_generation_rate_khz = (sum_rate / count as u64) as u32;
        self.interconnect_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAI_INTERCONNECT_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnaiDescriptor, [u8; SNAI_CRYO_INTERCONNECT_WIRE_LEN]), SnaiCryoInterconnectError>
    {
        let required =
            FLAG_SNAI_INTERCONNECT_BUS_INITIALIZED | FLAG_SNAI_INTERCONNECT_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(SnaiCryoInterconnectError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnaiCryoInterconnectError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_SNAI_LATENCY_NS {
            return Err(SnaiCryoInterconnectError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_SNAI_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(SNAI_DOMAIN_CONTEXT.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.interconnect_bus_merkle_root);
        post_input.extend_from_slice(&self.interconnect_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_interconnect_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_cross_chip_bell_fidelity_permille.to_le_bytes());
        post_input.extend_from_slice(
            &self
                .mean_interconnect_transfer_efficiency_permille
                .to_le_bytes(),
        );
        post_input.extend_from_slice(&self.mean_cryo_stage_temperature_mk.to_le_bytes());
        post_input.extend_from_slice(&self.mean_waveguide_insertion_loss_md_b.to_le_bytes());
        post_input.extend_from_slice(&self.mean_transduction_bandwidth_mhz.to_le_bytes());
        post_input.extend_from_slice(&self.mean_entanglement_generation_rate_khz.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_SNAI_STAGES;

        let mut descriptor = SnaiDescriptor {
            magic: SNAI_CRYO_INTERCONNECT_MAGIC,
            version: SNAI_WIRE_VERSION,
            flags: FLAG_ALL_SNAI_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_interconnect_nodes_count: self.evaluated_interconnect_nodes,
            mean_cross_chip_bell_fidelity_permille: self.mean_cross_chip_bell_fidelity_permille,
            mean_interconnect_transfer_efficiency_permille: self
                .mean_interconnect_transfer_efficiency_permille,
            mean_cryo_stage_temperature_mk: self.mean_cryo_stage_temperature_mk,
            mean_waveguide_insertion_loss_md_b: self.mean_waveguide_insertion_loss_md_b,
            mean_transduction_bandwidth_mhz: self.mean_transduction_bandwidth_mhz,
            mean_entanglement_generation_rate_khz: self.mean_entanglement_generation_rate_khz,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            interconnect_bus_merkle_root: self.interconnect_bus_merkle_root,
            interconnect_telemetry_digest: self.interconnect_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_snai_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step SNAI lifecycle atomically with execution latency measurement.
    pub fn execute_full_snai_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnaiInterconnectCalibrationEntry],
        telemetry: &[SnaiInterconnectTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnaiDescriptor, [u8; SNAI_CRYO_INTERCONNECT_WIRE_LEN]), SnaiCryoInterconnectError>
    {
        let t0 = Instant::now();
        self.initialize_interconnect_bus_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_interconnect_telemetry(telemetry)?;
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
    fn test_stage265_snai_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = SnaiCryoInterconnectBusEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<SnaiInterconnectCalibrationEntry> =
            (1..=16).map(make_test_snai_node).collect();
        let telemetry: Vec<SnaiInterconnectTelemetryEntry> = (1..=16)
            .map(|id| SnaiInterconnectTelemetryEntry {
                node_id: id,
                cross_chip_bell_fidelity_permille: 991 + (id % 9),
                interconnect_transfer_efficiency_permille: 940 + (id % 10) * 5,
                entanglement_generation_rate_khz: 500 + (id % 20) * 25,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snai_lifecycle(
                PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 265 SNAI lifecycle failed");

        assert_eq!(wire.len(), SNAI_CRYO_INTERCONNECT_WIRE_LEN);
        assert_eq!(&wire[0..4], &SNAI_CRYO_INTERCONNECT_MAGIC);
        let decoded = SnaiDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                SnaiDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage265_snai_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_snai_node(1), make_test_snai_node(2)];
        let telemetry = vec![
            SnaiInterconnectTelemetryEntry {
                node_id: 1,
                cross_chip_bell_fidelity_permille: 995,
                interconnect_transfer_efficiency_permille: 965,
                entanglement_generation_rate_khz: 600,
            },
            SnaiInterconnectTelemetryEntry {
                node_id: 2,
                cross_chip_bell_fidelity_permille: 996,
                interconnect_transfer_efficiency_permille: 970,
                entanglement_generation_rate_khz: 650,
            },
        ];

        let mut engine = SnaiCryoInterconnectBusEngine::new(5).with_auth_key(auth_key);

        // Lifecycle ordering enforcement (telemetry before init rejected)
        assert!(matches!(
            engine.resolve_interconnect_telemetry(&telemetry),
            Err(SnaiCryoInterconnectError::InvalidLifecycleOrder { .. })
        ));

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_interconnect_bus_and_calibration(
                PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK,
                &calibration,
                &tx,
                &tx,
            ),
            Err(SnaiCryoInterconnectError::IdenticalEndpointIdentities)
        ));

        engine
            .initialize_interconnect_bus_and_calibration(
                PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        engine
            .resolve_interconnect_telemetry(&telemetry)
            .expect("Telemetry failed");

        // Epoch regression rejected
        assert!(matches!(
            engine.latch_state(5, 500_000),
            Err(SnaiCryoInterconnectError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // Latency SLO breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_SNAI_LATENCY_NS + 1),
            Err(SnaiCryoInterconnectError::LatencySloExceeded { .. })
        ));

        // Valid advancement succeeds
        let (desc, _) = engine.latch_state(6, 250_000).expect("Valid latch failed");
        assert_eq!(desc.epoch, 6);
    }

    #[test]
    fn test_stage265_snai_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0xA1u8; 32];
        let rx = [0xB2u8; 32];
        let calibration: Vec<SnaiInterconnectCalibrationEntry> =
            (1..=8).map(make_test_snai_node).collect();
        let telemetry: Vec<SnaiInterconnectTelemetryEntry> = (1..=8)
            .map(|id| SnaiInterconnectTelemetryEntry {
                node_id: id,
                cross_chip_bell_fidelity_permille: 993 + (id % 6),
                interconnect_transfer_efficiency_permille: 950 + (id % 5) * 8,
                entanglement_generation_rate_khz: 550 + (id % 4) * 50,
            })
            .collect();

        let profiles = [
            PROFILE_CRYOSTAT_MICROWAVE_OPTICAL_BUS,
            PROFILE_MODULAR_CHIP_TO_CHIP_ANYONIC_LINK,
            PROFILE_LOW_LOSS_SUPERCONDUCTING_COAX_WAVEGUIDE,
            PROFILE_MULTI_FRIDGE_TELEPORTED_GATE_FABRIC,
        ];

        for (idx, &prof) in profiles.iter().enumerate() {
            let mut engine = SnaiCryoInterconnectBusEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_snai_lifecycle(
                    prof,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");
            assert_eq!(desc.profile_id, prof);
            let decoded = SnaiDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(decoded.profile_id, prof);
        }
    }
}
