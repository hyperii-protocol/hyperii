#![forbid(unsafe_code)]
//! # Stage 253: Cryogenic Superconducting Nanowire Non-Abelian Anyonic Fusion & Topological Quantum Error Correction Lattice Engine (`SNAF`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-484: Cryogenic Superconducting Nanowire Non-Abelian Anyonic Fusion & Topological Quantum Error Correction Lattice Engine (Stage 253)
//!
//! Conformance: CONF-235 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 253 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNAF" (0x53, 0x4E, 0x41, 0x46).
pub const SNAF_ANYONIC_FUSION_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x46];

/// Current Protocol Version for Stage 253.
pub const SNAF_ANYONIC_FUSION_VERSION: u8 = 1;

/// Canonical wire length for Stage 253: strictly 240 bytes.
pub const SNAF_ANYONIC_FUSION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNAF_ANYONIC_FUSION_STR: &str = "HYPERII-V3-SNAF-ANYONIC-FUSION-V1";

// ============================================================================
// STAGE 253 PROFILES
// ============================================================================

/// Profile 1: Ising Anyon Topological Charge Fusion Engine.
pub const PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION: u16 = 1;

/// Profile 2: Fibonacci Anyon Non-Abelian Fusion Engine.
pub const PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION: u16 = 2;

/// Profile 3: Surface Lattice Syndrome Extraction & MWPM Decoding.
pub const PROFILE_SURFACE_LATTICE_SYNDROME_EXTRACTION: u16 = 3;

/// Profile 4: Fault-Tolerant Magic State Distillation & Purification.
pub const PROFILE_FAULT_TOLERANT_MAGIC_STATE_DISTILLATION: u16 = 4;

// ============================================================================
// STAGE 253 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAF_FUSION_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAF_FUSION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAF_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAF_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAF_STAGES: u8 = FLAG_SNAF_FUSION_LATTICE_INITIALIZED
    | FLAG_SNAF_FUSION_TELEMETRY_RESOLVED
    | FLAG_SNAF_STATE_LATCHED
    | FLAG_SNAF_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 253 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAF_FUSION_NODES: u32 = 1;
pub const MAX_SNAF_FUSION_NODES: u32 = 1024;
pub const MIN_SNAF_FUSION_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAF_FUSION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAF_SYNDROME_DETECTION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAF_SYNDROME_DETECTION_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAF_CHARGE_READOUT_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAF_CHARGE_READOUT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAF_SFQ_FLUX_QUANTA_MICRO_PHI0: u32 = 50;
pub const MAX_SNAF_SFQ_FLUX_QUANTA_MICRO_PHI0: u32 = 5000;
pub const MIN_SNAF_THRESHOLD_MARGIN_PERMILLE: u32 = 100; // 10.0%
pub const MAX_SNAF_THRESHOLD_MARGIN_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAF_MAGIC_STATE_PURITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAF_MAGIC_STATE_PURITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNAF_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic fusion node in the cryogenic lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnafFusionNodeCalibrationEntry {
    pub node_id: u32,
    pub fusion_channel_conductance_micro_siemens: u32,
    pub sfq_pulse_threshold_flux_quanta_micro_phi0: u32,
    pub topological_charge_readout_fidelity_permille: u32,
}

/// Telemetry entry for fusion rule fidelity, syndrome detection, and dephasing mitigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnafFusionTelemetryEntry {
    pub node_id: u32,
    pub anyon_fusion_rule_fidelity_permille: u32,
    pub lattice_syndrome_detection_efficiency_permille: u32,
    pub qubit_dephasing_mitigation_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 253 SNAF Anyonic Fusion Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnafDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fusion_nodes_count: u32,
    pub mean_anyon_fusion_rule_fidelity_permille: u32,
    pub mean_lattice_syndrome_detection_efficiency_permille: u32,
    pub mean_topological_charge_readout_fidelity_permille: u32,
    pub mean_sfq_pulse_flux_quanta_micro_phi0: u32,
    pub mean_fault_tolerant_threshold_margin_permille: u32,
    pub mean_magic_state_distillation_purity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_fusion_lattice_merkle_root: [u8; 32],
    pub fusion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SnafDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAF_ANYONIC_FUSION_WIRE_LEN] {
        let mut bytes = [0u8; SNAF_ANYONIC_FUSION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fusion_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_anyon_fusion_rule_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_lattice_syndrome_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_topological_charge_readout_fidelity_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_sfq_pulse_flux_quanta_micro_phi0.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_fault_tolerant_threshold_margin_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(
            &self
                .mean_magic_state_distillation_purity_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.anyonic_fusion_lattice_merkle_root);
        bytes[144..176].copy_from_slice(&self.fusion_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnafAnyonicFusionError> {
        if bytes.len() != SNAF_ANYONIC_FUSION_WIRE_LEN {
            return Err(SnafAnyonicFusionError::InvalidWireLength {
                expected: SNAF_ANYONIC_FUSION_WIRE_LEN,
                found: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAF_ANYONIC_FUSION_MAGIC {
            return Err(SnafAnyonicFusionError::InvalidMagic {
                expected: SNAF_ANYONIC_FUSION_MAGIC,
                found: magic,
            });
        }

        let version = bytes[4];
        if version != SNAF_ANYONIC_FUSION_VERSION {
            return Err(SnafAnyonicFusionError::UnsupportedVersion {
                expected: SNAF_ANYONIC_FUSION_VERSION,
                found: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_SNAF_STAGES) != FLAG_ALL_SNAF_STAGES {
            return Err(SnafAnyonicFusionError::IncompleteLifecycleFlags {
                flags,
                expected: FLAG_ALL_SNAF_STAGES,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnafAnyonicFusionError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fusion_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_anyon_fusion_rule_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_lattice_syndrome_detection_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_topological_charge_readout_fidelity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_sfq_pulse_flux_quanta_micro_phi0 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_fault_tolerant_threshold_margin_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_magic_state_distillation_purity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAF_LATENCY_NS {
            return Err(SnafAnyonicFusionError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnafAnyonicFusionError::EndpointIdentityCollision);
        }

        let mut anyonic_fusion_lattice_merkle_root = [0u8; 32];
        anyonic_fusion_lattice_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut fusion_telemetry_digest = [0u8; 32];
        fusion_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_snaf_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnafAnyonicFusionError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_fusion_nodes_count,
            mean_anyon_fusion_rule_fidelity_permille,
            mean_lattice_syndrome_detection_efficiency_permille,
            mean_topological_charge_readout_fidelity_permille,
            mean_sfq_pulse_flux_quanta_micro_phi0,
            mean_fault_tolerant_threshold_margin_permille,
            mean_magic_state_distillation_purity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_fusion_lattice_merkle_root,
            fusion_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// Compile-time assertion: SnafDescriptor must be strictly 240 bytes.
const _: () = assert!(core::mem::size_of::<SnafDescriptor>() == SNAF_ANYONIC_FUSION_WIRE_LEN);

// ============================================================================
// STAGE 253 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_snaf_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNAF_ANYONIC_FUSION_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNAF_ANYONIC_FUSION_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snaf_merkle_root(entries: &[SnafFusionNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.fusion_channel_conductance_micro_siemens.to_le_bytes());
            buf[8..12].copy_from_slice(&e.sfq_pulse_threshold_flux_quanta_micro_phi0.to_le_bytes());
            buf[12..16]
                .copy_from_slice(&e.topological_charge_readout_fidelity_permille.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_hashes = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_hashes.push(blake3_hash(&combined));
            } else {
                next_hashes.push(chunk[0]);
            }
        }
        current_hashes = next_hashes;
    }

    current_hashes[0]
}

pub fn make_test_snaf_node(id: u32) -> SnafFusionNodeCalibrationEntry {
    SnafFusionNodeCalibrationEntry {
        node_id: id,
        fusion_channel_conductance_micro_siemens: 50 + (id % 10) * 4,
        sfq_pulse_threshold_flux_quanta_micro_phi0: 120 + (id % 12) * 15,
        topological_charge_readout_fidelity_permille: 950 + (id % 5) * 8,
    }
}

// ============================================================================
// STAGE 253 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnafAnyonicFusionError {
    InvalidMagic {
        expected: [u8; 4],
        found: [u8; 4],
    },
    UnsupportedVersion {
        expected: u8,
        found: u8,
    },
    InvalidWireLength {
        expected: usize,
        found: usize,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    FusionNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    ChargeReadoutFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SfqFluxQuantaOutOfBounds {
        flux_micro_phi0: u32,
    },
    FusionFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SyndromeDetectionOutOfBounds {
        efficiency_permille: u32,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    IncompleteLifecycleFlags {
        flags: u8,
        expected: u8,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for SnafAnyonicFusionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, found } => {
                write!(f, "Invalid magic: expected {expected:?}, found {found:?}")
            }
            Self::UnsupportedVersion { expected, found } => {
                write!(f, "Unsupported version: expected {expected}, found {found}")
            }
            Self::InvalidWireLength { expected, found } => {
                write!(f, "Invalid wire length: expected {expected}, found {found}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile ID: {profile_id}")
            }
            Self::EmptyCalibrationEntries => write!(f, "Empty calibration entries provided"),
            Self::EmptyTelemetryEntries => write!(f, "Empty telemetry entries provided"),
            Self::FusionNodesOutOfBounds { count } => {
                write!(f, "Fusion nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::ChargeReadoutFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Topological charge readout fidelity {fidelity_permille} out of bounds"
                )
            }
            Self::SfqFluxQuantaOutOfBounds { flux_micro_phi0 } => {
                write!(f, "SFQ flux quanta {flux_micro_phi0} out of bounds")
            }
            Self::FusionFidelityOutOfBounds { fidelity_permille } => {
                write!(f, "Anyon fusion fidelity {fidelity_permille} out of bounds")
            }
            Self::SyndromeDetectionOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Syndrome detection efficiency {efficiency_permille} out of bounds"
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: next {next} <= current {current}")
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Origin and destination endpoints are identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency {latency_ns} ns exceeded budget")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::IncompleteLifecycleFlags { flags, expected } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: {flags:#04x}, expected {expected:#04x}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(f, "Invalid lifecycle order: requires flag {required:#04x}, current {current:#04x}")
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry count: calibration has {calibration_count}, telemetry has {telemetry_count}"
                )
            }
        }
    }
}

impl std::error::Error for SnafAnyonicFusionError {}

// ============================================================================
// STAGE 253 ENGINE IMPLEMENTATION
// ============================================================================

/// Cryogenic Superconducting Nanowire Non-Abelian Anyonic Fusion & Topological Quantum Error Correction Lattice Engine.
#[derive(Debug, Clone)]
pub struct SnafAnyonicFusionLatticeEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_fusion_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_fusion_lattice_merkle_root: [u8; 32],
    pub fusion_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_anyon_fusion_rule_fidelity_permille: u32,
    pub mean_lattice_syndrome_detection_efficiency_permille: u32,
    pub mean_topological_charge_readout_fidelity_permille: u32,
    pub mean_sfq_pulse_flux_quanta_micro_phi0: u32,
    pub mean_fault_tolerant_threshold_margin_permille: u32,
    pub mean_magic_state_distillation_purity_permille: u32,
}

impl SnafAnyonicFusionLatticeEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION,
            evaluated_fusion_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_fusion_lattice_merkle_root: [0u8; 32],
            fusion_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_anyon_fusion_rule_fidelity_permille: 960,
            mean_lattice_syndrome_detection_efficiency_permille: 940,
            mean_topological_charge_readout_fidelity_permille: 950,
            mean_sfq_pulse_flux_quanta_micro_phi0: 150,
            mean_fault_tolerant_threshold_margin_permille: 450,
            mean_magic_state_distillation_purity_permille: 950,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize anyonic fusion lattice calibration and charge readout.
    pub fn initialize_fusion_lattice_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnafFusionNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnafAnyonicFusionError> {
        if !(PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION
            ..=PROFILE_FAULT_TOLERANT_MAGIC_STATE_DISTILLATION)
            .contains(&profile_id)
        {
            return Err(SnafAnyonicFusionError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnafAnyonicFusionError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAF_FUSION_NODES..=MAX_SNAF_FUSION_NODES).contains(&count) {
            return Err(SnafAnyonicFusionError::FusionNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnafAnyonicFusionError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_fusion_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_charge = 0u64;
        let mut sum_sfq = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(SnafAnyonicFusionError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_SNAF_CHARGE_READOUT_FIDELITY_PERMILLE
                ..=MAX_SNAF_CHARGE_READOUT_FIDELITY_PERMILLE)
                .contains(&e.topological_charge_readout_fidelity_permille)
            {
                return Err(SnafAnyonicFusionError::ChargeReadoutFidelityOutOfBounds {
                    fidelity_permille: e.topological_charge_readout_fidelity_permille,
                });
            }
            if !(MIN_SNAF_SFQ_FLUX_QUANTA_MICRO_PHI0..=MAX_SNAF_SFQ_FLUX_QUANTA_MICRO_PHI0)
                .contains(&e.sfq_pulse_threshold_flux_quanta_micro_phi0)
            {
                return Err(SnafAnyonicFusionError::SfqFluxQuantaOutOfBounds {
                    flux_micro_phi0: e.sfq_pulse_threshold_flux_quanta_micro_phi0,
                });
            }

            sum_charge += e.topological_charge_readout_fidelity_permille as u64;
            sum_sfq += e.sfq_pulse_threshold_flux_quanta_micro_phi0 as u64;
        }

        let n = entries.len() as u64;
        self.mean_topological_charge_readout_fidelity_permille = (sum_charge / n) as u32;
        self.mean_sfq_pulse_flux_quanta_micro_phi0 = (sum_sfq / n) as u32;

        match profile_id {
            PROFILE_ISING_ANYON_TOPOLOGICAL_CHARGE_FUSION => {
                self.mean_fault_tolerant_threshold_margin_permille = 350;
                self.mean_magic_state_distillation_purity_permille = 920;
            }
            PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION => {
                self.mean_fault_tolerant_threshold_margin_permille = 420;
                self.mean_magic_state_distillation_purity_permille = 960;
            }
            PROFILE_SURFACE_LATTICE_SYNDROME_EXTRACTION => {
                self.mean_fault_tolerant_threshold_margin_permille = 550;
                self.mean_magic_state_distillation_purity_permille = 940;
            }
            PROFILE_FAULT_TOLERANT_MAGIC_STATE_DISTILLATION => {
                self.mean_fault_tolerant_threshold_margin_permille = 680;
                self.mean_magic_state_distillation_purity_permille = 985;
            }
            _ => {
                self.mean_fault_tolerant_threshold_margin_permille = 300;
                self.mean_magic_state_distillation_purity_permille = 900;
            }
        }

        let root = compute_snaf_merkle_root(entries);
        self.anyonic_fusion_lattice_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNAF_FUSION_LATTICE_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce fusion telemetry, syndrome extraction, and dephasing mitigation.
    pub fn resolve_fusion_telemetry_and_syndrome(
        &mut self,
        telemetry: &[SnafFusionTelemetryEntry],
    ) -> Result<[u8; 32], SnafAnyonicFusionError> {
        if (self.lifecycle_flags & FLAG_SNAF_FUSION_LATTICE_INITIALIZED) == 0 {
            return Err(SnafAnyonicFusionError::InvalidLifecycleOrder {
                required: FLAG_SNAF_FUSION_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnafAnyonicFusionError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_fusion_nodes {
            return Err(SnafAnyonicFusionError::MismatchedEntryCount {
                calibration_count: self.evaluated_fusion_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_syn = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(SnafAnyonicFusionError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_SNAF_FUSION_FIDELITY_PERMILLE..=MAX_SNAF_FUSION_FIDELITY_PERMILLE)
                .contains(&t.anyon_fusion_rule_fidelity_permille)
            {
                return Err(SnafAnyonicFusionError::FusionFidelityOutOfBounds {
                    fidelity_permille: t.anyon_fusion_rule_fidelity_permille,
                });
            }
            if !(MIN_SNAF_SYNDROME_DETECTION_PERMILLE..=MAX_SNAF_SYNDROME_DETECTION_PERMILLE)
                .contains(&t.lattice_syndrome_detection_efficiency_permille)
            {
                return Err(SnafAnyonicFusionError::SyndromeDetectionOutOfBounds {
                    efficiency_permille: t.lattice_syndrome_detection_efficiency_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.anyon_fusion_rule_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(
                &t.lattice_syndrome_detection_efficiency_permille
                    .to_le_bytes(),
            );
            buf[12..16].copy_from_slice(&t.qubit_dephasing_mitigation_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.anyon_fusion_rule_fidelity_permille as u64;
            sum_syn += t.lattice_syndrome_detection_efficiency_permille as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_anyon_fusion_rule_fidelity_permille = (sum_fid / n) as u32;
        self.mean_lattice_syndrome_detection_efficiency_permille = (sum_syn / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.fusion_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAF_FUSION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnafDescriptor, [u8; SNAF_ANYONIC_FUSION_WIRE_LEN]), SnafAnyonicFusionError> {
        if (self.lifecycle_flags & FLAG_SNAF_FUSION_TELEMETRY_RESOLVED) == 0 {
            return Err(SnafAnyonicFusionError::InvalidLifecycleOrder {
                required: FLAG_SNAF_FUSION_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnafAnyonicFusionError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNAF_LATENCY_NS {
            return Err(SnafAnyonicFusionError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAF_STATE_LATCHED | FLAG_SNAF_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and fusion fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.anyonic_fusion_lattice_merkle_root);
        state_buf[36..68].copy_from_slice(&self.fusion_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_anyon_fusion_rule_fidelity_permille.to_le_bytes());
        let latched_root = blake3_hash(&state_buf);

        let mut desc = SnafDescriptor {
            magic: SNAF_ANYONIC_FUSION_MAGIC,
            version: SNAF_ANYONIC_FUSION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_fusion_nodes_count: self.evaluated_fusion_nodes,
            mean_anyon_fusion_rule_fidelity_permille: self.mean_anyon_fusion_rule_fidelity_permille,
            mean_lattice_syndrome_detection_efficiency_permille: self
                .mean_lattice_syndrome_detection_efficiency_permille,
            mean_topological_charge_readout_fidelity_permille: self
                .mean_topological_charge_readout_fidelity_permille,
            mean_sfq_pulse_flux_quanta_micro_phi0: self.mean_sfq_pulse_flux_quanta_micro_phi0,
            mean_fault_tolerant_threshold_margin_permille: self
                .mean_fault_tolerant_threshold_margin_permille,
            mean_magic_state_distillation_purity_permille: self
                .mean_magic_state_distillation_purity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_fusion_lattice_merkle_root: self.anyonic_fusion_lattice_merkle_root,
            fusion_telemetry_digest: self.fusion_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_snaf_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snaf_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnafFusionNodeCalibrationEntry],
        telemetry: &[SnafFusionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnafDescriptor, [u8; SNAF_ANYONIC_FUSION_WIRE_LEN]), SnafAnyonicFusionError> {
        let t0 = Instant::now();
        self.initialize_fusion_lattice_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_fusion_telemetry_and_syndrome(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<SnafFusionNodeCalibrationEntry> {
        (0..count)
            .map(|i| make_test_snaf_node(i as u32 + 1))
            .collect()
    }

    fn sample_telemetries(count: usize) -> Vec<SnafFusionTelemetryEntry> {
        (0..count)
            .map(|i| SnafFusionTelemetryEntry {
                node_id: i as u32 + 1,
                anyon_fusion_rule_fidelity_permille: 960 + (i as u32 % 5) * 6,
                lattice_syndrome_detection_efficiency_permille: 940 + (i as u32 % 6) * 7,
                qubit_dephasing_mitigation_permille: 920 + (i as u32 % 8) * 8,
            })
            .collect()
    }

    #[test]
    fn test_snaf_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<SnafDescriptor>(),
            SNAF_ANYONIC_FUSION_WIRE_LEN
        );
        assert_eq!(SNAF_ANYONIC_FUSION_WIRE_LEN, 240);
    }

    #[test]
    fn test_snaf_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x42u8; 32];
        let mut engine = SnafAnyonicFusionLatticeEngine::new(0).with_auth_key(auth_key);
        let calibs = sample_calibrations(8);
        let telems = sample_telemetries(8);
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snaf_lifecycle(
                PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION,
                &calibs,
                &telems,
                &tx,
                &rx,
                1,
            )
            .expect("SNAF lifecycle failed");

        assert_eq!(desc.magic, SNAF_ANYONIC_FUSION_MAGIC);
        assert_eq!(desc.version, SNAF_ANYONIC_FUSION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNAF_STAGES);
        assert_eq!(desc.profile_id, PROFILE_FIBONACCI_ANYON_NON_ABELIAN_FUSION);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_fusion_nodes_count, 8);
        assert_eq!(wire.len(), SNAF_ANYONIC_FUSION_WIRE_LEN);

        let decoded = SnafDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("SNAF wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_snaf_tamper_rejection() {
        let auth_key = [0x77u8; 32];
        let mut engine = SnafAnyonicFusionLatticeEngine::new(10).with_auth_key(auth_key);
        let calibs = sample_calibrations(4);
        let telems = sample_telemetries(4);
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let (_desc, mut wire) = engine
            .execute_full_snaf_lifecycle(
                PROFILE_SURFACE_LATTICE_SYNDROME_EXTRACTION,
                &calibs,
                &telems,
                &tx,
                &rx,
                11,
            )
            .expect("SNAF lifecycle failed");

        // Tampering at offset 16 (metrics)
        wire[16] ^= 0xFF;
        let res = SnafDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(matches!(
            res,
            Err(SnafAnyonicFusionError::MacVerificationFailed)
        ));
    }
}
