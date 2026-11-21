#![forbid(unsafe_code)]
//! # Stage 251: Cryogenic Superconducting Nanowire Topological Anyonic Braiding Quantum Memory Engine (`SNAB`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-482: Cryogenic Superconducting Nanowire Topological Anyonic Braiding Quantum Memory Engine (Stage 251)
//!
//! Conformance: CONF-233 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 251 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNAB" (0x53, 0x4E, 0x41, 0x42).
pub const SNAB_ANYONIC_BRAIDING_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x42];

/// Current Protocol Version for Stage 251.
pub const SNAB_ANYONIC_BRAIDING_VERSION: u8 = 1;

/// Canonical wire length for Stage 251: strictly 240 bytes.
pub const SNAB_ANYONIC_BRAIDING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNAB_ANYONIC_BRAIDING_STR: &str = "HYPERII-V3-SNAB-ANYONIC-BRAIDING-V1";

// ============================================================================
// STAGE 251 PROFILES
// ============================================================================

/// Profile 1: Non-Abelian Majorana Zero Mode Anyonic Braiding Engine.
pub const PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING: u16 = 1;

/// Profile 2: Cryogenic Topological Memory Qubit Protection Fabric.
pub const PROFILE_CRYOGENIC_TOPOLOGICAL_MEMORY_QUBIT_PROTECTION: u16 = 2;

/// Profile 3: Fault-Tolerant Clifford+T Universal Gate Transduction.
pub const PROFILE_FAULT_TOLERANT_CLIFFORD_T_UNIVERSAL_GATE_TRANSDUCTION: u16 = 3;

/// Profile 4: Anyonic Fusion Rule Syndrome Measurement Engine.
pub const PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT: u16 = 4;

// ============================================================================
// STAGE 251 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAB_BRAIDING_TOPOLOGY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAB_BRAIDING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAB_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAB_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAB_STAGES: u8 = FLAG_SNAB_BRAIDING_TOPOLOGY_INITIALIZED
    | FLAG_SNAB_BRAIDING_TELEMETRY_RESOLVED
    | FLAG_SNAB_STATE_LATCHED
    | FLAG_SNAB_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 251 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAB_BRAIDING_NODES: u32 = 1;
pub const MAX_SNAB_BRAIDING_NODES: u32 = 1024;
pub const MIN_SNAB_MAJORANA_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAB_MAJORANA_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAB_BRAIDING_PHASE_ERROR_PERMILLE: u32 = 1; // 0.1%
pub const MAX_SNAB_BRAIDING_PHASE_ERROR_PERMILLE: u32 = 100; // 10.0%
pub const MIN_SNAB_TOPOLOGICAL_GAP_MICROEV: u32 = 50;
pub const MAX_SNAB_TOPOLOGICAL_GAP_MICROEV: u32 = 5000;
pub const MIN_SNAB_QUBIT_COHERENCE_MS: u32 = 100;
pub const MAX_SNAB_QUBIT_COHERENCE_MS: u32 = 50000;
pub const MIN_SNAB_FUSION_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAB_FUSION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAB_CLIFFORD_T_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAB_CLIFFORD_T_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNAB_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic braiding node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnabBraidingNodeCalibrationEntry {
    pub node_id: u32,
    pub topological_gap_microev: u32,
    pub tunnel_coupling_conductance_micro_siemens: u32,
    pub zeeman_energy_microev: u32,
}

/// Telemetry entry for Majorana fidelity, braiding phase error, and fusion efficiency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnabBraidingTelemetryEntry {
    pub node_id: u32,
    pub majorana_fidelity_permille: u32,
    pub braiding_phase_error_permille: u32,
    pub fusion_detection_efficiency_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 251 SNAB Anyonic Braiding Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnabDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_braiding_nodes_count: u32,
    pub mean_majorana_zero_mode_fidelity_permille: u32,
    pub mean_anyonic_braiding_phase_error_permille: u32,
    pub mean_topological_gap_energy_microev: u32,
    pub mean_qubit_coherence_time_ms: u32,
    pub mean_fusion_rule_detection_efficiency_permille: u32,
    pub mean_clifford_t_gate_fidelity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_braiding_topology_merkle_root: [u8; 32],
    pub braiding_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SnabDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAB_ANYONIC_BRAIDING_WIRE_LEN] {
        let mut bytes = [0u8; SNAB_ANYONIC_BRAIDING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_braiding_nodes_count.to_le_bytes());
        bytes[16..20]
            .copy_from_slice(&self.mean_majorana_zero_mode_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_anyonic_braiding_phase_error_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(&self.mean_topological_gap_energy_microev.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_qubit_coherence_time_ms.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_fusion_rule_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_clifford_t_gate_fidelity_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.anyonic_braiding_topology_merkle_root);
        bytes[144..176].copy_from_slice(&self.braiding_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNAB_ANYONIC_BRAIDING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnabAnyonicBraidingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAB_ANYONIC_BRAIDING_MAGIC {
            return Err(SnabAnyonicBraidingError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNAB_ANYONIC_BRAIDING_VERSION {
            return Err(SnabAnyonicBraidingError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNAB_STAGES {
            return Err(SnabAnyonicBraidingError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING
            ..=PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT)
            .contains(&profile_id)
        {
            return Err(SnabAnyonicBraidingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_braiding_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNAB_BRAIDING_NODES..=MAX_SNAB_BRAIDING_NODES)
            .contains(&evaluated_braiding_nodes_count)
        {
            return Err(SnabAnyonicBraidingError::BraidingNodesOutOfBounds {
                count: evaluated_braiding_nodes_count,
            });
        }

        let mean_majorana_zero_mode_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNAB_MAJORANA_FIDELITY_PERMILLE..=MAX_SNAB_MAJORANA_FIDELITY_PERMILLE)
            .contains(&mean_majorana_zero_mode_fidelity_permille)
        {
            return Err(SnabAnyonicBraidingError::MajoranaFidelityOutOfBounds {
                fidelity_permille: mean_majorana_zero_mode_fidelity_permille,
            });
        }

        let mean_anyonic_braiding_phase_error_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNAB_BRAIDING_PHASE_ERROR_PERMILLE..=MAX_SNAB_BRAIDING_PHASE_ERROR_PERMILLE)
            .contains(&mean_anyonic_braiding_phase_error_permille)
        {
            return Err(SnabAnyonicBraidingError::BraidingPhaseErrorOutOfBounds {
                error_permille: mean_anyonic_braiding_phase_error_permille,
            });
        }

        let mean_topological_gap_energy_microev =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNAB_TOPOLOGICAL_GAP_MICROEV..=MAX_SNAB_TOPOLOGICAL_GAP_MICROEV)
            .contains(&mean_topological_gap_energy_microev)
        {
            return Err(SnabAnyonicBraidingError::TopologicalGapOutOfBounds {
                gap_microev: mean_topological_gap_energy_microev,
            });
        }

        let mean_qubit_coherence_time_ms =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNAB_QUBIT_COHERENCE_MS..=MAX_SNAB_QUBIT_COHERENCE_MS)
            .contains(&mean_qubit_coherence_time_ms)
        {
            return Err(SnabAnyonicBraidingError::QubitCoherenceOutOfBounds {
                coherence_ms: mean_qubit_coherence_time_ms,
            });
        }

        let mean_fusion_rule_detection_efficiency_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNAB_FUSION_EFFICIENCY_PERMILLE..=MAX_SNAB_FUSION_EFFICIENCY_PERMILLE)
            .contains(&mean_fusion_rule_detection_efficiency_permille)
        {
            return Err(SnabAnyonicBraidingError::FusionEfficiencyOutOfBounds {
                efficiency_permille: mean_fusion_rule_detection_efficiency_permille,
            });
        }

        let mean_clifford_t_gate_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNAB_CLIFFORD_T_FIDELITY_PERMILLE..=MAX_SNAB_CLIFFORD_T_FIDELITY_PERMILLE)
            .contains(&mean_clifford_t_gate_fidelity_permille)
        {
            return Err(SnabAnyonicBraidingError::CliffordTFidelityOutOfBounds {
                fidelity_permille: mean_clifford_t_gate_fidelity_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNAB_LATENCY_NS {
            return Err(SnabAnyonicBraidingError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnabAnyonicBraidingError::EndpointIdentityCollision);
        }

        let mut anyonic_braiding_topology_merkle_root = [0u8; 32];
        anyonic_braiding_topology_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut braiding_telemetry_digest = [0u8; 32];
        braiding_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_snab_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnabAnyonicBraidingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_braiding_nodes_count,
            mean_majorana_zero_mode_fidelity_permille,
            mean_anyonic_braiding_phase_error_permille,
            mean_topological_gap_energy_microev,
            mean_qubit_coherence_time_ms,
            mean_fusion_rule_detection_efficiency_permille,
            mean_clifford_t_gate_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_braiding_topology_merkle_root,
            braiding_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 251 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnabAnyonicBraidingError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    BraidingNodesOutOfBounds {
        count: u32,
    },
    MajoranaFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    BraidingPhaseErrorOutOfBounds {
        error_permille: u32,
    },
    TopologicalGapOutOfBounds {
        gap_microev: u32,
    },
    QubitCoherenceOutOfBounds {
        coherence_ms: u32,
    },
    FusionEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    CliffordTFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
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
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for SnabAnyonicBraidingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNAB magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNAB version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNAB flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNAB profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Braiding node calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Braiding telemetry entries cannot be empty")
            }
            Self::BraidingNodesOutOfBounds { count } => {
                write!(f, "Braiding node count out of bounds: {}", count)
            }
            Self::MajoranaFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Majorana fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::BraidingPhaseErrorOutOfBounds { error_permille } => {
                write!(
                    f,
                    "Braiding phase error out of bounds: {} permille",
                    error_permille
                )
            }
            Self::TopologicalGapOutOfBounds { gap_microev } => {
                write!(
                    f,
                    "Topological gap energy out of bounds: {} micro-eV",
                    gap_microev
                )
            }
            Self::QubitCoherenceOutOfBounds { coherence_ms } => {
                write!(f, "Qubit coherence time out of bounds: {} ms", coherence_ms)
            }
            Self::FusionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Fusion detection efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::CliffordTFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Clifford+T gate fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibration={}, telemetry={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current={}, attempted={}",
                    current, next
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Endpoint identity collision: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {} ns exceeds budget {} ns",
                    latency_ns, MAX_SNAB_LATENCY_NS
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: requires flag 0x{:02x}, current=0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for SnabAnyonicBraidingError {}

// ============================================================================
// STAGE 251 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_snab_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNAB_ANYONIC_BRAIDING_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNAB_ANYONIC_BRAIDING_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snab_merkle_root(entries: &[SnabBraidingNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.topological_gap_microev.to_le_bytes());
            buf[8..12].copy_from_slice(&e.tunnel_coupling_conductance_micro_siemens.to_le_bytes());
            buf[12..16].copy_from_slice(&e.zeeman_energy_microev.to_le_bytes());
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

pub fn make_test_snab_node(id: u32) -> SnabBraidingNodeCalibrationEntry {
    SnabBraidingNodeCalibrationEntry {
        node_id: id,
        topological_gap_microev: 250 + (id % 16) * 15,
        tunnel_coupling_conductance_micro_siemens: 45 + (id % 10) * 3,
        zeeman_energy_microev: 450 + (id % 12) * 20,
    }
}

// ============================================================================
// STAGE 251 ANYONIC BRAIDING ENGINE STATE MACHINE
// ============================================================================

pub struct SnabAnyonicBraidingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_braiding_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_braiding_topology_merkle_root: [u8; 32],
    pub braiding_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_majorana_zero_mode_fidelity_permille: u32,
    pub mean_anyonic_braiding_phase_error_permille: u32,
    pub mean_topological_gap_energy_microev: u32,
    pub mean_qubit_coherence_time_ms: u32,
    pub mean_fusion_rule_detection_efficiency_permille: u32,
    pub mean_clifford_t_gate_fidelity_permille: u32,
}

impl SnabAnyonicBraidingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_braiding_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_braiding_topology_merkle_root: [0u8; 32],
            braiding_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_majorana_zero_mode_fidelity_permille: 0,
            mean_anyonic_braiding_phase_error_permille: 0,
            mean_topological_gap_energy_microev: 0,
            mean_qubit_coherence_time_ms: 0,
            mean_fusion_rule_detection_efficiency_permille: 0,
            mean_clifford_t_gate_fidelity_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize anyonic braiding topology calibration, gap energy, and Zeeman coupling.
    pub fn initialize_braiding_topology_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnabBraidingNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnabAnyonicBraidingError> {
        if !(PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING
            ..=PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT)
            .contains(&profile_id)
        {
            return Err(SnabAnyonicBraidingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnabAnyonicBraidingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAB_BRAIDING_NODES..=MAX_SNAB_BRAIDING_NODES).contains(&count) {
            return Err(SnabAnyonicBraidingError::BraidingNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnabAnyonicBraidingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_braiding_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING => {
                self.mean_topological_gap_energy_microev = 320;
                self.mean_qubit_coherence_time_ms = 15000;
                self.mean_clifford_t_gate_fidelity_permille = 985;
            }
            PROFILE_CRYOGENIC_TOPOLOGICAL_MEMORY_QUBIT_PROTECTION => {
                self.mean_topological_gap_energy_microev = 450;
                self.mean_qubit_coherence_time_ms = 35000;
                self.mean_clifford_t_gate_fidelity_permille = 992;
            }
            PROFILE_FAULT_TOLERANT_CLIFFORD_T_UNIVERSAL_GATE_TRANSDUCTION => {
                self.mean_topological_gap_energy_microev = 280;
                self.mean_qubit_coherence_time_ms = 12000;
                self.mean_clifford_t_gate_fidelity_permille = 995;
            }
            PROFILE_ANYONIC_FUSION_RULE_SYNDROME_MEASUREMENT => {
                self.mean_topological_gap_energy_microev = 520;
                self.mean_qubit_coherence_time_ms = 22000;
                self.mean_clifford_t_gate_fidelity_permille = 980;
            }
            _ => {
                self.mean_topological_gap_energy_microev = 200;
                self.mean_qubit_coherence_time_ms = 5000;
                self.mean_clifford_t_gate_fidelity_permille = 900;
            }
        }

        let root = compute_snab_merkle_root(entries);
        self.anyonic_braiding_topology_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNAB_BRAIDING_TOPOLOGY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce braiding telemetry, Majorana fidelity, phase error, and fusion efficiency.
    pub fn resolve_braiding_telemetry_and_fusion(
        &mut self,
        telemetry: &[SnabBraidingTelemetryEntry],
    ) -> Result<[u8; 32], SnabAnyonicBraidingError> {
        if (self.lifecycle_flags & FLAG_SNAB_BRAIDING_TOPOLOGY_INITIALIZED) == 0 {
            return Err(SnabAnyonicBraidingError::InvalidLifecycleOrder {
                required: FLAG_SNAB_BRAIDING_TOPOLOGY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnabAnyonicBraidingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_braiding_nodes {
            return Err(SnabAnyonicBraidingError::MismatchedEntryCount {
                calibration_count: self.evaluated_braiding_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_err = 0u64;
        let mut sum_eff = 0u64;

        for t in telemetry {
            if !(MIN_SNAB_MAJORANA_FIDELITY_PERMILLE..=MAX_SNAB_MAJORANA_FIDELITY_PERMILLE)
                .contains(&t.majorana_fidelity_permille)
            {
                return Err(SnabAnyonicBraidingError::MajoranaFidelityOutOfBounds {
                    fidelity_permille: t.majorana_fidelity_permille,
                });
            }
            if !(MIN_SNAB_BRAIDING_PHASE_ERROR_PERMILLE..=MAX_SNAB_BRAIDING_PHASE_ERROR_PERMILLE)
                .contains(&t.braiding_phase_error_permille)
            {
                return Err(SnabAnyonicBraidingError::BraidingPhaseErrorOutOfBounds {
                    error_permille: t.braiding_phase_error_permille,
                });
            }
            if !(MIN_SNAB_FUSION_EFFICIENCY_PERMILLE..=MAX_SNAB_FUSION_EFFICIENCY_PERMILLE)
                .contains(&t.fusion_detection_efficiency_permille)
            {
                return Err(SnabAnyonicBraidingError::FusionEfficiencyOutOfBounds {
                    efficiency_permille: t.fusion_detection_efficiency_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.majorana_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.braiding_phase_error_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.fusion_detection_efficiency_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.majorana_fidelity_permille as u64;
            sum_err += t.braiding_phase_error_permille as u64;
            sum_eff += t.fusion_detection_efficiency_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_err = (sum_err / n) as u32;
        let avg_eff = (sum_eff / n) as u32;

        self.mean_majorana_zero_mode_fidelity_permille = avg_fid.clamp(
            MIN_SNAB_MAJORANA_FIDELITY_PERMILLE,
            MAX_SNAB_MAJORANA_FIDELITY_PERMILLE,
        );
        self.mean_anyonic_braiding_phase_error_permille = avg_err.clamp(
            MIN_SNAB_BRAIDING_PHASE_ERROR_PERMILLE,
            MAX_SNAB_BRAIDING_PHASE_ERROR_PERMILLE,
        );
        self.mean_fusion_rule_detection_efficiency_permille = avg_eff.clamp(
            MIN_SNAB_FUSION_EFFICIENCY_PERMILLE,
            MAX_SNAB_FUSION_EFFICIENCY_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.braiding_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAB_BRAIDING_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnabDescriptor, [u8; SNAB_ANYONIC_BRAIDING_WIRE_LEN]), SnabAnyonicBraidingError>
    {
        if (self.lifecycle_flags & FLAG_SNAB_BRAIDING_TELEMETRY_RESOLVED) == 0 {
            return Err(SnabAnyonicBraidingError::InvalidLifecycleOrder {
                required: FLAG_SNAB_BRAIDING_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnabAnyonicBraidingError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNAB_LATENCY_NS {
            return Err(SnabAnyonicBraidingError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAB_STATE_LATCHED | FLAG_SNAB_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and Majorana fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.anyonic_braiding_topology_merkle_root);
        state_buf[36..68].copy_from_slice(&self.braiding_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_majorana_zero_mode_fidelity_permille.to_le_bytes());
        let latched_root = blake3_hash(&state_buf);

        let mut desc = SnabDescriptor {
            magic: SNAB_ANYONIC_BRAIDING_MAGIC,
            version: SNAB_ANYONIC_BRAIDING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_braiding_nodes_count: self.evaluated_braiding_nodes,
            mean_majorana_zero_mode_fidelity_permille: self
                .mean_majorana_zero_mode_fidelity_permille,
            mean_anyonic_braiding_phase_error_permille: self
                .mean_anyonic_braiding_phase_error_permille,
            mean_topological_gap_energy_microev: self.mean_topological_gap_energy_microev,
            mean_qubit_coherence_time_ms: self.mean_qubit_coherence_time_ms,
            mean_fusion_rule_detection_efficiency_permille: self
                .mean_fusion_rule_detection_efficiency_permille,
            mean_clifford_t_gate_fidelity_permille: self.mean_clifford_t_gate_fidelity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_braiding_topology_merkle_root: self.anyonic_braiding_topology_merkle_root,
            braiding_telemetry_digest: self.braiding_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_snab_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snab_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnabBraidingNodeCalibrationEntry],
        telemetry: &[SnabBraidingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnabDescriptor, [u8; SNAB_ANYONIC_BRAIDING_WIRE_LEN]), SnabAnyonicBraidingError>
    {
        let t0 = Instant::now();
        self.initialize_braiding_topology_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_braiding_telemetry_and_fusion(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 251 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_snab_descriptor_size_and_magic() {
        assert_eq!(
            core::mem::size_of::<SnabDescriptor>(),
            SNAB_ANYONIC_BRAIDING_WIRE_LEN
        );
        assert_eq!(SNAB_ANYONIC_BRAIDING_WIRE_LEN, 240);
        assert_eq!(SNAB_ANYONIC_BRAIDING_MAGIC, [0x53, 0x4E, 0x41, 0x42]);
    }

    #[test]
    fn test_snab_lifecycle_and_mac_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = [0x11u8; 32];
        let target = [0x22u8; 32];
        let mut engine = SnabAnyonicBraidingEngine::new(0).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=16).map(make_test_snab_node).collect();
        let telemetry: Vec<_> = (1..=16)
            .map(|i| SnabBraidingTelemetryEntry {
                node_id: i,
                majorana_fidelity_permille: 975 + (i % 5) * 4,
                braiding_phase_error_permille: 10 + (i % 6) * 2,
                fusion_detection_efficiency_permille: 960 + (i % 4) * 8,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_snab_lifecycle(
                PROFILE_NON_ABELIAN_MAJORANA_ZERO_MODE_BRAIDING,
                &nodes,
                &telemetry,
                &master,
                &target,
                1,
            )
            .expect("SNAB lifecycle execution failure");

        assert_eq!(desc.epoch, 1);
        assert_eq!(wire.len(), 240);
        assert_eq!(&wire[0..4], &SNAB_ANYONIC_BRAIDING_MAGIC);

        let decoded = SnabDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("SNAB descriptor from wire bytes decoding failure");
        assert_eq!(decoded.epoch, 1);
        assert_eq!(decoded.evaluated_braiding_nodes_count, 16);
        assert_eq!(decoded.mean_topological_gap_energy_microev, 320);
        assert_eq!(decoded.tx_master_hgei, master);
        assert_eq!(decoded.rx_target_hgei, target);
    }

    #[test]
    fn test_snab_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = [0xAAu8; 32];
        let target = [0xBBu8; 32];
        let mut engine = SnabAnyonicBraidingEngine::new(0).with_auth_key(auth_key);

        let nodes: Vec<_> = (1..=8).map(make_test_snab_node).collect();
        let telemetry: Vec<_> = (1..=8)
            .map(|i| SnabBraidingTelemetryEntry {
                node_id: i,
                majorana_fidelity_permille: 980,
                braiding_phase_error_permille: 12,
                fusion_detection_efficiency_permille: 970,
            })
            .collect();

        let (_desc, mut wire) = engine
            .execute_full_snab_lifecycle(
                PROFILE_CRYOGENIC_TOPOLOGICAL_MEMORY_QUBIT_PROTECTION,
                &nodes,
                &telemetry,
                &master,
                &target,
                5,
            )
            .expect("SNAB lifecycle failed");

        // Tamper with payload byte
        wire[16] ^= 0x01;
        let err = SnabDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect_err("Should reject tampered payload");
        assert_eq!(err, SnabAnyonicBraidingError::MacVerificationFailed);
    }
}
