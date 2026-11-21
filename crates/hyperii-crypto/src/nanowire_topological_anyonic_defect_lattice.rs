#![forbid(unsafe_code)]
//! # Stage 255: Cryogenic Superconducting Nanowire Topological Anyonic Defect Lattice & Homological Quantum Memory Preservation Engine (`SNAD`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-486: Cryogenic Superconducting Nanowire Topological Anyonic Defect Lattice & Homological Quantum Memory Preservation Engine (Stage 255)
//!
//! Conformance: CONF-237 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 255 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNAD" (0x53, 0x4E, 0x41, 0x44).
pub const SNAD_DEFECT_LATTICE_MAGIC: [u8; 4] = [0x53, 0x4E, 0x41, 0x44];

/// Current Protocol Version for Stage 255.
pub const SNAD_DEFECT_LATTICE_VERSION: u8 = 1;

/// Canonical wire length for Stage 255: strictly 240 bytes.
pub const SNAD_DEFECT_LATTICE_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNAD_DEFECT_LATTICE_STR: &str = "HYPERII-V3-SNAD-DEFECT-LATTICE-V1";

// ============================================================================
// STAGE 255 PROFILES
// ============================================================================

/// Profile 1: Homological Topological Defect Braiding Engine.
pub const PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING: u16 = 1;

/// Profile 2: Majorana Twist Defect Preservation Fabric.
pub const PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION: u16 = 2;

/// Profile 3: Cryogenic Lattice Surgery Computation Engine.
pub const PROFILE_CRYOGENIC_LATTICE_SURGERY_COMPUTATION: u16 = 3;

/// Profile 4: Fault-Tolerant Syndrome Extraction Code Engine.
pub const PROFILE_FAULT_TOLERANT_SYNDROME_EXTRACTION_CODE: u16 = 4;

// ============================================================================
// STAGE 255 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNAD_DEFECT_LATTICE_INITIALIZED: u8 = 0x01;
pub const FLAG_SNAD_DEFECT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNAD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNAD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNAD_STAGES: u8 = FLAG_SNAD_DEFECT_LATTICE_INITIALIZED
    | FLAG_SNAD_DEFECT_TELEMETRY_RESOLVED
    | FLAG_SNAD_STATE_LATCHED
    | FLAG_SNAD_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 255 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNAD_DEFECT_NODES: u32 = 1;
pub const MAX_SNAD_DEFECT_NODES: u32 = 1024;
pub const MIN_SNAD_DEFECT_PRESERVATION_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_SNAD_DEFECT_PRESERVATION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAD_SYNDROME_MEASUREMENT_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAD_SYNDROME_MEASUREMENT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNAD_PINNING_POTENTIAL_MICROEV: u32 = 50;
pub const MAX_SNAD_PINNING_POTENTIAL_MICROEV: u32 = 5000;
pub const MIN_SNAD_TWIST_COHERENCE_MS: u32 = 100;
pub const MAX_SNAD_TWIST_COHERENCE_MS: u32 = 50000;
pub const MIN_SNAD_HOMOLOGICAL_DISTANCE: u32 = 3;
pub const MAX_SNAD_HOMOLOGICAL_DISTANCE: u32 = 127;
pub const MIN_SNAD_LEAKAGE_SUPPRESSION_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNAD_LEAKAGE_SUPPRESSION_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNAD_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single anyonic defect lattice node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnadDefectCalibrationEntry {
    pub node_id: u32,
    pub defect_pinning_potential_microev: u32,
    pub twist_defect_coherence_ms: u32,
    pub homological_code_distance: u32,
}

/// Telemetry entry for defect preservation, syndrome measurement, and leakage suppression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnadDefectTelemetryEntry {
    pub node_id: u32,
    pub defect_preservation_fidelity_permille: u32,
    pub syndrome_measurement_fidelity_permille: u32,
    pub leakage_suppression_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 255 SNAD Defect Lattice Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnadDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_defect_nodes_count: u32,
    pub mean_defect_preservation_fidelity_permille: u32,
    pub mean_syndrome_measurement_fidelity_permille: u32,
    pub mean_defect_pinning_potential_microev: u32,
    pub mean_twist_defect_coherence_ms: u32,
    pub mean_homological_distance: u32,
    pub mean_leakage_suppression_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_defect_lattice_merkle_root: [u8; 32],
    pub defect_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SnadDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNAD_DEFECT_LATTICE_WIRE_LEN] {
        let mut bytes = [0u8; SNAD_DEFECT_LATTICE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_defect_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_defect_preservation_fidelity_permille
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_syndrome_measurement_fidelity_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(&self.mean_defect_pinning_potential_microev.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_twist_defect_coherence_ms.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_homological_distance.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_leakage_suppression_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.anyonic_defect_lattice_merkle_root);
        bytes[144..176].copy_from_slice(&self.defect_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnadAnyonicDefectError> {
        if bytes.len() != SNAD_DEFECT_LATTICE_WIRE_LEN {
            return Err(SnadAnyonicDefectError::InvalidWireLength {
                expected: SNAD_DEFECT_LATTICE_WIRE_LEN,
                found: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNAD_DEFECT_LATTICE_MAGIC {
            return Err(SnadAnyonicDefectError::InvalidMagic {
                expected: SNAD_DEFECT_LATTICE_MAGIC,
                found: magic,
            });
        }

        let version = bytes[4];
        if version != SNAD_DEFECT_LATTICE_VERSION {
            return Err(SnadAnyonicDefectError::UnsupportedVersion {
                expected: SNAD_DEFECT_LATTICE_VERSION,
                found: version,
            });
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_SNAD_STAGES) != FLAG_ALL_SNAD_STAGES {
            return Err(SnadAnyonicDefectError::IncompleteLifecycleFlags {
                flags,
                expected: FLAG_ALL_SNAD_STAGES,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SnadAnyonicDefectError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_defect_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_defect_preservation_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_syndrome_measurement_fidelity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_defect_pinning_potential_microev =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_twist_defect_coherence_ms =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_homological_distance =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_leakage_suppression_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_SNAD_LATENCY_NS {
            return Err(SnadAnyonicDefectError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SnadAnyonicDefectError::EndpointIdentityCollision);
        }

        let mut anyonic_defect_lattice_merkle_root = [0u8; 32];
        anyonic_defect_lattice_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut defect_telemetry_digest = [0u8; 32];
        defect_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_snad_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SnadAnyonicDefectError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_defect_nodes_count,
            mean_defect_preservation_fidelity_permille,
            mean_syndrome_measurement_fidelity_permille,
            mean_defect_pinning_potential_microev,
            mean_twist_defect_coherence_ms,
            mean_homological_distance,
            mean_leakage_suppression_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            anyonic_defect_lattice_merkle_root,
            defect_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// Compile-time assertion: SnadDescriptor must be strictly 240 bytes.
const _: () = assert!(core::mem::size_of::<SnadDescriptor>() == SNAD_DEFECT_LATTICE_WIRE_LEN);

// ============================================================================
// STAGE 255 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_snad_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNAD_DEFECT_LATTICE_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNAD_DEFECT_LATTICE_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snad_merkle_root(entries: &[SnadDefectCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.defect_pinning_potential_microev.to_le_bytes());
            buf[8..12].copy_from_slice(&e.twist_defect_coherence_ms.to_le_bytes());
            buf[12..16].copy_from_slice(&e.homological_code_distance.to_le_bytes());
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

pub fn make_test_snad_node(id: u32) -> SnadDefectCalibrationEntry {
    SnadDefectCalibrationEntry {
        node_id: id,
        defect_pinning_potential_microev: 280 + (id % 16) * 15,
        twist_defect_coherence_ms: 18000 + (id % 10) * 1200,
        homological_code_distance: 7 + (id % 4) * 2,
    }
}

// ============================================================================
// STAGE 255 ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnadAnyonicDefectError {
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
    DefectNodesOutOfBounds {
        count: u32,
    },
    InvalidNodeId {
        node_id: u32,
    },
    PinningPotentialOutOfBounds {
        potential_microev: u32,
    },
    TwistCoherenceOutOfBounds {
        coherence_ms: u32,
    },
    DefectPreservationFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SyndromeMeasurementFidelityOutOfBounds {
        fidelity_permille: u32,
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

impl fmt::Display for SnadAnyonicDefectError {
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
            Self::DefectNodesOutOfBounds { count } => {
                write!(f, "Defect nodes count {count} out of bounds")
            }
            Self::InvalidNodeId { node_id } => {
                write!(f, "Invalid node ID: {node_id}")
            }
            Self::PinningPotentialOutOfBounds { potential_microev } => {
                write!(
                    f,
                    "Defect pinning potential {potential_microev} µeV out of bounds"
                )
            }
            Self::TwistCoherenceOutOfBounds { coherence_ms } => {
                write!(f, "Twist defect coherence {coherence_ms} ms out of bounds")
            }
            Self::DefectPreservationFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Defect preservation fidelity {fidelity_permille} out of bounds"
                )
            }
            Self::SyndromeMeasurementFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Syndrome measurement fidelity {fidelity_permille} out of bounds"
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

impl std::error::Error for SnadAnyonicDefectError {}

// ============================================================================
// STAGE 255 ENGINE IMPLEMENTATION
// ============================================================================

/// Cryogenic Superconducting Nanowire Topological Anyonic Defect Lattice & Homological Quantum Memory Preservation Engine.
#[derive(Debug, Clone)]
pub struct SnadAnyonicDefectLatticeEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_defect_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub anyonic_defect_lattice_merkle_root: [u8; 32],
    pub defect_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_defect_preservation_fidelity_permille: u32,
    pub mean_syndrome_measurement_fidelity_permille: u32,
    pub mean_defect_pinning_potential_microev: u32,
    pub mean_twist_defect_coherence_ms: u32,
    pub mean_homological_distance: u32,
    pub mean_leakage_suppression_permille: u32,
}

impl SnadAnyonicDefectLatticeEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING,
            evaluated_defect_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            anyonic_defect_lattice_merkle_root: [0u8; 32],
            defect_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_defect_preservation_fidelity_permille: 975,
            mean_syndrome_measurement_fidelity_permille: 960,
            mean_defect_pinning_potential_microev: 350,
            mean_twist_defect_coherence_ms: 25000,
            mean_homological_distance: 9,
            mean_leakage_suppression_permille: 980,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize anyonic defect lattice and homological code calibration.
    pub fn initialize_defect_lattice_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnadDefectCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnadAnyonicDefectError> {
        if !(PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING
            ..=PROFILE_FAULT_TOLERANT_SYNDROME_EXTRACTION_CODE)
            .contains(&profile_id)
        {
            return Err(SnadAnyonicDefectError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnadAnyonicDefectError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNAD_DEFECT_NODES..=MAX_SNAD_DEFECT_NODES).contains(&count) {
            return Err(SnadAnyonicDefectError::DefectNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnadAnyonicDefectError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_defect_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let mut sum_pinning = 0u64;
        let mut sum_twist = 0u64;
        let mut sum_dist = 0u64;

        for e in entries {
            if e.node_id == 0 {
                return Err(SnadAnyonicDefectError::InvalidNodeId { node_id: e.node_id });
            }
            if !(MIN_SNAD_PINNING_POTENTIAL_MICROEV..=MAX_SNAD_PINNING_POTENTIAL_MICROEV)
                .contains(&e.defect_pinning_potential_microev)
            {
                return Err(SnadAnyonicDefectError::PinningPotentialOutOfBounds {
                    potential_microev: e.defect_pinning_potential_microev,
                });
            }
            if !(MIN_SNAD_TWIST_COHERENCE_MS..=MAX_SNAD_TWIST_COHERENCE_MS)
                .contains(&e.twist_defect_coherence_ms)
            {
                return Err(SnadAnyonicDefectError::TwistCoherenceOutOfBounds {
                    coherence_ms: e.twist_defect_coherence_ms,
                });
            }

            sum_pinning += e.defect_pinning_potential_microev as u64;
            sum_twist += e.twist_defect_coherence_ms as u64;
            sum_dist += e.homological_code_distance as u64;
        }

        let n = entries.len() as u64;
        self.mean_defect_pinning_potential_microev = (sum_pinning / n) as u32;
        self.mean_twist_defect_coherence_ms = (sum_twist / n) as u32;
        self.mean_homological_distance = (sum_dist / n) as u32;

        match profile_id {
            PROFILE_HOMOLOGICAL_TOPOLOGICAL_DEFECT_BRAIDING => {
                self.mean_leakage_suppression_permille = 965;
            }
            PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION => {
                self.mean_leakage_suppression_permille = 985;
            }
            PROFILE_CRYOGENIC_LATTICE_SURGERY_COMPUTATION => {
                self.mean_leakage_suppression_permille = 975;
            }
            PROFILE_FAULT_TOLERANT_SYNDROME_EXTRACTION_CODE => {
                self.mean_leakage_suppression_permille = 992;
            }
            _ => {
                self.mean_leakage_suppression_permille = 900;
            }
        }

        let root = compute_snad_merkle_root(entries);
        self.anyonic_defect_lattice_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNAD_DEFECT_LATTICE_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce defect telemetry and syndrome measurement resolution.
    pub fn resolve_defect_telemetry_and_syndrome(
        &mut self,
        telemetry: &[SnadDefectTelemetryEntry],
    ) -> Result<[u8; 32], SnadAnyonicDefectError> {
        if (self.lifecycle_flags & FLAG_SNAD_DEFECT_LATTICE_INITIALIZED) == 0 {
            return Err(SnadAnyonicDefectError::InvalidLifecycleOrder {
                required: FLAG_SNAD_DEFECT_LATTICE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnadAnyonicDefectError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_defect_nodes {
            return Err(SnadAnyonicDefectError::MismatchedEntryCount {
                calibration_count: self.evaluated_defect_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_pres = 0u64;
        let mut sum_syn = 0u64;

        for t in telemetry {
            if t.node_id == 0 {
                return Err(SnadAnyonicDefectError::InvalidNodeId { node_id: t.node_id });
            }
            if !(MIN_SNAD_DEFECT_PRESERVATION_FIDELITY_PERMILLE
                ..=MAX_SNAD_DEFECT_PRESERVATION_FIDELITY_PERMILLE)
                .contains(&t.defect_preservation_fidelity_permille)
            {
                return Err(
                    SnadAnyonicDefectError::DefectPreservationFidelityOutOfBounds {
                        fidelity_permille: t.defect_preservation_fidelity_permille,
                    },
                );
            }
            if !(MIN_SNAD_SYNDROME_MEASUREMENT_FIDELITY_PERMILLE
                ..=MAX_SNAD_SYNDROME_MEASUREMENT_FIDELITY_PERMILLE)
                .contains(&t.syndrome_measurement_fidelity_permille)
            {
                return Err(
                    SnadAnyonicDefectError::SyndromeMeasurementFidelityOutOfBounds {
                        fidelity_permille: t.syndrome_measurement_fidelity_permille,
                    },
                );
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.defect_preservation_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.syndrome_measurement_fidelity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.leakage_suppression_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_pres += t.defect_preservation_fidelity_permille as u64;
            sum_syn += t.syndrome_measurement_fidelity_permille as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_defect_preservation_fidelity_permille = (sum_pres / n) as u32;
        self.mean_syndrome_measurement_fidelity_permille = (sum_syn / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.defect_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNAD_DEFECT_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnadDescriptor, [u8; SNAD_DEFECT_LATTICE_WIRE_LEN]), SnadAnyonicDefectError> {
        if (self.lifecycle_flags & FLAG_SNAD_DEFECT_TELEMETRY_RESOLVED) == 0 {
            return Err(SnadAnyonicDefectError::InvalidLifecycleOrder {
                required: FLAG_SNAD_DEFECT_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnadAnyonicDefectError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNAD_LATENCY_NS {
            return Err(SnadAnyonicDefectError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNAD_STATE_LATCHED | FLAG_SNAD_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and preservation fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.anyonic_defect_lattice_merkle_root);
        state_buf[36..68].copy_from_slice(&self.defect_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(
            &self
                .mean_defect_preservation_fidelity_permille
                .to_le_bytes(),
        );
        let latched_root = blake3_hash(&state_buf);

        let mut desc = SnadDescriptor {
            magic: SNAD_DEFECT_LATTICE_MAGIC,
            version: SNAD_DEFECT_LATTICE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_defect_nodes_count: self.evaluated_defect_nodes,
            mean_defect_preservation_fidelity_permille: self
                .mean_defect_preservation_fidelity_permille,
            mean_syndrome_measurement_fidelity_permille: self
                .mean_syndrome_measurement_fidelity_permille,
            mean_defect_pinning_potential_microev: self.mean_defect_pinning_potential_microev,
            mean_twist_defect_coherence_ms: self.mean_twist_defect_coherence_ms,
            mean_homological_distance: self.mean_homological_distance,
            mean_leakage_suppression_permille: self.mean_leakage_suppression_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            anyonic_defect_lattice_merkle_root: self.anyonic_defect_lattice_merkle_root,
            defect_telemetry_digest: self.defect_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_snad_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_snad_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[SnadDefectCalibrationEntry],
        telemetry: &[SnadDefectTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(SnadDescriptor, [u8; SNAD_DEFECT_LATTICE_WIRE_LEN]), SnadAnyonicDefectError> {
        let t0 = Instant::now();
        self.initialize_defect_lattice_and_calibration(profile_id, entries, tx_master, rx_target)?;
        self.resolve_defect_telemetry_and_syndrome(telemetry)?;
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

    fn sample_calibrations(count: usize) -> Vec<SnadDefectCalibrationEntry> {
        (0..count)
            .map(|i| make_test_snad_node(i as u32 + 1))
            .collect()
    }

    fn sample_telemetries(count: usize) -> Vec<SnadDefectTelemetryEntry> {
        (0..count)
            .map(|i| SnadDefectTelemetryEntry {
                node_id: i as u32 + 1,
                defect_preservation_fidelity_permille: 970 + (i as u32 % 5) * 5,
                syndrome_measurement_fidelity_permille: 950 + (i as u32 % 6) * 6,
                leakage_suppression_permille: 940 + (i as u32 % 8) * 6,
            })
            .collect()
    }

    #[test]
    fn test_snad_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<SnadDescriptor>(),
            SNAD_DEFECT_LATTICE_WIRE_LEN
        );
        assert_eq!(SNAD_DEFECT_LATTICE_WIRE_LEN, 240);
    }

    #[test]
    fn test_snad_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x42u8; 32];
        let mut engine = SnadAnyonicDefectLatticeEngine::new(0).with_auth_key(auth_key);
        let calibs = sample_calibrations(8);
        let telems = sample_telemetries(8);
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_snad_lifecycle(
                PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION,
                &calibs,
                &telems,
                &tx,
                &rx,
                1,
            )
            .expect("SNAD lifecycle failed");

        assert_eq!(desc.magic, SNAD_DEFECT_LATTICE_MAGIC);
        assert_eq!(desc.version, SNAD_DEFECT_LATTICE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNAD_STAGES);
        assert_eq!(desc.profile_id, PROFILE_MAJORANA_TWIST_DEFECT_PRESERVATION);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_defect_nodes_count, 8);
        assert_eq!(wire.len(), SNAD_DEFECT_LATTICE_WIRE_LEN);

        let decoded = SnadDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("SNAD wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_snad_tamper_rejection() {
        let auth_key = [0x77u8; 32];
        let mut engine = SnadAnyonicDefectLatticeEngine::new(10).with_auth_key(auth_key);
        let calibs = sample_calibrations(4);
        let telems = sample_telemetries(4);
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let (_desc, mut wire) = engine
            .execute_full_snad_lifecycle(
                PROFILE_CRYOGENIC_LATTICE_SURGERY_COMPUTATION,
                &calibs,
                &telems,
                &tx,
                &rx,
                11,
            )
            .expect("SNAD lifecycle failed");

        // Tampering at offset 16 (metrics)
        wire[16] ^= 0xFF;
        let res = SnadDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(matches!(
            res,
            Err(SnadAnyonicDefectError::MacVerificationFailed)
        ));
    }
}
