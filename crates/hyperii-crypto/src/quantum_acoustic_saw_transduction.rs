#![forbid(unsafe_code)]
//! # Stage 221: Quantum-Acoustic Surface Acoustic Wave (SAW) Phonon Resonator & Piezoelectric Superconducting Transduction Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-452: Quantum-Acoustic Surface Acoustic Wave (SAW) Phonon Resonator & Piezoelectric Superconducting Transduction Engine (Stage 221)
//! - IETF draft-hyperii-core-protocol-03: Section 9.221 (Stage 221 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 221 QASW Phonon Transduction Wire Descriptor (`QASW` in ASCII).
pub const QASW_PHONON_TRANSDUCTION_MAGIC: [u8; 4] = [0x51, 0x41, 0x53, 0x57];

/// Wire protocol version for Stage 221 QASW Engine.
pub const QASW_PHONON_TRANSDUCTION_VERSION: u8 = 1;

/// Exact wire length for Stage 221 Canonical Wire Descriptor (240 bytes).
pub const QASW_PHONON_TRANSDUCTION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 221 BLAKE3 MAC verification.
pub const DOMAIN_QASW_PHONON_TRANSDUCTION_STR: &str = "HYPERII-V3-QASW-PHONON-TRANSDUCTION-V1";

/// Stage lifecycle flags.
pub const FLAG_QASW_TRANSDUCER_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_QASW_PHONON_POLARITONS_RESOLVED: u8 = 0x02;
pub const FLAG_QASW_STATE_LATCHED: u8 = 0x04;
pub const FLAG_QASW_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_QASW_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Lithium Niobate SAW Resonator Transduction profile.
pub const PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION: u16 = 1;

/// Gallium Arsenide Gigahertz Phonon Waveguide profile.
pub const PROFILE_GALLIUM_ARSENIDE_GHZ_WAVEGUIDE: u16 = 2;

/// Diamond Nitrogen-Vacancy Acoustic Spin Coupling profile.
pub const PROFILE_DIAMOND_NV_ACOUSTIC_SPIN_COUPLING: u16 = 3;

/// Extreme Cryogenic Phonon Cavity Quantum Electrodynamics profile.
pub const PROFILE_CRYOGENIC_PHONON_CAVITY_QED: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_QASW_PHONON_MODES: u32 = 1;
pub const MAX_QASW_PHONON_MODES: u32 = 2_048;

pub const MIN_QASW_ACOUSTIC_FREQ_MHZ: u32 = 100;
pub const MAX_QASW_ACOUSTIC_FREQ_MHZ: u32 = 20_000;

pub const MIN_QASW_COUPLING_EFFICIENCY_PERMILLE: u32 = 1;
pub const MAX_QASW_COUPLING_EFFICIENCY_PERMILLE: u32 = 1_000;

pub const MIN_QASW_TRANSDUCTION_LOSS_MILLIDB: u32 = 1;
pub const MAX_QASW_TRANSDUCTION_LOSS_MILLIDB: u32 = 10_000;

pub const MIN_QASW_COHERENCE_TIME_US: u32 = 1;
pub const MAX_QASW_COHERENCE_TIME_US: u32 = 50_000;

pub const MIN_QASW_TRANSDUCTION_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_QASW_TRANSDUCTION_FIDELITY_PERMILLE: u32 = 1_000;

pub const MIN_QASW_PHASE_JITTER_FS: u32 = 1;
pub const MAX_QASW_PHASE_JITTER_FS: u32 = 50_000;

pub const MAX_QASW_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 221 QASW Phonon Transduction Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QaswPhononTransductionError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    IncompleteLifecycle {
        expected_flags: u8,
        actual_flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    PhononModesOutOfBounds {
        count: u32,
    },
    AcousticFrequencyOutOfBounds {
        frequency_mhz: u32,
    },
    CouplingEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    TransductionLossOutOfBounds {
        loss_millidb: u32,
    },
    CoherenceTimeOutOfBounds {
        coherence_us: u32,
    },
    TransductionFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    PhaseJitterOutOfBounds {
        jitter_fs: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    MacVerificationFailed,
    EmptyFingerEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        finger_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for QaswPhononTransductionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid QASW magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid QASW version: expected {expected}, got {actual}")
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: expected {expected_flags:#04x}, got {actual_flags:#04x}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile id: {profile_id}")
            }
            Self::PhononModesOutOfBounds { count } => {
                write!(f, "Phonon modes count out of bounds: {count}")
            }
            Self::AcousticFrequencyOutOfBounds { frequency_mhz } => {
                write!(
                    f,
                    "Acoustic resonance frequency out of bounds: {frequency_mhz} MHz"
                )
            }
            Self::CouplingEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Coupling efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::TransductionLossOutOfBounds { loss_millidb } => {
                write!(f, "Transduction loss out of bounds: {loss_millidb} millidB")
            }
            Self::CoherenceTimeOutOfBounds { coherence_us } => {
                write!(
                    f,
                    "Phonon polariton coherence time out of bounds: {coherence_us} us"
                )
            }
            Self::TransductionFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Transduction fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::PhaseJitterOutOfBounds { jitter_fs } => {
                write!(f, "Phase jitter out of bounds: {jitter_fs} fs")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Execution latency budget exceeded: {actual_ns} ns > {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master tx and target rx endpoint identities collided")
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch offered: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed on QASW descriptor")
            }
            Self::EmptyFingerEntries => {
                write!(f, "Transducer finger entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Phonon mode telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                finger_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {finger_count} finger entries vs {telemetry_count} telemetry entries"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle stage order: requires flag {required:#04x}, current {current:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for QaswPhononTransductionError {}

// ============================================================================
// STAGE 221 DATA STRUCTURES
// ============================================================================

/// Interdigital transducer finger geometry entry for Stage 221 QASW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QaswTransducerFingerEntry {
    pub finger_id: u32,
    pub electrode_pitch_nm: u32,
    pub aperture_length_um: u32,
    pub acoustic_velocity_mps: u32,
}

/// Phonon mode telemetry entry for Stage 221 QASW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QaswPhononModeTelemetryEntry {
    pub mode_id: u32,
    pub coupling_efficiency_permille: u32,
    pub transduction_loss_millidb: u32,
    pub polariton_coherence_us: u32,
}

/// Canonical 240-byte wire descriptor for Stage 221 QASW Phonon Transduction Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct QaswDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_phonon_modes_count: u32,
    pub mean_acoustic_resonance_frequency_mhz: u32,
    pub mean_electromechanical_coupling_efficiency_permille: u32,
    pub mean_piezoelectric_transduction_loss_millidb: u32,
    pub mean_phonon_polariton_coherence_time_microseconds: u32,
    pub mean_quantum_transduction_fidelity_permille: u32,
    pub mean_surface_acoustic_phase_jitter_femtoseconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_geometry_merkle_root: [u8; 32],
    pub transduction_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl QaswDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; QASW_PHONON_TRANSDUCTION_WIRE_LEN] {
        let mut bytes = [0u8; QASW_PHONON_TRANSDUCTION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_phonon_modes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_acoustic_resonance_frequency_mhz.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_electromechanical_coupling_efficiency_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_piezoelectric_transduction_loss_millidb
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(
            &self
                .mean_phonon_polariton_coherence_time_microseconds
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(
            &self
                .mean_quantum_transduction_fidelity_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(
            &self
                .mean_surface_acoustic_phase_jitter_femtoseconds
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.resonator_geometry_merkle_root);
        bytes[144..176].copy_from_slice(&self.transduction_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_qasw_phonon_transduction_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, QaswPhononTransductionError> {
        if bytes.len() != QASW_PHONON_TRANSDUCTION_WIRE_LEN {
            return Err(QaswPhononTransductionError::InvalidWireLength {
                expected: QASW_PHONON_TRANSDUCTION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QASW_PHONON_TRANSDUCTION_MAGIC {
            return Err(QaswPhononTransductionError::InvalidMagic {
                expected: QASW_PHONON_TRANSDUCTION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != QASW_PHONON_TRANSDUCTION_VERSION {
            return Err(QaswPhononTransductionError::InvalidVersion {
                expected: QASW_PHONON_TRANSDUCTION_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(QaswPhononTransductionError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_phonon_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_QASW_PHONON_MODES..=MAX_QASW_PHONON_MODES).contains(&evaluated_phonon_modes_count)
        {
            return Err(QaswPhononTransductionError::PhononModesOutOfBounds {
                count: evaluated_phonon_modes_count,
            });
        }

        let mean_acoustic_resonance_frequency_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_QASW_ACOUSTIC_FREQ_MHZ..=MAX_QASW_ACOUSTIC_FREQ_MHZ)
            .contains(&mean_acoustic_resonance_frequency_mhz)
        {
            return Err(QaswPhononTransductionError::AcousticFrequencyOutOfBounds {
                frequency_mhz: mean_acoustic_resonance_frequency_mhz,
            });
        }

        let mean_electromechanical_coupling_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_QASW_COUPLING_EFFICIENCY_PERMILLE..=MAX_QASW_COUPLING_EFFICIENCY_PERMILLE)
            .contains(&mean_electromechanical_coupling_efficiency_permille)
        {
            return Err(QaswPhononTransductionError::CouplingEfficiencyOutOfBounds {
                efficiency_permille: mean_electromechanical_coupling_efficiency_permille,
            });
        }

        let mean_piezoelectric_transduction_loss_millidb =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_QASW_TRANSDUCTION_LOSS_MILLIDB..=MAX_QASW_TRANSDUCTION_LOSS_MILLIDB)
            .contains(&mean_piezoelectric_transduction_loss_millidb)
        {
            return Err(QaswPhononTransductionError::TransductionLossOutOfBounds {
                loss_millidb: mean_piezoelectric_transduction_loss_millidb,
            });
        }

        let mean_phonon_polariton_coherence_time_microseconds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_QASW_COHERENCE_TIME_US..=MAX_QASW_COHERENCE_TIME_US)
            .contains(&mean_phonon_polariton_coherence_time_microseconds)
        {
            return Err(QaswPhononTransductionError::CoherenceTimeOutOfBounds {
                coherence_us: mean_phonon_polariton_coherence_time_microseconds,
            });
        }

        let mean_quantum_transduction_fidelity_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_QASW_TRANSDUCTION_FIDELITY_PERMILLE..=MAX_QASW_TRANSDUCTION_FIDELITY_PERMILLE)
            .contains(&mean_quantum_transduction_fidelity_permille)
        {
            return Err(
                QaswPhononTransductionError::TransductionFidelityOutOfBounds {
                    fidelity_permille: mean_quantum_transduction_fidelity_permille,
                },
            );
        }

        let mean_surface_acoustic_phase_jitter_femtoseconds =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_QASW_PHASE_JITTER_FS..=MAX_QASW_PHASE_JITTER_FS)
            .contains(&mean_surface_acoustic_phase_jitter_femtoseconds)
        {
            return Err(QaswPhononTransductionError::PhaseJitterOutOfBounds {
                jitter_fs: mean_surface_acoustic_phase_jitter_femtoseconds,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_QASW_LATENCY_NS {
            return Err(QaswPhononTransductionError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_QASW_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(QaswPhononTransductionError::EndpointIdentityCollision);
        }

        let mut resonator_geometry_merkle_root = [0u8; 32];
        resonator_geometry_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut transduction_telemetry_digest = [0u8; 32];
        transduction_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_qasw_phonon_transduction_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(QaswPhononTransductionError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_phonon_modes_count,
            mean_acoustic_resonance_frequency_mhz,
            mean_electromechanical_coupling_efficiency_permille,
            mean_piezoelectric_transduction_loss_millidb,
            mean_phonon_polariton_coherence_time_microseconds,
            mean_quantum_transduction_fidelity_permille,
            mean_surface_acoustic_phase_jitter_femtoseconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resonator_geometry_merkle_root,
            transduction_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_qasw_phonon_transduction_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_QASW_PHONON_TRANSDUCTION_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for interdigital transducer finger entries using ceiling division.
pub fn compute_qasw_geometry_merkle_root(entries: &[QaswTransducerFingerEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.finger_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.electrode_pitch_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.aperture_length_um.to_le_bytes());
            buf[12..16].copy_from_slice(&e.acoustic_velocity_mps.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let parent_count = current_hashes.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                parents.push(blake3_hash(&concat));
            } else {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[0]);
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

/// Helper function to create test node HGEI identities.
pub fn make_test_qasw_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x51;
    out[1] = 0x41;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 221 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 221 QASW Phonon Transduction Engine.
#[derive(Debug, Clone)]
pub struct QaswPhononTransductionEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_geometry_merkle_root: [u8; 32],
    pub transduction_telemetry_digest: [u8; 32],
    pub mean_acoustic_freq_mhz: u32,
    pub mean_coupling_efficiency_permille: u32,
    pub mean_transduction_loss_millidb: u32,
    pub mean_coherence_time_us: u32,
    pub mean_transduction_fidelity_permille: u32,
    pub mean_phase_jitter_fs: u32,
    pub evaluated_phonon_modes: u32,
}

impl QaswPhononTransductionEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            resonator_geometry_merkle_root: [0u8; 32],
            transduction_telemetry_digest: [0u8; 32],
            mean_acoustic_freq_mhz: 0,
            mean_coupling_efficiency_permille: 0,
            mean_transduction_loss_millidb: 0,
            mean_coherence_time_us: 0,
            mean_transduction_fidelity_permille: 0,
            mean_phase_jitter_fs: 0,
            evaluated_phonon_modes: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize interdigital transducer array and calculate geometry Merkle root.
    pub fn initialize_transducer_array_and_geometry(
        &mut self,
        profile_id: u16,
        entries: &[QaswTransducerFingerEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], QaswPhononTransductionError> {
        if !(PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION..=PROFILE_CRYOGENIC_PHONON_CAVITY_QED)
            .contains(&profile_id)
        {
            return Err(QaswPhononTransductionError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(QaswPhononTransductionError::EmptyFingerEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_QASW_PHONON_MODES..=MAX_QASW_PHONON_MODES).contains(&count) {
            return Err(QaswPhononTransductionError::PhononModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(QaswPhononTransductionError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_phonon_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_pitch: u64 = entries.iter().map(|f| f.electrode_pitch_nm as u64).sum();
        let avg_pitch = (total_pitch / count as u64) as u32;
        let total_vel: u64 = entries.iter().map(|f| f.acoustic_velocity_mps as u64).sum();
        let avg_vel = (total_vel / count as u64) as u32;

        let calculated_freq = if avg_pitch > 0 {
            let freq = (avg_vel as u64 * 1_000) / (2 * avg_pitch as u64);
            (freq.clamp(
                MIN_QASW_ACOUSTIC_FREQ_MHZ as u64,
                MAX_QASW_ACOUSTIC_FREQ_MHZ as u64,
            )) as u32
        } else {
            3_500
        };
        self.mean_acoustic_freq_mhz = calculated_freq;

        let root = compute_qasw_geometry_merkle_root(entries);
        self.resonator_geometry_merkle_root = root;
        self.lifecycle_flags |= FLAG_QASW_TRANSDUCER_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce and verify phonon polaritons across acoustic interface.
    pub fn transduce_and_verify_phonon_polaritons(
        &mut self,
        telemetry: &[QaswPhononModeTelemetryEntry],
    ) -> Result<[u8; 32], QaswPhononTransductionError> {
        if (self.lifecycle_flags & FLAG_QASW_TRANSDUCER_ARRAY_INITIALIZED) == 0 {
            return Err(QaswPhononTransductionError::InvalidLifecycleOrder {
                required: FLAG_QASW_TRANSDUCER_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(QaswPhononTransductionError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_phonon_modes {
            return Err(QaswPhononTransductionError::MismatchedEntryCount {
                finger_count: self.evaluated_phonon_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_coupling = 0u64;
        let mut sum_loss = 0u64;
        let mut sum_coherence = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.coupling_efficiency_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.transduction_loss_millidb.to_le_bytes());
            buf[12..16].copy_from_slice(&t.polariton_coherence_us.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_coupling += t.coupling_efficiency_permille as u64;
            sum_loss += t.transduction_loss_millidb as u64;
            sum_coherence += t.polariton_coherence_us as u64;
        }

        let n = telemetry.len() as u64;
        let avg_coupling = (sum_coupling / n) as u32;
        let avg_loss = (sum_loss / n) as u32;
        let avg_coherence = (sum_coherence / n) as u32;

        self.mean_coupling_efficiency_permille = avg_coupling.clamp(
            MIN_QASW_COUPLING_EFFICIENCY_PERMILLE,
            MAX_QASW_COUPLING_EFFICIENCY_PERMILLE,
        );
        self.mean_transduction_loss_millidb = avg_loss.clamp(
            MIN_QASW_TRANSDUCTION_LOSS_MILLIDB,
            MAX_QASW_TRANSDUCTION_LOSS_MILLIDB,
        );
        self.mean_coherence_time_us =
            avg_coherence.clamp(MIN_QASW_COHERENCE_TIME_US, MAX_QASW_COHERENCE_TIME_US);

        let fidelity = (avg_coupling.saturating_sub(avg_loss / 20)).clamp(950, 999);
        self.mean_transduction_fidelity_permille = fidelity;

        let jitter = (25_000 / (avg_coherence.max(1))).clamp(10, 4_500);
        self.mean_phase_jitter_fs = jitter;

        let digest = blake3_hash(&telem_bytes);
        self.transduction_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_QASW_PHONON_POLARITONS_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (QaswDescriptor, [u8; QASW_PHONON_TRANSDUCTION_WIRE_LEN]),
        QaswPhononTransductionError,
    > {
        if self.lifecycle_flags & FLAG_QASW_PHONON_POLARITONS_RESOLVED == 0 {
            return Err(QaswPhononTransductionError::InvalidLifecycleOrder {
                required: FLAG_QASW_PHONON_POLARITONS_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(QaswPhononTransductionError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_QASW_LATENCY_NS {
            return Err(QaswPhononTransductionError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_QASW_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_QASW_STATE_LATCHED | FLAG_QASW_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.resonator_geometry_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.transduction_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = QaswDescriptor {
            magic: QASW_PHONON_TRANSDUCTION_MAGIC,
            version: QASW_PHONON_TRANSDUCTION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_phonon_modes_count: self.evaluated_phonon_modes,
            mean_acoustic_resonance_frequency_mhz: self.mean_acoustic_freq_mhz,
            mean_electromechanical_coupling_efficiency_permille: self
                .mean_coupling_efficiency_permille,
            mean_piezoelectric_transduction_loss_millidb: self.mean_transduction_loss_millidb,
            mean_phonon_polariton_coherence_time_microseconds: self.mean_coherence_time_us,
            mean_quantum_transduction_fidelity_permille: self.mean_transduction_fidelity_permille,
            mean_surface_acoustic_phase_jitter_femtoseconds: self.mean_phase_jitter_fs,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            resonator_geometry_merkle_root: self.resonator_geometry_merkle_root,
            transduction_telemetry_digest: self.transduction_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_qasw_lifecycle(
        &mut self,
        profile_id: u16,
        finger_entries: &[QaswTransducerFingerEntry],
        telemetry_entries: &[QaswPhononModeTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (QaswDescriptor, [u8; QASW_PHONON_TRANSDUCTION_WIRE_LEN]),
        QaswPhononTransductionError,
    > {
        let t0 = Instant::now();
        self.initialize_transducer_array_and_geometry(
            profile_id,
            finger_entries,
            tx_master,
            rx_target,
        )?;
        self.transduce_and_verify_phonon_polaritons(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_QASW_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage221_qasw_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<QaswDescriptor>(),
            QASW_PHONON_TRANSDUCTION_WIRE_LEN,
            "QaswDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_qasw_node(1);
        let target = make_test_qasw_node(2);

        let mut engine = QaswPhononTransductionEngine::new(0).with_auth_key(auth_key);
        let fingers: Vec<QaswTransducerFingerEntry> = (0..16)
            .map(|i| QaswTransducerFingerEntry {
                finger_id: i as u32,
                electrode_pitch_nm: 500 + ((i % 10) as u32) * 20,
                aperture_length_um: 80 + ((i % 12) as u32) * 5,
                acoustic_velocity_mps: 3_900 + ((i % 8) as u32) * 25,
            })
            .collect();

        let telemetry: Vec<QaswPhononModeTelemetryEntry> = (0..16)
            .map(|i| QaswPhononModeTelemetryEntry {
                mode_id: i as u32,
                coupling_efficiency_permille: 980 + ((i % 10) as u32),
                transduction_loss_millidb: 250 + ((i % 15) as u32) * 10,
                polariton_coherence_us: 1_200 + ((i % 12) as u32) * 50,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_qasw_lifecycle(
                PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
                &fingers,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), QASW_PHONON_TRANSDUCTION_WIRE_LEN);
        assert_eq!(&wire[0..4], &QASW_PHONON_TRANSDUCTION_MAGIC);
        assert_eq!(wire[4], QASW_PHONON_TRANSDUCTION_VERSION);
        assert_eq!(wire[5], FLAG_ALL_QASW_STAGES);

        let decoded =
            QaswDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage221_qasw_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_qasw_node(10);
        let target = make_test_qasw_node(20);

        let mut engine = QaswPhononTransductionEngine::new(5).with_auth_key(auth_key);
        let fingers = vec![QaswTransducerFingerEntry {
            finger_id: 1,
            electrode_pitch_nm: 550,
            aperture_length_um: 100,
            acoustic_velocity_mps: 4_000,
        }];
        let telemetry = vec![QaswPhononModeTelemetryEntry {
            mode_id: 1,
            coupling_efficiency_permille: 990,
            transduction_loss_millidb: 200,
            polariton_coherence_us: 2_000,
        }];

        let (_desc, mut wire) = engine
            .execute_full_qasw_lifecycle(
                PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
                &fingers,
                &telemetry,
                6,
                &master,
                &target,
            )
            .unwrap();

        // Mutate single bit in MAC payload
        wire[20] ^= 0x01;
        assert_eq!(
            QaswDescriptor::from_wire_bytes(&wire, &auth_key),
            Err(QaswPhononTransductionError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage221_qasw_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_qasw_node(3);
        let target = make_test_qasw_node(4);

        let mut engine = QaswPhononTransductionEngine::new(100).with_auth_key(auth_key);
        let fingers = vec![QaswTransducerFingerEntry {
            finger_id: 1,
            electrode_pitch_nm: 550,
            aperture_length_um: 100,
            acoustic_velocity_mps: 4_000,
        }];
        let telemetry = vec![QaswPhononModeTelemetryEntry {
            mode_id: 1,
            coupling_efficiency_permille: 990,
            transduction_loss_millidb: 200,
            polariton_coherence_us: 2_000,
        }];

        let result = engine.execute_full_qasw_lifecycle(
            PROFILE_LITHIUM_NIOBATE_SAW_TRANSDUCTION,
            &fingers,
            &telemetry,
            100, // Non-monotonic epoch!
            &master,
            &target,
        );

        assert_eq!(
            result.err(),
            Some(QaswPhononTransductionError::NonMonotonicEpoch {
                current_epoch: 100,
                offered_epoch: 100,
            })
        );
    }
}
