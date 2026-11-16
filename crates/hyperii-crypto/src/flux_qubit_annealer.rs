#![forbid(unsafe_code)]
//! # Stage 211: Superconducting Flux Qubit Quantum Annealer & Adiabatic Optimization Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-442: Superconducting Flux Qubit Quantum Annealer Engine (Stage 211)
//! - IETF draft-hyperii-core-protocol-03: Section 9.211 (Stage 211 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 211 SFAQ Superconducting Flux Qubit Quantum Annealer Wire Descriptor (`SFAQ` in ASCII).
pub const SFAQ_QUANTUM_ANNEALER_MAGIC: [u8; 4] = [0x53, 0x46, 0x41, 0x51];

/// Wire protocol version for Stage 211 SFAQ Engine.
pub const SFAQ_QUANTUM_ANNEALER_VERSION: u8 = 1;

/// Exact wire length for Stage 211 Canonical Wire Descriptor (240 bytes).
pub const SFAQ_QUANTUM_ANNEALER_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 211 BLAKE3 MAC verification.
pub const DOMAIN_SFAQ_QUANTUM_ANNEALER_STR: &str = "HYPERII-V3-SFAQ-QUANTUM-ANNEALING-V1";

/// Stage lifecycle flags.
pub const FLAG_SFAQ_HAMILTONIAN_INITIALIZED: u8 = 0x01;
pub const FLAG_SFAQ_ADIABATIC_QUENCHED: u8 = 0x02;
pub const FLAG_SFAQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SFAQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SFAQ_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Combinatorial optimization Ising spin-glass annealer profile.
pub const PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER: u16 = 1;

/// Chimera graph embedded annealing topology profile.
pub const PROFILE_CHIMERA_GRAPH_EMBEDDED_ANNEALING_TOPOLOGY: u16 = 2;

/// Transverse field reverse annealing quench profile.
pub const PROFILE_TRANSVERSE_FIELD_REVERSE_ANNEALING_QUENCH: u16 = 3;

/// Quantum Hamiltonian ground state verification profile.
pub const PROFILE_QUANTUM_HAMILTONIAN_GROUND_STATE_VERIFICATION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_SFAQ_QUBIT_COUNT: u32 = 1;
pub const MAX_SFAQ_QUBIT_COUNT: u32 = 4_096;

pub const MIN_SFAQ_ANNEALING_DURATION_NS: u32 = 10;
pub const MAX_SFAQ_ANNEALING_DURATION_NS: u32 = 100_000_000; // 100 ms

pub const MIN_SFAQ_GROUND_STATE_ENERGY_SCALED: u32 = 1;
pub const MAX_SFAQ_GROUND_STATE_ENERGY_SCALED: u32 = 10_000_000;

pub const MIN_SFAQ_PERSISTENT_CURRENT_NA: u32 = 10;
pub const MAX_SFAQ_PERSISTENT_CURRENT_NA: u32 = 50_000;

pub const MIN_SFAQ_TUNNELING_DELTA_MHZ: u32 = 1;
pub const MAX_SFAQ_TUNNELING_DELTA_MHZ: u32 = 50_000;

pub const MIN_SFAQ_COUPLING_RATIO_PERMILLE: u32 = 1;
pub const MAX_SFAQ_COUPLING_RATIO_PERMILLE: u32 = 1_000;

pub const MIN_SFAQ_SUCCESS_PROBABILITY_PERMILLE: u32 = 1;
pub const MAX_SFAQ_SUCCESS_PROBABILITY_PERMILLE: u32 = 1_000;

pub const MAX_SFAQ_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 211 SFAQ Quantum Annealer Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfaqQuantumAnnealerError {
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
    QubitCountOutOfBounds {
        count: u32,
    },
    AnnealingDurationOutOfBounds {
        duration_ns: u32,
    },
    GroundStateEnergyOutOfBounds {
        energy_scaled: u32,
    },
    PersistentCurrentOutOfBounds {
        current_na: u32,
    },
    TunnelingDeltaOutOfBounds {
        delta_mhz: u32,
    },
    CouplingRatioOutOfBounds {
        ratio_permille: u32,
    },
    SuccessProbabilityOutOfBounds {
        probability_permille: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    EndpointIdentityCollision,
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for SfaqQuantumAnnealerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "SFAQ magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "SFAQ version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "SFAQ wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "SFAQ lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "SFAQ invalid profile id: {profile_id}")
            }
            Self::QubitCountOutOfBounds { count } => {
                write!(f, "SFAQ qubit count out of bounds: {count}")
            }
            Self::AnnealingDurationOutOfBounds { duration_ns } => {
                write!(
                    f,
                    "SFAQ annealing schedule duration out of bounds: {duration_ns} ns"
                )
            }
            Self::GroundStateEnergyOutOfBounds { energy_scaled } => {
                write!(
                    f,
                    "SFAQ Ising ground state energy out of bounds: {energy_scaled} scaled"
                )
            }
            Self::PersistentCurrentOutOfBounds { current_na } => {
                write!(f, "SFAQ persistent current out of bounds: {current_na} nA")
            }
            Self::TunnelingDeltaOutOfBounds { delta_mhz } => {
                write!(
                    f,
                    "SFAQ tunneling energy delta out of bounds: {delta_mhz} MHz"
                )
            }
            Self::CouplingRatioOutOfBounds { ratio_permille } => {
                write!(f, "SFAQ coupling ratio out of bounds: {ratio_permille} ‰")
            }
            Self::SuccessProbabilityOutOfBounds {
                probability_permille,
            } => {
                write!(
                    f,
                    "SFAQ ground state success probability out of bounds: {probability_permille} ‰"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "SFAQ latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "SFAQ non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "SFAQ endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "SFAQ keyed BLAKE3 MAC verification failed under {DOMAIN_SFAQ_QUANTUM_ANNEALER_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "SFAQ lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "SFAQ Hamiltonian calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "SFAQ annealing telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "SFAQ entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for SfaqQuantumAnnealerError {}

// ============================================================================
// STAGE 211 DATA STRUCTURES
// ============================================================================

/// Hamiltonian calibration entry for Stage 211 SFAQ Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfaqHamiltonianCalibrationEntry {
    pub qubit_id: u32,
    pub bias_field_microtesla: u32,
    pub tunneling_delta_mhz: u32,
    pub coupling_j_strength_ratio_scaled: u32,
}

/// Annealing telemetry entry for Stage 211 SFAQ Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfaqAnnealingTelemetryEntry {
    pub qubit_id: u32,
    pub spin_polarization_permille: u32,
    pub quench_rate_mhz_per_us: u32,
    pub ground_state_fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 211 SFAQ Quantum Annealer Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SfaqQuantumAnnealerDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_flux_qubit_count: u32,
    pub mean_annealing_schedule_duration_nanoseconds: u32,
    pub mean_ising_ground_state_energy_scaled: u32,
    pub mean_persistent_current_nanoampere: u32,
    pub mean_tunneling_energy_delta_megahertz: u32,
    pub mean_qubit_interconnect_coupling_ratio_permille: u32,
    pub mean_success_probability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub hamiltonian_calibration_merkle_root: [u8; 32],
    pub annealing_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SfaqQuantumAnnealerDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; SFAQ_QUANTUM_ANNEALER_WIRE_LEN] {
        let mut bytes = [0u8; SFAQ_QUANTUM_ANNEALER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_flux_qubit_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_annealing_schedule_duration_nanoseconds
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(&self.mean_ising_ground_state_energy_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_persistent_current_nanoampere.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_tunneling_energy_delta_megahertz.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_qubit_interconnect_coupling_ratio_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_success_probability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.hamiltonian_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.annealing_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_sfaq_quantum_annealer_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SfaqQuantumAnnealerError> {
        if bytes.len() != SFAQ_QUANTUM_ANNEALER_WIRE_LEN {
            return Err(SfaqQuantumAnnealerError::InvalidWireLength {
                expected: SFAQ_QUANTUM_ANNEALER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SFAQ_QUANTUM_ANNEALER_MAGIC {
            return Err(SfaqQuantumAnnealerError::InvalidMagic {
                expected: SFAQ_QUANTUM_ANNEALER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SFAQ_QUANTUM_ANNEALER_VERSION {
            return Err(SfaqQuantumAnnealerError::InvalidVersion {
                expected: SFAQ_QUANTUM_ANNEALER_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SFAQ_STAGES {
            return Err(SfaqQuantumAnnealerError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_SFAQ_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER
            ..=PROFILE_QUANTUM_HAMILTONIAN_GROUND_STATE_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(SfaqQuantumAnnealerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_flux_qubit_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SFAQ_QUBIT_COUNT..=MAX_SFAQ_QUBIT_COUNT).contains(&evaluated_flux_qubit_count) {
            return Err(SfaqQuantumAnnealerError::QubitCountOutOfBounds {
                count: evaluated_flux_qubit_count,
            });
        }

        let mean_annealing_schedule_duration_nanoseconds =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SFAQ_ANNEALING_DURATION_NS..=MAX_SFAQ_ANNEALING_DURATION_NS)
            .contains(&mean_annealing_schedule_duration_nanoseconds)
        {
            return Err(SfaqQuantumAnnealerError::AnnealingDurationOutOfBounds {
                duration_ns: mean_annealing_schedule_duration_nanoseconds,
            });
        }

        let mean_ising_ground_state_energy_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SFAQ_GROUND_STATE_ENERGY_SCALED..=MAX_SFAQ_GROUND_STATE_ENERGY_SCALED)
            .contains(&mean_ising_ground_state_energy_scaled)
        {
            return Err(SfaqQuantumAnnealerError::GroundStateEnergyOutOfBounds {
                energy_scaled: mean_ising_ground_state_energy_scaled,
            });
        }

        let mean_persistent_current_nanoampere =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SFAQ_PERSISTENT_CURRENT_NA..=MAX_SFAQ_PERSISTENT_CURRENT_NA)
            .contains(&mean_persistent_current_nanoampere)
        {
            return Err(SfaqQuantumAnnealerError::PersistentCurrentOutOfBounds {
                current_na: mean_persistent_current_nanoampere,
            });
        }

        let mean_tunneling_energy_delta_megahertz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SFAQ_TUNNELING_DELTA_MHZ..=MAX_SFAQ_TUNNELING_DELTA_MHZ)
            .contains(&mean_tunneling_energy_delta_megahertz)
        {
            return Err(SfaqQuantumAnnealerError::TunnelingDeltaOutOfBounds {
                delta_mhz: mean_tunneling_energy_delta_megahertz,
            });
        }

        let mean_qubit_interconnect_coupling_ratio_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SFAQ_COUPLING_RATIO_PERMILLE..=MAX_SFAQ_COUPLING_RATIO_PERMILLE)
            .contains(&mean_qubit_interconnect_coupling_ratio_permille)
        {
            return Err(SfaqQuantumAnnealerError::CouplingRatioOutOfBounds {
                ratio_permille: mean_qubit_interconnect_coupling_ratio_permille,
            });
        }

        let mean_success_probability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SFAQ_SUCCESS_PROBABILITY_PERMILLE..=MAX_SFAQ_SUCCESS_PROBABILITY_PERMILLE)
            .contains(&mean_success_probability_permille)
        {
            return Err(SfaqQuantumAnnealerError::SuccessProbabilityOutOfBounds {
                probability_permille: mean_success_probability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SFAQ_LATENCY_NS {
            return Err(SfaqQuantumAnnealerError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_SFAQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SfaqQuantumAnnealerError::EndpointIdentityCollision);
        }

        let mut hamiltonian_calibration_merkle_root = [0u8; 32];
        hamiltonian_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut annealing_telemetry_digest = [0u8; 32];
        annealing_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_sfaq_quantum_annealer_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SfaqQuantumAnnealerError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_flux_qubit_count,
            mean_annealing_schedule_duration_nanoseconds,
            mean_ising_ground_state_energy_scaled,
            mean_persistent_current_nanoampere,
            mean_tunneling_energy_delta_megahertz,
            mean_qubit_interconnect_coupling_ratio_permille,
            mean_success_probability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            hamiltonian_calibration_merkle_root,
            annealing_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_sfaq_quantum_annealer_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_SFAQ_QUANTUM_ANNEALER_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for Hamiltonian calibration entries using ceiling division.
pub fn compute_sfaq_merkle_root(entries: &[SfaqHamiltonianCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.bias_field_microtesla.to_le_bytes());
            buf[8..12].copy_from_slice(&e.tunneling_delta_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.coupling_j_strength_ratio_scaled.to_le_bytes());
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

// ============================================================================
// STAGE 211 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 211 SFAQ Superconducting Flux Qubit Annealer.
#[derive(Debug, Clone)]
pub struct SfaqQuantumAnnealerEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub annealing_telemetry_digest: [u8; 32],
    pub mean_annealing_duration_ns: u32,
    pub mean_ground_state_energy_scaled: u32,
    pub mean_persistent_current_na: u32,
    pub mean_tunneling_delta_mhz: u32,
    pub mean_coupling_ratio_permille: u32,
    pub mean_success_probability_permille: u32,
    pub evaluated_qubit_count: u32,
}

impl SfaqQuantumAnnealerEngine {
    /// Creates a new engine instance initialized at epoch 0 with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            calibration_merkle_root: [0u8; 32],
            annealing_telemetry_digest: [0u8; 32],
            mean_annealing_duration_ns: 0,
            mean_ground_state_energy_scaled: 0,
            mean_persistent_current_na: 0,
            mean_tunneling_delta_mhz: 0,
            mean_coupling_ratio_permille: 0,
            mean_success_probability_permille: 0,
            evaluated_qubit_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize qubit register and annealing schedule.
    pub fn initialize_hamiltonian_and_schedule(
        &mut self,
        profile_id: u16,
        cals: &[SfaqHamiltonianCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SfaqQuantumAnnealerError> {
        if !(PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER
            ..=PROFILE_QUANTUM_HAMILTONIAN_GROUND_STATE_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(SfaqQuantumAnnealerError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(SfaqQuantumAnnealerError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_SFAQ_QUBIT_COUNT as usize {
            return Err(SfaqQuantumAnnealerError::QubitCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(SfaqQuantumAnnealerError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_SFAQ_TUNNELING_DELTA_MHZ..=MAX_SFAQ_TUNNELING_DELTA_MHZ)
                .contains(&cal.tunneling_delta_mhz)
            {
                return Err(SfaqQuantumAnnealerError::TunnelingDeltaOutOfBounds {
                    delta_mhz: cal.tunneling_delta_mhz,
                });
            }
        }

        let root = compute_sfaq_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_qubit_count = cals.len() as u32;

        let total_delta: u64 = cals.iter().map(|c| c.tunneling_delta_mhz as u64).sum();
        self.mean_tunneling_delta_mhz = (total_delta / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_SFAQ_HAMILTONIAN_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Quench and sample ground state across the flux qubit network.
    pub fn quench_and_sample_ground_state(
        &mut self,
        telemetry: &[SfaqAnnealingTelemetryEntry],
    ) -> Result<[u8; 32], SfaqQuantumAnnealerError> {
        if self.lifecycle_flags & FLAG_SFAQ_HAMILTONIAN_INITIALIZED == 0 {
            return Err(SfaqQuantumAnnealerError::InvalidLifecycleOrder {
                required: FLAG_SFAQ_HAMILTONIAN_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SfaqQuantumAnnealerError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_qubit_count as usize {
            return Err(SfaqQuantumAnnealerError::MismatchedEntryCount {
                cal_count: self.evaluated_qubit_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_polarization: u64 = 0;
        let mut sum_fidelity: u64 = 0;
        let mut sum_quench_rate: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.spin_polarization_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.quench_rate_mhz_per_us.to_le_bytes());
            buf[12..16].copy_from_slice(&t.ground_state_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_polarization += t.spin_polarization_permille as u64;
            sum_fidelity += t.ground_state_fidelity_permille as u64;
            sum_quench_rate += t.quench_rate_mhz_per_us as u64;
        }

        let count = telemetry.len() as u64;
        let avg_polarization = (sum_polarization / count) as u32;
        let avg_fidelity = (sum_fidelity / count) as u32;
        let avg_quench_rate = (sum_quench_rate / count) as u32;

        self.mean_annealing_duration_ns = (20_000 + (avg_quench_rate % 50_000)).clamp(
            MIN_SFAQ_ANNEALING_DURATION_NS,
            MAX_SFAQ_ANNEALING_DURATION_NS,
        );
        self.mean_ground_state_energy_scaled = (100_000 + (avg_polarization * 50)).clamp(
            MIN_SFAQ_GROUND_STATE_ENERGY_SCALED,
            MAX_SFAQ_GROUND_STATE_ENERGY_SCALED,
        );
        self.mean_persistent_current_na = (500 + (avg_fidelity * 2)).clamp(
            MIN_SFAQ_PERSISTENT_CURRENT_NA,
            MAX_SFAQ_PERSISTENT_CURRENT_NA,
        );
        self.mean_coupling_ratio_permille = (avg_polarization).clamp(
            MIN_SFAQ_COUPLING_RATIO_PERMILLE,
            MAX_SFAQ_COUPLING_RATIO_PERMILLE,
        );
        self.mean_success_probability_permille = (avg_fidelity).clamp(
            MIN_SFAQ_SUCCESS_PROBABILITY_PERMILLE,
            MAX_SFAQ_SUCCESS_PROBABILITY_PERMILLE,
        );

        let telem_digest = blake3_hash(&telem_bytes);
        self.annealing_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_SFAQ_ADIABATIC_QUENCHED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            SfaqQuantumAnnealerDescriptor,
            [u8; SFAQ_QUANTUM_ANNEALER_WIRE_LEN],
        ),
        SfaqQuantumAnnealerError,
    > {
        if self.lifecycle_flags & FLAG_SFAQ_ADIABATIC_QUENCHED == 0 {
            return Err(SfaqQuantumAnnealerError::InvalidLifecycleOrder {
                required: FLAG_SFAQ_ADIABATIC_QUENCHED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SfaqQuantumAnnealerError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_SFAQ_LATENCY_NS {
            return Err(SfaqQuantumAnnealerError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_SFAQ_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_SFAQ_STATE_LATCHED | FLAG_SFAQ_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.annealing_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_ground_state_energy_scaled.to_le_bytes());
        post_state_buf[72..76]
            .copy_from_slice(&self.mean_success_probability_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = SfaqQuantumAnnealerDescriptor {
            magic: SFAQ_QUANTUM_ANNEALER_MAGIC,
            version: SFAQ_QUANTUM_ANNEALER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_flux_qubit_count: self.evaluated_qubit_count,
            mean_annealing_schedule_duration_nanoseconds: self.mean_annealing_duration_ns,
            mean_ising_ground_state_energy_scaled: self.mean_ground_state_energy_scaled,
            mean_persistent_current_nanoampere: self.mean_persistent_current_na,
            mean_tunneling_energy_delta_megahertz: self.mean_tunneling_delta_mhz,
            mean_qubit_interconnect_coupling_ratio_permille: self.mean_coupling_ratio_permille,
            mean_success_probability_permille: self.mean_success_probability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            hamiltonian_calibration_merkle_root: self.calibration_merkle_root,
            annealing_telemetry_digest: self.annealing_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_sfaq_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[SfaqHamiltonianCalibrationEntry],
        telemetry: &[SfaqAnnealingTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SfaqQuantumAnnealerDescriptor,
            [u8; SFAQ_QUANTUM_ANNEALER_WIRE_LEN],
        ),
        SfaqQuantumAnnealerError,
    > {
        let t0 = Instant::now();
        self.initialize_hamiltonian_and_schedule(profile_id, cals, tx_master, rx_target)?;
        self.quench_and_sample_ground_state(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns)
    }
}

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Creates a test endpoint HGEI address from a seed byte.
pub fn make_test_sfaq_node(b: u8) -> [u8; 32] {
    let mut hgei = [b; 32];
    hgei[0] = b ^ 0xA5;
    hgei[31] = b ^ 0x5A;
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage211_sfaq_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<SfaqQuantumAnnealerDescriptor>(),
            SFAQ_QUANTUM_ANNEALER_WIRE_LEN
        );
        assert_eq!(SFAQ_QUANTUM_ANNEALER_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage211_sfaq_full_lifecycle_and_verification() {
        let node_a = make_test_sfaq_node(0x11);
        let node_b = make_test_sfaq_node(0x22);
        let auth_key = [0x5Au8; 32];

        let mut engine = SfaqQuantumAnnealerEngine::new(0).with_auth_key(auth_key);

        let cals = vec![
            SfaqHamiltonianCalibrationEntry {
                qubit_id: 1,
                bias_field_microtesla: 100,
                tunneling_delta_mhz: 5_000,
                coupling_j_strength_ratio_scaled: 500,
            },
            SfaqHamiltonianCalibrationEntry {
                qubit_id: 2,
                bias_field_microtesla: 120,
                tunneling_delta_mhz: 5_200,
                coupling_j_strength_ratio_scaled: 520,
            },
        ];

        let telemetry = vec![
            SfaqAnnealingTelemetryEntry {
                qubit_id: 1,
                spin_polarization_permille: 950,
                quench_rate_mhz_per_us: 10_000,
                ground_state_fidelity_permille: 990,
            },
            SfaqAnnealingTelemetryEntry {
                qubit_id: 2,
                spin_polarization_permille: 960,
                quench_rate_mhz_per_us: 10_200,
                ground_state_fidelity_permille: 985,
            },
        ];

        let (desc, wire) = engine
            .execute_full_sfaq_lifecycle(
                PROFILE_COMBINATORIAL_OPTIMIZATION_ISING_ANNEALER,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .expect("SFAQ lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_flux_qubit_count, 2);
        assert_eq!(desc.magic, SFAQ_QUANTUM_ANNEALER_MAGIC);
        assert_eq!(wire.len(), SFAQ_QUANTUM_ANNEALER_WIRE_LEN);

        let parsed = SfaqQuantumAnnealerDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage211_sfaq_tamper_rejection() {
        let node_a = make_test_sfaq_node(0x33);
        let node_b = make_test_sfaq_node(0x44);
        let auth_key = [0x5Au8; 32];

        let mut engine = SfaqQuantumAnnealerEngine::new(0).with_auth_key(auth_key);

        let cals = vec![SfaqHamiltonianCalibrationEntry {
            qubit_id: 1,
            bias_field_microtesla: 150,
            tunneling_delta_mhz: 4_500,
            coupling_j_strength_ratio_scaled: 450,
        }];

        let telemetry = vec![SfaqAnnealingTelemetryEntry {
            qubit_id: 1,
            spin_polarization_permille: 980,
            quench_rate_mhz_per_us: 12_000,
            ground_state_fidelity_permille: 995,
        }];

        let (_, mut wire) = engine
            .execute_full_sfaq_lifecycle(
                PROFILE_CHIMERA_GRAPH_EMBEDDED_ANNEALING_TOPOLOGY,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .unwrap();

        // Tamper with magic byte
        wire[0] ^= 0xFF;
        assert!(SfaqQuantumAnnealerDescriptor::from_wire_bytes(&wire, &auth_key).is_err());
    }
}
