#![forbid(unsafe_code)]
//! # Stage 217: Superconducting 0-π Protected Qubit Coherence & Topological Hamiltonian Parity Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-448: Superconducting 0-π Protected Qubit Coherence & Topological Hamiltonian Parity Engine (Stage 217)
//! - IETF draft-hyperii-core-protocol-03: Section 9.217 (Stage 217 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 217 ZPIQ Zero-Pi Qubit Wire Descriptor (`ZPIQ` in ASCII).
pub const ZPIQ_ZERO_PI_QUBIT_MAGIC: [u8; 4] = [0x5A, 0x50, 0x49, 0x51];

/// Wire protocol version for Stage 217 ZPIQ Engine.
pub const ZPIQ_ZERO_PI_QUBIT_VERSION: u8 = 1;

/// Exact wire length for Stage 217 Canonical Wire Descriptor (240 bytes).
pub const ZPIQ_ZERO_PI_QUBIT_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 217 BLAKE3 MAC verification.
pub const DOMAIN_ZPIQ_ZERO_PI_QUBIT_STR: &str = "HYPERII-V3-ZPIQ-ZERO-PI-QUBIT-V1";

/// Stage lifecycle flags.
pub const FLAG_ZPIQ_SUPERINDUCTOR_BIASED: u8 = 0x01;
pub const FLAG_ZPIQ_PARITY_DEMODULATED: u8 = 0x02;
pub const FLAG_ZPIQ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_ZPIQ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_ZPIQ_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Zero-Pi topological parity protection profile.
pub const PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION: u16 = 1;

/// Disjoint wavefunction coherence preservation profile.
pub const PROFILE_DISJOINT_WAVEFUNCTION_COHERENCE_PRESERVATION: u16 = 2;

/// Superinductive impedance matching profile.
pub const PROFILE_SUPERINDUCTIVE_IMPEDANCE_MATCHING: u16 = 3;

/// Non-Abelian braiding parity verification profile.
pub const PROFILE_NON_ABELIAN_BRAIDING_PARITY_VERIFICATION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_ZPIQ_QUBIT_COUNT: u32 = 1;
pub const MAX_ZPIQ_QUBIT_COUNT: u32 = 1_024;

pub const MIN_ZPIQ_SUPERINDUCTANCE_NH: u32 = 1;
pub const MAX_ZPIQ_SUPERINDUCTANCE_NH: u32 = 1_000_000; // 1 mH

pub const MIN_ZPIQ_EJ_EC_RATIO_SCALED: u32 = 1;
pub const MAX_ZPIQ_EJ_EC_RATIO_SCALED: u32 = 100_000;

pub const MIN_ZPIQ_PROTECTION_EXPONENT_SCALED: u32 = 1;
pub const MAX_ZPIQ_PROTECTION_EXPONENT_SCALED: u32 = 100_000;

pub const MIN_ZPIQ_PARITY_LIFETIME_US: u32 = 1;
pub const MAX_ZPIQ_PARITY_LIFETIME_US: u32 = 100_000; // 100 ms

pub const MIN_ZPIQ_OVERLAP_ERROR_PPB: u32 = 1;
pub const MAX_ZPIQ_OVERLAP_ERROR_PPB: u32 = 1_000_000;

pub const MIN_ZPIQ_STATE_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_ZPIQ_STATE_FIDELITY_PERMILLE: u32 = 1_000;

pub const MAX_ZPIQ_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 217 ZPIQ Zero-Pi Protected Qubit Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZpiqZeroPiQubitError {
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
    SuperinductanceOutOfBounds {
        superinductance_nh: u32,
    },
    EjEcRatioOutOfBounds {
        ratio_scaled: u32,
    },
    ProtectionExponentOutOfBounds {
        exponent_scaled: u32,
    },
    ParityLifetimeOutOfBounds {
        lifetime_us: u32,
    },
    OverlapErrorOutOfBounds {
        error_ppb: u32,
    },
    StateFidelityOutOfBounds {
        fidelity_permille: u32,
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
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for ZpiqZeroPiQubitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid ZPIQ magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid ZPIQ version: expected {expected}, got {actual}")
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
            Self::QubitCountOutOfBounds { count } => {
                write!(f, "Zero-Pi qubit count out of bounds: {count}")
            }
            Self::SuperinductanceOutOfBounds { superinductance_nh } => {
                write!(f, "Superinductance out of bounds: {superinductance_nh} nH")
            }
            Self::EjEcRatioOutOfBounds { ratio_scaled } => {
                write!(f, "Ej/Ec ratio out of bounds: {ratio_scaled}")
            }
            Self::ProtectionExponentOutOfBounds { exponent_scaled } => {
                write!(f, "Protection exponent out of bounds: {exponent_scaled}")
            }
            Self::ParityLifetimeOutOfBounds { lifetime_us } => {
                write!(
                    f,
                    "Parity relaxation lifetime out of bounds: {lifetime_us} us"
                )
            }
            Self::OverlapErrorOutOfBounds { error_ppb } => {
                write!(
                    f,
                    "Wavefunction overlap error out of bounds: {error_ppb} ppb"
                )
            }
            Self::StateFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Quantum state fidelity out of bounds: {fidelity_permille} permille"
                )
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
                write!(f, "Keyed BLAKE3 MAC verification failed on ZPIQ descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Hamiltonian calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Parity telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {cal_count} calibration entries vs {telemetry_count} telemetry entries"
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

impl std::error::Error for ZpiqZeroPiQubitError {}

// ============================================================================
// STAGE 217 DATA STRUCTURES
// ============================================================================

/// Hamiltonian calibration entry for Stage 217 ZPIQ Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZpiqHamiltonianCalibrationEntry {
    pub qubit_id: u32,
    pub superinductance_nh: u32,
    pub josephson_energy_ej_mhz: u32,
    pub charging_energy_ec_mhz: u32,
}

/// Parity telemetry entry for Stage 217 ZPIQ Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZpiqParityTelemetryEntry {
    pub qubit_id: u32,
    pub parity_lifetime_us: u32,
    pub dephasing_exponent_scaled: u32,
    pub state_fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 217 ZPIQ Zero-Pi Protected Qubit Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct ZpiqZeroPiQubitDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_zero_pi_qubit_count: u32,
    pub mean_superinductance_nanohenry: u32,
    pub mean_josephson_coupling_ratio_ej_ec_scaled: u32,
    pub mean_dephasing_protection_exponent_scaled: u32,
    pub mean_parity_relaxation_lifetime_microseconds: u32,
    pub mean_wavefunction_overlap_error_ppb: u32,
    pub mean_quantum_state_fidelity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub hamiltonian_calibration_merkle_root: [u8; 32],
    pub parity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl ZpiqZeroPiQubitDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; ZPIQ_ZERO_PI_QUBIT_WIRE_LEN] {
        let mut bytes = [0u8; ZPIQ_ZERO_PI_QUBIT_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_zero_pi_qubit_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_superinductance_nanohenry.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_josephson_coupling_ratio_ej_ec_scaled
                .to_le_bytes(),
        );
        bytes[24..28]
            .copy_from_slice(&self.mean_dephasing_protection_exponent_scaled.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_parity_relaxation_lifetime_microseconds
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_wavefunction_overlap_error_ppb.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_quantum_state_fidelity_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.hamiltonian_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.parity_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_zpiq_zero_pi_qubit_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, ZpiqZeroPiQubitError> {
        if bytes.len() != ZPIQ_ZERO_PI_QUBIT_WIRE_LEN {
            return Err(ZpiqZeroPiQubitError::InvalidWireLength {
                expected: ZPIQ_ZERO_PI_QUBIT_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != ZPIQ_ZERO_PI_QUBIT_MAGIC {
            return Err(ZpiqZeroPiQubitError::InvalidMagic {
                expected: ZPIQ_ZERO_PI_QUBIT_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != ZPIQ_ZERO_PI_QUBIT_VERSION {
            return Err(ZpiqZeroPiQubitError::InvalidVersion {
                expected: ZPIQ_ZERO_PI_QUBIT_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_ZPIQ_STAGES {
            return Err(ZpiqZeroPiQubitError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_ZPIQ_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION
            ..=PROFILE_NON_ABELIAN_BRAIDING_PARITY_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(ZpiqZeroPiQubitError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_zero_pi_qubit_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ZPIQ_QUBIT_COUNT..=MAX_ZPIQ_QUBIT_COUNT).contains(&evaluated_zero_pi_qubit_count) {
            return Err(ZpiqZeroPiQubitError::QubitCountOutOfBounds {
                count: evaluated_zero_pi_qubit_count,
            });
        }

        let mean_superinductance_nanohenry =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ZPIQ_SUPERINDUCTANCE_NH..=MAX_ZPIQ_SUPERINDUCTANCE_NH)
            .contains(&mean_superinductance_nanohenry)
        {
            return Err(ZpiqZeroPiQubitError::SuperinductanceOutOfBounds {
                superinductance_nh: mean_superinductance_nanohenry,
            });
        }

        let mean_josephson_coupling_ratio_ej_ec_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_ZPIQ_EJ_EC_RATIO_SCALED..=MAX_ZPIQ_EJ_EC_RATIO_SCALED)
            .contains(&mean_josephson_coupling_ratio_ej_ec_scaled)
        {
            return Err(ZpiqZeroPiQubitError::EjEcRatioOutOfBounds {
                ratio_scaled: mean_josephson_coupling_ratio_ej_ec_scaled,
            });
        }

        let mean_dephasing_protection_exponent_scaled =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ZPIQ_PROTECTION_EXPONENT_SCALED..=MAX_ZPIQ_PROTECTION_EXPONENT_SCALED)
            .contains(&mean_dephasing_protection_exponent_scaled)
        {
            return Err(ZpiqZeroPiQubitError::ProtectionExponentOutOfBounds {
                exponent_scaled: mean_dephasing_protection_exponent_scaled,
            });
        }

        let mean_parity_relaxation_lifetime_microseconds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_ZPIQ_PARITY_LIFETIME_US..=MAX_ZPIQ_PARITY_LIFETIME_US)
            .contains(&mean_parity_relaxation_lifetime_microseconds)
        {
            return Err(ZpiqZeroPiQubitError::ParityLifetimeOutOfBounds {
                lifetime_us: mean_parity_relaxation_lifetime_microseconds,
            });
        }

        let mean_wavefunction_overlap_error_ppb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_ZPIQ_OVERLAP_ERROR_PPB..=MAX_ZPIQ_OVERLAP_ERROR_PPB)
            .contains(&mean_wavefunction_overlap_error_ppb)
        {
            return Err(ZpiqZeroPiQubitError::OverlapErrorOutOfBounds {
                error_ppb: mean_wavefunction_overlap_error_ppb,
            });
        }

        let mean_quantum_state_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_ZPIQ_STATE_FIDELITY_PERMILLE..=MAX_ZPIQ_STATE_FIDELITY_PERMILLE)
            .contains(&mean_quantum_state_fidelity_permille)
        {
            return Err(ZpiqZeroPiQubitError::StateFidelityOutOfBounds {
                fidelity_permille: mean_quantum_state_fidelity_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_ZPIQ_LATENCY_NS {
            return Err(ZpiqZeroPiQubitError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_ZPIQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(ZpiqZeroPiQubitError::EndpointIdentityCollision);
        }

        let mut hamiltonian_calibration_merkle_root = [0u8; 32];
        hamiltonian_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut parity_telemetry_digest = [0u8; 32];
        parity_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_zpiq_zero_pi_qubit_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(ZpiqZeroPiQubitError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_zero_pi_qubit_count,
            mean_superinductance_nanohenry,
            mean_josephson_coupling_ratio_ej_ec_scaled,
            mean_dephasing_protection_exponent_scaled,
            mean_parity_relaxation_lifetime_microseconds,
            mean_wavefunction_overlap_error_ppb,
            mean_quantum_state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            hamiltonian_calibration_merkle_root,
            parity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_zpiq_zero_pi_qubit_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_ZPIQ_ZERO_PI_QUBIT_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for Hamiltonian calibration entries using ceiling division.
pub fn compute_zpiq_merkle_root(entries: &[ZpiqHamiltonianCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.superinductance_nh.to_le_bytes());
            buf[8..12].copy_from_slice(&e.josephson_energy_ej_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.charging_energy_ec_mhz.to_le_bytes());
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
// STAGE 217 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 217 ZPIQ Superconducting 0-π Protected Qubit.
#[derive(Debug, Clone)]
pub struct ZpiqZeroPiQubitEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub parity_telemetry_digest: [u8; 32],
    pub mean_superinductance_nh: u32,
    pub mean_ej_ec_ratio_scaled: u32,
    pub mean_dephasing_exponent_scaled: u32,
    pub mean_parity_lifetime_us: u32,
    pub mean_overlap_error_ppb: u32,
    pub mean_state_fidelity_permille: u32,
    pub evaluated_qubit_count: u32,
}

impl ZpiqZeroPiQubitEngine {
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
            parity_telemetry_digest: [0u8; 32],
            mean_superinductance_nh: 0,
            mean_ej_ec_ratio_scaled: 0,
            mean_dephasing_exponent_scaled: 0,
            mean_parity_lifetime_us: 0,
            mean_overlap_error_ppb: 0,
            mean_state_fidelity_permille: 0,
            evaluated_qubit_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize superinductor array and bias Hamiltonian parameters.
    pub fn initialize_superinductors_and_biasing(
        &mut self,
        profile_id: u16,
        cals: &[ZpiqHamiltonianCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], ZpiqZeroPiQubitError> {
        if !(PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION
            ..=PROFILE_NON_ABELIAN_BRAIDING_PARITY_VERIFICATION)
            .contains(&profile_id)
        {
            return Err(ZpiqZeroPiQubitError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(ZpiqZeroPiQubitError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_ZPIQ_QUBIT_COUNT as usize {
            return Err(ZpiqZeroPiQubitError::QubitCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(ZpiqZeroPiQubitError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_ZPIQ_SUPERINDUCTANCE_NH..=MAX_ZPIQ_SUPERINDUCTANCE_NH)
                .contains(&cal.superinductance_nh)
            {
                return Err(ZpiqZeroPiQubitError::SuperinductanceOutOfBounds {
                    superinductance_nh: cal.superinductance_nh,
                });
            }
        }

        let root = compute_zpiq_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_qubit_count = cals.len() as u32;

        let total_l: u64 = cals.iter().map(|c| c.superinductance_nh as u64).sum();
        self.mean_superinductance_nh = (total_l / cals.len() as u64) as u32;

        let total_ratio: u64 = cals
            .iter()
            .map(|c| {
                (c.josephson_energy_ej_mhz as u64 * 1000) / (c.charging_energy_ec_mhz.max(1) as u64)
            })
            .sum();
        self.mean_ej_ec_ratio_scaled = ((total_ratio / cals.len() as u64) as u32)
            .clamp(MIN_ZPIQ_EJ_EC_RATIO_SCALED, MAX_ZPIQ_EJ_EC_RATIO_SCALED);

        self.lifecycle_flags |= FLAG_ZPIQ_SUPERINDUCTOR_BIASED;
        Ok(root)
    }

    /// Step 2: Demodulate topological parity telemetry and wavefunction coherence.
    pub fn demodulate_parity_telemetry(
        &mut self,
        telemetry: &[ZpiqParityTelemetryEntry],
    ) -> Result<[u8; 32], ZpiqZeroPiQubitError> {
        if self.lifecycle_flags & FLAG_ZPIQ_SUPERINDUCTOR_BIASED == 0 {
            return Err(ZpiqZeroPiQubitError::InvalidLifecycleOrder {
                required: FLAG_ZPIQ_SUPERINDUCTOR_BIASED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(ZpiqZeroPiQubitError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_qubit_count as usize {
            return Err(ZpiqZeroPiQubitError::MismatchedEntryCount {
                cal_count: self.evaluated_qubit_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_lifetime: u64 = 0;
        let mut sum_exponent: u64 = 0;
        let mut sum_fidelity: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.parity_lifetime_us.to_le_bytes());
            buf[8..12].copy_from_slice(&t.dephasing_exponent_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.state_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_lifetime += t.parity_lifetime_us as u64;
            sum_exponent += t.dephasing_exponent_scaled as u64;
            sum_fidelity += t.state_fidelity_permille as u64;
        }

        let count = telemetry.len() as u64;
        let avg_lifetime = (sum_lifetime / count) as u32;
        let avg_exponent = (sum_exponent / count) as u32;
        let avg_fidelity = (sum_fidelity / count) as u32;

        self.mean_parity_lifetime_us =
            avg_lifetime.clamp(MIN_ZPIQ_PARITY_LIFETIME_US, MAX_ZPIQ_PARITY_LIFETIME_US);
        self.mean_dephasing_exponent_scaled = avg_exponent.clamp(
            MIN_ZPIQ_PROTECTION_EXPONENT_SCALED,
            MAX_ZPIQ_PROTECTION_EXPONENT_SCALED,
        );
        self.mean_state_fidelity_permille = avg_fidelity.clamp(
            MIN_ZPIQ_STATE_FIDELITY_PERMILLE,
            MAX_ZPIQ_STATE_FIDELITY_PERMILLE,
        );

        // Wavefunction overlap error derived from dephasing exponent and fidelity
        self.mean_overlap_error_ppb = (1_000_000u32.saturating_sub(avg_fidelity * 1_000))
            .clamp(MIN_ZPIQ_OVERLAP_ERROR_PPB, MAX_ZPIQ_OVERLAP_ERROR_PPB);

        let telem_digest = blake3_hash(&telem_bytes);
        self.parity_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_ZPIQ_PARITY_DEMODULATED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(ZpiqZeroPiQubitDescriptor, [u8; ZPIQ_ZERO_PI_QUBIT_WIRE_LEN]), ZpiqZeroPiQubitError>
    {
        if self.lifecycle_flags & FLAG_ZPIQ_PARITY_DEMODULATED == 0 {
            return Err(ZpiqZeroPiQubitError::InvalidLifecycleOrder {
                required: FLAG_ZPIQ_PARITY_DEMODULATED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(ZpiqZeroPiQubitError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_ZPIQ_LATENCY_NS {
            return Err(ZpiqZeroPiQubitError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_ZPIQ_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_ZPIQ_STATE_LATCHED | FLAG_ZPIQ_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.parity_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_superinductance_nh.to_le_bytes());
        post_state_buf[72..76].copy_from_slice(&self.mean_state_fidelity_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = ZpiqZeroPiQubitDescriptor {
            magic: ZPIQ_ZERO_PI_QUBIT_MAGIC,
            version: ZPIQ_ZERO_PI_QUBIT_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_zero_pi_qubit_count: self.evaluated_qubit_count,
            mean_superinductance_nanohenry: self.mean_superinductance_nh,
            mean_josephson_coupling_ratio_ej_ec_scaled: self.mean_ej_ec_ratio_scaled,
            mean_dephasing_protection_exponent_scaled: self.mean_dephasing_exponent_scaled,
            mean_parity_relaxation_lifetime_microseconds: self.mean_parity_lifetime_us,
            mean_wavefunction_overlap_error_ppb: self.mean_overlap_error_ppb,
            mean_quantum_state_fidelity_permille: self.mean_state_fidelity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            hamiltonian_calibration_merkle_root: self.calibration_merkle_root,
            parity_telemetry_digest: self.parity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_zpiq_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[ZpiqHamiltonianCalibrationEntry],
        telemetry: &[ZpiqParityTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(ZpiqZeroPiQubitDescriptor, [u8; ZPIQ_ZERO_PI_QUBIT_WIRE_LEN]), ZpiqZeroPiQubitError>
    {
        let t0 = Instant::now();
        self.initialize_superinductors_and_biasing(profile_id, cals, tx_master, rx_target)?;
        self.demodulate_parity_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_ZPIQ_LATENCY_NS))
    }
}

/// Helper function to create test node HGEI identities.
pub fn make_test_zpiq_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x5A;
    out[1] = 0xA5;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage217_zpiq_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<ZpiqZeroPiQubitDescriptor>(),
            ZPIQ_ZERO_PI_QUBIT_WIRE_LEN,
            "ZpiqZeroPiQubitDescriptor memory size must be exactly 240 bytes"
        );
        assert_eq!(
            ZPIQ_ZERO_PI_QUBIT_WIRE_LEN, 240,
            "Wire length constant must be exactly 240"
        );
    }

    #[test]
    fn test_stage217_zpiq_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = ZpiqZeroPiQubitEngine::new(10).with_auth_key(auth_key);

        let cals = vec![ZpiqHamiltonianCalibrationEntry {
            qubit_id: 1,
            superinductance_nh: 50_000,
            josephson_energy_ej_mhz: 10_000,
            charging_energy_ec_mhz: 500,
        }];
        let telemetry = vec![ZpiqParityTelemetryEntry {
            qubit_id: 1,
            parity_lifetime_us: 20_000,
            dephasing_exponent_scaled: 45_000,
            state_fidelity_permille: 998,
        }];

        let node_a = make_test_zpiq_node(1);
        let node_b = make_test_zpiq_node(2);

        let (_desc, wire) = engine
            .execute_full_zpiq_lifecycle(
                PROFILE_ZERO_PI_TOPOLOGICAL_PARITY_PROTECTION,
                &cals,
                &telemetry,
                20,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        // Verify untampered wire succeeds
        let decoded = ZpiqZeroPiQubitDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(decoded.is_ok());

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            let res = ZpiqZeroPiQubitDescriptor::from_wire_bytes(&corrupted, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at byte {idx} must cause verification failure"
            );
        }
    }

    #[test]
    fn test_stage217_zpiq_full_lifecycle_and_verification() {
        let auth_key = [0x42u8; 32];
        let mut engine = ZpiqZeroPiQubitEngine::new(100).with_auth_key(auth_key);

        let cals = (0..8)
            .map(|i| ZpiqHamiltonianCalibrationEntry {
                qubit_id: i as u32,
                superinductance_nh: 40_000 + (i as u32) * 1_000,
                josephson_energy_ej_mhz: 8_000 + (i as u32) * 500,
                charging_energy_ec_mhz: 400 + (i as u32) * 20,
            })
            .collect::<Vec<_>>();

        let telemetry = (0..8)
            .map(|i| ZpiqParityTelemetryEntry {
                qubit_id: i as u32,
                parity_lifetime_us: 15_000 + (i as u32) * 500,
                dephasing_exponent_scaled: 30_000 + (i as u32) * 1_000,
                state_fidelity_permille: 995 + (i as u32 % 5),
            })
            .collect::<Vec<_>>();

        let node_a = make_test_zpiq_node(10);
        let node_b = make_test_zpiq_node(20);

        let (desc, wire) = engine
            .execute_full_zpiq_lifecycle(
                PROFILE_DISJOINT_WAVEFUNCTION_COHERENCE_PRESERVATION,
                &cals,
                &telemetry,
                110,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(desc.epoch, 110);
        assert_eq!(desc.evaluated_zero_pi_qubit_count, 8);
        assert_eq!(desc.flags, FLAG_ALL_ZPIQ_STAGES);

        let parsed =
            ZpiqZeroPiQubitDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decoding failed");
        assert_eq!(desc, parsed);
    }
}
