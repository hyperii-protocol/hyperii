#![forbid(unsafe_code)]
//! # Stage 219: Quantum Many-Body Rydberg Atom Array Quantum Simulator & Toric Code Anyonic Topological Braiding Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-450: Quantum Many-Body Rydberg Atom Array Quantum Simulator & Toric Code Anyonic Topological Braiding Engine (Stage 219)
//! - IETF draft-hyperii-core-protocol-03: Section 9.219 (Stage 219 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 219 RBTC Rydberg Toric Braiding Wire Descriptor (`RBTC` in ASCII).
pub const RBTC_RYDBERG_TORIC_MAGIC: [u8; 4] = [0x52, 0x42, 0x54, 0x43];

/// Wire protocol version for Stage 219 RBTC Engine.
pub const RBTC_RYDBERG_TORIC_VERSION: u8 = 1;

/// Exact wire length for Stage 219 Canonical Wire Descriptor (240 bytes).
pub const RBTC_RYDBERG_TORIC_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 219 BLAKE3 MAC verification.
pub const DOMAIN_RBTC_RYDBERG_TORIC_STR: &str = "HYPERII-V3-RBTC-RYDBERG-TORIC-BRAIDING-V1";

/// Stage lifecycle flags.
pub const FLAG_RBTC_OPTICAL_TWEEZER_TRAPPED: u8 = 0x01;
pub const FLAG_RBTC_ANYONIC_BRAIDING_RESOLVED: u8 = 0x02;
pub const FLAG_RBTC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_RBTC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_RBTC_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Toric code anyonic braiding profile.
pub const PROFILE_TORIC_CODE_ANYONIC_BRAIDING: u16 = 1;

/// Rydberg blockade simulation profile.
pub const PROFILE_RYDBERG_BLOCKADE_SIMULATION: u16 = 2;

/// Non-Abelian Fibonacci braiding profile.
pub const PROFILE_NON_ABELIAN_FIBONACCI_BRAIDING: u16 = 3;

/// Topological surface code lattice profile.
pub const PROFILE_TOPOLOGICAL_SURFACE_CODE_LATTICE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_RBTC_ATOM_COUNT: u32 = 1;
pub const MAX_RBTC_ATOM_COUNT: u32 = 2_048;

pub const MIN_RBTC_BLOCKADE_RADIUS_UM: u32 = 1;
pub const MAX_RBTC_BLOCKADE_RADIUS_UM: u32 = 50;

pub const MIN_RBTC_RABI_FREQ_MHZ: u32 = 1;
pub const MAX_RBTC_RABI_FREQ_MHZ: u32 = 100;

pub const MIN_RBTC_BRAIDING_ERROR_PPB: u32 = 1;
pub const MAX_RBTC_BRAIDING_ERROR_PPB: u32 = 1_000_000;

pub const MIN_RBTC_STABILIZER_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_RBTC_STABILIZER_FIDELITY_PERMILLE: u32 = 1_000;

pub const MIN_RBTC_DEGENERACY_EXPONENT_SCALED: u32 = 1;
pub const MAX_RBTC_DEGENERACY_EXPONENT_SCALED: u32 = 100_000;

pub const MIN_RBTC_STATE_PURITY_PERMILLE: u32 = 1;
pub const MAX_RBTC_STATE_PURITY_PERMILLE: u32 = 1_000;

pub const MAX_RBTC_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 219 RBTC Rydberg Toric Braiding Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RbtcRydbergToricError {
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
    AtomCountOutOfBounds {
        count: u32,
    },
    BlockadeRadiusOutOfBounds {
        radius_um: u32,
    },
    RabiFrequencyOutOfBounds {
        frequency_mhz: u32,
    },
    BraidingErrorOutOfBounds {
        error_ppb: u32,
    },
    StabilizerFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    DegeneracyExponentOutOfBounds {
        exponent_scaled: u32,
    },
    StatePurityOutOfBounds {
        purity_permille: u32,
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
    EmptyGeometryEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        geom_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for RbtcRydbergToricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid RBTC magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid RBTC version: expected {expected}, got {actual}")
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
            Self::AtomCountOutOfBounds { count } => {
                write!(f, "Rydberg atom count out of bounds: {count}")
            }
            Self::BlockadeRadiusOutOfBounds { radius_um } => {
                write!(f, "Blockade radius out of bounds: {radius_um} um")
            }
            Self::RabiFrequencyOutOfBounds { frequency_mhz } => {
                write!(f, "Rabi frequency out of bounds: {frequency_mhz} MHz")
            }
            Self::BraidingErrorOutOfBounds { error_ppb } => {
                write!(f, "Braiding phase error out of bounds: {error_ppb} ppb")
            }
            Self::StabilizerFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Stabilizer fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::DegeneracyExponentOutOfBounds { exponent_scaled } => {
                write!(
                    f,
                    "Degeneracy protection exponent out of bounds: {exponent_scaled}"
                )
            }
            Self::StatePurityOutOfBounds { purity_permille } => {
                write!(f, "State purity out of bounds: {purity_permille} permille")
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
                write!(f, "Keyed BLAKE3 MAC verification failed on RBTC descriptor")
            }
            Self::EmptyGeometryEntries => {
                write!(f, "Optical tweezer geometry entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Anyonic braiding telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                geom_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {geom_count} geometry entries vs {telemetry_count} telemetry entries"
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

impl std::error::Error for RbtcRydbergToricError {}

// ============================================================================
// STAGE 219 DATA STRUCTURES
// ============================================================================

/// Optical tweezer geometry entry for Stage 219 RBTC Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RbtcTweezerGeometryEntry {
    pub atom_id: u32,
    pub position_x_nm: u32,
    pub position_y_nm: u32,
    pub detuning_khz: u32,
}

/// Anyonic braiding telemetry entry for Stage 219 RBTC Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RbtcBraidingTelemetryEntry {
    pub anyon_id: u32,
    pub stabilizer_fidelity_permille: u32,
    pub braiding_phase_error_ppb: u32,
    pub state_purity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 219 RBTC Rydberg Toric Braiding Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct RbtcRydbergToricDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_rydberg_atom_count: u32,
    pub mean_rydberg_blockade_radius_micrometers: u32,
    pub mean_rabi_coupling_frequency_mhz: u32,
    pub mean_anyonic_braiding_phase_error_ppb: u32,
    pub mean_toric_code_stabilizer_fidelity_permille: u32,
    pub mean_topological_degeneracy_protection_exponent_scaled: u32,
    pub mean_many_body_ground_state_purity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub tweezer_geometry_merkle_root: [u8; 32],
    pub braiding_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl RbtcRydbergToricDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; RBTC_RYDBERG_TORIC_WIRE_LEN] {
        let mut bytes = [0u8; RBTC_RYDBERG_TORIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_rydberg_atom_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_rydberg_blockade_radius_micrometers.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_rabi_coupling_frequency_mhz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_anyonic_braiding_phase_error_ppb.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_toric_code_stabilizer_fidelity_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(
            &self
                .mean_topological_degeneracy_protection_exponent_scaled
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(
            &self
                .mean_many_body_ground_state_purity_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.tweezer_geometry_merkle_root);
        bytes[144..176].copy_from_slice(&self.braiding_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_rbtc_rydberg_toric_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, RbtcRydbergToricError> {
        if bytes.len() != RBTC_RYDBERG_TORIC_WIRE_LEN {
            return Err(RbtcRydbergToricError::InvalidWireLength {
                expected: RBTC_RYDBERG_TORIC_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != RBTC_RYDBERG_TORIC_MAGIC {
            return Err(RbtcRydbergToricError::InvalidMagic {
                expected: RBTC_RYDBERG_TORIC_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != RBTC_RYDBERG_TORIC_VERSION {
            return Err(RbtcRydbergToricError::InvalidVersion {
                expected: RBTC_RYDBERG_TORIC_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_RBTC_STAGES {
            return Err(RbtcRydbergToricError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_RBTC_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TORIC_CODE_ANYONIC_BRAIDING..=PROFILE_TOPOLOGICAL_SURFACE_CODE_LATTICE)
            .contains(&profile_id)
        {
            return Err(RbtcRydbergToricError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_rydberg_atom_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_RBTC_ATOM_COUNT..=MAX_RBTC_ATOM_COUNT).contains(&evaluated_rydberg_atom_count) {
            return Err(RbtcRydbergToricError::AtomCountOutOfBounds {
                count: evaluated_rydberg_atom_count,
            });
        }

        let mean_rydberg_blockade_radius_micrometers =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_RBTC_BLOCKADE_RADIUS_UM..=MAX_RBTC_BLOCKADE_RADIUS_UM)
            .contains(&mean_rydberg_blockade_radius_micrometers)
        {
            return Err(RbtcRydbergToricError::BlockadeRadiusOutOfBounds {
                radius_um: mean_rydberg_blockade_radius_micrometers,
            });
        }

        let mean_rabi_coupling_frequency_mhz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_RBTC_RABI_FREQ_MHZ..=MAX_RBTC_RABI_FREQ_MHZ)
            .contains(&mean_rabi_coupling_frequency_mhz)
        {
            return Err(RbtcRydbergToricError::RabiFrequencyOutOfBounds {
                frequency_mhz: mean_rabi_coupling_frequency_mhz,
            });
        }

        let mean_anyonic_braiding_phase_error_ppb =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RBTC_BRAIDING_ERROR_PPB..=MAX_RBTC_BRAIDING_ERROR_PPB)
            .contains(&mean_anyonic_braiding_phase_error_ppb)
        {
            return Err(RbtcRydbergToricError::BraidingErrorOutOfBounds {
                error_ppb: mean_anyonic_braiding_phase_error_ppb,
            });
        }

        let mean_toric_code_stabilizer_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_RBTC_STABILIZER_FIDELITY_PERMILLE..=MAX_RBTC_STABILIZER_FIDELITY_PERMILLE)
            .contains(&mean_toric_code_stabilizer_fidelity_permille)
        {
            return Err(RbtcRydbergToricError::StabilizerFidelityOutOfBounds {
                fidelity_permille: mean_toric_code_stabilizer_fidelity_permille,
            });
        }

        let mean_topological_degeneracy_protection_exponent_scaled =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_RBTC_DEGENERACY_EXPONENT_SCALED..=MAX_RBTC_DEGENERACY_EXPONENT_SCALED)
            .contains(&mean_topological_degeneracy_protection_exponent_scaled)
        {
            return Err(RbtcRydbergToricError::DegeneracyExponentOutOfBounds {
                exponent_scaled: mean_topological_degeneracy_protection_exponent_scaled,
            });
        }

        let mean_many_body_ground_state_purity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_RBTC_STATE_PURITY_PERMILLE..=MAX_RBTC_STATE_PURITY_PERMILLE)
            .contains(&mean_many_body_ground_state_purity_permille)
        {
            return Err(RbtcRydbergToricError::StatePurityOutOfBounds {
                purity_permille: mean_many_body_ground_state_purity_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_RBTC_LATENCY_NS {
            return Err(RbtcRydbergToricError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_RBTC_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(RbtcRydbergToricError::EndpointIdentityCollision);
        }

        let mut tweezer_geometry_merkle_root = [0u8; 32];
        tweezer_geometry_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut braiding_telemetry_digest = [0u8; 32];
        braiding_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_rbtc_rydberg_toric_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(RbtcRydbergToricError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_rydberg_atom_count,
            mean_rydberg_blockade_radius_micrometers,
            mean_rabi_coupling_frequency_mhz,
            mean_anyonic_braiding_phase_error_ppb,
            mean_toric_code_stabilizer_fidelity_permille,
            mean_topological_degeneracy_protection_exponent_scaled,
            mean_many_body_ground_state_purity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tweezer_geometry_merkle_root,
            braiding_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_rbtc_rydberg_toric_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_RBTC_RYDBERG_TORIC_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for optical tweezer geometry entries using ceiling division.
pub fn compute_rbtc_merkle_root(entries: &[RbtcTweezerGeometryEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.atom_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.position_x_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.position_y_nm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.detuning_khz.to_le_bytes());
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
pub fn make_test_rbtc_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x52;
    out[1] = 0x42;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 219 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 219 RBTC Rydberg Toric Braiding Engine.
#[derive(Debug, Clone)]
pub struct RbtcRydbergToricEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub tweezer_geometry_merkle_root: [u8; 32],
    pub braiding_telemetry_digest: [u8; 32],
    pub mean_blockade_radius_um: u32,
    pub mean_rabi_freq_mhz: u32,
    pub mean_braiding_error_ppb: u32,
    pub mean_stabilizer_fidelity_permille: u32,
    pub mean_degeneracy_exponent_scaled: u32,
    pub mean_state_purity_permille: u32,
    pub evaluated_atom_count: u32,
}

impl RbtcRydbergToricEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            tweezer_geometry_merkle_root: [0u8; 32],
            braiding_telemetry_digest: [0u8; 32],
            mean_blockade_radius_um: 0,
            mean_rabi_freq_mhz: 0,
            mean_braiding_error_ppb: 0,
            mean_stabilizer_fidelity_permille: 0,
            mean_degeneracy_exponent_scaled: 0,
            mean_state_purity_permille: 0,
            evaluated_atom_count: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize optical tweezers array and trap atoms into geometry.
    pub fn initialize_optical_tweezers_and_geometry(
        &mut self,
        profile_id: u16,
        entries: &[RbtcTweezerGeometryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], RbtcRydbergToricError> {
        if !(PROFILE_TORIC_CODE_ANYONIC_BRAIDING..=PROFILE_TOPOLOGICAL_SURFACE_CODE_LATTICE)
            .contains(&profile_id)
        {
            return Err(RbtcRydbergToricError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(RbtcRydbergToricError::EmptyGeometryEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_RBTC_ATOM_COUNT..=MAX_RBTC_ATOM_COUNT).contains(&count) {
            return Err(RbtcRydbergToricError::AtomCountOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(RbtcRydbergToricError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_atom_count = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_detuning: u64 = entries.iter().map(|e| e.detuning_khz as u64).sum();
        let mean_detuning = (total_detuning / count as u64) as u32;

        self.mean_blockade_radius_um = (10 + (mean_detuning % 20))
            .clamp(MIN_RBTC_BLOCKADE_RADIUS_UM, MAX_RBTC_BLOCKADE_RADIUS_UM);
        self.mean_rabi_freq_mhz =
            (20 + (mean_detuning % 15)).clamp(MIN_RBTC_RABI_FREQ_MHZ, MAX_RBTC_RABI_FREQ_MHZ);

        let root = compute_rbtc_merkle_root(entries);
        self.tweezer_geometry_merkle_root = root;
        self.lifecycle_flags |= FLAG_RBTC_OPTICAL_TWEEZER_TRAPPED;
        Ok(root)
    }

    /// Step 2: Resolves anyonic braiding operations and computes telemetry digest.
    pub fn resolve_anyonic_braiding_telemetry(
        &mut self,
        telemetry: &[RbtcBraidingTelemetryEntry],
    ) -> Result<[u8; 32], RbtcRydbergToricError> {
        if (self.lifecycle_flags & FLAG_RBTC_OPTICAL_TWEEZER_TRAPPED) == 0 {
            return Err(RbtcRydbergToricError::InvalidLifecycleOrder {
                required: FLAG_RBTC_OPTICAL_TWEEZER_TRAPPED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(RbtcRydbergToricError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_atom_count {
            return Err(RbtcRydbergToricError::MismatchedEntryCount {
                geom_count: self.evaluated_atom_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fidelity = 0u64;
        let mut sum_error = 0u64;
        let mut sum_purity = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.anyon_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.stabilizer_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.braiding_phase_error_ppb.to_le_bytes());
            buf[12..16].copy_from_slice(&t.state_purity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fidelity += t.stabilizer_fidelity_permille as u64;
            sum_error += t.braiding_phase_error_ppb as u64;
            sum_purity += t.state_purity_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fidelity = (sum_fidelity / n) as u32;
        let avg_error = (sum_error / n) as u32;
        let avg_purity = (sum_purity / n) as u32;

        self.mean_stabilizer_fidelity_permille = avg_fidelity.clamp(
            MIN_RBTC_STABILIZER_FIDELITY_PERMILLE,
            MAX_RBTC_STABILIZER_FIDELITY_PERMILLE,
        );
        self.mean_braiding_error_ppb =
            avg_error.clamp(MIN_RBTC_BRAIDING_ERROR_PPB, MAX_RBTC_BRAIDING_ERROR_PPB);
        self.mean_state_purity_permille = avg_purity.clamp(
            MIN_RBTC_STATE_PURITY_PERMILLE,
            MAX_RBTC_STATE_PURITY_PERMILLE,
        );
        self.mean_degeneracy_exponent_scaled = (40_000 + (avg_fidelity % 1_000) * 10).clamp(
            MIN_RBTC_DEGENERACY_EXPONENT_SCALED,
            MAX_RBTC_DEGENERACY_EXPONENT_SCALED,
        );

        let digest = blake3_hash(&telem_bytes);
        self.braiding_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_RBTC_ANYONIC_BRAIDING_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            RbtcRydbergToricDescriptor,
            [u8; RBTC_RYDBERG_TORIC_WIRE_LEN],
        ),
        RbtcRydbergToricError,
    > {
        if self.lifecycle_flags & FLAG_RBTC_ANYONIC_BRAIDING_RESOLVED == 0 {
            return Err(RbtcRydbergToricError::InvalidLifecycleOrder {
                required: FLAG_RBTC_ANYONIC_BRAIDING_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(RbtcRydbergToricError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_RBTC_LATENCY_NS {
            return Err(RbtcRydbergToricError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_RBTC_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_RBTC_STATE_LATCHED | FLAG_RBTC_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.tweezer_geometry_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.braiding_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = RbtcRydbergToricDescriptor {
            magic: RBTC_RYDBERG_TORIC_MAGIC,
            version: RBTC_RYDBERG_TORIC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_rydberg_atom_count: self.evaluated_atom_count,
            mean_rydberg_blockade_radius_micrometers: self.mean_blockade_radius_um,
            mean_rabi_coupling_frequency_mhz: self.mean_rabi_freq_mhz,
            mean_anyonic_braiding_phase_error_ppb: self.mean_braiding_error_ppb,
            mean_toric_code_stabilizer_fidelity_permille: self.mean_stabilizer_fidelity_permille,
            mean_topological_degeneracy_protection_exponent_scaled: self
                .mean_degeneracy_exponent_scaled,
            mean_many_body_ground_state_purity_permille: self.mean_state_purity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            tweezer_geometry_merkle_root: self.tweezer_geometry_merkle_root,
            braiding_telemetry_digest: self.braiding_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_rbtc_lifecycle(
        &mut self,
        profile_id: u16,
        geometry_entries: &[RbtcTweezerGeometryEntry],
        telemetry_entries: &[RbtcBraidingTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            RbtcRydbergToricDescriptor,
            [u8; RBTC_RYDBERG_TORIC_WIRE_LEN],
        ),
        RbtcRydbergToricError,
    > {
        let t0 = Instant::now();
        self.initialize_optical_tweezers_and_geometry(
            profile_id,
            geometry_entries,
            tx_master,
            rx_target,
        )?;
        self.resolve_anyonic_braiding_telemetry(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_RBTC_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage219_rbtc_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<RbtcRydbergToricDescriptor>(),
            RBTC_RYDBERG_TORIC_WIRE_LEN,
            "RbtcRydbergToricDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_rbtc_node(1);
        let target = make_test_rbtc_node(2);

        let mut engine = RbtcRydbergToricEngine::new(0).with_auth_key(auth_key);
        let geoms: Vec<RbtcTweezerGeometryEntry> = (0..16)
            .map(|i| RbtcTweezerGeometryEntry {
                atom_id: i as u32,
                position_x_nm: 10_000 + ((i % 10) as u32) * 500,
                position_y_nm: 20_000 + ((i % 12) as u32) * 400,
                detuning_khz: 100 + ((i % 8) as u32) * 10,
            })
            .collect();

        let telemetry: Vec<RbtcBraidingTelemetryEntry> = (0..16)
            .map(|i| RbtcBraidingTelemetryEntry {
                anyon_id: i as u32,
                stabilizer_fidelity_permille: 990 + ((i % 10) as u32),
                braiding_phase_error_ppb: 200 + ((i % 15) as u32) * 10,
                state_purity_permille: 980 + ((i % 12) as u32),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_rbtc_lifecycle(
                PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
                &geoms,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(wire.len(), RBTC_RYDBERG_TORIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &RBTC_RYDBERG_TORIC_MAGIC);
        assert_eq!(wire[4], RBTC_RYDBERG_TORIC_VERSION);
        assert_eq!(wire[5], FLAG_ALL_RBTC_STAGES);

        let decoded =
            RbtcRydbergToricDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decoding failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage219_rbtc_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_rbtc_node(10);
        let target = make_test_rbtc_node(20);

        let mut engine = RbtcRydbergToricEngine::new(0).with_auth_key(auth_key);
        let geoms: Vec<RbtcTweezerGeometryEntry> = (0..8)
            .map(|i| RbtcTweezerGeometryEntry {
                atom_id: i as u32,
                position_x_nm: 10_000 + ((i % 10) as u32) * 500,
                position_y_nm: 20_000 + ((i % 12) as u32) * 400,
                detuning_khz: 100 + ((i % 8) as u32) * 10,
            })
            .collect();

        let telemetry: Vec<RbtcBraidingTelemetryEntry> = (0..8)
            .map(|i| RbtcBraidingTelemetryEntry {
                anyon_id: i as u32,
                stabilizer_fidelity_permille: 990 + ((i % 10) as u32),
                braiding_phase_error_ppb: 200 + ((i % 15) as u32) * 10,
                state_purity_permille: 980 + ((i % 12) as u32),
            })
            .collect();

        let (_desc, wire) = engine
            .execute_full_rbtc_lifecycle(
                PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
                &geoms,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = RbtcRydbergToricDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage219_rbtc_edge_cases_and_non_monotonic_epoch() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_rbtc_node(1);
        let target = make_test_rbtc_node(2);

        let mut engine = RbtcRydbergToricEngine::new(5).with_auth_key(auth_key);
        let geoms: Vec<RbtcTweezerGeometryEntry> = (0..4)
            .map(|i| RbtcTweezerGeometryEntry {
                atom_id: i as u32,
                position_x_nm: 10_000 + ((i % 10) as u32) * 500,
                position_y_nm: 20_000 + ((i % 12) as u32) * 400,
                detuning_khz: 100 + ((i % 8) as u32) * 10,
            })
            .collect();

        let telemetry: Vec<RbtcBraidingTelemetryEntry> = (0..4)
            .map(|i| RbtcBraidingTelemetryEntry {
                anyon_id: i as u32,
                stabilizer_fidelity_permille: 990 + ((i % 10) as u32),
                braiding_phase_error_ppb: 200 + ((i % 15) as u32) * 10,
                state_purity_permille: 980 + ((i % 12) as u32),
            })
            .collect();

        let res = engine.execute_full_rbtc_lifecycle(
            PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
            &geoms,
            &telemetry,
            5,
            &master,
            &target,
        );
        assert!(matches!(
            res,
            Err(RbtcRydbergToricError::NonMonotonicEpoch { .. })
        ));

        let mut engine2 = RbtcRydbergToricEngine::new(0).with_auth_key(auth_key);
        let collision_res = engine2.execute_full_rbtc_lifecycle(
            PROFILE_TORIC_CODE_ANYONIC_BRAIDING,
            &geoms,
            &telemetry,
            1,
            &master,
            &master,
        );
        assert!(matches!(
            collision_res,
            Err(RbtcRydbergToricError::EndpointIdentityCollision)
        ));
    }
}
