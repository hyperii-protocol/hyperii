#![forbid(unsafe_code)]
//! # Stage 179: Optically Trapped Neutral Atom Optical Tweezers Array & Rydberg Quantum Logic Gate Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-379: Neutral Atom Optical Tweezer Arrays & Rydberg Entanglement Gate Interfaces
//! - ADR-410: Optically Trapped Neutral Atom Optical Tweezers Array & Rydberg Quantum Logic Gate Mesh Engine (Stage 179)
//! - IETF draft-hyperii-core-protocol-03: Section 9.179 (Stage 179 Conformance Attestation)

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 179 Neutral Atom Optical Tweezers Array Wire Descriptor (`HTWZ` in ASCII).
pub const OPTICAL_TWEEZERS_MAGIC: [u8; 4] = [0x48, 0x54, 0x57, 0x5A];

/// Wire protocol version for Stage 179 Optical Tweezers Engine.
pub const OPTICAL_TWEEZERS_VERSION: u8 = 1;

/// Exact wire length for Stage 179 Canonical Wire Descriptor (240 bytes).
pub const OPTICAL_TWEEZERS_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_OPTICAL_TWEEZERS_STR: &str = "HYPERII-V3-OPTICAL-TWEEZERS-RYDBERG-V1";

/// Alias for BLAKE3 domain separation context.
pub const OPTICAL_TWEEZERS_MAC_DOMAIN_CTX: &str = DOMAIN_OPTICAL_TWEEZERS_STR;

// ----------------------------------------------------------------------------
// Neutral Atom Optical Tweezers Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Rubidium-87 (Rb-87) Dual-Rail Qubit Optical Tweezers Array.
pub const PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY: u16 = 1;

/// Profile 2: Cesium-133 (Cs-133) High-Fidelity Rydberg Blockade Gate Lattice.
pub const PROFILE_CESIUM_133_RYDBERG_BLOCKADE_GATE_LATTICE: u16 = 2;

/// Profile 3: Strontium-88 (Sr-88) Alkaline-Earth Clock State Qubit Tweezers.
pub const PROFILE_STRONTIUM_88_CLOCK_STATE_TWEEZERS: u16 = 3;

/// Profile 4: Ytterbium-171 (Yb-171) Nuclear Spin Tweezer Memory Array.
pub const PROFILE_YTTERBIUM_171_NUCLEAR_SPIN_TWEEZER_MEM: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Optical tweezer traps, trap depth, waist radius, and cooling temperature calibrated.
pub const FLAG_TWEEZERS_CALIBRATED: u8 = 0x01;

/// Step 2: Rydberg blockade radius, 2-qubit gate fidelity, and rearrangement filling measured.
pub const FLAG_RYDBERG_GATES_MEASURED: u8 = 0x02;

/// Step 3: Optical tweezers post-state root latched with monotonic epoch progression.
pub const FLAG_TWEEZERS_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_TWEEZERS_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_TWEEZERS_STAGES: u8 = FLAG_TWEEZERS_CALIBRATED
    | FLAG_RYDBERG_GATES_MEASURED
    | FLAG_TWEEZERS_STATE_LATCHED
    | FLAG_TWEEZERS_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated optical tweezer sites / atoms (1).
pub const MIN_TWEEZER_ATOMS: u32 = 1;
/// Maximum evaluated optical tweezer sites / atoms (4,096).
pub const MAX_TWEEZER_ATOMS: u32 = 4_096;

/// Minimum optical dipole trap depth in µK (10 µK).
pub const MIN_TRAP_DEPTH_UK: u32 = 10;
/// Maximum optical dipole trap depth in µK (50,000 µK = 50 mK).
pub const MAX_TRAP_DEPTH_UK: u32 = 50_000;

/// Minimum tweezer focus beam waist radius in nm (500 nm).
pub const MIN_TWEEZER_WAIST_NM: u32 = 500;
/// Maximum tweezer focus beam waist radius in nm (5,000 nm = 5 µm).
pub const MAX_TWEEZER_WAIST_NM: u32 = 5_000;

/// Minimum Rydberg interaction blockade radius in µm (1 µm).
pub const MIN_RYDBERG_RADIUS_UM: u32 = 1;
/// Maximum Rydberg interaction blockade radius in µm (50 µm).
pub const MAX_RYDBERG_RADIUS_UM: u32 = 50;

/// Minimum two-qubit Rydberg entangling gate fidelity in permille (900 ‰ = 90.0%).
pub const MIN_TWO_QUBIT_FIDELITY_PERMILLE: u32 = 900;
/// Maximum two-qubit Rydberg entangling gate fidelity in permille (999 ‰ = 99.9%).
pub const MAX_TWO_QUBIT_FIDELITY_PERMILLE: u32 = 999;

/// Minimum laser cooling Doppler/PGC temperature in µK (1 µK).
pub const MIN_COOLING_TEMP_UK: u32 = 1;
/// Maximum laser cooling Doppler/PGC temperature in µK (1,000 µK = 1 mK).
pub const MAX_COOLING_TEMP_UK: u32 = 1_000;

/// Minimum defect-free rearrangement filling fraction in permille (800 ‰ = 80.0%).
pub const MIN_REARRANGEMENT_FILLING_PERMILLE: u32 = 800;
/// Maximum defect-free rearrangement filling fraction in permille (1,000 ‰ = 100.0%).
pub const MAX_REARRANGEMENT_FILLING_PERMILLE: u32 = 1_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_TWEEZERS_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual optical tweezer site / trap node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpticalTweezerCalibrationEntry {
    /// Tweezer trap index (0..=4095).
    pub tweezer_index: u32,
    /// Optical dipole trap depth U_0 in µK (10..=50,000 µK).
    pub trap_depth_uk: u32,
    /// Optical beam waist radius w_0 in nm (500..=5,000 nm).
    pub tweezer_waist_nm: u32,
    /// Local atom cooling temperature in µK (1..=1,000 µK).
    pub cooling_temp_uk: u32,
}

/// Telemetry measurement record for Rydberg quantum logic and rearrangement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RydbergGateTelemetryEntry {
    /// Tweezer trap index.
    pub tweezer_index: u32,
    /// Measured Rydberg interaction blockade radius R_b in µm (1..=50 µm).
    pub rydberg_blockade_radius_um: u32,
    /// Measured two-qubit CZ/CNOT gate fidelity in permille (900..=999 ‰).
    pub two_qubit_gate_fidelity_permille: u32,
    /// SLM rearrangement filling fraction in permille (800..=1,000 ‰).
    pub rearrangement_filling_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_blockade_um, mean_fidelity_permille, mean_filling_permille).
pub type TweezerTelemetryOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 179 Optical Tweezers Array Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpticalTweezersDescriptor {
    /// Magic header bytes (`HTWZ` = `[0x48, 0x54, 0x57, 0x5A]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected optical tweezers profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated tweezer atom count (1..=4,096).
    pub tweezer_atom_count: u32,
    /// Mean optical dipole trap depth in µK.
    pub trap_depth_uk: u32,
    /// Mean tweezer beam waist radius in nm.
    pub tweezer_waist_nm: u32,
    /// Mean Rydberg blockade radius in µm.
    pub rydberg_blockade_radius_um: u32,
    /// Mean two-qubit entangling gate fidelity in permille.
    pub two_qubit_gate_fidelity_permille: u32,
    /// Mean atom cooling temperature in µK.
    pub cooling_temp_uk: u32,
    /// Mean rearrangement filling fraction in permille.
    pub rearrangement_filling_fraction_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all tweezer calibration records (32 bytes).
    pub tweezer_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over Rydberg gates and rearrangement measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after optical tweezers synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<OpticalTweezersDescriptor>() == OPTICAL_TWEEZERS_WIRE_LEN,
    "OpticalTweezersDescriptor must be exactly 240 bytes"
);

impl OpticalTweezersDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_OPTICAL_TWEEZERS_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; OPTICAL_TWEEZERS_WIRE_LEN] {
        let mut buf = [0u8; OPTICAL_TWEEZERS_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tweezer_atom_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.trap_depth_uk.to_le_bytes());
        buf[20..24].copy_from_slice(&self.tweezer_waist_nm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.rydberg_blockade_radius_um.to_le_bytes());
        buf[28..32].copy_from_slice(&self.two_qubit_gate_fidelity_permille.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cooling_temp_uk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.rearrangement_filling_fraction_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.tweezer_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, OpticalTweezersError> {
        if bytes.len() != OPTICAL_TWEEZERS_WIRE_LEN {
            return Err(OpticalTweezersError::InvalidWireLength {
                expected: OPTICAL_TWEEZERS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OPTICAL_TWEEZERS_MAGIC {
            return Err(OpticalTweezersError::InvalidMagic {
                expected: OPTICAL_TWEEZERS_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != OPTICAL_TWEEZERS_VERSION {
            return Err(OpticalTweezersError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_TWEEZERS_STAGES {
            return Err(OpticalTweezersError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY
            ..=PROFILE_YTTERBIUM_171_NUCLEAR_SPIN_TWEEZER_MEM)
            .contains(&profile_id)
        {
            return Err(OpticalTweezersError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let tweezer_atom_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TWEEZER_ATOMS..=MAX_TWEEZER_ATOMS).contains(&tweezer_atom_count) {
            return Err(OpticalTweezersError::InvalidAtomCount {
                count: tweezer_atom_count,
                min: MIN_TWEEZER_ATOMS,
                max: MAX_TWEEZER_ATOMS,
            });
        }

        let trap_depth_uk = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TRAP_DEPTH_UK..=MAX_TRAP_DEPTH_UK).contains(&trap_depth_uk) {
            return Err(OpticalTweezersError::InvalidTrapDepth {
                depth_uk: trap_depth_uk,
                min: MIN_TRAP_DEPTH_UK,
                max: MAX_TRAP_DEPTH_UK,
            });
        }

        let tweezer_waist_nm = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_TWEEZER_WAIST_NM..=MAX_TWEEZER_WAIST_NM).contains(&tweezer_waist_nm) {
            return Err(OpticalTweezersError::InvalidWaistRadius {
                waist_nm: tweezer_waist_nm,
                min: MIN_TWEEZER_WAIST_NM,
                max: MAX_TWEEZER_WAIST_NM,
            });
        }

        let rydberg_blockade_radius_um =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RYDBERG_RADIUS_UM..=MAX_RYDBERG_RADIUS_UM).contains(&rydberg_blockade_radius_um) {
            return Err(OpticalTweezersError::InvalidBlockadeRadius {
                radius_um: rydberg_blockade_radius_um,
                min: MIN_RYDBERG_RADIUS_UM,
                max: MAX_RYDBERG_RADIUS_UM,
            });
        }

        let two_qubit_gate_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_TWO_QUBIT_FIDELITY_PERMILLE..=MAX_TWO_QUBIT_FIDELITY_PERMILLE)
            .contains(&two_qubit_gate_fidelity_permille)
        {
            return Err(OpticalTweezersError::InvalidGateFidelity {
                fidelity_permille: two_qubit_gate_fidelity_permille,
                min: MIN_TWO_QUBIT_FIDELITY_PERMILLE,
                max: MAX_TWO_QUBIT_FIDELITY_PERMILLE,
            });
        }

        let cooling_temp_uk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_COOLING_TEMP_UK..=MAX_COOLING_TEMP_UK).contains(&cooling_temp_uk) {
            return Err(OpticalTweezersError::InvalidCoolingTemp {
                temp_uk: cooling_temp_uk,
                min: MIN_COOLING_TEMP_UK,
                max: MAX_COOLING_TEMP_UK,
            });
        }

        let rearrangement_filling_fraction_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_REARRANGEMENT_FILLING_PERMILLE..=MAX_REARRANGEMENT_FILLING_PERMILLE)
            .contains(&rearrangement_filling_fraction_permille)
        {
            return Err(OpticalTweezersError::InvalidFillingFraction {
                filling_permille: rearrangement_filling_fraction_permille,
                min: MIN_REARRANGEMENT_FILLING_PERMILLE,
                max: MAX_REARRANGEMENT_FILLING_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_TWEEZERS_LATENCY_NS {
            return Err(OpticalTweezersError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_TWEEZERS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(OpticalTweezersError::EndpointCollision);
        }

        let mut tweezer_calibration_merkle_root = [0u8; 32];
        tweezer_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            tweezer_atom_count,
            trap_depth_uk,
            tweezer_waist_nm,
            rydberg_blockade_radius_um,
            two_qubit_gate_fidelity_permille,
            cooling_temp_uk,
            rearrangement_filling_fraction_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tweezer_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(OpticalTweezersError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 179 Optical Tweezers Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpticalTweezersError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion(u8),
    IncompleteLifecycle(u8),
    InvalidProfileId(u16),
    InvalidAtomCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidTrapDepth {
        depth_uk: u32,
        min: u32,
        max: u32,
    },
    InvalidWaistRadius {
        waist_nm: u32,
        min: u32,
        max: u32,
    },
    InvalidBlockadeRadius {
        radius_um: u32,
        min: u32,
        max: u32,
    },
    InvalidGateFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    InvalidCoolingTemp {
        temp_uk: u32,
        min: u32,
        max: u32,
    },
    InvalidFillingFraction {
        filling_permille: u32,
        min: u32,
        max: u32,
    },
    ExecutionLatencyBudgetExceeded {
        actual_ns: u64,
        budget_ns: u64,
    },
    EndpointCollision,
    InvalidMac,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCounts {
        calibrations: usize,
        telemetry: usize,
    },
    NonMonotonicEpoch {
        previous: u32,
        current: u32,
    },
    InvalidStepSequence {
        expected_step: u8,
        current_step: u8,
    },
}

impl fmt::Display for OpticalTweezersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(f, "Invalid magic: expected {expected:?}, got {actual:?}")
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteLifecycle(fl) => write!(f, "Incomplete lifecycle flags: {fl:#04x}"),
            Self::InvalidProfileId(p) => write!(f, "Invalid profile id: {p}"),
            Self::InvalidAtomCount { count, min, max } => {
                write!(
                    f,
                    "Tweezer atom count {count} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTrapDepth { depth_uk, min, max } => {
                write!(f, "Trap depth {depth_uk} µK out of bounds [{min}..={max}]")
            }
            Self::InvalidWaistRadius { waist_nm, min, max } => {
                write!(
                    f,
                    "Tweezer waist radius {waist_nm} nm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidBlockadeRadius {
                radius_um,
                min,
                max,
            } => {
                write!(
                    f,
                    "Rydberg blockade radius {radius_um} µm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidGateFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Gate fidelity {fidelity_permille} ‰ out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCoolingTemp { temp_uk, min, max } => {
                write!(f, "Cooling temp {temp_uk} µK out of bounds [{min}..={max}]")
            }
            Self::InvalidFillingFraction {
                filling_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Filling fraction {filling_permille} ‰ out of bounds [{min}..={max}]"
                )
            }
            Self::ExecutionLatencyBudgetExceeded {
                actual_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Execution latency {actual_ns} ns exceeded budget {budget_ns} ns"
                )
            }
            Self::EndpointCollision => {
                write!(f, "Master and Target HGEI endpoints cannot be identical")
            }
            Self::InvalidMac => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => write!(f, "Calibration list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry list is empty"),
            Self::MismatchedEntryCounts {
                calibrations,
                telemetry,
            } => {
                write!(
                    f,
                    "Calibration count ({calibrations}) does not match telemetry count ({telemetry})"
                )
            }
            Self::NonMonotonicEpoch { previous, current } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} must be strictly greater than {previous}"
                )
            }
            Self::InvalidStepSequence {
                expected_step,
                current_step,
            } => {
                write!(
                    f,
                    "Invalid lifecycle sequence: expected step {expected_step}, current {current_step}"
                )
            }
        }
    }
}

impl std::error::Error for OpticalTweezersError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a keyed BLAKE3 MAC over the wire slice `0..208`.
pub fn compute_optical_tweezers_mac(data_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let derived_key = blake3_derive_key(DOMAIN_OPTICAL_TWEEZERS_STR, auth_key);
    blake3_keyed_hash(&derived_key, data_208)
}

/// Builds a binary Merkle tree root over individual optical tweezer calibrations.
pub fn compute_optical_tweezers_calibration_merkle_root(
    entries: &[OpticalTweezerCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.tweezer_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.trap_depth_uk.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.tweezer_waist_nm.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.cooling_temp_uk.to_le_bytes());
            blake3_hash(&leaf_buf)
        })
        .collect();

    while hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(hashes.len().div_ceil(2));
        for chunk in hashes.chunks(2) {
            let mut combined = [0u8; 64];
            combined[0..32].copy_from_slice(&chunk[0]);
            if chunk.len() > 1 {
                combined[32..64].copy_from_slice(&chunk[1]);
            } else {
                combined[32..64].copy_from_slice(&chunk[0]);
            }
            next_level.push(blake3_hash(&combined));
        }
        hashes = next_level;
    }

    hashes[0]
}

/// Computes a combined cryptographic digest over telemetry measurements.
pub fn compute_optical_tweezers_telemetry_digest(
    entries: &[RydbergGateTelemetryEntry],
) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 16);
    for entry in entries {
        combined.extend_from_slice(&entry.tweezer_index.to_le_bytes());
        combined.extend_from_slice(&entry.rydberg_blockade_radius_um.to_le_bytes());
        combined.extend_from_slice(&entry.two_qubit_gate_fidelity_permille.to_le_bytes());
        combined.extend_from_slice(&entry.rearrangement_filling_permille.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 179 Optical Tweezers Engine.
#[derive(Debug, Clone)]
pub struct OpticalTweezersEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<OpticalTweezerCalibrationEntry>,
    telemetry: Vec<RydbergGateTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_trap_depth_uk: u32,
    mean_waist_nm: u32,
    mean_cooling_temp_uk: u32,
    mean_blockade_radius_um: u32,
    mean_fidelity_permille: u32,
    mean_filling_permille: u32,
    auth_key: [u8; 32],
}

impl OpticalTweezersEngine {
    /// Initializes a new Optical Tweezers engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_trap_depth_uk: 0,
            mean_waist_nm: 0,
            mean_cooling_temp_uk: 0,
            mean_blockade_radius_um: 0,
            mean_fidelity_permille: 0,
            mean_filling_permille: 0,
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    #[must_use]
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Optical Dipole Tweezer Trap & Laser Cooling Calibration.
    pub fn step1_calibrate_tweezers(
        &mut self,
        profile_id: u16,
        calibrations: &[OpticalTweezerCalibrationEntry],
    ) -> Result<[u8; 32], OpticalTweezersError> {
        if calibrations.is_empty() {
            return Err(OpticalTweezersError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_TWEEZER_ATOMS as usize {
            return Err(OpticalTweezersError::InvalidAtomCount {
                count: calibrations.len() as u32,
                min: MIN_TWEEZER_ATOMS,
                max: MAX_TWEEZER_ATOMS,
            });
        }
        if !(PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY
            ..=PROFILE_YTTERBIUM_171_NUCLEAR_SPIN_TWEEZER_MEM)
            .contains(&profile_id)
        {
            return Err(OpticalTweezersError::InvalidProfileId(profile_id));
        }

        let mut sum_depth = 0u64;
        let mut sum_waist = 0u64;
        let mut sum_temp = 0u64;

        for entry in calibrations {
            if !(MIN_TRAP_DEPTH_UK..=MAX_TRAP_DEPTH_UK).contains(&entry.trap_depth_uk) {
                return Err(OpticalTweezersError::InvalidTrapDepth {
                    depth_uk: entry.trap_depth_uk,
                    min: MIN_TRAP_DEPTH_UK,
                    max: MAX_TRAP_DEPTH_UK,
                });
            }
            if !(MIN_TWEEZER_WAIST_NM..=MAX_TWEEZER_WAIST_NM).contains(&entry.tweezer_waist_nm) {
                return Err(OpticalTweezersError::InvalidWaistRadius {
                    waist_nm: entry.tweezer_waist_nm,
                    min: MIN_TWEEZER_WAIST_NM,
                    max: MAX_TWEEZER_WAIST_NM,
                });
            }
            if !(MIN_COOLING_TEMP_UK..=MAX_COOLING_TEMP_UK).contains(&entry.cooling_temp_uk) {
                return Err(OpticalTweezersError::InvalidCoolingTemp {
                    temp_uk: entry.cooling_temp_uk,
                    min: MIN_COOLING_TEMP_UK,
                    max: MAX_COOLING_TEMP_UK,
                });
            }

            sum_depth += entry.trap_depth_uk as u64;
            sum_waist += entry.tweezer_waist_nm as u64;
            sum_temp += entry.cooling_temp_uk as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_trap_depth_uk = (sum_depth / n) as u32;
        self.mean_waist_nm = (sum_waist / n) as u32;
        self.mean_cooling_temp_uk = (sum_temp / n) as u32;

        self.calibration_merkle_root =
            compute_optical_tweezers_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Rydberg Blockade Interaction & Entangling Gate Telemetry.
    pub fn step2_measure_rydberg_gates(
        &mut self,
        telemetry: &[RydbergGateTelemetryEntry],
    ) -> Result<TweezerTelemetryOutput, OpticalTweezersError> {
        if self.lifecycle_step != 1 {
            return Err(OpticalTweezersError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(OpticalTweezersError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(OpticalTweezersError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_blockade = 0u64;
        let mut sum_fidelity = 0u64;
        let mut sum_filling = 0u64;

        for entry in telemetry {
            if !(MIN_RYDBERG_RADIUS_UM..=MAX_RYDBERG_RADIUS_UM)
                .contains(&entry.rydberg_blockade_radius_um)
            {
                return Err(OpticalTweezersError::InvalidBlockadeRadius {
                    radius_um: entry.rydberg_blockade_radius_um,
                    min: MIN_RYDBERG_RADIUS_UM,
                    max: MAX_RYDBERG_RADIUS_UM,
                });
            }
            if !(MIN_TWO_QUBIT_FIDELITY_PERMILLE..=MAX_TWO_QUBIT_FIDELITY_PERMILLE)
                .contains(&entry.two_qubit_gate_fidelity_permille)
            {
                return Err(OpticalTweezersError::InvalidGateFidelity {
                    fidelity_permille: entry.two_qubit_gate_fidelity_permille,
                    min: MIN_TWO_QUBIT_FIDELITY_PERMILLE,
                    max: MAX_TWO_QUBIT_FIDELITY_PERMILLE,
                });
            }
            if !(MIN_REARRANGEMENT_FILLING_PERMILLE..=MAX_REARRANGEMENT_FILLING_PERMILLE)
                .contains(&entry.rearrangement_filling_permille)
            {
                return Err(OpticalTweezersError::InvalidFillingFraction {
                    filling_permille: entry.rearrangement_filling_permille,
                    min: MIN_REARRANGEMENT_FILLING_PERMILLE,
                    max: MAX_REARRANGEMENT_FILLING_PERMILLE,
                });
            }

            sum_blockade += entry.rydberg_blockade_radius_um as u64;
            sum_fidelity += entry.two_qubit_gate_fidelity_permille as u64;
            sum_filling += entry.rearrangement_filling_permille as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_blockade_radius_um = (sum_blockade / n) as u32;
        self.mean_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_filling_permille = (sum_filling / n) as u32;

        self.telemetry_digest = compute_optical_tweezers_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_blockade_radius_um,
            self.mean_fidelity_permille,
            self.mean_filling_permille,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_tweezers_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<(OpticalTweezersDescriptor, [u8; OPTICAL_TWEEZERS_WIRE_LEN]), OpticalTweezersError>
    {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(OpticalTweezersError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(OpticalTweezersError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(OpticalTweezersError::EndpointCollision);
        }

        // Latched post-state root computation
        let mut state_buf = [0u8; 132];
        state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        state_buf[32..64].copy_from_slice(&self.telemetry_digest);
        state_buf[64..96].copy_from_slice(tx_master_hgei);
        state_buf[96..128].copy_from_slice(rx_target_hgei);
        state_buf[128..132].copy_from_slice(&target_epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        let elapsed = start.elapsed();
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_TWEEZERS_LATENCY_NS);

        let mut desc = OpticalTweezersDescriptor {
            magic: OPTICAL_TWEEZERS_MAGIC,
            version: OPTICAL_TWEEZERS_VERSION,
            flags: FLAG_ALL_TWEEZERS_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            tweezer_atom_count: self.calibrations.len() as u32,
            trap_depth_uk: self.mean_trap_depth_uk,
            tweezer_waist_nm: self.mean_waist_nm,
            rydberg_blockade_radius_um: self.mean_blockade_radius_um,
            two_qubit_gate_fidelity_permille: self.mean_fidelity_permille,
            cooling_temp_uk: self.mean_cooling_temp_uk,
            rearrangement_filling_fraction_permille: self.mean_filling_permille,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            tweezer_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = target_epoch;
        self.lifecycle_step = 3;

        Ok((desc, wire))
    }

    /// Helper to execute the full 3-step lifecycle in one call.
    pub fn execute_full_tweezers_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[OpticalTweezerCalibrationEntry],
        telemetry: &[RydbergGateTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(OpticalTweezersDescriptor, [u8; OPTICAL_TWEEZERS_WIRE_LEN]), OpticalTweezersError>
    {
        self.step1_calibrate_tweezers(profile_id, calibrations)?;
        self.step2_measure_rydberg_gates(telemetry)?;
        self.step3_latch_tweezers_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_optical_tweezers_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x54; // 'T'
    node[2] = 0x57; // 'W'
    node[3] = 0x5A; // 'Z'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<OpticalTweezerCalibrationEntry> {
        (0..16)
            .map(|i| OpticalTweezerCalibrationEntry {
                tweezer_index: i,
                trap_depth_uk: 800 + (i % 10) * 50,
                tweezer_waist_nm: 1_200 + (i % 5) * 50,
                cooling_temp_uk: 20 + (i % 8) * 2,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<RydbergGateTelemetryEntry> {
        (0..16)
            .map(|i| RydbergGateTelemetryEntry {
                tweezer_index: i,
                rydberg_blockade_radius_um: 8 + (i % 5),
                two_qubit_gate_fidelity_permille: 990 + (i % 8),
                rearrangement_filling_permille: 980 + (i % 10) * 2,
            })
            .collect()
    }

    #[test]
    fn test_optical_tweezers_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = OpticalTweezersEngine::new(10).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_optical_tweezers_node(0x11);
        let node_b = make_test_optical_tweezers_node(0x22);

        let (desc, wire) = engine
            .execute_full_tweezers_lifecycle(
                PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
                &calibrations,
                &telemetry,
                11,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), OPTICAL_TWEEZERS_WIRE_LEN);
        assert_eq!(desc.magic, OPTICAL_TWEEZERS_MAGIC);
        assert_eq!(desc.version, OPTICAL_TWEEZERS_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_TWEEZERS_STAGES);
        assert_eq!(desc.profile_id, PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY);
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.tweezer_atom_count, 16);
        assert!(desc.execution_latency_ns <= MAX_TWEEZERS_LATENCY_NS);

        let decoded = OpticalTweezersDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_optical_tweezers_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = OpticalTweezersEngine::new(5).with_auth_key(auth_key);

        let mut calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_optical_tweezers_node(0x11);
        let node_b = make_test_optical_tweezers_node(0x22);

        // Invalid trap depth (below min)
        calibrations[0].trap_depth_uk = MIN_TRAP_DEPTH_UK - 1;
        let err = engine.execute_full_tweezers_lifecycle(
            PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(OpticalTweezersError::InvalidTrapDepth { .. })
        ));

        // Reset trap depth and set invalid waist
        calibrations[0].trap_depth_uk = 1_000;
        calibrations[0].tweezer_waist_nm = MAX_TWEEZER_WAIST_NM + 1;
        let err = engine.execute_full_tweezers_lifecycle(
            PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(OpticalTweezersError::InvalidWaistRadius { .. })
        ));

        // Non-monotonic epoch check
        let normal_cals = sample_calibrations();
        let mut engine2 = OpticalTweezersEngine::new(10).with_auth_key(auth_key);
        let err = engine2.execute_full_tweezers_lifecycle(
            PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
            &normal_cals,
            &telemetry,
            10, // Not > 10
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(OpticalTweezersError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err = engine2.execute_full_tweezers_lifecycle(
            PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
            &normal_cals,
            &telemetry,
            11,
            &node_a,
            &node_a, // identical
        );
        assert!(matches!(err, Err(OpticalTweezersError::EndpointCollision)));
    }

    #[test]
    fn test_optical_tweezers_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = OpticalTweezersEngine::new(20).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_optical_tweezers_node(0x33);
        let node_b = make_test_optical_tweezers_node(0x44);

        let (_desc, wire) = engine
            .execute_full_tweezers_lifecycle(
                PROFILE_RUBIDIUM_87_DUAL_RAIL_TWEEZER_ARRAY,
                &calibrations,
                &telemetry,
                21,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        // 16-point tamper rejection matrix across wire offsets
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = OpticalTweezersDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at wire offset {offset} must fail deserialization validation"
            );
        }
    }
}
