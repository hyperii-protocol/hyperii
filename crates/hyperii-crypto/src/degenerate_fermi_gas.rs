#![forbid(unsafe_code)]
//! # Stage 203: Quantum Degenerate Fermi Gas Simulator & Feshbach BCS-BEC Crossover Superfluid Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-434: Quantum Degenerate Fermi Gas Simulator & Feshbach BCS-BEC Crossover Superfluid Engine (Stage 203)
//! - IETF draft-hyperii-core-protocol-03: Section 9.203 (Stage 203 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 203 HDFG Fermi Gas Wire Descriptor (`HDFG` in ASCII).
pub const HDFG_FERMI_GAS_MAGIC: [u8; 4] = [0x48, 0x44, 0x46, 0x47];

/// Wire protocol version for Stage 203 HDFG Engine.
pub const HDFG_FERMI_GAS_VERSION: u8 = 1;

/// Exact wire length for Stage 203 Canonical Wire Descriptor (240 bytes).
pub const HDFG_FERMI_GAS_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 203 BLAKE3 MAC verification.
pub const DOMAIN_HDFG_FERMI_GAS_STR: &str = "HYPERII-V3-DEGENERATE-FERMI-GAS-V1";

/// Stage lifecycle flags.
pub const FLAG_HDFG_TRAP_CALIBRATED: u8 = 0x01;
pub const FLAG_HDFG_FERMI_GAS_MEASURED: u8 = 0x02;
pub const FLAG_HDFG_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HDFG_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HDFG_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Unitary Fermi gas superfluid profile (infinite scattering length 1/k_F a = 0).
pub const PROFILE_UNITARY_FERMI_GAS_SUPERFLUID: u16 = 1;

/// Strongly interacting spin-polarized Fermi gas profile (FFLO pairing regime).
pub const PROFILE_STRONGLY_INTERACTING_POLARIZED_FERMI_GAS: u16 = 2;

/// Optical lattice Fermi-Hubbard quantum simulator profile.
pub const PROFILE_OPTICAL_LATTICE_FERMI_HUBBARD_SIMULATOR: u16 = 3;

/// Spin-orbit coupled topological Fermi superfluid profile (Majorana zero-mode emulation).
pub const PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HDFG_ATOM_PULSE_COUNT: u32 = 1;
pub const MAX_HDFG_ATOM_PULSE_COUNT: u32 = 1_000;

pub const MIN_HDFG_FERMI_TEMP_FRACTION_PERMILLE: u32 = 10;
pub const MAX_HDFG_FERMI_TEMP_FRACTION_PERMILLE: u32 = 500;

pub const MIN_HDFG_SCATTERING_LENGTH_BOHR: u32 = 10;
pub const MAX_HDFG_SCATTERING_LENGTH_BOHR: u32 = 100_000;

pub const MIN_HDFG_SUPERFLUID_GAP_MICRO_EF: u32 = 10;
pub const MAX_HDFG_SUPERFLUID_GAP_MICRO_EF: u32 = 600;

pub const MIN_HDFG_CONDENSATE_FRACTION_PERMILLE: u32 = 50;
pub const MAX_HDFG_CONDENSATE_FRACTION_PERMILLE: u32 = 950;

pub const MIN_HDFG_VORTEX_DENSITY_CM2: u32 = 10;
pub const MAX_HDFG_VORTEX_DENSITY_CM2: u32 = 5_000;

pub const MIN_HDFG_COLLECTIVE_FREQ_HZ: u32 = 5;
pub const MAX_HDFG_COLLECTIVE_FREQ_HZ: u32 = 5_000;

pub const MAX_HDFG_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 203 HDFG Degenerate Fermi Gas Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdfgDegenerateFermiGasError {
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
    AtomPulseCountOutOfBounds {
        count: u32,
    },
    FermiTemperatureFractionOutOfBounds {
        fraction_permille: u32,
    },
    ScatteringLengthOutOfBounds {
        scattering_length_bohr: u32,
    },
    SuperfluidGapOutOfBounds {
        gap_micro_ef: u32,
    },
    CondensateFractionOutOfBounds {
        fraction_permille: u32,
    },
    VortexDensityOutOfBounds {
        density_cm2: u32,
    },
    CollectiveFrequencyOutOfBounds {
        frequency_hz: u32,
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

impl fmt::Display for HdfgDegenerateFermiGasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HDFG magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HDFG version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HDFG wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HDFG lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HDFG invalid profile id: {profile_id}")
            }
            Self::AtomPulseCountOutOfBounds { count } => {
                write!(f, "HDFG atom pulse count out of bounds: {count}")
            }
            Self::FermiTemperatureFractionOutOfBounds { fraction_permille } => {
                write!(
                    f,
                    "HDFG Fermi temperature fraction out of bounds: {fraction_permille} permille"
                )
            }
            Self::ScatteringLengthOutOfBounds {
                scattering_length_bohr,
            } => {
                write!(
                    f,
                    "HDFG scattering length out of bounds: {scattering_length_bohr} bohr"
                )
            }
            Self::SuperfluidGapOutOfBounds { gap_micro_ef } => {
                write!(
                    f,
                    "HDFG superfluid pairing gap out of bounds: {gap_micro_ef} micro-Ef"
                )
            }
            Self::CondensateFractionOutOfBounds { fraction_permille } => {
                write!(
                    f,
                    "HDFG condensate fraction out of bounds: {fraction_permille} permille"
                )
            }
            Self::VortexDensityOutOfBounds { density_cm2 } => {
                write!(f, "HDFG vortex density out of bounds: {density_cm2} cm^-2")
            }
            Self::CollectiveFrequencyOutOfBounds { frequency_hz } => {
                write!(
                    f,
                    "HDFG collective mode frequency out of bounds: {frequency_hz} Hz"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HDFG latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HDFG non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HDFG endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HDFG keyed BLAKE3 MAC verification failed under {DOMAIN_HDFG_FERMI_GAS_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HDFG lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HDFG trap calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HDFG fermi gas telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HDFG entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for HdfgDegenerateFermiGasError {}

// ============================================================================
// STAGE 203 DATA STRUCTURES
// ============================================================================

/// Trap calibration entry for Stage 203 HDFG Degenerate Fermi Gas Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdfgTrapCalibrationEntry {
    pub pulse_index: u32,
    pub optical_trap_depth_microkelvin: u32,
    pub feshbach_field_milligauss: u32,
    pub axial_radial_trap_aspect_ratio_scaled: u32,
}

/// Fermi gas telemetry entry for Stage 203 HDFG Degenerate Fermi Gas Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdfgFermiGasTelemetryEntry {
    pub pulse_index: u32,
    pub fermi_temperature_fraction_permille: u32,
    pub superfluid_pairing_gap_micro_ef: u32,
    pub condensate_fraction_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 203 HDFG Degenerate Fermi Gas Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HdfgDegenerateFermiGasDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_atom_pulse_count: u32,
    pub mean_fermi_temperature_fraction_permille: u32,
    pub mean_scattering_length_bohr_scaled: u32,
    pub mean_superfluid_pairing_gap_micro_ef: u32,
    pub mean_condensate_fraction_permille: u32,
    pub mean_vortex_lattice_density_cm2: u32,
    pub mean_collective_mode_frequency_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub trap_calibration_merkle_root: [u8; 32],
    pub fermi_gas_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HdfgDegenerateFermiGasDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HDFG_FERMI_GAS_WIRE_LEN] {
        let mut bytes = [0u8; HDFG_FERMI_GAS_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_atom_pulse_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_fermi_temperature_fraction_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_scattering_length_bohr_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_superfluid_pairing_gap_micro_ef.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_condensate_fraction_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_vortex_lattice_density_cm2.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_collective_mode_frequency_hz.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.trap_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.fermi_gas_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_hdfg_fermi_gas_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HdfgDegenerateFermiGasError> {
        if bytes.len() != HDFG_FERMI_GAS_WIRE_LEN {
            return Err(HdfgDegenerateFermiGasError::InvalidWireLength {
                expected: HDFG_FERMI_GAS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HDFG_FERMI_GAS_MAGIC {
            return Err(HdfgDegenerateFermiGasError::InvalidMagic {
                expected: HDFG_FERMI_GAS_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HDFG_FERMI_GAS_VERSION {
            return Err(HdfgDegenerateFermiGasError::InvalidVersion {
                expected: HDFG_FERMI_GAS_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HDFG_STAGES {
            return Err(HdfgDegenerateFermiGasError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HDFG_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_UNITARY_FERMI_GAS_SUPERFLUID
            ..=PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS)
            .contains(&profile_id)
        {
            return Err(HdfgDegenerateFermiGasError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_atom_pulse_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HDFG_ATOM_PULSE_COUNT..=MAX_HDFG_ATOM_PULSE_COUNT)
            .contains(&evaluated_atom_pulse_count)
        {
            return Err(HdfgDegenerateFermiGasError::AtomPulseCountOutOfBounds {
                count: evaluated_atom_pulse_count,
            });
        }

        let mean_fermi_temperature_fraction_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HDFG_FERMI_TEMP_FRACTION_PERMILLE..=MAX_HDFG_FERMI_TEMP_FRACTION_PERMILLE)
            .contains(&mean_fermi_temperature_fraction_permille)
        {
            return Err(
                HdfgDegenerateFermiGasError::FermiTemperatureFractionOutOfBounds {
                    fraction_permille: mean_fermi_temperature_fraction_permille,
                },
            );
        }

        let mean_scattering_length_bohr_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HDFG_SCATTERING_LENGTH_BOHR..=MAX_HDFG_SCATTERING_LENGTH_BOHR)
            .contains(&mean_scattering_length_bohr_scaled)
        {
            return Err(HdfgDegenerateFermiGasError::ScatteringLengthOutOfBounds {
                scattering_length_bohr: mean_scattering_length_bohr_scaled,
            });
        }

        let mean_superfluid_pairing_gap_micro_ef =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HDFG_SUPERFLUID_GAP_MICRO_EF..=MAX_HDFG_SUPERFLUID_GAP_MICRO_EF)
            .contains(&mean_superfluid_pairing_gap_micro_ef)
        {
            return Err(HdfgDegenerateFermiGasError::SuperfluidGapOutOfBounds {
                gap_micro_ef: mean_superfluid_pairing_gap_micro_ef,
            });
        }

        let mean_condensate_fraction_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HDFG_CONDENSATE_FRACTION_PERMILLE..=MAX_HDFG_CONDENSATE_FRACTION_PERMILLE)
            .contains(&mean_condensate_fraction_permille)
        {
            return Err(HdfgDegenerateFermiGasError::CondensateFractionOutOfBounds {
                fraction_permille: mean_condensate_fraction_permille,
            });
        }

        let mean_vortex_lattice_density_cm2 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HDFG_VORTEX_DENSITY_CM2..=MAX_HDFG_VORTEX_DENSITY_CM2)
            .contains(&mean_vortex_lattice_density_cm2)
        {
            return Err(HdfgDegenerateFermiGasError::VortexDensityOutOfBounds {
                density_cm2: mean_vortex_lattice_density_cm2,
            });
        }

        let mean_collective_mode_frequency_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HDFG_COLLECTIVE_FREQ_HZ..=MAX_HDFG_COLLECTIVE_FREQ_HZ)
            .contains(&mean_collective_mode_frequency_hz)
        {
            return Err(
                HdfgDegenerateFermiGasError::CollectiveFrequencyOutOfBounds {
                    frequency_hz: mean_collective_mode_frequency_hz,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HDFG_LATENCY_NS {
            return Err(HdfgDegenerateFermiGasError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HDFG_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HdfgDegenerateFermiGasError::EndpointIdentityCollision);
        }

        let mut trap_calibration_merkle_root = [0u8; 32];
        trap_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut fermi_gas_telemetry_digest = [0u8; 32];
        fermi_gas_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hdfg_fermi_gas_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HdfgDegenerateFermiGasError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_atom_pulse_count,
            mean_fermi_temperature_fraction_permille,
            mean_scattering_length_bohr_scaled,
            mean_superfluid_pairing_gap_micro_ef,
            mean_condensate_fraction_permille,
            mean_vortex_lattice_density_cm2,
            mean_collective_mode_frequency_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            trap_calibration_merkle_root,
            fermi_gas_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_hdfg_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let next_cap = current.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_cap);
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&concat));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current = next_level;
    }
    current[0]
}

/// Computes keyed BLAKE3 MAC for Stage 203 wire descriptor slice 0..208.
pub fn compute_hdfg_fermi_gas_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_hdfg_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x44; // 'D'
    node[2] = 0x46; // 'F'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 203 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 203 HDFG Degenerate Fermi Gas.
pub struct HdfgDegenerateFermiGasEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_atom_pulse_count: u32,
    mean_fermi_temperature_fraction_permille: u32,
    mean_scattering_length_bohr_scaled: u32,
    mean_superfluid_pairing_gap_micro_ef: u32,
    mean_condensate_fraction_permille: u32,
    mean_vortex_lattice_density_cm2: u32,
    mean_collective_mode_frequency_hz: u32,
    trap_calibration_merkle_root: [u8; 32],
    fermi_gas_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HdfgDegenerateFermiGasEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
            evaluated_atom_pulse_count: 0,
            mean_fermi_temperature_fraction_permille: 0,
            mean_scattering_length_bohr_scaled: 0,
            mean_superfluid_pairing_gap_micro_ef: 0,
            mean_condensate_fraction_permille: 0,
            mean_vortex_lattice_density_cm2: 0,
            mean_collective_mode_frequency_hz: 0,
            trap_calibration_merkle_root: [0u8; 32],
            fermi_gas_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate optical trap depth, Feshbach resonance field, and aspect ratio.
    pub fn step1_calibrate_traps(
        &mut self,
        profile_id: u16,
        entries: &[HdfgTrapCalibrationEntry],
    ) -> Result<[u8; 32], HdfgDegenerateFermiGasError> {
        if entries.is_empty() {
            return Err(HdfgDegenerateFermiGasError::EmptyCalibrationEntries);
        }
        if !(MIN_HDFG_ATOM_PULSE_COUNT..=MAX_HDFG_ATOM_PULSE_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HdfgDegenerateFermiGasError::AtomPulseCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_UNITARY_FERMI_GAS_SUPERFLUID
            ..=PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS)
            .contains(&profile_id)
        {
            return Err(HdfgDegenerateFermiGasError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.pulse_index.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.optical_trap_depth_microkelvin.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.feshbach_field_milligauss.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.axial_radial_trap_aspect_ratio_scaled.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.trap_calibration_merkle_root = compute_hdfg_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_atom_pulse_count = entries.len() as u32;

        self.mean_scattering_length_bohr_scaled = match profile_id {
            PROFILE_UNITARY_FERMI_GAS_SUPERFLUID => 95_000,
            PROFILE_STRONGLY_INTERACTING_POLARIZED_FERMI_GAS => 45_000,
            PROFILE_OPTICAL_LATTICE_FERMI_HUBBARD_SIMULATOR => 12_500,
            PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS => 28_000,
            _ => 20_000,
        };

        self.current_flags |= FLAG_HDFG_TRAP_CALIBRATED;
        Ok(self.trap_calibration_merkle_root)
    }

    /// Step 2: Superfluid pairing gap, Fermi temperature, and vortex dynamics evaluation.
    pub fn step2_evaluate_fermi_gas(
        &mut self,
        entries: &[HdfgFermiGasTelemetryEntry],
    ) -> Result<[u8; 32], HdfgDegenerateFermiGasError> {
        if (self.current_flags & FLAG_HDFG_TRAP_CALIBRATED) == 0 {
            return Err(HdfgDegenerateFermiGasError::InvalidLifecycleOrder {
                required: FLAG_HDFG_TRAP_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HdfgDegenerateFermiGasError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_atom_pulse_count as usize {
            return Err(HdfgDegenerateFermiGasError::MismatchedEntryCount {
                cal_count: self.evaluated_atom_pulse_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_temp = 0u64;
        let mut sum_gap = 0u64;
        let mut sum_cond = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HDFG_FERMI_TEMP_FRACTION_PERMILLE..=MAX_HDFG_FERMI_TEMP_FRACTION_PERMILLE)
                .contains(&entry.fermi_temperature_fraction_permille)
            {
                return Err(
                    HdfgDegenerateFermiGasError::FermiTemperatureFractionOutOfBounds {
                        fraction_permille: entry.fermi_temperature_fraction_permille,
                    },
                );
            }
            if !(MIN_HDFG_SUPERFLUID_GAP_MICRO_EF..=MAX_HDFG_SUPERFLUID_GAP_MICRO_EF)
                .contains(&entry.superfluid_pairing_gap_micro_ef)
            {
                return Err(HdfgDegenerateFermiGasError::SuperfluidGapOutOfBounds {
                    gap_micro_ef: entry.superfluid_pairing_gap_micro_ef,
                });
            }
            if !(MIN_HDFG_CONDENSATE_FRACTION_PERMILLE..=MAX_HDFG_CONDENSATE_FRACTION_PERMILLE)
                .contains(&entry.condensate_fraction_permille)
            {
                return Err(HdfgDegenerateFermiGasError::CondensateFractionOutOfBounds {
                    fraction_permille: entry.condensate_fraction_permille,
                });
            }

            sum_temp += entry.fermi_temperature_fraction_permille as u64;
            sum_gap += entry.superfluid_pairing_gap_micro_ef as u64;
            sum_cond += entry.condensate_fraction_permille as u64;

            serialized_bytes.extend_from_slice(&entry.pulse_index.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.fermi_temperature_fraction_permille.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.superfluid_pairing_gap_micro_ef.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.condensate_fraction_permille.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_fermi_temperature_fraction_permille = (sum_temp / count) as u32;
        self.mean_superfluid_pairing_gap_micro_ef = (sum_gap / count) as u32;
        self.mean_condensate_fraction_permille = (sum_cond / count) as u32;

        match self.profile_id {
            PROFILE_UNITARY_FERMI_GAS_SUPERFLUID => {
                self.mean_vortex_lattice_density_cm2 = 3_250;
                self.mean_collective_mode_frequency_hz = 1_450;
            }
            PROFILE_STRONGLY_INTERACTING_POLARIZED_FERMI_GAS => {
                self.mean_vortex_lattice_density_cm2 = 1_820;
                self.mean_collective_mode_frequency_hz = 980;
            }
            PROFILE_OPTICAL_LATTICE_FERMI_HUBBARD_SIMULATOR => {
                self.mean_vortex_lattice_density_cm2 = 450;
                self.mean_collective_mode_frequency_hz = 220;
            }
            PROFILE_SPIN_ORBIT_COUPLED_TOPOLOGICAL_FERMI_GAS => {
                self.mean_vortex_lattice_density_cm2 = 2_100;
                self.mean_collective_mode_frequency_hz = 1_120;
            }
            _ => {
                self.mean_vortex_lattice_density_cm2 = 1_000;
                self.mean_collective_mode_frequency_hz = 500;
            }
        }

        self.fermi_gas_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HDFG_FERMI_GAS_MEASURED;

        Ok(self.fermi_gas_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_hdfg_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HdfgDegenerateFermiGasDescriptor, [u8; 240]), HdfgDegenerateFermiGasError> {
        if self.current_flags & (FLAG_HDFG_TRAP_CALIBRATED | FLAG_HDFG_FERMI_GAS_MEASURED)
            != (FLAG_HDFG_TRAP_CALIBRATED | FLAG_HDFG_FERMI_GAS_MEASURED)
        {
            return Err(HdfgDegenerateFermiGasError::InvalidLifecycleOrder {
                required: FLAG_HDFG_TRAP_CALIBRATED | FLAG_HDFG_FERMI_GAS_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HdfgDegenerateFermiGasError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HdfgDegenerateFermiGasError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.trap_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.fermi_gas_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HDFG_STATE_LATCHED | FLAG_HDFG_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HdfgDegenerateFermiGasDescriptor {
            magic: HDFG_FERMI_GAS_MAGIC,
            version: HDFG_FERMI_GAS_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_atom_pulse_count: self.evaluated_atom_pulse_count,
            mean_fermi_temperature_fraction_permille: self.mean_fermi_temperature_fraction_permille,
            mean_scattering_length_bohr_scaled: self.mean_scattering_length_bohr_scaled,
            mean_superfluid_pairing_gap_micro_ef: self.mean_superfluid_pairing_gap_micro_ef,
            mean_condensate_fraction_permille: self.mean_condensate_fraction_permille,
            mean_vortex_lattice_density_cm2: self.mean_vortex_lattice_density_cm2,
            mean_collective_mode_frequency_hz: self.mean_collective_mode_frequency_hz,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            trap_calibration_merkle_root: self.trap_calibration_merkle_root,
            fermi_gas_telemetry_digest: self.fermi_gas_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_hdfg_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HdfgTrapCalibrationEntry],
        telemetry_entries: &[HdfgFermiGasTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HdfgDegenerateFermiGasDescriptor,
            [u8; HDFG_FERMI_GAS_WIRE_LEN],
        ),
        HdfgDegenerateFermiGasError,
    > {
        self.step1_calibrate_traps(profile_id, cal_entries)?;
        self.step2_evaluate_fermi_gas(telemetry_entries)?;
        self.step3_latch_hdfg_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_AUTH_KEY: [u8; 32] = [0x5Au8; 32];

    #[test]
    fn test_hdfg_fermi_gas_full_lifecycle_and_wire_roundtrip() {
        let node_a = make_test_hdfg_node(0x01);
        let node_b = make_test_hdfg_node(0x02);

        let mut engine = HdfgDegenerateFermiGasEngine::new(10).with_auth_key(DEFAULT_AUTH_KEY);

        let cal_entries = vec![
            HdfgTrapCalibrationEntry {
                pulse_index: 1,
                optical_trap_depth_microkelvin: 120,
                feshbach_field_milligauss: 832_000, // 832 G Feshbach resonance of 6Li
                axial_radial_trap_aspect_ratio_scaled: 10_000,
            },
            HdfgTrapCalibrationEntry {
                pulse_index: 2,
                optical_trap_depth_microkelvin: 115,
                feshbach_field_milligauss: 832_100,
                axial_radial_trap_aspect_ratio_scaled: 10_000,
            },
        ];

        let root = engine
            .step1_calibrate_traps(PROFILE_UNITARY_FERMI_GAS_SUPERFLUID, &cal_entries)
            .expect("Step 1 should succeed");
        assert_ne!(root, [0u8; 32]);

        let telemetry_entries = vec![
            HdfgFermiGasTelemetryEntry {
                pulse_index: 1,
                fermi_temperature_fraction_permille: 45, // 0.045 T/TF
                superfluid_pairing_gap_micro_ef: 440,
                condensate_fraction_permille: 780,
            },
            HdfgFermiGasTelemetryEntry {
                pulse_index: 2,
                fermi_temperature_fraction_permille: 42,
                superfluid_pairing_gap_micro_ef: 450,
                condensate_fraction_permille: 790,
            },
        ];

        let digest = engine
            .step2_evaluate_fermi_gas(&telemetry_entries)
            .expect("Step 2 should succeed");
        assert_ne!(digest, [0u8; 32]);

        let (desc, wire) = engine
            .step3_latch_hdfg_state(11, &node_a, &node_b)
            .expect("Step 3 should succeed");
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.flags, FLAG_ALL_HDFG_STAGES);
        assert_eq!(desc.magic, HDFG_FERMI_GAS_MAGIC);
        assert_eq!(wire.len(), HDFG_FERMI_GAS_WIRE_LEN);

        let parsed = HdfgDegenerateFermiGasDescriptor::from_wire_bytes(&wire, &DEFAULT_AUTH_KEY)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_hdfg_fermi_gas_bounds_and_validations() {
        let node_a = make_test_hdfg_node(0x01);
        let node_b = make_test_hdfg_node(0x02);

        let mut engine = HdfgDegenerateFermiGasEngine::new(1);

        // Invalid profile ID check
        let invalid_profile = engine.step1_calibrate_traps(
            999,
            &[HdfgTrapCalibrationEntry {
                pulse_index: 1,
                optical_trap_depth_microkelvin: 100,
                feshbach_field_milligauss: 832_000,
                axial_radial_trap_aspect_ratio_scaled: 10_000,
            }],
        );
        assert_eq!(
            invalid_profile.unwrap_err(),
            HdfgDegenerateFermiGasError::InvalidProfileId { profile_id: 999 }
        );

        // Out of order execution check on fresh engine
        let mut engine2 = HdfgDegenerateFermiGasEngine::new(1);
        let telem = vec![HdfgFermiGasTelemetryEntry {
            pulse_index: 1,
            fermi_temperature_fraction_permille: 50,
            superfluid_pairing_gap_micro_ef: 400,
            condensate_fraction_permille: 700,
        }];
        let order_err = engine2.step2_evaluate_fermi_gas(&telem).unwrap_err();
        assert_eq!(
            order_err,
            HdfgDegenerateFermiGasError::InvalidLifecycleOrder {
                required: FLAG_HDFG_TRAP_CALIBRATED,
                current: 0,
            }
        );

        // Empty calibration check
        assert_eq!(
            engine2
                .step1_calibrate_traps(PROFILE_UNITARY_FERMI_GAS_SUPERFLUID, &[])
                .unwrap_err(),
            HdfgDegenerateFermiGasError::EmptyCalibrationEntries
        );

        // Calibrate step 1 and test step 3 with same node collision
        engine2
            .step1_calibrate_traps(
                PROFILE_UNITARY_FERMI_GAS_SUPERFLUID,
                &[HdfgTrapCalibrationEntry {
                    pulse_index: 1,
                    optical_trap_depth_microkelvin: 100,
                    feshbach_field_milligauss: 832_000,
                    axial_radial_trap_aspect_ratio_scaled: 10_000,
                }],
            )
            .unwrap();
        engine2.step2_evaluate_fermi_gas(&telem).unwrap();

        let collision_res = engine2.step3_latch_hdfg_state(2, &node_a, &node_a);
        assert_eq!(
            collision_res.unwrap_err(),
            HdfgDegenerateFermiGasError::EndpointIdentityCollision
        );

        // Non-monotonic epoch check
        let retrograde_res = engine2.step3_latch_hdfg_state(1, &node_a, &node_b);
        assert_eq!(
            retrograde_res.unwrap_err(),
            HdfgDegenerateFermiGasError::NonMonotonicEpoch {
                current_epoch: 1,
                offered_epoch: 1,
            }
        );
    }

    #[test]
    fn test_hdfg_fermi_gas_16_point_tamper_matrix() {
        let node_a = make_test_hdfg_node(0xAA);
        let node_b = make_test_hdfg_node(0xBB);

        let mut engine = HdfgDegenerateFermiGasEngine::new(1).with_auth_key(DEFAULT_AUTH_KEY);

        let cal = vec![HdfgTrapCalibrationEntry {
            pulse_index: 1,
            optical_trap_depth_microkelvin: 100,
            feshbach_field_milligauss: 832_000,
            axial_radial_trap_aspect_ratio_scaled: 10_000,
        }];
        engine
            .step1_calibrate_traps(PROFILE_UNITARY_FERMI_GAS_SUPERFLUID, &cal)
            .unwrap();

        let telem = vec![HdfgFermiGasTelemetryEntry {
            pulse_index: 1,
            fermi_temperature_fraction_permille: 50,
            superfluid_pairing_gap_micro_ef: 400,
            condensate_fraction_permille: 750,
        }];
        engine.step2_evaluate_fermi_gas(&telem).unwrap();

        let (desc, valid_wire) = engine.step3_latch_hdfg_state(2, &node_a, &node_b).unwrap();
        assert_eq!(desc.epoch, 2);

        let tamper_offsets: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            4,   // Point 2: Version byte
            5,   // Point 3: Lifecycle flags
            6,   // Point 4: Profile ID
            8,   // Point 5: Epoch
            12,  // Point 6: Pulse count
            16,  // Point 7: Fermi temp fraction
            20,  // Point 8: Scattering length
            24,  // Point 9: Superfluid pairing gap
            28,  // Point 10: Condensate fraction
            32,  // Point 11: Vortex density
            36,  // Point 12: Collective frequency
            40,  // Point 13: Latency
            48,  // Point 14: Master TX HGEI
            112, // Point 15: Merkle root
            208, // Point 16: Keyed BLAKE3 MAC
        ];

        for (idx, &offset) in tamper_offsets.iter().enumerate() {
            let mut tampered = valid_wire;
            tampered[offset] ^= 0xFF;
            let res =
                HdfgDegenerateFermiGasDescriptor::from_wire_bytes(&tampered, &DEFAULT_AUTH_KEY);
            assert!(
                res.is_err(),
                "Tamper point #{} at offset {} must fail validation!",
                idx + 1,
                offset
            );
        }
    }
}
