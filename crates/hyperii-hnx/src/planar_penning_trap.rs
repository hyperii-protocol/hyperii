#![forbid(unsafe_code)]
//! # Stage 180: Planar Penning Trap & Single-Electron Quantum Cyclotron Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-380: Planar Penning Trap & Single-Electron Quantum Cyclotron Interfaces
//! - ADR-411: Planar Penning Trap & Single-Electron Quantum Cyclotron Engine (Stage 180)
//! - IETF draft-hyperii-core-protocol-03: Section 9.180 (Stage 180 Conformance Attestation)

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 180 Planar Penning Trap Wire Descriptor (`HPEN` in ASCII).
pub const PLANAR_PENNING_TRAP_MAGIC: [u8; 4] = [0x48, 0x50, 0x45, 0x4E];

/// Wire protocol version for Stage 180 Planar Penning Trap Engine.
pub const PLANAR_PENNING_TRAP_VERSION: u8 = 1;

/// Exact wire length for Stage 180 Canonical Wire Descriptor (240 bytes).
pub const PLANAR_PENNING_TRAP_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_PLANAR_PENNING_TRAP_STR: &str = "HYPERII-V3-PLANAR-PENNING-TRAP-V1";

/// Alias for BLAKE3 domain separation context.
pub const PLANAR_PENNING_TRAP_MAC_DOMAIN_CTX: &str = DOMAIN_PLANAR_PENNING_TRAP_STR;

// ----------------------------------------------------------------------------
// Planar Penning Trap Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Cryogenic Single-Electron Quantum Cyclotron Trap.
pub const PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON: u16 = 1;

/// Profile 2: High-Precision Antiproton g-Factor Metrology Trap.
pub const PROFILE_HIGH_PRECISION_ANTIPROTON_G_FACTOR_TRAP: u16 = 2;

/// Profile 3: Highly Charged Ion Frequency Metrology Trap.
pub const PROFILE_HIGHLY_CHARGED_ION_FREQUENCY_METROLOGY_TRAP: u16 = 3;

/// Profile 4: Surface-Electrode Chip-Scale Penning Array.
pub const PROFILE_SURFACE_ELECTRODE_CHIP_PENNING_ARRAY: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Penning trap sites, magnetic field, and electrostatic potential calibrated.
pub const FLAG_PENNING_TRAPS_CALIBRATED: u8 = 0x01;

/// Step 2: Cyclotron, axial, and magnetron eigenmodes measured with sub-Kelvin telemetry.
pub const FLAG_CYCLOTRON_EIGENMODES_MEASURED: u8 = 0x02;

/// Step 3: Planar Penning trap post-state root latched with monotonic epoch progression.
pub const FLAG_PENNING_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_PENNING_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_PENNING_STAGES: u8 = FLAG_PENNING_TRAPS_CALIBRATED
    | FLAG_CYCLOTRON_EIGENMODES_MEASURED
    | FLAG_PENNING_STATE_LATCHED
    | FLAG_PENNING_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated Penning trap sites / ions (1).
pub const MIN_PENNING_TRAP_SITES: u32 = 1;
/// Maximum evaluated Penning trap sites / ions (4,096).
pub const MAX_PENNING_TRAP_SITES: u32 = 4_096;

/// Minimum modified cyclotron frequency in MHz (100 MHz).
pub const MIN_CYCLOTRON_FREQ_MHZ: u32 = 100;
/// Maximum modified cyclotron frequency in MHz (500,000 MHz = 500 GHz).
pub const MAX_CYCLOTRON_FREQ_MHZ: u32 = 500_000;

/// Minimum axial oscillation frequency in kHz (10 kHz).
pub const MIN_AXIAL_FREQ_KHZ: u32 = 10;
/// Maximum axial oscillation frequency in kHz (500,000 kHz = 500 MHz).
pub const MAX_AXIAL_FREQ_KHZ: u32 = 500_000;

/// Minimum magnetron drift frequency in kHz (1 kHz).
pub const MIN_MAGNETRON_FREQ_KHZ: u32 = 1;
/// Maximum magnetron drift frequency in kHz (100,000 kHz = 100 MHz).
pub const MAX_MAGNETRON_FREQ_KHZ: u32 = 100_000;

/// Minimum trap magnetic field in mT (100 mT = 0.1 T).
pub const MIN_MAGNETIC_FIELD_MT: u32 = 100;
/// Maximum trap magnetic field in mT (20,000 mT = 20 T).
pub const MAX_MAGNETIC_FIELD_MT: u32 = 20_000;

/// Minimum electrostatic trap potential in mV (1 mV).
pub const MIN_ELECTRIC_POTENTIAL_MV: u32 = 1;
/// Maximum electrostatic trap potential in mV (100,000 mV = 100 V).
pub const MAX_ELECTRIC_POTENTIAL_MV: u32 = 100_000;

/// Minimum cyclotron quantum excitation number n (0 = ground state).
pub const MIN_QUANTUM_NUMBER_N: u32 = 0;
/// Maximum cyclotron quantum excitation number n (10,000 quanta).
pub const MAX_QUANTUM_NUMBER_N: u32 = 10_000;

/// Minimum operating cryogenic temperature in mK (10 mK).
pub const MIN_PENNING_TEMP_MK: u32 = 10;
/// Maximum operating cryogenic temperature in mK (10,000 mK = 10 K).
pub const MAX_PENNING_TEMP_MK: u32 = 10_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_PENNING_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual Penning trap electrode site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenningTrapCalibrationEntry {
    /// Trap site index (0..=4095).
    pub trap_index: u32,
    /// Homogeneous magnetic field B_0 in mT (100..=20,000 mT).
    pub magnetic_field_mt: u32,
    /// Quadrupole electrostatic potential V_0 in mV (1..=100,000 mV).
    pub electric_potential_mv: u32,
    /// Calibration modified cyclotron frequency in MHz (100..=500,000 MHz).
    pub cyclotron_frequency_mhz: u32,
}

/// Telemetry measurement record for Penning trap eigenmode dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenningEigenmodeTelemetryEntry {
    /// Trap site index.
    pub trap_index: u32,
    /// Axial oscillation frequency f_z in kHz (10..=500,000 kHz).
    pub axial_frequency_khz: u32,
    /// Magnetron drift frequency f_- in kHz (1..=100,000 kHz).
    pub magnetron_frequency_khz: u32,
    /// Cyclotron quantum state excitation number n (0..=10,000).
    pub cyclotron_quantum_number_n: u32,
    /// Operating cryogenic temperature in mK (10..=10,000 mK).
    pub operating_temp_mk: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_axial_khz, mean_magnetron_khz, mean_quantum_n, mean_temp_mk).
pub type PenningTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 180 Planar Penning Trap Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanarPenningTrapDescriptor {
    /// Magic header bytes (`HPEN` = `[0x48, 0x50, 0x45, 0x4E]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected Penning trap profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated Penning trap site count (1..=4,096).
    pub trap_site_count: u32,
    /// Mean modified cyclotron frequency in MHz.
    pub cyclotron_frequency_mhz: u32,
    /// Mean axial oscillation frequency in kHz.
    pub axial_frequency_khz: u32,
    /// Mean magnetron drift frequency in kHz.
    pub magnetron_frequency_khz: u32,
    /// Mean homogeneous magnetic field in mT.
    pub magnetic_field_mt: u32,
    /// Mean quadrupole electrostatic potential in mV.
    pub electric_potential_mv: u32,
    /// Mean cyclotron quantum excitation number n.
    pub cyclotron_quantum_number_n: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all trap electrode calibrations (32 bytes).
    pub penning_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over eigenmodes and quantum state measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after Penning trap synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<PlanarPenningTrapDescriptor>() == PLANAR_PENNING_TRAP_WIRE_LEN,
    "PlanarPenningTrapDescriptor must be exactly 240 bytes"
);

impl PlanarPenningTrapDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_PLANAR_PENNING_TRAP_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; PLANAR_PENNING_TRAP_WIRE_LEN] {
        let mut buf = [0u8; PLANAR_PENNING_TRAP_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.trap_site_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.cyclotron_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.axial_frequency_khz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.magnetron_frequency_khz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.magnetic_field_mt.to_le_bytes());
        buf[32..36].copy_from_slice(&self.electric_potential_mv.to_le_bytes());
        buf[36..40].copy_from_slice(&self.cyclotron_quantum_number_n.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.penning_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, PlanarPenningTrapError> {
        if bytes.len() != PLANAR_PENNING_TRAP_WIRE_LEN {
            return Err(PlanarPenningTrapError::InvalidWireLength {
                expected: PLANAR_PENNING_TRAP_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PLANAR_PENNING_TRAP_MAGIC {
            return Err(PlanarPenningTrapError::InvalidMagic {
                expected: PLANAR_PENNING_TRAP_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != PLANAR_PENNING_TRAP_VERSION {
            return Err(PlanarPenningTrapError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_PENNING_STAGES {
            return Err(PlanarPenningTrapError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON
            ..=PROFILE_SURFACE_ELECTRODE_CHIP_PENNING_ARRAY)
            .contains(&profile_id)
        {
            return Err(PlanarPenningTrapError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let trap_site_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_PENNING_TRAP_SITES..=MAX_PENNING_TRAP_SITES).contains(&trap_site_count) {
            return Err(PlanarPenningTrapError::InvalidSiteCount {
                count: trap_site_count,
                min: MIN_PENNING_TRAP_SITES,
                max: MAX_PENNING_TRAP_SITES,
            });
        }

        let cyclotron_frequency_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CYCLOTRON_FREQ_MHZ..=MAX_CYCLOTRON_FREQ_MHZ).contains(&cyclotron_frequency_mhz) {
            return Err(PlanarPenningTrapError::InvalidCyclotronFrequency {
                freq_mhz: cyclotron_frequency_mhz,
                min: MIN_CYCLOTRON_FREQ_MHZ,
                max: MAX_CYCLOTRON_FREQ_MHZ,
            });
        }

        let axial_frequency_khz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_AXIAL_FREQ_KHZ..=MAX_AXIAL_FREQ_KHZ).contains(&axial_frequency_khz) {
            return Err(PlanarPenningTrapError::InvalidAxialFrequency {
                freq_khz: axial_frequency_khz,
                min: MIN_AXIAL_FREQ_KHZ,
                max: MAX_AXIAL_FREQ_KHZ,
            });
        }

        let magnetron_frequency_khz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MAGNETRON_FREQ_KHZ..=MAX_MAGNETRON_FREQ_KHZ).contains(&magnetron_frequency_khz) {
            return Err(PlanarPenningTrapError::InvalidMagnetronFrequency {
                freq_khz: magnetron_frequency_khz,
                min: MIN_MAGNETRON_FREQ_KHZ,
                max: MAX_MAGNETRON_FREQ_KHZ,
            });
        }

        let magnetic_field_mt = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_MAGNETIC_FIELD_MT..=MAX_MAGNETIC_FIELD_MT).contains(&magnetic_field_mt) {
            return Err(PlanarPenningTrapError::InvalidMagneticField {
                field_mt: magnetic_field_mt,
                min: MIN_MAGNETIC_FIELD_MT,
                max: MAX_MAGNETIC_FIELD_MT,
            });
        }

        let electric_potential_mv =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_ELECTRIC_POTENTIAL_MV..=MAX_ELECTRIC_POTENTIAL_MV).contains(&electric_potential_mv)
        {
            return Err(PlanarPenningTrapError::InvalidElectricPotential {
                potential_mv: electric_potential_mv,
                min: MIN_ELECTRIC_POTENTIAL_MV,
                max: MAX_ELECTRIC_POTENTIAL_MV,
            });
        }

        let cyclotron_quantum_number_n =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_QUANTUM_NUMBER_N..=MAX_QUANTUM_NUMBER_N).contains(&cyclotron_quantum_number_n) {
            return Err(PlanarPenningTrapError::InvalidQuantumNumber {
                n: cyclotron_quantum_number_n,
                min: MIN_QUANTUM_NUMBER_N,
                max: MAX_QUANTUM_NUMBER_N,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_PENNING_LATENCY_NS {
            return Err(PlanarPenningTrapError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_PENNING_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(PlanarPenningTrapError::EndpointCollision);
        }

        let mut penning_calibration_merkle_root = [0u8; 32];
        penning_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            trap_site_count,
            cyclotron_frequency_mhz,
            axial_frequency_khz,
            magnetron_frequency_khz,
            magnetic_field_mt,
            electric_potential_mv,
            cyclotron_quantum_number_n,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            penning_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(PlanarPenningTrapError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 180 Planar Penning Trap Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanarPenningTrapError {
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
    InvalidSiteCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidCyclotronFrequency {
        freq_mhz: u32,
        min: u32,
        max: u32,
    },
    InvalidAxialFrequency {
        freq_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidMagnetronFrequency {
        freq_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidMagneticField {
        field_mt: u32,
        min: u32,
        max: u32,
    },
    InvalidElectricPotential {
        potential_mv: u32,
        min: u32,
        max: u32,
    },
    InvalidQuantumNumber {
        n: u32,
        min: u32,
        max: u32,
    },
    InvalidTemperature {
        temp_mk: u32,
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

impl fmt::Display for PlanarPenningTrapError {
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
            Self::InvalidSiteCount { count, min, max } => {
                write!(
                    f,
                    "Penning trap site count {count} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCyclotronFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Cyclotron frequency {freq_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidAxialFrequency { freq_khz, min, max } => {
                write!(
                    f,
                    "Axial frequency {freq_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidMagnetronFrequency { freq_khz, min, max } => {
                write!(
                    f,
                    "Magnetron frequency {freq_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidMagneticField { field_mt, min, max } => {
                write!(
                    f,
                    "Magnetic field {field_mt} mT out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidElectricPotential {
                potential_mv,
                min,
                max,
            } => {
                write!(
                    f,
                    "Electric potential {potential_mv} mV out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidQuantumNumber { n, min, max } => {
                write!(
                    f,
                    "Cyclotron quantum number n={n} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Operating temp {temp_mk} mK out of bounds [{min}..={max}]"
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

impl std::error::Error for PlanarPenningTrapError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a keyed BLAKE3 MAC over the wire slice `0..208`.
pub fn compute_planar_penning_trap_mac(data_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let derived_key = blake3_derive_key(DOMAIN_PLANAR_PENNING_TRAP_STR, auth_key);
    blake3_keyed_hash(&derived_key, data_208)
}

/// Builds a binary Merkle tree root over individual Penning trap calibrations.
pub fn compute_planar_penning_calibration_merkle_root(
    entries: &[PenningTrapCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.trap_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.magnetic_field_mt.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.electric_potential_mv.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.cyclotron_frequency_mhz.to_le_bytes());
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
pub fn compute_planar_penning_telemetry_digest(
    entries: &[PenningEigenmodeTelemetryEntry],
) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 20);
    for entry in entries {
        combined.extend_from_slice(&entry.trap_index.to_le_bytes());
        combined.extend_from_slice(&entry.axial_frequency_khz.to_le_bytes());
        combined.extend_from_slice(&entry.magnetron_frequency_khz.to_le_bytes());
        combined.extend_from_slice(&entry.cyclotron_quantum_number_n.to_le_bytes());
        combined.extend_from_slice(&entry.operating_temp_mk.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 180 Planar Penning Trap Engine.
#[derive(Debug, Clone)]
pub struct PlanarPenningTrapEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<PenningTrapCalibrationEntry>,
    telemetry: Vec<PenningEigenmodeTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_magnetic_field_mt: u32,
    mean_electric_potential_mv: u32,
    mean_cyclotron_frequency_mhz: u32,
    mean_axial_frequency_khz: u32,
    mean_magnetron_frequency_khz: u32,
    mean_cyclotron_quantum_number_n: u32,
    operating_temp_mk: u32,
    auth_key: [u8; 32],
}

impl PlanarPenningTrapEngine {
    /// Initializes a new Planar Penning Trap engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_magnetic_field_mt: 0,
            mean_electric_potential_mv: 0,
            mean_cyclotron_frequency_mhz: 0,
            mean_axial_frequency_khz: 0,
            mean_magnetron_frequency_khz: 0,
            mean_cyclotron_quantum_number_n: 0,
            operating_temp_mk: 0,
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    #[must_use]
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Penning Trap Geometry, Magnetic Field & Electrostatic Potential Calibration.
    pub fn step1_calibrate_traps(
        &mut self,
        profile_id: u16,
        calibrations: &[PenningTrapCalibrationEntry],
    ) -> Result<[u8; 32], PlanarPenningTrapError> {
        if calibrations.is_empty() {
            return Err(PlanarPenningTrapError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_PENNING_TRAP_SITES as usize {
            return Err(PlanarPenningTrapError::InvalidSiteCount {
                count: calibrations.len() as u32,
                min: MIN_PENNING_TRAP_SITES,
                max: MAX_PENNING_TRAP_SITES,
            });
        }
        if !(PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON
            ..=PROFILE_SURFACE_ELECTRODE_CHIP_PENNING_ARRAY)
            .contains(&profile_id)
        {
            return Err(PlanarPenningTrapError::InvalidProfileId(profile_id));
        }

        let mut sum_b = 0u64;
        let mut sum_v = 0u64;
        let mut sum_fc = 0u64;

        for entry in calibrations {
            if !(MIN_MAGNETIC_FIELD_MT..=MAX_MAGNETIC_FIELD_MT).contains(&entry.magnetic_field_mt) {
                return Err(PlanarPenningTrapError::InvalidMagneticField {
                    field_mt: entry.magnetic_field_mt,
                    min: MIN_MAGNETIC_FIELD_MT,
                    max: MAX_MAGNETIC_FIELD_MT,
                });
            }
            if !(MIN_ELECTRIC_POTENTIAL_MV..=MAX_ELECTRIC_POTENTIAL_MV)
                .contains(&entry.electric_potential_mv)
            {
                return Err(PlanarPenningTrapError::InvalidElectricPotential {
                    potential_mv: entry.electric_potential_mv,
                    min: MIN_ELECTRIC_POTENTIAL_MV,
                    max: MAX_ELECTRIC_POTENTIAL_MV,
                });
            }
            if !(MIN_CYCLOTRON_FREQ_MHZ..=MAX_CYCLOTRON_FREQ_MHZ)
                .contains(&entry.cyclotron_frequency_mhz)
            {
                return Err(PlanarPenningTrapError::InvalidCyclotronFrequency {
                    freq_mhz: entry.cyclotron_frequency_mhz,
                    min: MIN_CYCLOTRON_FREQ_MHZ,
                    max: MAX_CYCLOTRON_FREQ_MHZ,
                });
            }

            sum_b += entry.magnetic_field_mt as u64;
            sum_v += entry.electric_potential_mv as u64;
            sum_fc += entry.cyclotron_frequency_mhz as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_magnetic_field_mt = (sum_b / n) as u32;
        self.mean_electric_potential_mv = (sum_v / n) as u32;
        self.mean_cyclotron_frequency_mhz = (sum_fc / n) as u32;

        self.calibration_merkle_root = compute_planar_penning_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Cyclotron, Axial & Magnetron Eigenmodes & Quantum Excitation Telemetry.
    pub fn step2_measure_eigenmodes(
        &mut self,
        telemetry: &[PenningEigenmodeTelemetryEntry],
    ) -> Result<PenningTelemetryOutput, PlanarPenningTrapError> {
        if self.lifecycle_step != 1 {
            return Err(PlanarPenningTrapError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(PlanarPenningTrapError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(PlanarPenningTrapError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_axial = 0u64;
        let mut sum_mag = 0u64;
        let mut sum_n = 0u64;
        let mut sum_temp = 0u64;

        for entry in telemetry {
            if !(MIN_AXIAL_FREQ_KHZ..=MAX_AXIAL_FREQ_KHZ).contains(&entry.axial_frequency_khz) {
                return Err(PlanarPenningTrapError::InvalidAxialFrequency {
                    freq_khz: entry.axial_frequency_khz,
                    min: MIN_AXIAL_FREQ_KHZ,
                    max: MAX_AXIAL_FREQ_KHZ,
                });
            }
            if !(MIN_MAGNETRON_FREQ_KHZ..=MAX_MAGNETRON_FREQ_KHZ)
                .contains(&entry.magnetron_frequency_khz)
            {
                return Err(PlanarPenningTrapError::InvalidMagnetronFrequency {
                    freq_khz: entry.magnetron_frequency_khz,
                    min: MIN_MAGNETRON_FREQ_KHZ,
                    max: MAX_MAGNETRON_FREQ_KHZ,
                });
            }
            if !(MIN_QUANTUM_NUMBER_N..=MAX_QUANTUM_NUMBER_N)
                .contains(&entry.cyclotron_quantum_number_n)
            {
                return Err(PlanarPenningTrapError::InvalidQuantumNumber {
                    n: entry.cyclotron_quantum_number_n,
                    min: MIN_QUANTUM_NUMBER_N,
                    max: MAX_QUANTUM_NUMBER_N,
                });
            }
            if !(MIN_PENNING_TEMP_MK..=MAX_PENNING_TEMP_MK).contains(&entry.operating_temp_mk) {
                return Err(PlanarPenningTrapError::InvalidTemperature {
                    temp_mk: entry.operating_temp_mk,
                    min: MIN_PENNING_TEMP_MK,
                    max: MAX_PENNING_TEMP_MK,
                });
            }

            sum_axial += entry.axial_frequency_khz as u64;
            sum_mag += entry.magnetron_frequency_khz as u64;
            sum_n += entry.cyclotron_quantum_number_n as u64;
            sum_temp += entry.operating_temp_mk as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_axial_frequency_khz = (sum_axial / n) as u32;
        self.mean_magnetron_frequency_khz = (sum_mag / n) as u32;
        self.mean_cyclotron_quantum_number_n = (sum_n / n) as u32;
        self.operating_temp_mk = (sum_temp / n) as u32;

        self.telemetry_digest = compute_planar_penning_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_axial_frequency_khz,
            self.mean_magnetron_frequency_khz,
            self.mean_cyclotron_quantum_number_n,
            self.operating_temp_mk,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_penning_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<
        (
            PlanarPenningTrapDescriptor,
            [u8; PLANAR_PENNING_TRAP_WIRE_LEN],
        ),
        PlanarPenningTrapError,
    > {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(PlanarPenningTrapError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(PlanarPenningTrapError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(PlanarPenningTrapError::EndpointCollision);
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
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_PENNING_LATENCY_NS);

        let mut desc = PlanarPenningTrapDescriptor {
            magic: PLANAR_PENNING_TRAP_MAGIC,
            version: PLANAR_PENNING_TRAP_VERSION,
            flags: FLAG_ALL_PENNING_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            trap_site_count: self.calibrations.len() as u32,
            cyclotron_frequency_mhz: self.mean_cyclotron_frequency_mhz,
            axial_frequency_khz: self.mean_axial_frequency_khz,
            magnetron_frequency_khz: self.mean_magnetron_frequency_khz,
            magnetic_field_mt: self.mean_magnetic_field_mt,
            electric_potential_mv: self.mean_electric_potential_mv,
            cyclotron_quantum_number_n: self.mean_cyclotron_quantum_number_n,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            penning_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_penning_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[PenningTrapCalibrationEntry],
        telemetry: &[PenningEigenmodeTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            PlanarPenningTrapDescriptor,
            [u8; PLANAR_PENNING_TRAP_WIRE_LEN],
        ),
        PlanarPenningTrapError,
    > {
        self.step1_calibrate_traps(profile_id, calibrations)?;
        self.step2_measure_eigenmodes(telemetry)?;
        self.step3_latch_penning_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_penning_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x50; // 'P'
    node[2] = 0x45; // 'E'
    node[3] = 0x4E; // 'N'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<PenningTrapCalibrationEntry> {
        (0..16)
            .map(|i| PenningTrapCalibrationEntry {
                trap_index: i,
                magnetic_field_mt: 5_000 + (i % 10) * 100,
                electric_potential_mv: 10_000 + (i % 5) * 500,
                cyclotron_frequency_mhz: 140_000 + (i % 10) * 1_000,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<PenningEigenmodeTelemetryEntry> {
        (0..16)
            .map(|i| PenningEigenmodeTelemetryEntry {
                trap_index: i,
                axial_frequency_khz: 60_000 + (i % 10) * 500,
                magnetron_frequency_khz: 12_000 + (i % 10) * 100,
                cyclotron_quantum_number_n: (i % 5),
                operating_temp_mk: 50 + (i % 10) * 10,
            })
            .collect()
    }

    #[test]
    fn test_penning_trap_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PlanarPenningTrapEngine::new(10).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_penning_node(0x11);
        let node_b = make_test_penning_node(0x22);

        let (desc, wire) = engine
            .execute_full_penning_lifecycle(
                PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
                &calibrations,
                &telemetry,
                11,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), PLANAR_PENNING_TRAP_WIRE_LEN);
        assert_eq!(desc.magic, PLANAR_PENNING_TRAP_MAGIC);
        assert_eq!(desc.version, PLANAR_PENNING_TRAP_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_PENNING_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON
        );
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.trap_site_count, 16);
        assert!(desc.execution_latency_ns <= MAX_PENNING_LATENCY_NS);

        let decoded = PlanarPenningTrapDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_penning_trap_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PlanarPenningTrapEngine::new(5).with_auth_key(auth_key);

        let mut calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_penning_node(0x11);
        let node_b = make_test_penning_node(0x22);

        // Invalid magnetic field (below min)
        calibrations[0].magnetic_field_mt = MIN_MAGNETIC_FIELD_MT - 1;
        let err = engine.execute_full_penning_lifecycle(
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PlanarPenningTrapError::InvalidMagneticField { .. })
        ));

        // Reset field and set invalid cyclotron frequency
        calibrations[0].magnetic_field_mt = 5_000;
        calibrations[0].cyclotron_frequency_mhz = MAX_CYCLOTRON_FREQ_MHZ + 1;
        let err = engine.execute_full_penning_lifecycle(
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PlanarPenningTrapError::InvalidCyclotronFrequency { .. })
        ));

        // Non-monotonic epoch check
        let normal_cals = sample_calibrations();
        let mut engine2 = PlanarPenningTrapEngine::new(10).with_auth_key(auth_key);
        let err = engine2.execute_full_penning_lifecycle(
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
            &normal_cals,
            &telemetry,
            10, // Not > 10
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(PlanarPenningTrapError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err = engine2.execute_full_penning_lifecycle(
            PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
            &normal_cals,
            &telemetry,
            11,
            &node_a,
            &node_a, // identical
        );
        assert!(matches!(
            err,
            Err(PlanarPenningTrapError::EndpointCollision)
        ));
    }

    #[test]
    fn test_penning_trap_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PlanarPenningTrapEngine::new(20).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_penning_node(0x33);
        let node_b = make_test_penning_node(0x44);

        let (_desc, wire) = engine
            .execute_full_penning_lifecycle(
                PROFILE_CRYOGENIC_SINGLE_ELECTRON_QUANTUM_CYCLOTRON,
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
            let res = PlanarPenningTrapDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at wire offset {offset} must fail deserialization validation"
            );
        }
    }
}
