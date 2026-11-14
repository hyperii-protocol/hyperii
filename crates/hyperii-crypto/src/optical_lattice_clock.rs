#![forbid(unsafe_code)]
//! # Stage 183: Optical Lattice Clock (OLC) & Sub-10^-18 Fractional Frequency Metrology Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-383: Optical Lattice Clock Frequency Metrology Interfaces
//! - ADR-414: Optical Lattice Clock (OLC) & Sub-10^-18 Fractional Frequency Metrology Engine (Stage 183)
//! - IETF draft-hyperii-core-protocol-03: Section 9.183 (Stage 183 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 183 Optical Lattice Clock Wire Descriptor (`HOLC` in ASCII).
pub const OPTICAL_LATTICE_CLOCK_MAGIC: [u8; 4] = [0x48, 0x4F, 0x4C, 0x43];

/// Wire protocol version for Stage 183 Optical Lattice Clock Engine.
pub const OPTICAL_LATTICE_CLOCK_VERSION: u8 = 1;

/// Exact wire length for Stage 183 Canonical Wire Descriptor (240 bytes).
pub const OPTICAL_LATTICE_CLOCK_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 183 BLAKE3 MAC verification.
pub const DOMAIN_OPTICAL_LATTICE_CLOCK_STR: &str = "HYPERII-V3-OPTICAL-LATTICE-CLOCK-V1";

/// Stage lifecycle flags.
pub const FLAG_OLC_LATTICE_CALIBRATED: u8 = 0x01;
pub const FLAG_OLC_SPECTROSCOPY_MEASURED: u8 = 0x02;
pub const FLAG_OLC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_OLC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_OLC_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Strontium-87 1D Magic-Wavelength Optical Lattice Clock (813.42 nm, 698 nm clock laser).
pub const PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK: u16 = 1;

/// Ytterbium-171 Dual Optical Clock Metrology (759 nm magic wavelength, 578 nm clock).
pub const PROFILE_YTTERBIUM_171_DUAL_OPTICAL_CLOCK_METROLOGY: u16 = 2;

/// Cadmium-111 Deep-UV Low-BBR Sensitivity Optical Lattice Clock (419.9 nm magic wavelength).
pub const PROFILE_CADMIUM_111_DEEP_UV_INSENSITIVE_OPTICAL_CLOCK: u16 = 3;

/// Portable Transportable Relativistic Geodesy & Gravitational Redshift OLC.
pub const PROFILE_PORTABLE_TRANSPORTABLE_RELATIVISTIC_GEODESY_OLC: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated optical lattice sites (1 site).
pub const MIN_OLC_LATTICE_SITES: u32 = 1;
/// Maximum allowable evaluated optical lattice sites (4,096 sites).
pub const MAX_OLC_LATTICE_SITES: u32 = 4_096;

/// Minimum trapped neutral atoms in lattice site (100 atoms).
pub const MIN_TRAPPED_ATOM_COUNT: u32 = 100;
/// Maximum trapped neutral atoms in lattice site (1,000,000 atoms).
pub const MAX_TRAPPED_ATOM_COUNT: u32 = 1_000_000;

/// Minimum optical lattice potential depth in recoil energy E_R (10 E_R).
pub const MIN_LATTICE_DEPTH_RECOIL_ER: u32 = 10;
/// Maximum optical lattice potential depth in recoil energy E_R (200 E_R).
pub const MAX_LATTICE_DEPTH_RECOIL_ER: u32 = 200;

/// Minimum magic wavelength detuning in kHz (0 kHz).
pub const MIN_MAGIC_DETUNING_KHZ: u32 = 0;
/// Maximum magic wavelength detuning in kHz (500,000 kHz = 500 MHz).
pub const MAX_MAGIC_DETUNING_KHZ: u32 = 500_000;

/// Minimum fractional frequency instability in units of 10^-18 (1 = 1e-18).
pub const MIN_FRACTIONAL_INSTABILITY_E18: u32 = 1;
/// Maximum fractional frequency instability in units of 10^-18 (1,000 = 1e-15).
pub const MAX_FRACTIONAL_INSTABILITY_E18: u32 = 1_000;

/// Minimum clock Rabi excitation fraction in permille (500 ‰ = 50.0%).
pub const MIN_RABI_EXCITATION_PERMILLE: u32 = 500;
/// Maximum clock Rabi excitation fraction in permille (1,000 ‰ = 100.0%).
pub const MAX_RABI_EXCITATION_PERMILLE: u32 = 1_000;

/// Minimum clock laser linewidth in mHz (1 mHz = 0.001 Hz).
pub const MIN_CLOCK_LASER_LINEWIDTH_MHZ: u32 = 1;
/// Maximum clock laser linewidth in mHz (10,000 mHz = 10.0 Hz).
pub const MAX_CLOCK_LASER_LINEWIDTH_MHZ: u32 = 10_000;

/// Minimum blackbody radiation (BBR) Stark shift correction in permille (100 ‰ = 10.0%).
pub const MIN_BBR_STARK_CORRECTION_PERMILLE: u32 = 100;
/// Maximum blackbody radiation (BBR) Stark shift correction in permille (1,000 ‰ = 100.0%).
pub const MAX_BBR_STARK_CORRECTION_PERMILLE: u32 = 1_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_OLC_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual optical lattice trapping site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OlcLatticeTrapCalibrationEntry {
    /// Lattice site index (0..=4095).
    pub site_index: u32,
    /// Trapped neutral atom count (100..=1,000,000).
    pub trapped_atom_count: u32,
    /// Optical lattice potential depth in recoil energy units E_R (10..=200 E_R).
    pub lattice_depth_recoil_er: u32,
    /// Magic wavelength detuning from magic condition in kHz (0..=500,000 kHz).
    pub magic_wavelength_detuning_khz: u32,
}

/// Telemetry measurement record for optical lattice clock spectroscopy dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OlcSpectroscopyTelemetryEntry {
    /// Lattice site index.
    pub site_index: u32,
    /// Fractional frequency instability in units of 10^-18 (1..=1,000).
    pub fractional_frequency_instability_e18: u32,
    /// Rabi excitation transition fraction in permille (500..=1,000 ‰).
    pub rabi_excitation_fraction_permille: u32,
    /// Clock interrogation laser linewidth in mHz (1..=10,000 mHz).
    pub clock_laser_linewidth_mhz: u32,
    /// Blackbody radiation (BBR) Stark shift correction factor in permille (100..=1,000 ‰).
    pub bbr_stark_correction_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_instability, mean_rabi, mean_linewidth, mean_bbr).
pub type OlcTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 183 Optical Lattice Clock Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpticalLatticeClockDescriptor {
    /// Magic header bytes (`HOLC` = `[0x48, 0x4F, 0x4C, 0x43]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected optical lattice clock profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated lattice trap site count (1..=4,096).
    pub evaluated_site_count: u32,
    /// Mean trapped neutral atom population N.
    pub mean_trapped_atom_count: u32,
    /// Mean optical lattice depth in recoil energy E_R.
    pub mean_lattice_depth_recoil_er: u32,
    /// Mean magic wavelength detuning in kHz.
    pub mean_magic_wavelength_detuning_khz: u32,
    /// Mean fractional frequency instability in units of 10^-18.
    pub mean_fractional_instability_e18: u32,
    /// Mean clock Rabi excitation fraction in permille.
    pub mean_rabi_excitation_permille: u32,
    /// Mean clock interrogation laser linewidth in mHz.
    pub mean_clock_laser_linewidth_mhz: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all lattice calibration records (32 bytes).
    pub olc_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over spectroscopy measurement records (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after OLC clock synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

impl OpticalLatticeClockDescriptor {
    /// Serializes this descriptor into its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; OPTICAL_LATTICE_CLOCK_WIRE_LEN] {
        let mut buf = [0u8; OPTICAL_LATTICE_CLOCK_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.evaluated_site_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mean_trapped_atom_count.to_le_bytes());
        buf[20..24].copy_from_slice(&self.mean_lattice_depth_recoil_er.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mean_magic_wavelength_detuning_khz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.mean_fractional_instability_e18.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mean_rabi_excitation_permille.to_le_bytes());
        buf[36..40].copy_from_slice(&self.mean_clock_laser_linewidth_mhz.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.olc_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Computes the keyed BLAKE3 MAC over bytes 0..208 using the provided auth key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(auth_key, &wire[0..208])
    }

    /// Deserializes and validates a 240-byte canonical wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, OpticalLatticeClockError> {
        if bytes.len() != OPTICAL_LATTICE_CLOCK_WIRE_LEN {
            return Err(OpticalLatticeClockError::InvalidWireLength {
                expected: OPTICAL_LATTICE_CLOCK_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OPTICAL_LATTICE_CLOCK_MAGIC {
            return Err(OpticalLatticeClockError::InvalidMagic {
                expected: OPTICAL_LATTICE_CLOCK_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != OPTICAL_LATTICE_CLOCK_VERSION {
            return Err(OpticalLatticeClockError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OLC_STAGES {
            return Err(OpticalLatticeClockError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(OpticalLatticeClockError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_site_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OLC_LATTICE_SITES..=MAX_OLC_LATTICE_SITES).contains(&evaluated_site_count) {
            return Err(OpticalLatticeClockError::SiteCountOutOfBounds {
                count: evaluated_site_count,
            });
        }

        let mean_trapped_atom_count =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TRAPPED_ATOM_COUNT..=MAX_TRAPPED_ATOM_COUNT).contains(&mean_trapped_atom_count) {
            return Err(OpticalLatticeClockError::TrappedAtomCountOutOfBounds {
                count: mean_trapped_atom_count,
            });
        }

        let mean_lattice_depth_recoil_er =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_LATTICE_DEPTH_RECOIL_ER..=MAX_LATTICE_DEPTH_RECOIL_ER)
            .contains(&mean_lattice_depth_recoil_er)
        {
            return Err(OpticalLatticeClockError::LatticeDepthOutOfBounds {
                depth_er: mean_lattice_depth_recoil_er,
            });
        }

        let mean_magic_wavelength_detuning_khz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MAGIC_DETUNING_KHZ..=MAX_MAGIC_DETUNING_KHZ)
            .contains(&mean_magic_wavelength_detuning_khz)
        {
            return Err(OpticalLatticeClockError::MagicDetuningOutOfBounds {
                detuning_khz: mean_magic_wavelength_detuning_khz,
            });
        }

        let mean_fractional_instability_e18 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_FRACTIONAL_INSTABILITY_E18..=MAX_FRACTIONAL_INSTABILITY_E18)
            .contains(&mean_fractional_instability_e18)
        {
            return Err(OpticalLatticeClockError::FractionalInstabilityOutOfBounds {
                instability_e18: mean_fractional_instability_e18,
            });
        }

        let mean_rabi_excitation_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_RABI_EXCITATION_PERMILLE..=MAX_RABI_EXCITATION_PERMILLE)
            .contains(&mean_rabi_excitation_permille)
        {
            return Err(OpticalLatticeClockError::RabiExcitationOutOfBounds {
                excitation_permille: mean_rabi_excitation_permille,
            });
        }

        let mean_clock_laser_linewidth_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_CLOCK_LASER_LINEWIDTH_MHZ..=MAX_CLOCK_LASER_LINEWIDTH_MHZ)
            .contains(&mean_clock_laser_linewidth_mhz)
        {
            return Err(OpticalLatticeClockError::ClockLaserLinewidthOutOfBounds {
                linewidth_mhz: mean_clock_laser_linewidth_mhz,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OLC_LATENCY_NS {
            return Err(OpticalLatticeClockError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(OpticalLatticeClockError::EndpointIdentityCollision);
        }

        let mut olc_calibration_merkle_root = [0u8; 32];
        olc_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            evaluated_site_count,
            mean_trapped_atom_count,
            mean_lattice_depth_recoil_er,
            mean_magic_wavelength_detuning_khz,
            mean_fractional_instability_e18,
            mean_rabi_excitation_permille,
            mean_clock_laser_linewidth_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            olc_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(OpticalLatticeClockError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 183 ERROR DEFINITIONS
// ============================================================================

/// Error conditions encountered during Stage 183 Optical Lattice Clock execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpticalLatticeClockError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion {
        version: u8,
    },
    IncompleteLifecycleFlags {
        flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    NonMonotonicEpoch {
        last_epoch: u32,
        proposed: u32,
    },
    SiteCountOutOfBounds {
        count: u32,
    },
    TrappedAtomCountOutOfBounds {
        count: u32,
    },
    LatticeDepthOutOfBounds {
        depth_er: u32,
    },
    MagicDetuningOutOfBounds {
        detuning_khz: u32,
    },
    FractionalInstabilityOutOfBounds {
        instability_e18: u32,
    },
    RabiExcitationOutOfBounds {
        excitation_permille: u32,
    },
    ClockLaserLinewidthOutOfBounds {
        linewidth_mhz: u32,
    },
    BbrCorrectionOutOfBounds {
        correction_permille: u32,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        tele_count: usize,
    },
    EndpointIdentityCollision,
    LatencyBudgetExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        expected_flag: u8,
        current_flags: u8,
    },
}

impl fmt::Display for OpticalLatticeClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid magic header: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported OLC version: {version}")
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(f, "Incomplete lifecycle flags: {flags:#04x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid OLC profile ID: {profile_id}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: last={last_epoch}, proposed={proposed}"
                )
            }
            Self::SiteCountOutOfBounds { count } => {
                write!(f, "Evaluated lattice site count out of bounds: {count}")
            }
            Self::TrappedAtomCountOutOfBounds { count } => {
                write!(f, "Trapped atom count out of bounds: {count}")
            }
            Self::LatticeDepthOutOfBounds { depth_er } => {
                write!(f, "Lattice depth out of bounds: {depth_er} E_R")
            }
            Self::MagicDetuningOutOfBounds { detuning_khz } => {
                write!(
                    f,
                    "Magic wavelength detuning out of bounds: {detuning_khz} kHz"
                )
            }
            Self::FractionalInstabilityOutOfBounds { instability_e18 } => {
                write!(
                    f,
                    "Fractional frequency instability out of bounds: {instability_e18} * 10^-18"
                )
            }
            Self::RabiExcitationOutOfBounds {
                excitation_permille,
            } => {
                write!(
                    f,
                    "Rabi excitation fraction out of bounds: {excitation_permille} permille"
                )
            }
            Self::ClockLaserLinewidthOutOfBounds { linewidth_mhz } => {
                write!(
                    f,
                    "Clock laser linewidth out of bounds: {linewidth_mhz} mHz"
                )
            }
            Self::BbrCorrectionOutOfBounds {
                correction_permille,
            } => {
                write!(
                    f,
                    "BBR Stark shift correction out of bounds: {correction_permille} permille"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Calibration entries vector cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Telemetry entries vector cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Transmitter and receiver HGEI identities must not be identical"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {latency_ns} ns exceeded maximum allowable budget"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Lifecycle order violation: expected flag {expected_flag:#04x}, current {current_flags:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for OpticalLatticeClockError {}

// ============================================================================
// STAGE 183 ENGINE IMPLEMENTATION
// ============================================================================

/// High-performance state machine engine for Stage 183 Optical Lattice Clock Metrology.
#[derive(Debug)]
pub struct OpticalLatticeClockEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_site_count: u32,
    mean_trapped_atom_count: u32,
    mean_lattice_depth_recoil_er: u32,
    mean_magic_wavelength_detuning_khz: u32,
    mean_fractional_instability_e18: u32,
    mean_rabi_excitation_permille: u32,
    mean_clock_laser_linewidth_mhz: u32,
    mean_bbr_stark_correction_permille: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl OpticalLatticeClockEngine {
    /// Creates a new engine initialized at the specified baseline epoch.
    pub fn new(baseline_epoch: u32) -> Self {
        Self {
            current_epoch: baseline_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_site_count: 0,
            mean_trapped_atom_count: 0,
            mean_lattice_depth_recoil_er: 0,
            mean_magic_wavelength_detuning_khz: 0,
            mean_fractional_instability_e18: 0,
            mean_rabi_excitation_permille: 0,
            mean_clock_laser_linewidth_mhz: 0,
            mean_bbr_stark_correction_permille: 0,
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets an explicit authentication key override for test reproducibility.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate optical lattice traps, atom population, potential depth, and magic detuning.
    pub fn step1_calibrate_lattice_traps(
        &mut self,
        profile_id: u16,
        calibrations: &[OlcLatticeTrapCalibrationEntry],
    ) -> Result<[u8; 32], OpticalLatticeClockError> {
        self.start_time = Instant::now();

        if !(1..=4).contains(&profile_id) {
            return Err(OpticalLatticeClockError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(OpticalLatticeClockError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_OLC_LATTICE_SITES as usize {
            return Err(OpticalLatticeClockError::SiteCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_atom: u64 = 0;
        let mut sum_depth: u64 = 0;
        let mut sum_detuning: u64 = 0;

        for (idx, entry) in calibrations.iter().enumerate() {
            if entry.site_index != idx as u32 {
                return Err(OpticalLatticeClockError::SiteCountOutOfBounds {
                    count: entry.site_index,
                });
            }
            if !(MIN_TRAPPED_ATOM_COUNT..=MAX_TRAPPED_ATOM_COUNT)
                .contains(&entry.trapped_atom_count)
            {
                return Err(OpticalLatticeClockError::TrappedAtomCountOutOfBounds {
                    count: entry.trapped_atom_count,
                });
            }
            if !(MIN_LATTICE_DEPTH_RECOIL_ER..=MAX_LATTICE_DEPTH_RECOIL_ER)
                .contains(&entry.lattice_depth_recoil_er)
            {
                return Err(OpticalLatticeClockError::LatticeDepthOutOfBounds {
                    depth_er: entry.lattice_depth_recoil_er,
                });
            }
            if !(MIN_MAGIC_DETUNING_KHZ..=MAX_MAGIC_DETUNING_KHZ)
                .contains(&entry.magic_wavelength_detuning_khz)
            {
                return Err(OpticalLatticeClockError::MagicDetuningOutOfBounds {
                    detuning_khz: entry.magic_wavelength_detuning_khz,
                });
            }

            sum_atom += entry.trapped_atom_count as u64;
            sum_depth += entry.lattice_depth_recoil_er as u64;
            sum_detuning += entry.magic_wavelength_detuning_khz as u64;
        }

        let n = calibrations.len() as u64;
        self.profile_id = profile_id;
        self.evaluated_site_count = calibrations.len() as u32;
        self.mean_trapped_atom_count = (sum_atom / n) as u32;
        self.mean_lattice_depth_recoil_er = (sum_depth / n) as u32;
        self.mean_magic_wavelength_detuning_khz = (sum_detuning / n) as u32;

        let root = compute_olc_calibration_merkle_root(calibrations);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_OLC_LATTICE_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure optical lattice clock spectroscopy, instability, Rabi fraction, and laser linewidth.
    pub fn step2_measure_clock_spectroscopy(
        &mut self,
        telemetry: &[OlcSpectroscopyTelemetryEntry],
    ) -> Result<OlcTelemetryOutput, OpticalLatticeClockError> {
        if self.lifecycle_flags & FLAG_OLC_LATTICE_CALIBRATED == 0 {
            return Err(OpticalLatticeClockError::InvalidLifecycleOrder {
                expected_flag: FLAG_OLC_LATTICE_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(OpticalLatticeClockError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_site_count as usize {
            return Err(OpticalLatticeClockError::MismatchedEntryCount {
                cal_count: self.evaluated_site_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_instability: u64 = 0;
        let mut sum_rabi: u64 = 0;
        let mut sum_linewidth: u64 = 0;
        let mut sum_bbr: u64 = 0;

        for (idx, entry) in telemetry.iter().enumerate() {
            if entry.site_index != idx as u32 {
                return Err(OpticalLatticeClockError::SiteCountOutOfBounds {
                    count: entry.site_index,
                });
            }
            if !(MIN_FRACTIONAL_INSTABILITY_E18..=MAX_FRACTIONAL_INSTABILITY_E18)
                .contains(&entry.fractional_frequency_instability_e18)
            {
                return Err(OpticalLatticeClockError::FractionalInstabilityOutOfBounds {
                    instability_e18: entry.fractional_frequency_instability_e18,
                });
            }
            if !(MIN_RABI_EXCITATION_PERMILLE..=MAX_RABI_EXCITATION_PERMILLE)
                .contains(&entry.rabi_excitation_fraction_permille)
            {
                return Err(OpticalLatticeClockError::RabiExcitationOutOfBounds {
                    excitation_permille: entry.rabi_excitation_fraction_permille,
                });
            }
            if !(MIN_CLOCK_LASER_LINEWIDTH_MHZ..=MAX_CLOCK_LASER_LINEWIDTH_MHZ)
                .contains(&entry.clock_laser_linewidth_mhz)
            {
                return Err(OpticalLatticeClockError::ClockLaserLinewidthOutOfBounds {
                    linewidth_mhz: entry.clock_laser_linewidth_mhz,
                });
            }
            if !(MIN_BBR_STARK_CORRECTION_PERMILLE..=MAX_BBR_STARK_CORRECTION_PERMILLE)
                .contains(&entry.bbr_stark_correction_permille)
            {
                return Err(OpticalLatticeClockError::BbrCorrectionOutOfBounds {
                    correction_permille: entry.bbr_stark_correction_permille,
                });
            }

            sum_instability += entry.fractional_frequency_instability_e18 as u64;
            sum_rabi += entry.rabi_excitation_fraction_permille as u64;
            sum_linewidth += entry.clock_laser_linewidth_mhz as u64;
            sum_bbr += entry.bbr_stark_correction_permille as u64;
        }

        let n = telemetry.len() as u64;
        let mean_instability = (sum_instability / n) as u32;
        let mean_rabi = (sum_rabi / n) as u32;
        let mean_linewidth = (sum_linewidth / n) as u32;
        let mean_bbr = (sum_bbr / n) as u32;

        self.mean_fractional_instability_e18 = mean_instability;
        self.mean_rabi_excitation_permille = mean_rabi;
        self.mean_clock_laser_linewidth_mhz = mean_linewidth;
        self.mean_bbr_stark_correction_permille = mean_bbr;

        let digest = compute_olc_telemetry_digest(telemetry);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_OLC_SPECTROSCOPY_MEASURED;

        Ok((
            digest,
            mean_instability,
            mean_rabi,
            mean_linewidth,
            mean_bbr,
        ))
    }

    /// Step 3: Latch optical lattice clock state, monotonic epoch, and seal 240-byte descriptor.
    pub fn step3_latch_olc_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            OpticalLatticeClockDescriptor,
            [u8; OPTICAL_LATTICE_CLOCK_WIRE_LEN],
        ),
        OpticalLatticeClockError,
    > {
        if self.lifecycle_flags & FLAG_OLC_SPECTROSCOPY_MEASURED == 0 {
            return Err(OpticalLatticeClockError::InvalidLifecycleOrder {
                expected_flag: FLAG_OLC_SPECTROSCOPY_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(OpticalLatticeClockError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(OpticalLatticeClockError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_OLC_LATENCY_NS {
            return Err(OpticalLatticeClockError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        // Post-state root synthesis
        let mut state_input = Vec::with_capacity(160);
        state_input.extend_from_slice(&self.calibration_merkle_root);
        state_input.extend_from_slice(&self.telemetry_digest);
        state_input.extend_from_slice(&target_epoch.to_le_bytes());
        state_input.extend_from_slice(tx_master);
        state_input.extend_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&state_input);

        self.lifecycle_flags |= FLAG_OLC_STATE_LATCHED | FLAG_OLC_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        // Assembly of descriptor slice (0..208)
        let mut wire = [0u8; OPTICAL_LATTICE_CLOCK_WIRE_LEN];
        wire[0..4].copy_from_slice(&OPTICAL_LATTICE_CLOCK_MAGIC);
        wire[4] = OPTICAL_LATTICE_CLOCK_VERSION;
        wire[5] = self.lifecycle_flags;
        wire[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        wire[8..12].copy_from_slice(&target_epoch.to_le_bytes());
        wire[12..16].copy_from_slice(&self.evaluated_site_count.to_le_bytes());
        wire[16..20].copy_from_slice(&self.mean_trapped_atom_count.to_le_bytes());
        wire[20..24].copy_from_slice(&self.mean_lattice_depth_recoil_er.to_le_bytes());
        wire[24..28].copy_from_slice(&self.mean_magic_wavelength_detuning_khz.to_le_bytes());
        wire[28..32].copy_from_slice(&self.mean_fractional_instability_e18.to_le_bytes());
        wire[32..36].copy_from_slice(&self.mean_rabi_excitation_permille.to_le_bytes());
        wire[36..40].copy_from_slice(&self.mean_clock_laser_linewidth_mhz.to_le_bytes());
        wire[40..48].copy_from_slice(&elapsed_ns.to_le_bytes());
        wire[48..80].copy_from_slice(tx_master);
        wire[80..112].copy_from_slice(rx_target);
        wire[112..144].copy_from_slice(&self.calibration_merkle_root);
        wire[144..176].copy_from_slice(&self.telemetry_digest);
        wire[176..208].copy_from_slice(&latched_post_state_root);

        let mut descriptor = OpticalLatticeClockDescriptor {
            magic: OPTICAL_LATTICE_CLOCK_MAGIC,
            version: OPTICAL_LATTICE_CLOCK_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            evaluated_site_count: self.evaluated_site_count,
            mean_trapped_atom_count: self.mean_trapped_atom_count,
            mean_lattice_depth_recoil_er: self.mean_lattice_depth_recoil_er,
            mean_magic_wavelength_detuning_khz: self.mean_magic_wavelength_detuning_khz,
            mean_fractional_instability_e18: self.mean_fractional_instability_e18,
            mean_rabi_excitation_permille: self.mean_rabi_excitation_permille,
            mean_clock_laser_linewidth_mhz: self.mean_clock_laser_linewidth_mhz,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            olc_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = descriptor.compute_mac(&self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_olc_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[OlcLatticeTrapCalibrationEntry],
        telemetry: &[OlcSpectroscopyTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            OpticalLatticeClockDescriptor,
            [u8; OPTICAL_LATTICE_CLOCK_WIRE_LEN],
        ),
        OpticalLatticeClockError,
    > {
        self.step1_calibrate_lattice_traps(profile_id, calibrations)?;
        self.step2_measure_clock_spectroscopy(telemetry)?;
        self.step3_latch_olc_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// HELPER FUNCTIONS & MERKLE COMPUTATION
// ============================================================================

/// Computes the cryptographic Merkle root over all OLC calibration entries.
pub fn compute_olc_calibration_merkle_root(entries: &[OlcLatticeTrapCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.site_index.to_le_bytes());
            buf[4..8].copy_from_slice(&e.trapped_atom_count.to_le_bytes());
            buf[8..12].copy_from_slice(&e.lattice_depth_recoil_er.to_le_bytes());
            buf[12..16].copy_from_slice(&e.magic_wavelength_detuning_khz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&combined));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current_hashes = next_level;
    }
    current_hashes[0]
}

/// Computes the cryptographic digest over all OLC spectroscopy telemetry entries.
pub fn compute_olc_telemetry_digest(entries: &[OlcSpectroscopyTelemetryEntry]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(entries.len() * 20);
    for e in entries {
        payload.extend_from_slice(&e.site_index.to_le_bytes());
        payload.extend_from_slice(&e.fractional_frequency_instability_e18.to_le_bytes());
        payload.extend_from_slice(&e.rabi_excitation_fraction_permille.to_le_bytes());
        payload.extend_from_slice(&e.clock_laser_linewidth_mhz.to_le_bytes());
        payload.extend_from_slice(&e.bbr_stark_correction_permille.to_le_bytes());
    }
    blake3_hash(&payload)
}

/// Helper generating deterministic node test HGEI identity keys.
pub fn make_test_olc_node(seed: u8) -> [u8; 32] {
    let mut key = [seed; 32];
    key[0] = seed ^ 0x6A;
    key[31] = seed ^ 0xA6;
    key
}

/// Computes the keyed BLAKE3 MAC over bytes 0..208 for an OLC descriptor.
pub fn compute_optical_lattice_clock_mac(
    desc: &OpticalLatticeClockDescriptor,
    key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(key)
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optical_lattice_clock_full_lifecycle_and_wire_roundtrip() {
        let origin = make_test_olc_node(0x11);
        let dest = make_test_olc_node(0x22);
        let mut engine = OpticalLatticeClockEngine::new(0);

        let mut cals = Vec::new();
        let mut telemetry = Vec::new();

        for i in 0..16 {
            cals.push(OlcLatticeTrapCalibrationEntry {
                site_index: i,
                trapped_atom_count: 5_000 + (i % 10) * 500,
                lattice_depth_recoil_er: 50 + (i % 10) * 5,
                magic_wavelength_detuning_khz: 10 + (i % 5) * 5,
            });
            telemetry.push(OlcSpectroscopyTelemetryEntry {
                site_index: i,
                fractional_frequency_instability_e18: 5 + (i % 5),
                rabi_excitation_fraction_permille: 920 + (i % 10) * 5,
                clock_laser_linewidth_mhz: 100 + (i % 10) * 10,
                bbr_stark_correction_permille: 850 + (i % 10) * 10,
            });
        }

        let (desc, wire) = engine
            .execute_full_olc_lifecycle(
                PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
                &cals,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("OLC lifecycle failed");

        assert_eq!(desc.magic, OPTICAL_LATTICE_CLOCK_MAGIC);
        assert_eq!(desc.version, OPTICAL_LATTICE_CLOCK_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OLC_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_site_count, 16);
        assert_eq!(desc.tx_master_hgei, origin);
        assert_eq!(desc.rx_target_hgei, dest);
        assert!(desc.execution_latency_ns <= MAX_OLC_LATENCY_NS);

        let decoded = OpticalLatticeClockDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_optical_lattice_clock_bounds_and_validations() {
        let origin = make_test_olc_node(0x31);
        let dest = make_test_olc_node(0x32);
        let mut engine = OpticalLatticeClockEngine::new(5);

        // 1. Invalid profile ID
        let res = engine.step1_calibrate_lattice_traps(99, &[]);
        assert!(matches!(
            res,
            Err(OpticalLatticeClockError::InvalidProfileId { .. })
        ));

        // 2. Empty calibration entries
        let res = engine.step1_calibrate_lattice_traps(
            PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
            &[],
        );
        assert!(matches!(
            res,
            Err(OpticalLatticeClockError::EmptyCalibrationEntries)
        ));

        // 3. Trapped atom count out of bounds
        let bad_cal = vec![OlcLatticeTrapCalibrationEntry {
            site_index: 0,
            trapped_atom_count: 50, // < MIN_TRAPPED_ATOM_COUNT (100)
            lattice_depth_recoil_er: 50,
            magic_wavelength_detuning_khz: 10,
        }];
        let res = engine.step1_calibrate_lattice_traps(
            PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
            &bad_cal,
        );
        assert!(matches!(
            res,
            Err(OpticalLatticeClockError::TrappedAtomCountOutOfBounds { .. })
        ));

        // 4. Non-monotonic epoch progression
        let valid_cal = vec![OlcLatticeTrapCalibrationEntry {
            site_index: 0,
            trapped_atom_count: 5_000,
            lattice_depth_recoil_er: 50,
            magic_wavelength_detuning_khz: 10,
        }];
        let valid_telemetry = vec![OlcSpectroscopyTelemetryEntry {
            site_index: 0,
            fractional_frequency_instability_e18: 5,
            rabi_excitation_fraction_permille: 920,
            clock_laser_linewidth_mhz: 100,
            bbr_stark_correction_permille: 850,
        }];
        engine
            .step1_calibrate_lattice_traps(
                PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
                &valid_cal,
            )
            .unwrap();
        engine
            .step2_measure_clock_spectroscopy(&valid_telemetry)
            .unwrap();

        let epoch_res = engine.step3_latch_olc_state(5, &origin, &dest); // proposed <= last (5 <= 5)
        assert!(matches!(
            epoch_res,
            Err(OpticalLatticeClockError::NonMonotonicEpoch { .. })
        ));

        // 5. Endpoint identity collision
        let collision_res = engine.step3_latch_olc_state(6, &origin, &origin);
        assert!(matches!(
            collision_res,
            Err(OpticalLatticeClockError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_optical_lattice_clock_16_point_tamper_matrix() {
        let origin = make_test_olc_node(0x41);
        let dest = make_test_olc_node(0x42);
        let mut engine = OpticalLatticeClockEngine::new(0);

        let cal = vec![OlcLatticeTrapCalibrationEntry {
            site_index: 0,
            trapped_atom_count: 10_000,
            lattice_depth_recoil_er: 60,
            magic_wavelength_detuning_khz: 5,
        }];
        let telemetry = vec![OlcSpectroscopyTelemetryEntry {
            site_index: 0,
            fractional_frequency_instability_e18: 2,
            rabi_excitation_fraction_permille: 950,
            clock_laser_linewidth_mhz: 50,
            bbr_stark_correction_permille: 900,
        }];

        let (_desc, wire) = engine
            .execute_full_olc_lifecycle(
                PROFILE_STRONTIUM_87_MAGIC_WAVELENGTH_LATTICE_CLOCK,
                &cal,
                &telemetry,
                1,
                &origin,
                &dest,
            )
            .expect("Lifecycle failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let res = OpticalLatticeClockDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
