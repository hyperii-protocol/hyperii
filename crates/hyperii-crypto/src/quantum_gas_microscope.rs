#![forbid(unsafe_code)]
//! # Stage 185: Quantum Gas Microscope (QGM) & Single-Atom Single-Site Resolved Quantum Many-Body Simulation Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-385: Quantum Gas Microscope Single-Atom Resolved Lattice Simulation Interfaces
//! - ADR-416: Quantum Gas Microscope (QGM) & Single-Atom Single-Site Resolved Quantum Many-Body Simulation Engine (Stage 185)
//! - IETF draft-hyperii-core-protocol-03: Section 9.185 (Stage 185 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 185 Quantum Gas Microscope Wire Descriptor (`HQGM` in ASCII).
pub const QUANTUM_GAS_MICROSCOPE_MAGIC: [u8; 4] = [0x48, 0x51, 0x47, 0x4D];

/// Wire protocol version for Stage 185 Quantum Gas Microscope Engine.
pub const QUANTUM_GAS_MICROSCOPE_VERSION: u8 = 1;

/// Exact wire length for Stage 185 Canonical Wire Descriptor (240 bytes).
pub const QUANTUM_GAS_MICROSCOPE_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 185 BLAKE3 MAC verification.
pub const DOMAIN_QUANTUM_GAS_MICROSCOPE_STR: &str = "HYPERII-V3-QUANTUM-GAS-MICROSCOPE-V1";

/// Stage lifecycle flags.
pub const FLAG_QGM_LATTICE_CALIBRATED: u8 = 0x01;
pub const FLAG_QGM_MANYBODY_MEASURED: u8 = 0x02;
pub const FLAG_QGM_STATE_LATCHED: u8 = 0x04;
pub const FLAG_QGM_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_QGM_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Lithium-6 Fermi-Hubbard Antiferromagnetic Ordering 2D Square Lattice.
pub const PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE: u16 = 1;

/// Rubidium-87 Bose-Hubbard Mott Insulator to Superfluid Quantum Phase Transition.
pub const PROFILE_RUBIDIUM_87_BOSE_HUBBARD_MOTT_INSULATOR_SUPERFLUID: u16 = 2;

/// Potassium-40 Fermionic Spin-Charge Separation & Tomonaga-Luttinger Liquid.
pub const PROFILE_POTASSIUM_40_FERMIONIC_SPIN_CHARGE_SEPARATION: u16 = 3;

/// Strontium-84 SU(N) Strongly Correlated Alkaline-Earth Quantum Magnetism.
pub const PROFILE_STRONTIUM_84_SU_N_STRONGLY_CORRELATED_LATTICE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated optical lattice sites (1 site).
pub const MIN_QGM_RESOLVED_SITES: u32 = 1;
/// Maximum allowable evaluated optical lattice sites (10,000 sites).
pub const MAX_QGM_RESOLVED_SITES: u32 = 10_000;

/// Minimum optical lattice potential depth in recoil energy E_R (1 E_R).
pub const MIN_QGM_LATTICE_DEPTH_RECOIL_ER: u32 = 1;
/// Maximum optical lattice potential depth in recoil energy E_R (100 E_R).
pub const MAX_QGM_LATTICE_DEPTH_RECOIL_ER: u32 = 100;

pub const MIN_LATTICE_DEPTH_RECOIL_ER: u32 = MIN_QGM_LATTICE_DEPTH_RECOIL_ER;
pub const MAX_LATTICE_DEPTH_RECOIL_ER: u32 = MAX_QGM_LATTICE_DEPTH_RECOIL_ER;

/// Minimum optical molasses cooling temperature in nanokelvin (1 nK).
pub const MIN_MOLASSES_TEMP_NK: u32 = 1;
/// Maximum optical molasses cooling temperature in nanokelvin (20,000 nK = 20 µK).
pub const MAX_MOLASSES_TEMP_NK: u32 = 20_000;

/// Minimum single-atom single-site imaging fidelity in permille (700 ‰ = 70.0%).
pub const MIN_SINGLE_SITE_FIDELITY_PERMILLE: u32 = 700;
/// Maximum single-atom single-site imaging fidelity in permille (1,000 ‰ = 100.0%).
pub const MAX_SINGLE_SITE_FIDELITY_PERMILLE: u32 = 1_000;

/// Minimum spin polarization fraction in permille (500 ‰ = 50.0%).
pub const MIN_SPIN_POLARIZATION_PERMILLE: u32 = 500;
/// Maximum spin polarization fraction in permille (1,000 ‰ = 100.0%).
pub const MAX_SPIN_POLARIZATION_PERMILLE: u32 = 1_000;

/// Minimum nearest-neighbor antiferromagnetic spin correlation in permille (100 ‰ = 10.0%).
pub const MIN_ANTIFERROMAGNETIC_CORRELATION_PERMILLE: u32 = 100;
/// Maximum nearest-neighbor antiferromagnetic spin correlation in permille (1,000 ‰ = 100.0%).
pub const MAX_ANTIFERROMAGNETIC_CORRELATION_PERMILLE: u32 = 1_000;

/// Minimum site-parity projection fidelity in permille (600 ‰ = 60.0%).
pub const MIN_PARITY_PROJECTION_PERMILLE: u32 = 600;
/// Maximum site-parity projection fidelity in permille (1,000 ‰ = 100.0%).
pub const MAX_PARITY_PROJECTION_PERMILLE: u32 = 1_000;

/// Maximum allowable execution latency for Stage 185 QGM operations (10.0 ms = 10,000,000 ns).
pub const MAX_QGM_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 185 Quantum Gas Microscope Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumGasMicroscopeError {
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
    ResolvedSiteCountOutOfBounds {
        count: u32,
    },
    LatticeDepthOutOfBounds {
        depth_er: u32,
    },
    MolassesTempOutOfBounds {
        temp_nk: u32,
    },
    SingleSiteFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    SpinPolarizationOutOfBounds {
        polarization_permille: u32,
    },
    AntiferromagneticCorrelationOutOfBounds {
        correlation_permille: u32,
    },
    ParityProjectionOutOfBounds {
        projection_permille: u32,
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

impl fmt::Display for QuantumGasMicroscopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "QGM wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid QGM magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported QGM wire version: {version} (expected {QUANTUM_GAS_MICROSCOPE_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete QGM lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_QGM_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid QGM profile ID: {profile_id} (allowed: 1..=4)")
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
            Self::ResolvedSiteCountOutOfBounds { count } => {
                write!(
                    f,
                    "QGM resolved site count {count} out of bounds ({MIN_QGM_RESOLVED_SITES}..={MAX_QGM_RESOLVED_SITES})"
                )
            }
            Self::LatticeDepthOutOfBounds { depth_er } => {
                write!(
                    f,
                    "Lattice potential depth {depth_er} E_R out of bounds ({MIN_LATTICE_DEPTH_RECOIL_ER}..={MAX_LATTICE_DEPTH_RECOIL_ER})"
                )
            }
            Self::MolassesTempOutOfBounds { temp_nk } => {
                write!(
                    f,
                    "Molasses cooling temperature {temp_nk} nK out of bounds ({MIN_MOLASSES_TEMP_NK}..={MAX_MOLASSES_TEMP_NK})"
                )
            }
            Self::SingleSiteFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Single-site fidelity {fidelity_permille} ‰ out of bounds ({MIN_SINGLE_SITE_FIDELITY_PERMILLE}..={MAX_SINGLE_SITE_FIDELITY_PERMILLE})"
                )
            }
            Self::SpinPolarizationOutOfBounds {
                polarization_permille,
            } => {
                write!(
                    f,
                    "Spin polarization {polarization_permille} ‰ out of bounds ({MIN_SPIN_POLARIZATION_PERMILLE}..={MAX_SPIN_POLARIZATION_PERMILLE})"
                )
            }
            Self::AntiferromagneticCorrelationOutOfBounds {
                correlation_permille,
            } => {
                write!(
                    f,
                    "Antiferromagnetic correlation {correlation_permille} ‰ out of bounds ({MIN_ANTIFERROMAGNETIC_CORRELATION_PERMILLE}..={MAX_ANTIFERROMAGNETIC_CORRELATION_PERMILLE})"
                )
            }
            Self::ParityProjectionOutOfBounds {
                projection_permille,
            } => {
                write!(
                    f,
                    "Parity projection fidelity {projection_permille} ‰ out of bounds ({MIN_PARITY_PROJECTION_PERMILLE}..={MAX_PARITY_PROJECTION_PERMILLE})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "QGM lattice calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "QGM many-body correlation telemetry set cannot be empty")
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
                    "Cryptographic endpoint collision: tx_master and rx_target must be distinct"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "QGM execution latency {latency_ns} ns exceeded budget of {MAX_QGM_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for QGM descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid QGM lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for QuantumGasMicroscopeError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual resolved optical lattice site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QgmSiteCalibrationEntry {
    pub site_index: u32,
    pub lattice_depth_recoil_er: u32,
    pub molasses_temp_nk: u32,
    pub single_site_fidelity_permille: u32,
}

/// Many-body correlation and spin telemetry entry for a resolved lattice coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QgmManyBodyTelemetryEntry {
    pub site_index: u32,
    pub spin_polarization_permille: u32,
    pub antiferromagnetic_correlation_permille: u32,
    pub parity_projection_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 185 Quantum Gas Microscope Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct QuantumGasMicroscopeDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub resolved_site_count: u32,
    pub mean_lattice_depth_recoil_er: u32,
    pub mean_optical_molasses_temp_nk: u32,
    pub mean_single_site_fidelity_permille: u32,
    pub mean_spin_polarization_permille: u32,
    pub mean_antiferromagnetic_correlation_permille: u32,
    pub mean_parity_projection_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub lattice_calibration_merkle_root: [u8; 32],
    pub manybody_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl QuantumGasMicroscopeDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; QUANTUM_GAS_MICROSCOPE_WIRE_LEN] {
        let mut bytes = [0u8; QUANTUM_GAS_MICROSCOPE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.resolved_site_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_lattice_depth_recoil_er.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_optical_molasses_temp_nk.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_single_site_fidelity_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_spin_polarization_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_antiferromagnetic_correlation_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_parity_projection_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.lattice_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.manybody_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_QUANTUM_GAS_MICROSCOPE_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from raw byte slice, strictly verifying magic, version,
    /// bounds, latency budget, endpoint collision, and keyed BLAKE3 MAC.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, QuantumGasMicroscopeError> {
        if bytes.len() != QUANTUM_GAS_MICROSCOPE_WIRE_LEN {
            return Err(QuantumGasMicroscopeError::InvalidWireLength {
                expected: QUANTUM_GAS_MICROSCOPE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_GAS_MICROSCOPE_MAGIC {
            return Err(QuantumGasMicroscopeError::InvalidMagic {
                expected: QUANTUM_GAS_MICROSCOPE_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != QUANTUM_GAS_MICROSCOPE_VERSION {
            return Err(QuantumGasMicroscopeError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_QGM_STAGES {
            return Err(QuantumGasMicroscopeError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(QuantumGasMicroscopeError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let resolved_site_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_QGM_RESOLVED_SITES..=MAX_QGM_RESOLVED_SITES).contains(&resolved_site_count) {
            return Err(QuantumGasMicroscopeError::ResolvedSiteCountOutOfBounds {
                count: resolved_site_count,
            });
        }

        let mean_lattice_depth_recoil_er =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_LATTICE_DEPTH_RECOIL_ER..=MAX_LATTICE_DEPTH_RECOIL_ER)
            .contains(&mean_lattice_depth_recoil_er)
        {
            return Err(QuantumGasMicroscopeError::LatticeDepthOutOfBounds {
                depth_er: mean_lattice_depth_recoil_er,
            });
        }

        let mean_optical_molasses_temp_nk =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MOLASSES_TEMP_NK..=MAX_MOLASSES_TEMP_NK).contains(&mean_optical_molasses_temp_nk) {
            return Err(QuantumGasMicroscopeError::MolassesTempOutOfBounds {
                temp_nk: mean_optical_molasses_temp_nk,
            });
        }

        let mean_single_site_fidelity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SINGLE_SITE_FIDELITY_PERMILLE..=MAX_SINGLE_SITE_FIDELITY_PERMILLE)
            .contains(&mean_single_site_fidelity_permille)
        {
            return Err(QuantumGasMicroscopeError::SingleSiteFidelityOutOfBounds {
                fidelity_permille: mean_single_site_fidelity_permille,
            });
        }

        let mean_spin_polarization_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SPIN_POLARIZATION_PERMILLE..=MAX_SPIN_POLARIZATION_PERMILLE)
            .contains(&mean_spin_polarization_permille)
        {
            return Err(QuantumGasMicroscopeError::SpinPolarizationOutOfBounds {
                polarization_permille: mean_spin_polarization_permille,
            });
        }

        let mean_antiferromagnetic_correlation_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_ANTIFERROMAGNETIC_CORRELATION_PERMILLE
            ..=MAX_ANTIFERROMAGNETIC_CORRELATION_PERMILLE)
            .contains(&mean_antiferromagnetic_correlation_permille)
        {
            return Err(
                QuantumGasMicroscopeError::AntiferromagneticCorrelationOutOfBounds {
                    correlation_permille: mean_antiferromagnetic_correlation_permille,
                },
            );
        }

        let mean_parity_projection_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_PARITY_PROJECTION_PERMILLE..=MAX_PARITY_PROJECTION_PERMILLE)
            .contains(&mean_parity_projection_permille)
        {
            return Err(QuantumGasMicroscopeError::ParityProjectionOutOfBounds {
                projection_permille: mean_parity_projection_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_QGM_LATENCY_NS {
            return Err(QuantumGasMicroscopeError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(QuantumGasMicroscopeError::EndpointIdentityCollision);
        }

        let mut lattice_calibration_merkle_root = [0u8; 32];
        lattice_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut manybody_telemetry_digest = [0u8; 32];
        manybody_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            resolved_site_count,
            mean_lattice_depth_recoil_er,
            mean_optical_molasses_temp_nk,
            mean_single_site_fidelity_permille,
            mean_spin_polarization_permille,
            mean_antiferromagnetic_correlation_permille,
            mean_parity_projection_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lattice_calibration_merkle_root,
            manybody_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(QuantumGasMicroscopeError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// LIFECYCLE ENGINE
// ============================================================================

/// Cryptographic state machine for Stage 185 Quantum Gas Microscope Engine.
#[derive(Debug, Clone)]
pub struct QuantumGasMicroscopeEngine {
    current_epoch: u32,
    auth_key: [u8; 32],
    lifecycle_flags: u8,
    profile_id: u16,
    start_time: Instant,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    resolved_site_count: u32,
    mean_lattice_depth_recoil_er: u32,
    mean_optical_molasses_temp_nk: u32,
    mean_single_site_fidelity_permille: u32,
    mean_spin_polarization_permille: u32,
    mean_antiferromagnetic_correlation_permille: u32,
    mean_parity_projection_permille: u32,
}

impl QuantumGasMicroscopeEngine {
    /// Instantiates a new Quantum Gas Microscope engine with initial epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            start_time: Instant::now(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            resolved_site_count: 0,
            mean_lattice_depth_recoil_er: 0,
            mean_optical_molasses_temp_nk: 0,
            mean_single_site_fidelity_permille: 0,
            mean_spin_polarization_permille: 0,
            mean_antiferromagnetic_correlation_permille: 0,
            mean_parity_projection_permille: 0,
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Calibrate optical lattice potential depth and optical molasses cooling across sites.
    pub fn step1_calibrate_optical_lattice(
        &mut self,
        profile_id: u16,
        calibrations: &[QgmSiteCalibrationEntry],
    ) -> Result<[u8; 32], QuantumGasMicroscopeError> {
        self.start_time = Instant::now();
        if !(1..=4).contains(&profile_id) {
            return Err(QuantumGasMicroscopeError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(QuantumGasMicroscopeError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_QGM_RESOLVED_SITES as usize {
            return Err(QuantumGasMicroscopeError::ResolvedSiteCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        let mut sum_depth: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fidelity: u64 = 0;

        let mut leaves: Vec<[u8; 32]> = Vec::with_capacity(calibrations.len());

        for (idx, c) in calibrations.iter().enumerate() {
            if c.site_index != idx as u32 {
                return Err(QuantumGasMicroscopeError::ResolvedSiteCountOutOfBounds {
                    count: c.site_index,
                });
            }
            if !(MIN_LATTICE_DEPTH_RECOIL_ER..=MAX_LATTICE_DEPTH_RECOIL_ER)
                .contains(&c.lattice_depth_recoil_er)
            {
                return Err(QuantumGasMicroscopeError::LatticeDepthOutOfBounds {
                    depth_er: c.lattice_depth_recoil_er,
                });
            }
            if !(MIN_MOLASSES_TEMP_NK..=MAX_MOLASSES_TEMP_NK).contains(&c.molasses_temp_nk) {
                return Err(QuantumGasMicroscopeError::MolassesTempOutOfBounds {
                    temp_nk: c.molasses_temp_nk,
                });
            }
            if !(MIN_SINGLE_SITE_FIDELITY_PERMILLE..=MAX_SINGLE_SITE_FIDELITY_PERMILLE)
                .contains(&c.single_site_fidelity_permille)
            {
                return Err(QuantumGasMicroscopeError::SingleSiteFidelityOutOfBounds {
                    fidelity_permille: c.single_site_fidelity_permille,
                });
            }

            sum_depth += c.lattice_depth_recoil_er as u64;
            sum_temp += c.molasses_temp_nk as u64;
            sum_fidelity += c.single_site_fidelity_permille as u64;

            let mut leaf_data = Vec::with_capacity(48);
            leaf_data.extend_from_slice(b"HYPERII-V3-QGM-CALIBRATION-LEAF-V1");
            leaf_data.extend_from_slice(&c.site_index.to_le_bytes());
            leaf_data.extend_from_slice(&c.lattice_depth_recoil_er.to_le_bytes());
            leaf_data.extend_from_slice(&c.molasses_temp_nk.to_le_bytes());
            leaf_data.extend_from_slice(&c.single_site_fidelity_permille.to_le_bytes());
            leaves.push(blake3_hash(&leaf_data));
        }

        let n = calibrations.len();
        self.profile_id = profile_id;
        self.resolved_site_count = n as u32;
        self.mean_lattice_depth_recoil_er = (sum_depth / n as u64) as u32;
        self.mean_optical_molasses_temp_nk = (sum_temp / n as u64) as u32;
        self.mean_single_site_fidelity_permille = (sum_fidelity / n as u64) as u32;

        let root = compute_qgm_merkle_root(&leaves);
        self.calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_QGM_LATTICE_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Measure single-site many-body spin correlations and parity projections.
    pub fn step2_measure_manybody_correlations(
        &mut self,
        telemetry: &[QgmManyBodyTelemetryEntry],
    ) -> Result<[u8; 32], QuantumGasMicroscopeError> {
        if self.lifecycle_flags & FLAG_QGM_LATTICE_CALIBRATED == 0 {
            return Err(QuantumGasMicroscopeError::InvalidLifecycleOrder {
                expected_flag: FLAG_QGM_LATTICE_CALIBRATED,
                current_flags: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(QuantumGasMicroscopeError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.resolved_site_count as usize {
            return Err(QuantumGasMicroscopeError::MismatchedEntryCount {
                cal_count: self.resolved_site_count as usize,
                tele_count: telemetry.len(),
            });
        }

        let mut sum_polarization: u64 = 0;
        let mut sum_afm: u64 = 0;
        let mut sum_parity: u64 = 0;

        let mut msg = Vec::with_capacity(32 + telemetry.len() * 16);
        msg.extend_from_slice(b"HYPERII-V3-QGM-MANYBODY-TELEMETRY-V1");

        for (idx, t) in telemetry.iter().enumerate() {
            if t.site_index != idx as u32 {
                return Err(QuantumGasMicroscopeError::ResolvedSiteCountOutOfBounds {
                    count: t.site_index,
                });
            }
            if !(MIN_SPIN_POLARIZATION_PERMILLE..=MAX_SPIN_POLARIZATION_PERMILLE)
                .contains(&t.spin_polarization_permille)
            {
                return Err(QuantumGasMicroscopeError::SpinPolarizationOutOfBounds {
                    polarization_permille: t.spin_polarization_permille,
                });
            }
            if !(MIN_ANTIFERROMAGNETIC_CORRELATION_PERMILLE
                ..=MAX_ANTIFERROMAGNETIC_CORRELATION_PERMILLE)
                .contains(&t.antiferromagnetic_correlation_permille)
            {
                return Err(
                    QuantumGasMicroscopeError::AntiferromagneticCorrelationOutOfBounds {
                        correlation_permille: t.antiferromagnetic_correlation_permille,
                    },
                );
            }
            if !(MIN_PARITY_PROJECTION_PERMILLE..=MAX_PARITY_PROJECTION_PERMILLE)
                .contains(&t.parity_projection_permille)
            {
                return Err(QuantumGasMicroscopeError::ParityProjectionOutOfBounds {
                    projection_permille: t.parity_projection_permille,
                });
            }

            sum_polarization += t.spin_polarization_permille as u64;
            sum_afm += t.antiferromagnetic_correlation_permille as u64;
            sum_parity += t.parity_projection_permille as u64;

            msg.extend_from_slice(&t.site_index.to_le_bytes());
            msg.extend_from_slice(&t.spin_polarization_permille.to_le_bytes());
            msg.extend_from_slice(&t.antiferromagnetic_correlation_permille.to_le_bytes());
            msg.extend_from_slice(&t.parity_projection_permille.to_le_bytes());
        }

        let n = telemetry.len();
        self.mean_spin_polarization_permille = (sum_polarization / n as u64) as u32;
        self.mean_antiferromagnetic_correlation_permille = (sum_afm / n as u64) as u32;
        self.mean_parity_projection_permille = (sum_parity / n as u64) as u32;

        let digest = blake3_hash(&msg);
        self.telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_QGM_MANYBODY_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte descriptor.
    pub fn step3_latch_qgm_state(
        &mut self,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            QuantumGasMicroscopeDescriptor,
            [u8; QUANTUM_GAS_MICROSCOPE_WIRE_LEN],
        ),
        QuantumGasMicroscopeError,
    > {
        if self.lifecycle_flags & FLAG_QGM_MANYBODY_MEASURED == 0 {
            return Err(QuantumGasMicroscopeError::InvalidLifecycleOrder {
                expected_flag: FLAG_QGM_MANYBODY_MEASURED,
                current_flags: self.lifecycle_flags,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(QuantumGasMicroscopeError::NonMonotonicEpoch {
                last_epoch: self.current_epoch,
                proposed: target_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(QuantumGasMicroscopeError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_QGM_LATENCY_NS {
            return Err(QuantumGasMicroscopeError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let mut latch_msg = Vec::with_capacity(160);
        latch_msg.extend_from_slice(b"HYPERII-V3-QGM-STATE-LATCH-V1");
        latch_msg.extend_from_slice(tx_master);
        latch_msg.extend_from_slice(rx_target);
        latch_msg.extend_from_slice(&self.calibration_merkle_root);
        latch_msg.extend_from_slice(&self.telemetry_digest);
        latch_msg.extend_from_slice(&target_epoch.to_le_bytes());
        latch_msg.extend_from_slice(&self.profile_id.to_le_bytes());

        let latched_post_state_root = blake3_hash(&latch_msg);

        self.lifecycle_flags |= FLAG_QGM_STATE_LATCHED | FLAG_QGM_DESCRIPTOR_SEALED;
        self.current_epoch = target_epoch;

        let mut desc = QuantumGasMicroscopeDescriptor {
            magic: QUANTUM_GAS_MICROSCOPE_MAGIC,
            version: QUANTUM_GAS_MICROSCOPE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: target_epoch,
            resolved_site_count: self.resolved_site_count,
            mean_lattice_depth_recoil_er: self.mean_lattice_depth_recoil_er,
            mean_optical_molasses_temp_nk: self.mean_optical_molasses_temp_nk,
            mean_single_site_fidelity_permille: self.mean_single_site_fidelity_permille,
            mean_spin_polarization_permille: self.mean_spin_polarization_permille,
            mean_antiferromagnetic_correlation_permille: self
                .mean_antiferromagnetic_correlation_permille,
            mean_parity_projection_permille: self.mean_parity_projection_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            lattice_calibration_merkle_root: self.calibration_merkle_root,
            manybody_telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        let wire = desc.to_wire_bytes();

        Ok((desc, wire))
    }

    /// Full lifecycle convenience orchestrator.
    pub fn execute_full_qgm_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[QgmSiteCalibrationEntry],
        telemetry: &[QgmManyBodyTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            QuantumGasMicroscopeDescriptor,
            [u8; QUANTUM_GAS_MICROSCOPE_WIRE_LEN],
        ),
        QuantumGasMicroscopeError,
    > {
        self.step1_calibrate_optical_lattice(profile_id, calibrations)?;
        self.step2_measure_manybody_correlations(telemetry)?;
        self.step3_latch_qgm_state(target_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// MERKLE TREE UTILITY
// ============================================================================

/// Computes a balanced Merkle tree root over leaf hashes with BLAKE3 using `div_ceil(2)`.
pub fn compute_qgm_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next_level = Vec::with_capacity(current.len().div_ceil(2));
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

/// Helper for constructing deterministic mock nodes in tests and verification suites.
pub fn make_test_qgm_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x51; // 'Q'
    node[31] = seed;
    node
}

/// Helper function to compute MAC for an external descriptor.
pub fn compute_quantum_gas_microscope_mac(
    desc: &QuantumGasMicroscopeDescriptor,
    auth_key: &[u8; 32],
) -> [u8; 32] {
    desc.compute_mac(auth_key)
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_calibrations(count: usize) -> Vec<QgmSiteCalibrationEntry> {
        (0..count)
            .map(|i| QgmSiteCalibrationEntry {
                site_index: i as u32,
                lattice_depth_recoil_er: 20 + ((i % 25) as u32),
                molasses_temp_nk: 250 + ((i % 15) as u32) * 20,
                single_site_fidelity_permille: 950 + ((i % 10) as u32) * 5,
            })
            .collect()
    }

    fn generate_telemetry(count: usize) -> Vec<QgmManyBodyTelemetryEntry> {
        (0..count)
            .map(|i| QgmManyBodyTelemetryEntry {
                site_index: i as u32,
                spin_polarization_permille: 900 + ((i % 20) as u32) * 4,
                antiferromagnetic_correlation_permille: 800 + ((i % 15) as u32) * 10,
                parity_projection_permille: 920 + ((i % 12) as u32) * 6,
            })
            .collect()
    }

    #[test]
    fn test_quantum_gas_microscope_full_lifecycle_and_wire_roundtrip() {
        assert_eq!(std::mem::size_of::<QuantumGasMicroscopeDescriptor>(), 240);

        let tx = make_test_qgm_node(0x01);
        let rx = make_test_qgm_node(0x02);
        let mut current_epoch = 100;
        let mut engine = QuantumGasMicroscopeEngine::new(current_epoch);

        for profile in [
            PROFILE_LITHIUM_6_FERMI_HUBBARD_ANTIFERROMAGNETIC_LATTICE,
            PROFILE_RUBIDIUM_87_BOSE_HUBBARD_MOTT_INSULATOR_SUPERFLUID,
            PROFILE_POTASSIUM_40_FERMIONIC_SPIN_CHARGE_SEPARATION,
            PROFILE_STRONTIUM_84_SU_N_STRONGLY_CORRELATED_LATTICE,
        ] {
            current_epoch += 5;
            let calibs = generate_calibrations(16);
            let telem = generate_telemetry(16);

            let (desc, wire) = engine
                .execute_full_qgm_lifecycle(profile, &calibs, &telem, current_epoch, &tx, &rx)
                .unwrap();

            assert_eq!(desc.epoch, current_epoch);
            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.magic, QUANTUM_GAS_MICROSCOPE_MAGIC);
            assert_eq!(desc.version, QUANTUM_GAS_MICROSCOPE_VERSION);
            assert_eq!(desc.flags, FLAG_ALL_QGM_STAGES);
            assert_eq!(wire.len(), QUANTUM_GAS_MICROSCOPE_WIRE_LEN);

            let decoded = QuantumGasMicroscopeDescriptor::from_wire_bytes(&wire).unwrap();
            assert_eq!(desc, decoded);
        }
    }

    #[test]
    fn test_quantum_gas_microscope_bounds_and_validations() {
        let tx = make_test_qgm_node(0x10);
        let rx = make_test_qgm_node(0x20);

        let mut engine = QuantumGasMicroscopeEngine::new(10);

        // Invalid profile
        assert_eq!(
            engine
                .step1_calibrate_optical_lattice(99, &generate_calibrations(4))
                .unwrap_err(),
            QuantumGasMicroscopeError::InvalidProfileId { profile_id: 99 }
        );

        // Empty calibration
        assert_eq!(
            engine.step1_calibrate_optical_lattice(1, &[]).unwrap_err(),
            QuantumGasMicroscopeError::EmptyCalibrationEntries
        );

        // Calibration out of bounds
        let invalid_calib = vec![QgmSiteCalibrationEntry {
            site_index: 0,
            lattice_depth_recoil_er: 200, // max is 100
            molasses_temp_nk: 100,
            single_site_fidelity_permille: 900,
        }];
        assert_eq!(
            engine
                .step1_calibrate_optical_lattice(1, &invalid_calib)
                .unwrap_err(),
            QuantumGasMicroscopeError::LatticeDepthOutOfBounds { depth_er: 200 }
        );

        let calibs = generate_calibrations(4);
        engine.step1_calibrate_optical_lattice(1, &calibs).unwrap();

        // Empty telemetry
        assert_eq!(
            engine.step2_measure_manybody_correlations(&[]).unwrap_err(),
            QuantumGasMicroscopeError::EmptyTelemetryEntries
        );

        // Telemetry out of bounds
        let invalid_telem = vec![
            QgmManyBodyTelemetryEntry {
                site_index: 0,
                spin_polarization_permille: 200, // min is 500
                antiferromagnetic_correlation_permille: 800,
                parity_projection_permille: 900,
            };
            4
        ];
        assert_eq!(
            engine
                .step2_measure_manybody_correlations(&invalid_telem)
                .unwrap_err(),
            QuantumGasMicroscopeError::SpinPolarizationOutOfBounds {
                polarization_permille: 200
            }
        );

        let telem = generate_telemetry(4);
        engine.step2_measure_manybody_correlations(&telem).unwrap();

        // Endpoint collision check
        assert_eq!(
            engine.step3_latch_qgm_state(15, &tx, &tx).unwrap_err(),
            QuantumGasMicroscopeError::EndpointIdentityCollision
        );

        // Epoch monotonicity check
        let (desc, _) = engine.step3_latch_qgm_state(15, &tx, &rx).unwrap();
        assert_eq!(desc.epoch, 15);

        assert_eq!(
            engine.step3_latch_qgm_state(15, &tx, &rx).unwrap_err(),
            QuantumGasMicroscopeError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 15
            }
        );
        assert_eq!(
            engine.step3_latch_qgm_state(14, &tx, &rx).unwrap_err(),
            QuantumGasMicroscopeError::NonMonotonicEpoch {
                last_epoch: 15,
                proposed: 14
            }
        );
    }

    #[test]
    fn test_quantum_gas_microscope_16_point_tamper_matrix() {
        let tx = make_test_qgm_node(0xAA);
        let rx = make_test_qgm_node(0xBB);

        let mut engine = QuantumGasMicroscopeEngine::new(0);
        let calibs = generate_calibrations(8);
        let telem = generate_telemetry(8);
        let (desc, canonical_bytes) = engine
            .execute_full_qgm_lifecycle(1, &calibs, &telem, 1, &tx, &rx)
            .unwrap();

        assert_eq!(desc.to_wire_bytes(), canonical_bytes);
        assert!(QuantumGasMicroscopeDescriptor::from_wire_bytes(&canonical_bytes).is_ok());

        // 16 tamper offsets across the entire 240-byte descriptor
        let tamper_offsets: [usize; 16] = [
            0,   // magic byte 0
            2,   // magic byte 2
            4,   // version
            5,   // flags
            6,   // profile id
            8,   // epoch
            12,  // site count
            16,  // lattice depth
            20,  // molasses temp
            24,  // single site fidelity
            28,  // spin polarization
            40,  // execution latency
            48,  // tx master hgei
            80,  // rx target hgei
            112, // calibration root
            208, // keyed blake3 mac byte
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            let result = QuantumGasMicroscopeDescriptor::from_wire_bytes(&tampered);
            assert!(
                result.is_err(),
                "Tamper at byte offset {offset} must fail deserialization/MAC verification"
            );
        }
    }
}
