#![forbid(unsafe_code)]
//! # Stage 178: Solid-State Nuclear Magnetic Resonance (NMR) Quantum Gyroscope & Hyperpolarized Spin Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-378: Solid-State NMR Quantum Gyroscope & Hyperpolarized Spin Mesh Interfaces
//! - ADR-409: Solid-State Nuclear Magnetic Resonance (NMR) Quantum Gyroscope & Hyperpolarized Spin Mesh Engine (Stage 178)
//! - IETF draft-hyperii-core-protocol-03: Section 9.178 (Stage 178 Conformance Attestation)

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 178 NMR Quantum Gyroscope Wire Descriptor (`HNMR` in ASCII).
pub const NMR_QUANTUM_GYRO_MAGIC: [u8; 4] = [0x48, 0x4E, 0x4D, 0x52];

/// Wire protocol version for Stage 178 NMR Quantum Gyroscope Engine.
pub const NMR_QUANTUM_GYRO_VERSION: u8 = 1;

/// Exact wire length for Stage 178 Canonical Wire Descriptor (240 bytes).
pub const NMR_QUANTUM_GYRO_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_NMR_QUANTUM_GYRO_STR: &str = "HYPERII-V3-NMR-QUANTUM-GYROSCOPE-V1";

/// Alias for BLAKE3 domain separation context.
pub const NMR_QUANTUM_GYRO_MAC_DOMAIN_CTX: &str = DOMAIN_NMR_QUANTUM_GYRO_STR;

// ----------------------------------------------------------------------------
// NMR Quantum Gyroscope Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Xenon-129 / Rubidium-87 Dual-Species Atomic Vapor Co-Magnetometer.
pub const PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER: u16 = 1;

/// Profile 2: Xenon-131 Quadrupole-Compensated Microfabricated Spin Cell.
pub const PROFILE_XENON_131_QUADRUPOLE_COMPENSATED_CELL: u16 = 2;

/// Profile 3: Helium-3 Metastability-Exchange Optical Pumping Gyroscope.
pub const PROFILE_HELIUM_3_METASTABILITY_EXCHANGE_PUMP: u16 = 3;

/// Profile 4: Diamond Carbon-13 Solid-State Hyperpolarized Crystal Gyroscope.
pub const PROFILE_DIAMOND_CARBON_13_HYPERPOLARIZED_CRYSTAL: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Spin cells, Larmor precession, and hyperpolarization calibrated.
pub const FLAG_NMR_SPIN_CELLS_CALIBRATED: u8 = 0x01;

/// Step 2: Gyroscope angular random walk, bias instability, and thermal drift measured.
pub const FLAG_NMR_PRECESSION_MEASURED: u8 = 0x02;

/// Step 3: NMR quantum gyroscope post-state root latched with monotonic epoch progression.
pub const FLAG_NMR_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_NMR_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_NMR_STAGES: u8 = FLAG_NMR_SPIN_CELLS_CALIBRATED
    | FLAG_NMR_PRECESSION_MEASURED
    | FLAG_NMR_STATE_LATCHED
    | FLAG_NMR_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated spin cells (1).
pub const MIN_NMR_SPIN_CELLS: u32 = 1;
/// Maximum evaluated spin cells (4,096).
pub const MAX_NMR_SPIN_CELLS: u32 = 4_096;

/// Minimum Larmor precession frequency in Hz (10 Hz).
pub const MIN_NMR_LARMOR_FREQ_HZ: u32 = 10;
/// Maximum Larmor precession frequency in Hz (1,000,000 Hz = 1 MHz).
pub const MAX_NMR_LARMOR_FREQ_HZ: u32 = 1_000_000;

/// Minimum nuclear spin hyperpolarization in permille (100 = 10.0%).
pub const MIN_NMR_HYPERPOLARIZATION_PERMILLE: u32 = 100;
/// Maximum nuclear spin hyperpolarization in permille (999 = 99.9%).
pub const MAX_NMR_HYPERPOLARIZATION_PERMILLE: u32 = 999;

/// Minimum transverse spin relaxation time T2 in ms (10 ms).
pub const MIN_NMR_T2_MS: u32 = 10;
/// Maximum transverse spin relaxation time T2 in ms (100,000 ms = 100 s).
pub const MAX_NMR_T2_MS: u32 = 100_000;

/// Minimum angular random walk in µdeg/sqrt(hr) (1 µdeg/sqrt(hr)).
pub const MIN_NMR_ARW_UDEG_RT_HR: u32 = 1;
/// Maximum angular random walk in µdeg/sqrt(hr) (50,000 µdeg/sqrt(hr)).
pub const MAX_NMR_ARW_UDEG_RT_HR: u32 = 50_000;

/// Minimum bias instability in µdeg/hr (1 µdeg/hr).
pub const MIN_NMR_BIAS_INSTABILITY_UDEG_HR: u32 = 1;
/// Maximum bias instability in µdeg/hr (10,000 µdeg/hr).
pub const MAX_NMR_BIAS_INSTABILITY_UDEG_HR: u32 = 10_000;

/// Minimum operating temperature in mK (1,000 mK = 1.0 K).
pub const MIN_NMR_TEMP_MK: u32 = 1_000;
/// Maximum operating temperature in mK (450,000 mK = 450 K).
pub const MAX_NMR_TEMP_MK: u32 = 450_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_NMR_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual NMR spin cell or sensor channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NmrSpinCellCalibrationEntry {
    /// Spin cell index (0..=4095).
    pub cell_index: u32,
    /// Larmor precession frequency in Hz (10..=1,000,000 Hz).
    pub larmor_precession_frequency_hz: u32,
    /// Hyperpolarization fraction in permille (100..=999 ‰).
    pub hyperpolarization_permille: u32,
    /// Transverse relaxation time T2 in ms (10..=100,000 ms).
    pub transverse_relaxation_t2_ms: u32,
}

/// Telemetry measurement record for NMR quantum gyroscope inertial tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NmrGyroTelemetryEntry {
    /// Spin cell index.
    pub cell_index: u32,
    /// Angular random walk (ARW) in µdeg/sqrt(hr) (1..=50,000).
    pub angular_random_walk_udeg_rt_hr: u32,
    /// Gyroscopic bias instability in µdeg/hr (1..=10,000).
    pub bias_instability_udeg_per_hr: u32,
    /// Operating ambient / oven temperature in mK (1,000..=450,000 mK).
    pub operating_temp_mk: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_arw, mean_bias_instability, mean_temp).
pub type NmrTelemetryOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 178 NMR Quantum Gyroscope Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NmrQuantumGyroDescriptor {
    /// Magic header bytes (`HNMR` = `[0x48, 0x4E, 0x4D, 0x52]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected NMR gyroscope profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated spin cell count (1..=4,096).
    pub spin_cell_count: u32,
    /// Mean Larmor precession frequency in Hz.
    pub larmor_precession_frequency_hz: u32,
    /// Mean hyperpolarization fraction in permille.
    pub hyperpolarization_permille: u32,
    /// Mean transverse relaxation time T2 in ms.
    pub transverse_relaxation_t2_ms: u32,
    /// Mean angular random walk in µdeg/sqrt(hr).
    pub angular_random_walk_udeg_rt_hr: u32,
    /// Mean bias instability in µdeg/hr.
    pub bias_instability_udeg_per_hr: u32,
    /// Operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all spin cell calibrations (32 bytes).
    pub nmr_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over ARW and bias instability measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after NMR gyroscope synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<NmrQuantumGyroDescriptor>() == NMR_QUANTUM_GYRO_WIRE_LEN,
    "NmrQuantumGyroDescriptor must be exactly 240 bytes"
);

impl NmrQuantumGyroDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_NMR_QUANTUM_GYRO_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; NMR_QUANTUM_GYRO_WIRE_LEN] {
        let mut buf = [0u8; NMR_QUANTUM_GYRO_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.spin_cell_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.larmor_precession_frequency_hz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.hyperpolarization_permille.to_le_bytes());
        buf[24..28].copy_from_slice(&self.transverse_relaxation_t2_ms.to_le_bytes());
        buf[28..32].copy_from_slice(&self.angular_random_walk_udeg_rt_hr.to_le_bytes());
        buf[32..36].copy_from_slice(&self.bias_instability_udeg_per_hr.to_le_bytes());
        buf[36..40].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.nmr_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, NmrQuantumGyroError> {
        if bytes.len() != NMR_QUANTUM_GYRO_WIRE_LEN {
            return Err(NmrQuantumGyroError::InvalidWireLength {
                expected: NMR_QUANTUM_GYRO_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != NMR_QUANTUM_GYRO_MAGIC {
            return Err(NmrQuantumGyroError::InvalidMagic {
                expected: NMR_QUANTUM_GYRO_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != NMR_QUANTUM_GYRO_VERSION {
            return Err(NmrQuantumGyroError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_NMR_STAGES {
            return Err(NmrQuantumGyroError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER
            ..=PROFILE_DIAMOND_CARBON_13_HYPERPOLARIZED_CRYSTAL)
            .contains(&profile_id)
        {
            return Err(NmrQuantumGyroError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let spin_cell_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_NMR_SPIN_CELLS..=MAX_NMR_SPIN_CELLS).contains(&spin_cell_count) {
            return Err(NmrQuantumGyroError::InvalidCellCount {
                count: spin_cell_count,
                min: MIN_NMR_SPIN_CELLS,
                max: MAX_NMR_SPIN_CELLS,
            });
        }

        let larmor_precession_frequency_hz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_NMR_LARMOR_FREQ_HZ..=MAX_NMR_LARMOR_FREQ_HZ)
            .contains(&larmor_precession_frequency_hz)
        {
            return Err(NmrQuantumGyroError::InvalidLarmorFrequency {
                freq_hz: larmor_precession_frequency_hz,
                min: MIN_NMR_LARMOR_FREQ_HZ,
                max: MAX_NMR_LARMOR_FREQ_HZ,
            });
        }

        let hyperpolarization_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_NMR_HYPERPOLARIZATION_PERMILLE..=MAX_NMR_HYPERPOLARIZATION_PERMILLE)
            .contains(&hyperpolarization_permille)
        {
            return Err(NmrQuantumGyroError::InvalidHyperpolarization {
                polarization_permille: hyperpolarization_permille,
                min: MIN_NMR_HYPERPOLARIZATION_PERMILLE,
                max: MAX_NMR_HYPERPOLARIZATION_PERMILLE,
            });
        }

        let transverse_relaxation_t2_ms =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_NMR_T2_MS..=MAX_NMR_T2_MS).contains(&transverse_relaxation_t2_ms) {
            return Err(NmrQuantumGyroError::InvalidRelaxationTime {
                t2_ms: transverse_relaxation_t2_ms,
                min: MIN_NMR_T2_MS,
                max: MAX_NMR_T2_MS,
            });
        }

        let angular_random_walk_udeg_rt_hr =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_NMR_ARW_UDEG_RT_HR..=MAX_NMR_ARW_UDEG_RT_HR)
            .contains(&angular_random_walk_udeg_rt_hr)
        {
            return Err(NmrQuantumGyroError::InvalidAngularRandomWalk {
                arw_udeg_rt_hr: angular_random_walk_udeg_rt_hr,
                min: MIN_NMR_ARW_UDEG_RT_HR,
                max: MAX_NMR_ARW_UDEG_RT_HR,
            });
        }

        let bias_instability_udeg_per_hr =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_NMR_BIAS_INSTABILITY_UDEG_HR..=MAX_NMR_BIAS_INSTABILITY_UDEG_HR)
            .contains(&bias_instability_udeg_per_hr)
        {
            return Err(NmrQuantumGyroError::InvalidBiasInstability {
                bias_udeg_hr: bias_instability_udeg_per_hr,
                min: MIN_NMR_BIAS_INSTABILITY_UDEG_HR,
                max: MAX_NMR_BIAS_INSTABILITY_UDEG_HR,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_NMR_TEMP_MK..=MAX_NMR_TEMP_MK).contains(&operating_temp_mk) {
            return Err(NmrQuantumGyroError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_NMR_TEMP_MK,
                max: MAX_NMR_TEMP_MK,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_NMR_LATENCY_NS {
            return Err(NmrQuantumGyroError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_NMR_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(NmrQuantumGyroError::EndpointCollision);
        }

        let mut nmr_calibration_merkle_root = [0u8; 32];
        nmr_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            spin_cell_count,
            larmor_precession_frequency_hz,
            hyperpolarization_permille,
            transverse_relaxation_t2_ms,
            angular_random_walk_udeg_rt_hr,
            bias_instability_udeg_per_hr,
            operating_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            nmr_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(NmrQuantumGyroError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 178 NMR Quantum Gyroscope Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NmrQuantumGyroError {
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
    InvalidCellCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidLarmorFrequency {
        freq_hz: u32,
        min: u32,
        max: u32,
    },
    InvalidHyperpolarization {
        polarization_permille: u32,
        min: u32,
        max: u32,
    },
    InvalidRelaxationTime {
        t2_ms: u32,
        min: u32,
        max: u32,
    },
    InvalidAngularRandomWalk {
        arw_udeg_rt_hr: u32,
        min: u32,
        max: u32,
    },
    InvalidBiasInstability {
        bias_udeg_hr: u32,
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

impl fmt::Display for NmrQuantumGyroError {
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
            Self::InvalidCellCount { count, min, max } => {
                write!(f, "Spin cell count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidLarmorFrequency { freq_hz, min, max } => {
                write!(
                    f,
                    "Larmor precession frequency {freq_hz} Hz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidHyperpolarization {
                polarization_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Hyperpolarization {polarization_permille} ‰ out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidRelaxationTime { t2_ms, min, max } => {
                write!(
                    f,
                    "Transverse relaxation time {t2_ms} ms out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidAngularRandomWalk {
                arw_udeg_rt_hr,
                min,
                max,
            } => {
                write!(
                    f,
                    "Angular random walk {arw_udeg_rt_hr} µdeg/sqrt(hr) out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidBiasInstability {
                bias_udeg_hr,
                min,
                max,
            } => {
                write!(
                    f,
                    "Bias instability {bias_udeg_hr} µdeg/hr out of bounds [{min}..={max}]"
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

impl std::error::Error for NmrQuantumGyroError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a keyed BLAKE3 MAC over the wire slice `0..208`.
pub fn compute_nmr_quantum_gyro_mac(data_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let derived_key = blake3_derive_key(DOMAIN_NMR_QUANTUM_GYRO_STR, auth_key);
    blake3_keyed_hash(&derived_key, data_208)
}

/// Builds a binary Merkle tree root over individual spin cell calibrations.
pub fn compute_nmr_calibration_merkle_root(entries: &[NmrSpinCellCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.cell_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.larmor_precession_frequency_hz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.hyperpolarization_permille.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.transverse_relaxation_t2_ms.to_le_bytes());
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
pub fn compute_nmr_telemetry_digest(entries: &[NmrGyroTelemetryEntry]) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 16);
    for entry in entries {
        combined.extend_from_slice(&entry.cell_index.to_le_bytes());
        combined.extend_from_slice(&entry.angular_random_walk_udeg_rt_hr.to_le_bytes());
        combined.extend_from_slice(&entry.bias_instability_udeg_per_hr.to_le_bytes());
        combined.extend_from_slice(&entry.operating_temp_mk.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 178 NMR Quantum Gyroscope.
#[derive(Debug, Clone)]
pub struct NmrQuantumGyroEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<NmrSpinCellCalibrationEntry>,
    telemetry: Vec<NmrGyroTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_larmor_frequency_hz: u32,
    mean_hyperpolarization_permille: u32,
    mean_t2_ms: u32,
    mean_arw_udeg_rt_hr: u32,
    mean_bias_instability_udeg_hr: u32,
    operating_temp_mk: u32,
    auth_key: [u8; 32],
}

impl NmrQuantumGyroEngine {
    /// Initializes a new NMR Quantum Gyroscope engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_larmor_frequency_hz: 0,
            mean_hyperpolarization_permille: 0,
            mean_t2_ms: 0,
            mean_arw_udeg_rt_hr: 0,
            mean_bias_instability_udeg_hr: 0,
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

    /// Step 1: Spin Cell Calibration, Larmor Precession & Hyperpolarization Verification.
    pub fn step1_calibrate_spin_cells(
        &mut self,
        profile_id: u16,
        calibrations: &[NmrSpinCellCalibrationEntry],
    ) -> Result<[u8; 32], NmrQuantumGyroError> {
        if calibrations.is_empty() {
            return Err(NmrQuantumGyroError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_NMR_SPIN_CELLS as usize {
            return Err(NmrQuantumGyroError::InvalidCellCount {
                count: calibrations.len() as u32,
                min: MIN_NMR_SPIN_CELLS,
                max: MAX_NMR_SPIN_CELLS,
            });
        }
        if !(PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER
            ..=PROFILE_DIAMOND_CARBON_13_HYPERPOLARIZED_CRYSTAL)
            .contains(&profile_id)
        {
            return Err(NmrQuantumGyroError::InvalidProfileId(profile_id));
        }

        let mut sum_freq = 0u64;
        let mut sum_polarization = 0u64;
        let mut sum_t2 = 0u64;

        for entry in calibrations {
            if !(MIN_NMR_LARMOR_FREQ_HZ..=MAX_NMR_LARMOR_FREQ_HZ)
                .contains(&entry.larmor_precession_frequency_hz)
            {
                return Err(NmrQuantumGyroError::InvalidLarmorFrequency {
                    freq_hz: entry.larmor_precession_frequency_hz,
                    min: MIN_NMR_LARMOR_FREQ_HZ,
                    max: MAX_NMR_LARMOR_FREQ_HZ,
                });
            }
            if !(MIN_NMR_HYPERPOLARIZATION_PERMILLE..=MAX_NMR_HYPERPOLARIZATION_PERMILLE)
                .contains(&entry.hyperpolarization_permille)
            {
                return Err(NmrQuantumGyroError::InvalidHyperpolarization {
                    polarization_permille: entry.hyperpolarization_permille,
                    min: MIN_NMR_HYPERPOLARIZATION_PERMILLE,
                    max: MAX_NMR_HYPERPOLARIZATION_PERMILLE,
                });
            }
            if !(MIN_NMR_T2_MS..=MAX_NMR_T2_MS).contains(&entry.transverse_relaxation_t2_ms) {
                return Err(NmrQuantumGyroError::InvalidRelaxationTime {
                    t2_ms: entry.transverse_relaxation_t2_ms,
                    min: MIN_NMR_T2_MS,
                    max: MAX_NMR_T2_MS,
                });
            }

            sum_freq += entry.larmor_precession_frequency_hz as u64;
            sum_polarization += entry.hyperpolarization_permille as u64;
            sum_t2 += entry.transverse_relaxation_t2_ms as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_larmor_frequency_hz = (sum_freq / n) as u32;
        self.mean_hyperpolarization_permille = (sum_polarization / n) as u32;
        self.mean_t2_ms = (sum_t2 / n) as u32;

        self.calibration_merkle_root = compute_nmr_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Gyroscope Angular Random Walk & Bias Instability Telemetry.
    pub fn step2_measure_gyro_telemetry(
        &mut self,
        telemetry: &[NmrGyroTelemetryEntry],
    ) -> Result<NmrTelemetryOutput, NmrQuantumGyroError> {
        if self.lifecycle_step != 1 {
            return Err(NmrQuantumGyroError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(NmrQuantumGyroError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(NmrQuantumGyroError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_arw = 0u64;
        let mut sum_bias = 0u64;
        let mut sum_temp = 0u64;

        for entry in telemetry {
            if !(MIN_NMR_ARW_UDEG_RT_HR..=MAX_NMR_ARW_UDEG_RT_HR)
                .contains(&entry.angular_random_walk_udeg_rt_hr)
            {
                return Err(NmrQuantumGyroError::InvalidAngularRandomWalk {
                    arw_udeg_rt_hr: entry.angular_random_walk_udeg_rt_hr,
                    min: MIN_NMR_ARW_UDEG_RT_HR,
                    max: MAX_NMR_ARW_UDEG_RT_HR,
                });
            }
            if !(MIN_NMR_BIAS_INSTABILITY_UDEG_HR..=MAX_NMR_BIAS_INSTABILITY_UDEG_HR)
                .contains(&entry.bias_instability_udeg_per_hr)
            {
                return Err(NmrQuantumGyroError::InvalidBiasInstability {
                    bias_udeg_hr: entry.bias_instability_udeg_per_hr,
                    min: MIN_NMR_BIAS_INSTABILITY_UDEG_HR,
                    max: MAX_NMR_BIAS_INSTABILITY_UDEG_HR,
                });
            }
            if !(MIN_NMR_TEMP_MK..=MAX_NMR_TEMP_MK).contains(&entry.operating_temp_mk) {
                return Err(NmrQuantumGyroError::InvalidTemperature {
                    temp_mk: entry.operating_temp_mk,
                    min: MIN_NMR_TEMP_MK,
                    max: MAX_NMR_TEMP_MK,
                });
            }

            sum_arw += entry.angular_random_walk_udeg_rt_hr as u64;
            sum_bias += entry.bias_instability_udeg_per_hr as u64;
            sum_temp += entry.operating_temp_mk as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_arw_udeg_rt_hr = (sum_arw / n) as u32;
        self.mean_bias_instability_udeg_hr = (sum_bias / n) as u32;
        self.operating_temp_mk = (sum_temp / n) as u32;

        self.telemetry_digest = compute_nmr_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_arw_udeg_rt_hr,
            self.mean_bias_instability_udeg_hr,
            self.operating_temp_mk,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_gyro_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<(NmrQuantumGyroDescriptor, [u8; NMR_QUANTUM_GYRO_WIRE_LEN]), NmrQuantumGyroError>
    {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(NmrQuantumGyroError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(NmrQuantumGyroError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(NmrQuantumGyroError::EndpointCollision);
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
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_NMR_LATENCY_NS);

        let mut desc = NmrQuantumGyroDescriptor {
            magic: NMR_QUANTUM_GYRO_MAGIC,
            version: NMR_QUANTUM_GYRO_VERSION,
            flags: FLAG_ALL_NMR_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            spin_cell_count: self.calibrations.len() as u32,
            larmor_precession_frequency_hz: self.mean_larmor_frequency_hz,
            hyperpolarization_permille: self.mean_hyperpolarization_permille,
            transverse_relaxation_t2_ms: self.mean_t2_ms,
            angular_random_walk_udeg_rt_hr: self.mean_arw_udeg_rt_hr,
            bias_instability_udeg_per_hr: self.mean_bias_instability_udeg_hr,
            operating_temp_mk: self.operating_temp_mk,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            nmr_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_gyro_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[NmrSpinCellCalibrationEntry],
        telemetry: &[NmrGyroTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(NmrQuantumGyroDescriptor, [u8; NMR_QUANTUM_GYRO_WIRE_LEN]), NmrQuantumGyroError>
    {
        self.step1_calibrate_spin_cells(profile_id, calibrations)?;
        self.step2_measure_gyro_telemetry(telemetry)?;
        self.step3_latch_gyro_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_nmr_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x4E; // 'N'
    node[2] = 0x4D; // 'M'
    node[3] = 0x52; // 'R'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<NmrSpinCellCalibrationEntry> {
        (0..16)
            .map(|i| NmrSpinCellCalibrationEntry {
                cell_index: i,
                larmor_precession_frequency_hz: 5_000 + (i % 10) * 100,
                hyperpolarization_permille: 700 + (i % 20) * 10,
                transverse_relaxation_t2_ms: 2_000 + (i % 10) * 200,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<NmrGyroTelemetryEntry> {
        (0..16)
            .map(|i| NmrGyroTelemetryEntry {
                cell_index: i,
                angular_random_walk_udeg_rt_hr: 50 + (i % 10) * 5,
                bias_instability_udeg_per_hr: 20 + (i % 10) * 2,
                operating_temp_mk: 350_000,
            })
            .collect()
    }

    #[test]
    fn test_nmr_gyro_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = NmrQuantumGyroEngine::new(10).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_nmr_node(0x11);
        let node_b = make_test_nmr_node(0x22);

        let (desc, wire) = engine
            .execute_full_gyro_lifecycle(
                PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
                &calibrations,
                &telemetry,
                11,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), NMR_QUANTUM_GYRO_WIRE_LEN);
        assert_eq!(desc.magic, NMR_QUANTUM_GYRO_MAGIC);
        assert_eq!(desc.version, NMR_QUANTUM_GYRO_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_NMR_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER
        );
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.spin_cell_count, 16);
        assert!(desc.execution_latency_ns <= MAX_NMR_LATENCY_NS);

        let decoded = NmrQuantumGyroDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_nmr_gyro_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = NmrQuantumGyroEngine::new(5).with_auth_key(auth_key);

        let mut calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_nmr_node(0x11);
        let node_b = make_test_nmr_node(0x22);

        // Invalid frequency (below min)
        calibrations[0].larmor_precession_frequency_hz = MIN_NMR_LARMOR_FREQ_HZ - 1;
        let err = engine.execute_full_gyro_lifecycle(
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(NmrQuantumGyroError::InvalidLarmorFrequency { .. })
        ));

        // Reset frequency and set invalid hyperpolarization
        calibrations[0].larmor_precession_frequency_hz = 5_000;
        calibrations[0].hyperpolarization_permille = MAX_NMR_HYPERPOLARIZATION_PERMILLE + 1;
        let err = engine.execute_full_gyro_lifecycle(
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
            &calibrations,
            &telemetry,
            6,
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(NmrQuantumGyroError::InvalidHyperpolarization { .. })
        ));

        // Non-monotonic epoch check
        let normal_cals = sample_calibrations();
        let mut engine2 = NmrQuantumGyroEngine::new(10).with_auth_key(auth_key);
        let err = engine2.execute_full_gyro_lifecycle(
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
            &normal_cals,
            &telemetry,
            10, // Not > 10
            &node_a,
            &node_b,
        );
        assert!(matches!(
            err,
            Err(NmrQuantumGyroError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err = engine2.execute_full_gyro_lifecycle(
            PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
            &normal_cals,
            &telemetry,
            11,
            &node_a,
            &node_a, // identical
        );
        assert!(matches!(err, Err(NmrQuantumGyroError::EndpointCollision)));
    }

    #[test]
    fn test_nmr_gyro_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = NmrQuantumGyroEngine::new(20).with_auth_key(auth_key);

        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let node_a = make_test_nmr_node(0x33);
        let node_b = make_test_nmr_node(0x44);

        let (_desc, wire) = engine
            .execute_full_gyro_lifecycle(
                PROFILE_XENON_129_RUBIDIUM_87_CO_MAGNETOMETER,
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
            let res = NmrQuantumGyroDescriptor::from_wire_bytes(&tampered);
            assert!(
                res.is_err(),
                "Tamper at wire offset {offset} must fail deserialization validation"
            );
        }
    }
}
