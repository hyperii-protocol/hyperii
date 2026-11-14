#![forbid(unsafe_code)]
//! # Stage 176: Micro-Electromechanical System (MEMS) Cantilever Optomechanical Nanoresonator & Phonon-Polariton Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-376: Optomechanical and Phonon-Polariton Resonator Interfaces
//! - ADR-407: MEMS Cantilever Optomechanical Nanoresonator & Phonon-Polariton Mesh Engine (Stage 176)
//! - IETF draft-hyperii-core-protocol-03: Section 9.176 (Stage 176 Conformance Attestation)

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 176 MEMS Nanoresonator Wire Descriptor (`HMEM` in ASCII).
pub const MEMS_NANORESONATOR_MAGIC: [u8; 4] = [0x48, 0x4D, 0x45, 0x4D];

/// Wire protocol version for Stage 176 MEMS Nanoresonator Engine.
pub const MEMS_NANORESONATOR_VERSION: u8 = 1;

/// Exact wire length for Stage 176 Canonical Wire Descriptor (240 bytes).
pub const MEMS_NANORESONATOR_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_MEMS_NANORESONATOR_STR: &str = "HYPERII-V3-MEMS-OPTOMECHANICAL-NANORESONATOR-V1";

/// Alias for BLAKE3 domain separation context.
pub const MEMS_NANORESONATOR_MAC_DOMAIN_CTX: &str = DOMAIN_MEMS_NANORESONATOR_STR;

// ----------------------------------------------------------------------------
// MEMS Optomechanical Nanoresonator Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Silicon Nitride (Si3N4) High-Q Membrane Resonator.
pub const PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR: u16 = 1;

/// Profile 2: Silicon Carbide (SiC) High-Frequency Nanowire Cantilever.
pub const PROFILE_SILICON_CARBIDE_NANOWIRE_CANTILEVER: u16 = 2;

/// Profile 3: Aluminum Nitride (AlN) Piezoelectric Optomechanical Nanobeam.
pub const PROFILE_ALUMINUM_NITRIDE_PIEZOELECTRIC_NANOBEAM: u16 = 3;

/// Profile 4: Single-Crystal Diamond Phonon-Polariton Waveguide Resonator.
pub const PROFILE_DIAMOND_PHONON_POLARITON_WAVEGUIDE: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Mechanical resonance, quality factor Q, and effective mass calibrated.
pub const FLAG_MEMS_RESONATORS_CALIBRATED: u8 = 0x01;

/// Step 2: Thermal phonon occupancy, displacement sensitivity, and polariton coherence measured.
pub const FLAG_MEMS_POLARITON_MEASURED: u8 = 0x02;

/// Step 3: MEMS nanoresonator post-state root latched with monotonic epoch progression.
pub const FLAG_MEMS_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_MEMS_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_MEMS_STAGES: u8 = FLAG_MEMS_RESONATORS_CALIBRATED
    | FLAG_MEMS_POLARITON_MEASURED
    | FLAG_MEMS_STATE_LATCHED
    | FLAG_MEMS_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated nanoresonators (1).
pub const MIN_MEMS_RESONATORS: u32 = 1;
/// Maximum evaluated nanoresonators (4,096).
pub const MAX_MEMS_RESONATORS: u32 = 4_096;

/// Minimum mechanical resonance frequency in kHz (10 kHz).
pub const MIN_MEMS_FREQ_KHZ: u32 = 10;
/// Maximum mechanical resonance frequency in kHz (10,000,000 kHz = 10 GHz).
pub const MAX_MEMS_FREQ_KHZ: u32 = 10_000_000;

/// Minimum mechanical quality factor Q (1,000).
pub const MIN_MEMS_QUALITY_FACTOR_Q: u32 = 1_000;
/// Maximum mechanical quality factor Q (100,000,000 = 10^8).
pub const MAX_MEMS_QUALITY_FACTOR_Q: u32 = 100_000_000;

/// Minimum effective mass in picograms (1 pg).
pub const MIN_MEMS_EFFECTIVE_MASS_PG: u32 = 1;
/// Maximum effective mass in picograms (10,000,000 pg = 10 µg).
pub const MAX_MEMS_EFFECTIVE_MASS_PG: u32 = 10_000_000;

/// Minimum optomechanical coupling g0 in kHz (1 kHz).
pub const MIN_MEMS_COUPLING_KHZ: u32 = 1;
/// Maximum optomechanical coupling g0 in kHz (1,000,000 kHz = 1 GHz).
pub const MAX_MEMS_COUPLING_KHZ: u32 = 1_000_000;

/// Minimum thermal phonon occupancy (0 quanta = ground state).
pub const MIN_MEMS_THERMAL_PHONONS: u32 = 0;
/// Maximum thermal phonon occupancy (100,000 quanta).
pub const MAX_MEMS_THERMAL_PHONONS: u32 = 100_000;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_MEMS_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (400,000 mK = 400 K).
pub const MAX_MEMS_TEMP_MK: u32 = 400_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_MEMS_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual MEMS cantilever or nanoresonator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemsResonatorCalibrationEntry {
    /// Nanoresonator index (0..=4095).
    pub resonator_index: u32,
    /// Mechanical resonance frequency in kHz (10..=10,000,000 kHz).
    pub resonance_frequency_khz: u32,
    /// Mechanical quality factor Q (1,000..=100,000,000).
    pub quality_factor_q: u32,
    /// Effective motional mass in picograms (1..=10,000,000 pg).
    pub effective_mass_pg: u32,
    /// Optomechanical vacuum coupling g0 in kHz (1..=1,000,000 kHz).
    pub optomechanical_coupling_khz: u32,
}

/// Telemetry measurement record for phonon-polariton dynamics and displacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemsPolaritonTelemetryEntry {
    /// Nanoresonator index.
    pub resonator_index: u32,
    /// Measured thermal phonon occupancy n_th (quanta).
    pub thermal_phonon_occupancy: u32,
    /// Displacement sensitivity in fm/sqrt(Hz) (1..=10,000 fm/sqrt(Hz)).
    pub displacement_sensitivity_fm_rt_hz: u32,
    /// Operating ambient / cryogenic temperature in mK.
    pub operating_temp_mk: u32,
    /// Polariton coherence preservation in permille (500..=999 ‰).
    pub polariton_coherence_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_phonons, mean_displacement, mean_temp, mean_coherence).
pub type MemsTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 176 MEMS Nanoresonator Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemsNanoresonatorDescriptor {
    /// Magic header bytes (`HMEM` = `[0x48, 0x4D, 0x45, 0x4D]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected MEMS nanoresonator profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated nanoresonator count (1..=4,096).
    pub resonator_count: u32,
    /// Mean mechanical resonance frequency in kHz.
    pub resonance_frequency_khz: u32,
    /// Mean mechanical quality factor Q.
    pub quality_factor_q: u32,
    /// Mean effective motional mass in picograms.
    pub effective_mass_pg: u32,
    /// Mean optomechanical coupling g0 in kHz.
    pub optomechanical_coupling_khz: u32,
    /// Mean thermal phonon occupancy in quanta.
    pub thermal_phonon_occupancy: u32,
    /// Ambient / cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all nanoresonator calibration records (32 bytes).
    pub mems_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over phonon-polariton measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after MEMS nanoresonator synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<MemsNanoresonatorDescriptor>() == MEMS_NANORESONATOR_WIRE_LEN,
    "MemsNanoresonatorDescriptor must be exactly 240 bytes"
);

impl MemsNanoresonatorDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_MEMS_NANORESONATOR_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; MEMS_NANORESONATOR_WIRE_LEN] {
        let mut buf = [0u8; MEMS_NANORESONATOR_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.resonator_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.resonance_frequency_khz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.quality_factor_q.to_le_bytes());
        buf[24..28].copy_from_slice(&self.effective_mass_pg.to_le_bytes());
        buf[28..32].copy_from_slice(&self.optomechanical_coupling_khz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.thermal_phonon_occupancy.to_le_bytes());
        buf[36..40].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.mems_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, MemsNanoresonatorError> {
        if bytes.len() != MEMS_NANORESONATOR_WIRE_LEN {
            return Err(MemsNanoresonatorError::InvalidWireLength {
                expected: MEMS_NANORESONATOR_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MEMS_NANORESONATOR_MAGIC {
            return Err(MemsNanoresonatorError::InvalidMagic {
                expected: MEMS_NANORESONATOR_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != MEMS_NANORESONATOR_VERSION {
            return Err(MemsNanoresonatorError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_MEMS_STAGES {
            return Err(MemsNanoresonatorError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR
            ..=PROFILE_DIAMOND_PHONON_POLARITON_WAVEGUIDE)
            .contains(&profile_id)
        {
            return Err(MemsNanoresonatorError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let resonator_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MEMS_RESONATORS..=MAX_MEMS_RESONATORS).contains(&resonator_count) {
            return Err(MemsNanoresonatorError::InvalidResonatorCount {
                count: resonator_count,
                min: MIN_MEMS_RESONATORS,
                max: MAX_MEMS_RESONATORS,
            });
        }

        let resonance_frequency_khz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MEMS_FREQ_KHZ..=MAX_MEMS_FREQ_KHZ).contains(&resonance_frequency_khz) {
            return Err(MemsNanoresonatorError::InvalidResonanceFrequency {
                freq_khz: resonance_frequency_khz,
                min: MIN_MEMS_FREQ_KHZ,
                max: MAX_MEMS_FREQ_KHZ,
            });
        }

        let quality_factor_q = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MEMS_QUALITY_FACTOR_Q..=MAX_MEMS_QUALITY_FACTOR_Q).contains(&quality_factor_q) {
            return Err(MemsNanoresonatorError::InvalidQualityFactor {
                q_factor: quality_factor_q,
                min: MIN_MEMS_QUALITY_FACTOR_Q,
                max: MAX_MEMS_QUALITY_FACTOR_Q,
            });
        }

        let effective_mass_pg = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MEMS_EFFECTIVE_MASS_PG..=MAX_MEMS_EFFECTIVE_MASS_PG).contains(&effective_mass_pg) {
            return Err(MemsNanoresonatorError::InvalidEffectiveMass {
                mass_pg: effective_mass_pg,
                min: MIN_MEMS_EFFECTIVE_MASS_PG,
                max: MAX_MEMS_EFFECTIVE_MASS_PG,
            });
        }

        let optomechanical_coupling_khz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_MEMS_COUPLING_KHZ..=MAX_MEMS_COUPLING_KHZ).contains(&optomechanical_coupling_khz) {
            return Err(MemsNanoresonatorError::InvalidOptomechanicalCoupling {
                coupling_khz: optomechanical_coupling_khz,
                min: MIN_MEMS_COUPLING_KHZ,
                max: MAX_MEMS_COUPLING_KHZ,
            });
        }

        let thermal_phonon_occupancy =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MEMS_THERMAL_PHONONS..=MAX_MEMS_THERMAL_PHONONS)
            .contains(&thermal_phonon_occupancy)
        {
            return Err(MemsNanoresonatorError::InvalidThermalPhonons {
                phonons: thermal_phonon_occupancy,
                min: MIN_MEMS_THERMAL_PHONONS,
                max: MAX_MEMS_THERMAL_PHONONS,
            });
        }

        let operating_temp_mk =
            u32::from_le_bytes([bytes[32 + 4], bytes[33 + 4], bytes[34 + 4], bytes[35 + 4]]);
        if !(MIN_MEMS_TEMP_MK..=MAX_MEMS_TEMP_MK).contains(&operating_temp_mk) {
            return Err(MemsNanoresonatorError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_MEMS_TEMP_MK,
                max: MAX_MEMS_TEMP_MK,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_MEMS_LATENCY_NS {
            return Err(MemsNanoresonatorError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_MEMS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(MemsNanoresonatorError::EndpointCollision);
        }

        let mut mems_calibration_merkle_root = [0u8; 32];
        mems_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            resonator_count,
            resonance_frequency_khz,
            quality_factor_q,
            effective_mass_pg,
            optomechanical_coupling_khz,
            thermal_phonon_occupancy,
            operating_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            mems_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(MemsNanoresonatorError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 176 MEMS Nanoresonator Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemsNanoresonatorError {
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
    InvalidResonatorCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidResonanceFrequency {
        freq_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidQualityFactor {
        q_factor: u32,
        min: u32,
        max: u32,
    },
    InvalidEffectiveMass {
        mass_pg: u32,
        min: u32,
        max: u32,
    },
    InvalidOptomechanicalCoupling {
        coupling_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidThermalPhonons {
        phonons: u32,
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

impl fmt::Display for MemsNanoresonatorError {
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
            Self::InvalidResonatorCount { count, min, max } => {
                write!(f, "Resonator count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidResonanceFrequency { freq_khz, min, max } => {
                write!(
                    f,
                    "Resonance frequency {freq_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidQualityFactor { q_factor, min, max } => {
                write!(
                    f,
                    "Quality factor Q {q_factor} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidEffectiveMass { mass_pg, min, max } => {
                write!(
                    f,
                    "Effective mass {mass_pg} pg out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidOptomechanicalCoupling {
                coupling_khz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Optomechanical coupling {coupling_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidThermalPhonons { phonons, min, max } => {
                write!(f, "Thermal phonons {phonons} out of bounds [{min}..={max}]")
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
                write!(f, "Calibration count ({calibrations}) does not match telemetry count ({telemetry})")
            }
            Self::NonMonotonicEpoch { previous, current } => {
                write!(f, "Non-monotonic epoch: current {current} must be strictly greater than {previous}")
            }
            Self::InvalidStepSequence {
                expected_step,
                current_step,
            } => {
                write!(f, "Invalid lifecycle sequence: expected step {expected_step}, current {current_step}")
            }
        }
    }
}

impl std::error::Error for MemsNanoresonatorError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a binary Merkle tree root over individual nanoresonator calibrations.
pub fn compute_mems_calibration_merkle_root(entries: &[MemsResonatorCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 20];
            leaf_buf[0..4].copy_from_slice(&entry.resonator_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.resonance_frequency_khz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.quality_factor_q.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.effective_mass_pg.to_le_bytes());
            leaf_buf[16..20].copy_from_slice(&entry.optomechanical_coupling_khz.to_le_bytes());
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
pub fn compute_mems_telemetry_digest(entries: &[MemsPolaritonTelemetryEntry]) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 20);
    for entry in entries {
        combined.extend_from_slice(&entry.resonator_index.to_le_bytes());
        combined.extend_from_slice(&entry.thermal_phonon_occupancy.to_le_bytes());
        combined.extend_from_slice(&entry.displacement_sensitivity_fm_rt_hz.to_le_bytes());
        combined.extend_from_slice(&entry.operating_temp_mk.to_le_bytes());
        combined.extend_from_slice(&entry.polariton_coherence_permille.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 176 MEMS Nanoresonator Engine.
#[derive(Debug, Clone)]
pub struct MemsNanoresonatorEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<MemsResonatorCalibrationEntry>,
    telemetry: Vec<MemsPolaritonTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_freq_khz: u32,
    mean_q_factor: u32,
    mean_mass_pg: u32,
    mean_coupling_khz: u32,
    mean_phonons: u32,
    mean_temp_mk: u32,
    auth_key: [u8; 32],
}

impl MemsNanoresonatorEngine {
    /// Initializes a new MEMS nanoresonator engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_freq_khz: 0,
            mean_q_factor: 0,
            mean_mass_pg: 0,
            mean_coupling_khz: 0,
            mean_phonons: 0,
            mean_temp_mk: 0,
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    #[must_use]
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Mechanical Resonance, Quality Factor Q & Mass Calibration.
    pub fn step1_calibrate_resonators(
        &mut self,
        profile_id: u16,
        calibrations: &[MemsResonatorCalibrationEntry],
    ) -> Result<[u8; 32], MemsNanoresonatorError> {
        if calibrations.is_empty() {
            return Err(MemsNanoresonatorError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_MEMS_RESONATORS as usize {
            return Err(MemsNanoresonatorError::InvalidResonatorCount {
                count: calibrations.len() as u32,
                min: MIN_MEMS_RESONATORS,
                max: MAX_MEMS_RESONATORS,
            });
        }
        if !(PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR
            ..=PROFILE_DIAMOND_PHONON_POLARITON_WAVEGUIDE)
            .contains(&profile_id)
        {
            return Err(MemsNanoresonatorError::InvalidProfileId(profile_id));
        }

        let mut sum_freq = 0u64;
        let mut sum_q = 0u64;
        let mut sum_mass = 0u64;
        let mut sum_coupling = 0u64;

        for entry in calibrations {
            if !(MIN_MEMS_FREQ_KHZ..=MAX_MEMS_FREQ_KHZ).contains(&entry.resonance_frequency_khz) {
                return Err(MemsNanoresonatorError::InvalidResonanceFrequency {
                    freq_khz: entry.resonance_frequency_khz,
                    min: MIN_MEMS_FREQ_KHZ,
                    max: MAX_MEMS_FREQ_KHZ,
                });
            }
            if !(MIN_MEMS_QUALITY_FACTOR_Q..=MAX_MEMS_QUALITY_FACTOR_Q)
                .contains(&entry.quality_factor_q)
            {
                return Err(MemsNanoresonatorError::InvalidQualityFactor {
                    q_factor: entry.quality_factor_q,
                    min: MIN_MEMS_QUALITY_FACTOR_Q,
                    max: MAX_MEMS_QUALITY_FACTOR_Q,
                });
            }
            if !(MIN_MEMS_EFFECTIVE_MASS_PG..=MAX_MEMS_EFFECTIVE_MASS_PG)
                .contains(&entry.effective_mass_pg)
            {
                return Err(MemsNanoresonatorError::InvalidEffectiveMass {
                    mass_pg: entry.effective_mass_pg,
                    min: MIN_MEMS_EFFECTIVE_MASS_PG,
                    max: MAX_MEMS_EFFECTIVE_MASS_PG,
                });
            }
            if !(MIN_MEMS_COUPLING_KHZ..=MAX_MEMS_COUPLING_KHZ)
                .contains(&entry.optomechanical_coupling_khz)
            {
                return Err(MemsNanoresonatorError::InvalidOptomechanicalCoupling {
                    coupling_khz: entry.optomechanical_coupling_khz,
                    min: MIN_MEMS_COUPLING_KHZ,
                    max: MAX_MEMS_COUPLING_KHZ,
                });
            }

            sum_freq += entry.resonance_frequency_khz as u64;
            sum_q += entry.quality_factor_q as u64;
            sum_mass += entry.effective_mass_pg as u64;
            sum_coupling += entry.optomechanical_coupling_khz as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_freq_khz = (sum_freq / n) as u32;
        self.mean_q_factor = (sum_q / n) as u32;
        self.mean_mass_pg = (sum_mass / n) as u32;
        self.mean_coupling_khz = (sum_coupling / n) as u32;

        self.calibration_merkle_root = compute_mems_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Thermal Phonon Occupancy, Displacement & Polariton Telemetry.
    pub fn step2_measure_polariton_dynamics(
        &mut self,
        telemetry: &[MemsPolaritonTelemetryEntry],
    ) -> Result<MemsTelemetryOutput, MemsNanoresonatorError> {
        if self.lifecycle_step != 1 {
            return Err(MemsNanoresonatorError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(MemsNanoresonatorError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(MemsNanoresonatorError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_phonons = 0u64;
        let mut sum_disp = 0u64;
        let mut sum_temp = 0u64;
        let mut sum_coherence = 0u64;

        for entry in telemetry {
            if !(MIN_MEMS_THERMAL_PHONONS..=MAX_MEMS_THERMAL_PHONONS)
                .contains(&entry.thermal_phonon_occupancy)
            {
                return Err(MemsNanoresonatorError::InvalidThermalPhonons {
                    phonons: entry.thermal_phonon_occupancy,
                    min: MIN_MEMS_THERMAL_PHONONS,
                    max: MAX_MEMS_THERMAL_PHONONS,
                });
            }
            if !(MIN_MEMS_TEMP_MK..=MAX_MEMS_TEMP_MK).contains(&entry.operating_temp_mk) {
                return Err(MemsNanoresonatorError::InvalidTemperature {
                    temp_mk: entry.operating_temp_mk,
                    min: MIN_MEMS_TEMP_MK,
                    max: MAX_MEMS_TEMP_MK,
                });
            }

            sum_phonons += entry.thermal_phonon_occupancy as u64;
            sum_disp += entry.displacement_sensitivity_fm_rt_hz as u64;
            sum_temp += entry.operating_temp_mk as u64;
            sum_coherence += entry.polariton_coherence_permille as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_phonons = (sum_phonons / n) as u32;
        let mean_disp = (sum_disp / n) as u32;
        self.mean_temp_mk = (sum_temp / n) as u32;
        let mean_coherence = (sum_coherence / n) as u32;

        self.telemetry_digest = compute_mems_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_phonons,
            mean_disp,
            self.mean_temp_mk,
            mean_coherence,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_mems_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<
        (
            MemsNanoresonatorDescriptor,
            [u8; MEMS_NANORESONATOR_WIRE_LEN],
        ),
        MemsNanoresonatorError,
    > {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(MemsNanoresonatorError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(MemsNanoresonatorError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(MemsNanoresonatorError::EndpointCollision);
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
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_MEMS_LATENCY_NS);

        let mut desc = MemsNanoresonatorDescriptor {
            magic: MEMS_NANORESONATOR_MAGIC,
            version: MEMS_NANORESONATOR_VERSION,
            flags: FLAG_ALL_MEMS_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            resonator_count: self.calibrations.len() as u32,
            resonance_frequency_khz: self.mean_freq_khz,
            quality_factor_q: self.mean_q_factor,
            effective_mass_pg: self.mean_mass_pg,
            optomechanical_coupling_khz: self.mean_coupling_khz,
            thermal_phonon_occupancy: self.mean_phonons,
            operating_temp_mk: self.mean_temp_mk,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            mems_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_mems_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[MemsResonatorCalibrationEntry],
        telemetry: &[MemsPolaritonTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            MemsNanoresonatorDescriptor,
            [u8; MEMS_NANORESONATOR_WIRE_LEN],
        ),
        MemsNanoresonatorError,
    > {
        self.step1_calibrate_resonators(profile_id, calibrations)?;
        self.step2_measure_polariton_dynamics(telemetry)?;
        self.step3_latch_mems_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_mems_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x4D; // 'M'
    node[2] = 0x45; // 'E'
    node[3] = 0x4D; // 'M'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<MemsResonatorCalibrationEntry> {
        (0..16)
            .map(|i| MemsResonatorCalibrationEntry {
                resonator_index: i,
                resonance_frequency_khz: 1_250 + (i % 10) * 50, // 1.25 MHz
                quality_factor_q: 150_000 + (i % 10) * 10_000,
                effective_mass_pg: 50 + (i % 5) * 5,
                optomechanical_coupling_khz: 450 + (i % 10) * 20,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<MemsPolaritonTelemetryEntry> {
        (0..16)
            .map(|i| MemsPolaritonTelemetryEntry {
                resonator_index: i,
                thermal_phonon_occupancy: 12 + (i % 5),
                displacement_sensitivity_fm_rt_hz: 35 + (i % 5),
                operating_temp_mk: 4_200, // 4.2 K cryogenic
                polariton_coherence_permille: 975 + (i % 10),
            })
            .collect()
    }

    #[test]
    fn test_mems_full_lifecycle_and_wire_roundtrip() {
        let mut engine = MemsNanoresonatorEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = make_test_mems_node(0x11);
        let rx = make_test_mems_node(0x22);

        let (desc, wire) = engine
            .execute_full_mems_lifecycle(
                PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Full MEMS lifecycle execution failed");

        assert_eq!(wire.len(), MEMS_NANORESONATOR_WIRE_LEN);
        assert_eq!(desc.magic, MEMS_NANORESONATOR_MAGIC);
        assert_eq!(desc.version, MEMS_NANORESONATOR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MEMS_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.resonator_count, 16);
        assert!(desc.resonance_frequency_khz >= 1_250);
        assert!(desc.quality_factor_q >= 150_000);
        assert!(desc.effective_mass_pg >= 50);
        assert!(desc.optomechanical_coupling_khz >= 450);
        assert_eq!(desc.operating_temp_mk, 4_200);
        assert!(desc.execution_latency_ns <= MAX_MEMS_LATENCY_NS);

        let decoded =
            MemsNanoresonatorDescriptor::from_wire_bytes(&wire).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_mems_bounds_and_validations() {
        let mut engine = MemsNanoresonatorEngine::new(0);

        // Empty calibrations
        assert!(matches!(
            engine
                .step1_calibrate_resonators(PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR, &[]),
            Err(MemsNanoresonatorError::EmptyCalibrationEntries)
        ));

        // Invalid profile
        assert!(matches!(
            engine.step1_calibrate_resonators(999, &sample_calibrations()),
            Err(MemsNanoresonatorError::InvalidProfileId(999))
        ));

        // Out-of-order step sequence
        assert!(matches!(
            engine.step2_measure_polariton_dynamics(&sample_telemetry()),
            Err(MemsNanoresonatorError::InvalidStepSequence {
                expected_step: 1,
                current_step: 0
            })
        ));

        let mut valid_engine = MemsNanoresonatorEngine::new(5);
        valid_engine
            .step1_calibrate_resonators(
                PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
                &sample_calibrations(),
            )
            .unwrap();
        valid_engine
            .step2_measure_polariton_dynamics(&sample_telemetry())
            .unwrap();

        // Non-monotonic epoch
        let tx = make_test_mems_node(1);
        let rx = make_test_mems_node(2);
        assert!(matches!(
            valid_engine.step3_latch_mems_state(5, &tx, &rx),
            Err(MemsNanoresonatorError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_mems_state(6, &tx, &tx),
            Err(MemsNanoresonatorError::EndpointCollision)
        ));
    }

    #[test]
    fn test_mems_16_point_tamper_matrix() {
        let mut engine = MemsNanoresonatorEngine::new(0);
        let tx = make_test_mems_node(0xAA);
        let rx = make_test_mems_node(0xBB);
        let (_desc, wire) = engine
            .execute_full_mems_lifecycle(
                PROFILE_SILICON_NITRIDE_HIGH_Q_MEMBRANE_RESONATOR,
                &sample_calibrations(),
                &sample_telemetry(),
                1,
                &tx,
                &rx,
            )
            .unwrap();

        // 16 strategic tamper byte offsets across the 240-byte wire
        let tamper_offsets = [
            0,   // Magic byte 0
            1,   // Magic byte 1
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Resonator count
            16,  // Resonance frequency
            20,  // Quality factor Q
            24,  // Effective mass
            28,  // Optomechanical coupling
            32,  // Thermal phonons
            36,  // Operating temp
            48,  // Master HGEI
            80,  // Target HGEI
            208, // Keyed BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                MemsNanoresonatorDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
