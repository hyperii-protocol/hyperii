#![forbid(unsafe_code)]
//! # Stage 173: Cryogenic Superconducting Rapid Single-Flux-Quantum (RSFQ) Logic & Ultra-Low-Power Digital Quantum Coprocessor Mesh Engine
//!
//! Master Specification Chapter 3, 157, Table 13.8 (`CONF-155`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Provides verifiable cryogenic Rapid Single-Flux-Quantum (RSFQ), Energy-Efficient SFQ (ERSFQ),
//! and Reciprocal Quantum Logic (RQL) digital coprocessing for sub-picosecond qubit gate pulsing,
//! SNSPD readout discriminator arbitration, and flux-quantum bit-level processing across distributed
//! quantum computing clusters. Enforces Niobium/Aluminum-Oxide (Nb/AlOx) Josephson junction arrays,
//! clock frequency ($1..=100\text{ GHz}$ = $1{,}000..=100{,}000\text{ MHz}$), DC/AC bias operating margins
//! ($1..=50\%$), sub-attojoule switching energy ($10..=10{,}000\text{ zeptojoules}$ = $0.01..=10.0\text{ aJ}$),
//! bit-error rate ($\le 10^{-9}$), cryogenic operating temperatures ($10..=90{,}000\text{ mK}$),
//! strictly monotonic epoch progression, and canonical 240-byte wire descriptors (`HRSF`) authenticated
//! under domain `HYPERII-V3-RSFQ-LOGIC-COPROCESSOR-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 173 RSFQ Coprocessor Engine.
pub const DOMAIN_RSFQ_COPROCESSOR_STR: &str = "HYPERII-V3-RSFQ-LOGIC-COPROCESSOR-V1";

/// Domain separation byte slice.
pub const DOMAIN_RSFQ_COPROCESSOR: &[u8] = b"HYPERII-V3-RSFQ-LOGIC-COPROCESSOR-V1";

/// 4-byte wire magic header bytes `HRSF` (`[0x48, 0x52, 0x53, 0x46]`).
pub const RSFQ_COPROCESSOR_MAGIC: [u8; 4] = [0x48, 0x52, 0x53, 0x46];

/// Canonical wire length for `RsfqCoprocessorDescriptor` (240 bytes).
pub const RSFQ_COPROCESSOR_WIRE_LEN: usize = 240;

/// Wire protocol version (`1`).
pub const RSFQ_COPROCESSOR_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Standard Niobium/Aluminum-Oxide (Nb/AlOx) Josephson Junction RSFQ Logic.
pub const PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ: u16 = 1;

/// Profile 2: Energy-Efficient Rapid Single-Flux-Quantum (ERSFQ) Zero-Static-Power Lattice.
pub const PROFILE_ENERGY_EFFICIENT_SFQ_ERSFQ_LATTICE: u16 = 2;

/// Profile 3: Reciprocal Quantum Logic (RQL) AC-Powered Resonant Digital Pipeline.
pub const PROFILE_RECIPROCAL_QUANTUM_LOGIC_RQL_PIPELINE: u16 = 3;

/// Profile 4: High-Tc Yttrium Barium Copper Oxide (YBCO) High-Temperature SFQ Array.
pub const PROFILE_HIGH_TC_YBCO_HIGH_TEMPERATURE_SFQ: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Josephson junctions, flux bias margins, and logic gates calibrated.
pub const FLAG_RSFQ_GATES_CALIBRATED: u8 = 0x01;

/// Step 2: Clock frequency, switching energy, bit-error rate, and margins measured.
pub const FLAG_RSFQ_SWITCHING_MEASURED: u8 = 0x02;

/// Step 3: RSFQ coprocessor post-state root latched with monotonic epoch progression.
pub const FLAG_RSFQ_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_RSFQ_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_RSFQ_STAGES: u8 = FLAG_RSFQ_GATES_CALIBRATED
    | FLAG_RSFQ_SWITCHING_MEASURED
    | FLAG_RSFQ_STATE_LATCHED
    | FLAG_RSFQ_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated RSFQ logic gates (1).
pub const MIN_RSFQ_LOGIC_GATES: u32 = 1;
/// Maximum evaluated RSFQ logic gates (65536).
pub const MAX_RSFQ_LOGIC_GATES: u32 = 65_536;

/// Minimum clock frequency in MHz (1,000 MHz = 1 GHz).
pub const MIN_RSFQ_CLOCK_MHZ: u32 = 1_000;
/// Maximum clock frequency in MHz (100,000 MHz = 100 GHz).
pub const MAX_RSFQ_CLOCK_MHZ: u32 = 100_000;

/// Minimum DC/AC bias operating margin in percent (1%).
pub const MIN_RSFQ_BIAS_MARGIN_PERCENT: u32 = 1;
/// Maximum DC/AC bias operating margin in percent (50%).
pub const MAX_RSFQ_BIAS_MARGIN_PERCENT: u32 = 50;

/// Minimum switching energy in zeptojoules (10 zj = 0.01 aJ).
pub const MIN_RSFQ_SWITCHING_ENERGY_ZJ: u32 = 10;
/// Maximum switching energy in zeptojoules (10,000 zj = 10.0 aJ).
pub const MAX_RSFQ_SWITCHING_ENERGY_ZJ: u32 = 10_000;

/// Minimum bit-error rate negative exponent (-log10(BER), 9 means BER <= 10^-9).
pub const MIN_RSFQ_BER_EXPONENT: u32 = 9;
/// Maximum bit-error rate negative exponent (18 means BER <= 10^-18).
pub const MAX_RSFQ_BER_EXPONENT: u32 = 18;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_RSFQ_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (90,000 mK = 90 K for YBCO).
pub const MAX_RSFQ_TEMP_MK: u32 = 90_000;

/// Minimum qubit coherence preservation in permille (900 = 90.0%).
pub const MIN_RSFQ_COHERENCE_PRESERVATION_PERMILLE: u32 = 900;
/// Maximum qubit coherence preservation in permille (999 = 99.9%).
pub const MAX_RSFQ_COHERENCE_PRESERVATION_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_RSFQ_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual RSFQ digital logic gate or cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsfqGateCalibrationEntry {
    /// Gate/Cell identifier index (0..=65535).
    pub gate_index: u32,
    /// Critical current Ic of junction in µA (1..=10,000 µA).
    pub critical_current_ua: u32,
    /// Shunt normal resistance Rn in mΩ (10..=50,000 mΩ).
    pub normal_resistance_mohm: u32,
    /// Bias operating margin in percent (1..=50%).
    pub bias_margin_percent: u32,
}

/// Telemetry measurement record for RSFQ digital coprocessor operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsfqSwitchingTelemetryEntry {
    /// Gate/Cell identifier index.
    pub gate_index: u32,
    /// Measured clock frequency in MHz.
    pub clock_frequency_mhz: u32,
    /// Measured switching energy in zeptojoules.
    pub switching_energy_zj: u32,
    /// Bit-error rate negative exponent (-log10(BER)).
    pub bit_error_rate_log10: u32,
    /// Qubit coherence preservation in permille.
    pub coherence_preservation_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_clock_mhz, mean_energy_zj, mean_ber, mean_coherence).
pub type RsfqTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 173 RSFQ Coprocessor Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsfqCoprocessorDescriptor {
    /// Magic header bytes (`HRSF` = `[0x48, 0x52, 0x53, 0x46]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected RSFQ profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated logic gate count (1..=65536).
    pub gate_count: u32,
    /// Mean clock frequency in MHz.
    pub clock_frequency_mhz: u32,
    /// Mean bias operating margin in percent.
    pub bias_margin_percent: u32,
    /// Mean switching energy in zeptojoules.
    pub switching_energy_zj: u32,
    /// Mean bit-error rate negative exponent (-log10(BER)).
    pub bit_error_rate_log10: u32,
    /// Cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean qubit coherence preservation in permille.
    pub coherence_preservation_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all gate calibration records (32 bytes).
    pub rsfq_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over switching and BER measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after RSFQ coprocessor synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<RsfqCoprocessorDescriptor>() == RSFQ_COPROCESSOR_WIRE_LEN,
    "RsfqCoprocessorDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 173 RSFQ Coprocessor operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsfqCoprocessorError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HRSF`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Gate count was outside permissible bounds.
    InvalidGateCount { count: u32, min: u32, max: u32 },
    /// Critical current was outside permissible bounds.
    InvalidCriticalCurrent { current_ua: u32, min: u32, max: u32 },
    /// Normal resistance was outside permissible bounds.
    InvalidNormalResistance { res_mohm: u32, min: u32, max: u32 },
    /// Bias margin was outside permissible bounds.
    InvalidBiasMargin { margin_pct: u32, min: u32, max: u32 },
    /// Clock frequency was outside permissible bounds.
    InvalidClockFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Switching energy was outside permissible bounds.
    InvalidSwitchingEnergy { energy_zj: u32, min: u32, max: u32 },
    /// Bit-error rate negative exponent was below minimum threshold.
    InvalidBitErrorRate { ber_exp: u32, min: u32, max: u32 },
    /// Operating temperature was outside permissible bounds.
    InvalidOperatingTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Coherence preservation was outside permissible bounds.
    InvalidCoherencePreservation { fidelity: u32, min: u32, max: u32 },
    /// Master and Target endpoint HGEIs are identical.
    IdenticalEndpoints,
    /// Target epoch is not strictly monotonic.
    NonMonotonicEpoch { previous: u32, current: u32 },
    /// Lifecycle step executed out of sequence.
    StepOutOfSequence { expected_step: u8, actual_step: u8 },
    /// Wire MAC verification failed.
    MacVerificationFailed,
    /// Stage execution latency budget exceeded.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
}

impl fmt::Display for RsfqCoprocessorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid RSFQ wire length: {len} (expected 240)")
            }
            Self::InvalidMagic(m) => write!(f, "Invalid RSFQ magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported RSFQ version: {v}"),
            Self::UnknownProfile(p) => write!(f, "Unknown RSFQ profile: {p}"),
            Self::EmptyCalibrationEntries => write!(f, "Empty RSFQ gate calibration entries"),
            Self::EmptyTelemetryEntries => write!(f, "Empty RSFQ switching telemetry entries"),
            Self::InvalidGateCount { count, min, max } => {
                write!(f, "Gate count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidCriticalCurrent {
                current_ua,
                min,
                max,
            } => {
                write!(
                    f,
                    "Critical current {current_ua} µA out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidNormalResistance { res_mohm, min, max } => {
                write!(
                    f,
                    "Normal resistance {res_mohm} mΩ out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidBiasMargin {
                margin_pct,
                min,
                max,
            } => {
                write!(f, "Bias margin {margin_pct}% out of bounds [{min}..={max}]")
            }
            Self::InvalidClockFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Clock frequency {freq_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidSwitchingEnergy {
                energy_zj,
                min,
                max,
            } => {
                write!(
                    f,
                    "Switching energy {energy_zj} zJ out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidBitErrorRate { ber_exp, min, max } => {
                write!(
                    f,
                    "BER negative exponent 10^-{ber_exp} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidOperatingTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Operating temp {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCoherencePreservation { fidelity, min, max } => {
                write!(
                    f,
                    "Coherence preservation {fidelity} permille out of bounds [{min}..={max}]"
                )
            }
            Self::IdenticalEndpoints => write!(f, "Master and Target endpoint HGEIs are identical"),
            Self::NonMonotonicEpoch { previous, current } => {
                write!(
                    f,
                    "Non-monotonic epoch: current {current} <= previous {previous}"
                )
            }
            Self::StepOutOfSequence {
                expected_step,
                actual_step,
            } => {
                write!(
                    f,
                    "Lifecycle step out of sequence: expected {expected_step}, got {actual_step}"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {latency_ns} ns > {max_budget_ns} ns"
                )
            }
        }
    }
}

impl std::error::Error for RsfqCoprocessorError {}

// ============================================================================
// DESCRIPTOR IMPLEMENTATION
// ============================================================================

impl RsfqCoprocessorDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_RSFQ_COPROCESSOR_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serialize descriptor to canonical 240-byte wire representation.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; RSFQ_COPROCESSOR_WIRE_LEN] {
        let mut buf = [0u8; RSFQ_COPROCESSOR_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.gate_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.clock_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.bias_margin_percent.to_le_bytes());
        buf[24..28].copy_from_slice(&self.switching_energy_zj.to_le_bytes());
        buf[28..32].copy_from_slice(&self.bit_error_rate_log10.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.coherence_preservation_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.rsfq_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserialize descriptor from canonical 240-byte wire representation and verify integrity.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, RsfqCoprocessorError> {
        if bytes.len() != RSFQ_COPROCESSOR_WIRE_LEN {
            return Err(RsfqCoprocessorError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != RSFQ_COPROCESSOR_MAGIC {
            return Err(RsfqCoprocessorError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != RSFQ_COPROCESSOR_VERSION {
            return Err(RsfqCoprocessorError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(RsfqCoprocessorError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let gate_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_RSFQ_LOGIC_GATES..=MAX_RSFQ_LOGIC_GATES).contains(&gate_count) {
            return Err(RsfqCoprocessorError::InvalidGateCount {
                count: gate_count,
                min: MIN_RSFQ_LOGIC_GATES,
                max: MAX_RSFQ_LOGIC_GATES,
            });
        }

        let clock_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_RSFQ_CLOCK_MHZ..=MAX_RSFQ_CLOCK_MHZ).contains(&clock_frequency_mhz) {
            return Err(RsfqCoprocessorError::InvalidClockFrequency {
                freq_mhz: clock_frequency_mhz,
                min: MIN_RSFQ_CLOCK_MHZ,
                max: MAX_RSFQ_CLOCK_MHZ,
            });
        }

        let bias_margin_percent = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_RSFQ_BIAS_MARGIN_PERCENT..=MAX_RSFQ_BIAS_MARGIN_PERCENT)
            .contains(&bias_margin_percent)
        {
            return Err(RsfqCoprocessorError::InvalidBiasMargin {
                margin_pct: bias_margin_percent,
                min: MIN_RSFQ_BIAS_MARGIN_PERCENT,
                max: MAX_RSFQ_BIAS_MARGIN_PERCENT,
            });
        }

        let switching_energy_zj = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_RSFQ_SWITCHING_ENERGY_ZJ..=MAX_RSFQ_SWITCHING_ENERGY_ZJ)
            .contains(&switching_energy_zj)
        {
            return Err(RsfqCoprocessorError::InvalidSwitchingEnergy {
                energy_zj: switching_energy_zj,
                min: MIN_RSFQ_SWITCHING_ENERGY_ZJ,
                max: MAX_RSFQ_SWITCHING_ENERGY_ZJ,
            });
        }

        let bit_error_rate_log10 = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_RSFQ_BER_EXPONENT..=MAX_RSFQ_BER_EXPONENT).contains(&bit_error_rate_log10) {
            return Err(RsfqCoprocessorError::InvalidBitErrorRate {
                ber_exp: bit_error_rate_log10,
                min: MIN_RSFQ_BER_EXPONENT,
                max: MAX_RSFQ_BER_EXPONENT,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_RSFQ_TEMP_MK..=MAX_RSFQ_TEMP_MK).contains(&operating_temp_mk) {
            return Err(RsfqCoprocessorError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_RSFQ_TEMP_MK,
                max: MAX_RSFQ_TEMP_MK,
            });
        }

        let coherence_preservation_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_RSFQ_COHERENCE_PRESERVATION_PERMILLE..=MAX_RSFQ_COHERENCE_PRESERVATION_PERMILLE)
            .contains(&coherence_preservation_permille)
        {
            return Err(RsfqCoprocessorError::InvalidCoherencePreservation {
                fidelity: coherence_preservation_permille,
                min: MIN_RSFQ_COHERENCE_PRESERVATION_PERMILLE,
                max: MAX_RSFQ_COHERENCE_PRESERVATION_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_RSFQ_LATENCY_NS {
            return Err(RsfqCoprocessorError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_RSFQ_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(RsfqCoprocessorError::IdenticalEndpoints);
        }

        let mut rsfq_calibration_merkle_root = [0u8; 32];
        rsfq_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            gate_count,
            clock_frequency_mhz,
            bias_margin_percent,
            switching_energy_zj,
            bit_error_rate_log10,
            operating_temp_mk,
            coherence_preservation_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            rsfq_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(RsfqCoprocessorError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 173 RSFQ Coprocessor operations.
#[derive(Debug)]
pub struct RsfqCoprocessorEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    gate_count: u32,
    mean_bias_margin_pct: u32,
    mean_clock_mhz: u32,
    mean_energy_zj: u32,
    mean_ber_log10: u32,
    mean_coherence_permille: u32,
    operating_temp_mk: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    auth_key: [u8; 32],
}

impl RsfqCoprocessorEngine {
    /// Initialize a new RSFQ coprocessor engine at given epoch.
    #[must_use]
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_step: 0,
            profile_id: 1,
            gate_count: 0,
            mean_bias_margin_pct: 0,
            mean_clock_mhz: 0,
            mean_energy_zj: 0,
            mean_ber_log10: 0,
            mean_coherence_permille: 0,
            operating_temp_mk: 0,
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate RSFQ logic gates, critical currents, and bias margins.
    pub fn step1_calibrate_rsfq_gates(
        &mut self,
        profile_id: u16,
        entries: &[RsfqGateCalibrationEntry],
    ) -> Result<[u8; 32], RsfqCoprocessorError> {
        if !(1..=4).contains(&profile_id) {
            return Err(RsfqCoprocessorError::UnknownProfile(profile_id));
        }
        if entries.is_empty() {
            return Err(RsfqCoprocessorError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_RSFQ_LOGIC_GATES..=MAX_RSFQ_LOGIC_GATES).contains(&count) {
            return Err(RsfqCoprocessorError::InvalidGateCount {
                count,
                min: MIN_RSFQ_LOGIC_GATES,
                max: MAX_RSFQ_LOGIC_GATES,
            });
        }

        let mut total_margin: u64 = 0;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(entries.len());

        for entry in entries {
            if entry.critical_current_ua == 0 || entry.critical_current_ua > 10_000 {
                return Err(RsfqCoprocessorError::InvalidCriticalCurrent {
                    current_ua: entry.critical_current_ua,
                    min: 1,
                    max: 10_000,
                });
            }
            if entry.normal_resistance_mohm < 10 || entry.normal_resistance_mohm > 50_000 {
                return Err(RsfqCoprocessorError::InvalidNormalResistance {
                    res_mohm: entry.normal_resistance_mohm,
                    min: 10,
                    max: 50_000,
                });
            }
            if !(MIN_RSFQ_BIAS_MARGIN_PERCENT..=MAX_RSFQ_BIAS_MARGIN_PERCENT)
                .contains(&entry.bias_margin_percent)
            {
                return Err(RsfqCoprocessorError::InvalidBiasMargin {
                    margin_pct: entry.bias_margin_percent,
                    min: MIN_RSFQ_BIAS_MARGIN_PERCENT,
                    max: MAX_RSFQ_BIAS_MARGIN_PERCENT,
                });
            }

            total_margin += entry.bias_margin_percent as u64;

            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.gate_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.critical_current_ua.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.normal_resistance_mohm.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.bias_margin_percent.to_le_bytes());
            leaf_hashes.push(blake3_hash(&leaf_buf));
        }

        // Compute Merkle root
        let mut layer = leaf_hashes;
        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[0]);
                    next_layer.push(blake3_hash(&combined));
                }
            }
            layer = next_layer;
        }

        let root = layer[0];
        self.profile_id = profile_id;
        self.gate_count = count;
        self.mean_bias_margin_pct = (total_margin / count as u64) as u32;
        self.calibration_merkle_root = root;
        self.lifecycle_step = 1;

        Ok(root)
    }

    /// Step 2: Measure clock frequency, switching energy, bit-error rate, and coherence preservation.
    pub fn step2_measure_switching_dynamics(
        &mut self,
        telemetry_entries: &[RsfqSwitchingTelemetryEntry],
        operating_temp_mk: u32,
    ) -> Result<RsfqTelemetryOutput, RsfqCoprocessorError> {
        if self.lifecycle_step != 1 {
            return Err(RsfqCoprocessorError::StepOutOfSequence {
                expected_step: 1,
                actual_step: self.lifecycle_step,
            });
        }
        if telemetry_entries.is_empty() {
            return Err(RsfqCoprocessorError::EmptyTelemetryEntries);
        }
        if !(MIN_RSFQ_TEMP_MK..=MAX_RSFQ_TEMP_MK).contains(&operating_temp_mk) {
            return Err(RsfqCoprocessorError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_RSFQ_TEMP_MK,
                max: MAX_RSFQ_TEMP_MK,
            });
        }

        let count = telemetry_entries.len() as u32;
        let mut total_clock: u64 = 0;
        let mut total_energy: u64 = 0;
        let mut total_ber: u64 = 0;
        let mut total_coherence: u64 = 0;
        let mut combined_telemetry = Vec::with_capacity(telemetry_entries.len() * 20);

        for entry in telemetry_entries {
            if !(MIN_RSFQ_CLOCK_MHZ..=MAX_RSFQ_CLOCK_MHZ).contains(&entry.clock_frequency_mhz) {
                return Err(RsfqCoprocessorError::InvalidClockFrequency {
                    freq_mhz: entry.clock_frequency_mhz,
                    min: MIN_RSFQ_CLOCK_MHZ,
                    max: MAX_RSFQ_CLOCK_MHZ,
                });
            }
            if !(MIN_RSFQ_SWITCHING_ENERGY_ZJ..=MAX_RSFQ_SWITCHING_ENERGY_ZJ)
                .contains(&entry.switching_energy_zj)
            {
                return Err(RsfqCoprocessorError::InvalidSwitchingEnergy {
                    energy_zj: entry.switching_energy_zj,
                    min: MIN_RSFQ_SWITCHING_ENERGY_ZJ,
                    max: MAX_RSFQ_SWITCHING_ENERGY_ZJ,
                });
            }
            if !(MIN_RSFQ_BER_EXPONENT..=MAX_RSFQ_BER_EXPONENT)
                .contains(&entry.bit_error_rate_log10)
            {
                return Err(RsfqCoprocessorError::InvalidBitErrorRate {
                    ber_exp: entry.bit_error_rate_log10,
                    min: MIN_RSFQ_BER_EXPONENT,
                    max: MAX_RSFQ_BER_EXPONENT,
                });
            }
            if !(MIN_RSFQ_COHERENCE_PRESERVATION_PERMILLE
                ..=MAX_RSFQ_COHERENCE_PRESERVATION_PERMILLE)
                .contains(&entry.coherence_preservation_permille)
            {
                return Err(RsfqCoprocessorError::InvalidCoherencePreservation {
                    fidelity: entry.coherence_preservation_permille,
                    min: MIN_RSFQ_COHERENCE_PRESERVATION_PERMILLE,
                    max: MAX_RSFQ_COHERENCE_PRESERVATION_PERMILLE,
                });
            }

            total_clock += entry.clock_frequency_mhz as u64;
            total_energy += entry.switching_energy_zj as u64;
            total_ber += entry.bit_error_rate_log10 as u64;
            total_coherence += entry.coherence_preservation_permille as u64;

            combined_telemetry.extend_from_slice(&entry.gate_index.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.clock_frequency_mhz.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.switching_energy_zj.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.bit_error_rate_log10.to_le_bytes());
            combined_telemetry
                .extend_from_slice(&entry.coherence_preservation_permille.to_le_bytes());
        }

        let digest = blake3_hash(&combined_telemetry);
        let mean_clock = (total_clock / count as u64) as u32;
        let mean_energy = (total_energy / count as u64) as u32;
        let mean_ber = (total_ber / count as u64) as u32;
        let mean_coherence = (total_coherence / count as u64) as u32;

        self.mean_clock_mhz = mean_clock;
        self.mean_energy_zj = mean_energy;
        self.mean_ber_log10 = mean_ber;
        self.mean_coherence_permille = mean_coherence;
        self.operating_temp_mk = operating_temp_mk;
        self.telemetry_digest = digest;
        self.lifecycle_step = 2;

        Ok((digest, mean_clock, mean_energy, mean_ber, mean_coherence))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_coprocessor_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<(RsfqCoprocessorDescriptor, [u8; RSFQ_COPROCESSOR_WIRE_LEN]), RsfqCoprocessorError>
    {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(RsfqCoprocessorError::StepOutOfSequence {
                expected_step: 2,
                actual_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(RsfqCoprocessorError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(RsfqCoprocessorError::IdenticalEndpoints);
        }

        self.current_epoch = target_epoch;
        self.tx_master_hgei = *tx_master_hgei;
        self.rx_target_hgei = *rx_target_hgei;

        // Derive latched post-state root
        let mut state_buf = [0u8; 128];
        state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        state_buf[32..64].copy_from_slice(&self.telemetry_digest);
        state_buf[64..96].copy_from_slice(tx_master_hgei);
        state_buf[96..128].copy_from_slice(rx_target_hgei);
        let latched_post_state_root = blake3_hash(&state_buf);

        let execution_latency_ns = start.elapsed().as_nanos() as u64;

        let mut desc = RsfqCoprocessorDescriptor {
            magic: RSFQ_COPROCESSOR_MAGIC,
            version: RSFQ_COPROCESSOR_VERSION,
            flags: FLAG_ALL_RSFQ_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            gate_count: self.gate_count,
            clock_frequency_mhz: self.mean_clock_mhz,
            bias_margin_percent: self.mean_bias_margin_pct,
            switching_energy_zj: self.mean_energy_zj,
            bit_error_rate_log10: self.mean_ber_log10,
            operating_temp_mk: self.operating_temp_mk,
            coherence_preservation_permille: self.mean_coherence_permille,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            rsfq_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Compute and attach keyed BLAKE3 MAC
        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.lifecycle_step = 3;

        Ok((desc, wire))
    }

    /// Helper to execute the full 3-step lifecycle in one call.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_rsfq_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[RsfqGateCalibrationEntry],
        telemetry: &[RsfqSwitchingTelemetryEntry],
        operating_temp_mk: u32,
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(RsfqCoprocessorDescriptor, [u8; RSFQ_COPROCESSOR_WIRE_LEN]), RsfqCoprocessorError>
    {
        self.step1_calibrate_rsfq_gates(profile_id, calibrations)?;
        self.step2_measure_switching_dynamics(telemetry, operating_temp_mk)?;
        self.step3_latch_coprocessor_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_rsfq_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x52; // 'R'
    node[2] = 0x53; // 'S'
    node[3] = 0x46; // 'F'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<RsfqGateCalibrationEntry> {
        (0..16)
            .map(|i| RsfqGateCalibrationEntry {
                gate_index: i,
                critical_current_ua: 150 + (i % 10) * 10,
                normal_resistance_mohm: 1200 + (i % 10) * 50,
                bias_margin_percent: 25 + (i % 5),
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<RsfqSwitchingTelemetryEntry> {
        (0..16)
            .map(|i| RsfqSwitchingTelemetryEntry {
                gate_index: i,
                clock_frequency_mhz: 20_000 + (i % 10) * 1_000,
                switching_energy_zj: 120 + (i % 10) * 10,
                bit_error_rate_log10: 12 + (i % 4),
                coherence_preservation_permille: 980 + (i % 15),
            })
            .collect()
    }

    #[test]
    fn test_rsfq_full_lifecycle_and_wire_roundtrip() {
        let mut engine = RsfqCoprocessorEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = make_test_rsfq_node(0x11);
        let rx = make_test_rsfq_node(0x22);

        let (desc, wire) = engine
            .execute_full_rsfq_lifecycle(
                PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ,
                &calibrations,
                &telemetry,
                4_200, // 4.2 K liquid Helium
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, RSFQ_COPROCESSOR_MAGIC);
        assert_eq!(desc.version, RSFQ_COPROCESSOR_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_RSFQ_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.gate_count, 16);
        assert!(desc.clock_frequency_mhz >= 20_000);
        assert!(desc.bias_margin_percent >= 25);
        assert!(desc.switching_energy_zj >= 120);
        assert!(desc.bit_error_rate_log10 >= 12);
        assert_eq!(desc.operating_temp_mk, 4_200);
        assert!(desc.coherence_preservation_permille >= 980);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);

        let parsed = RsfqCoprocessorDescriptor::from_wire_bytes(&wire)
            .expect("Wire roundtrip deserialization must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_rsfq_bounds_and_validations() {
        let mut engine = RsfqCoprocessorEngine::new(5);

        // Unknown profile
        let cal = sample_calibrations();
        assert!(matches!(
            engine.step1_calibrate_rsfq_gates(999, &cal),
            Err(RsfqCoprocessorError::UnknownProfile(999))
        ));

        // Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_rsfq_gates(PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ, &[]),
            Err(RsfqCoprocessorError::EmptyCalibrationEntries)
        ));

        // Out of sequence
        let tel = sample_telemetry();
        assert!(matches!(
            engine.step2_measure_switching_dynamics(&tel, 4200),
            Err(RsfqCoprocessorError::StepOutOfSequence { .. })
        ));

        // Non-monotonic epoch
        let mut valid_engine = RsfqCoprocessorEngine::new(5);
        valid_engine
            .step1_calibrate_rsfq_gates(PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ, &cal)
            .unwrap();
        valid_engine
            .step2_measure_switching_dynamics(&tel, 4200)
            .unwrap();
        let tx = make_test_rsfq_node(1);
        let rx = make_test_rsfq_node(2);
        assert!(matches!(
            valid_engine.step3_latch_coprocessor_state(5, &tx, &rx),
            Err(RsfqCoprocessorError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_coprocessor_state(6, &tx, &tx),
            Err(RsfqCoprocessorError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_rsfq_16_point_tamper_matrix() {
        let mut engine = RsfqCoprocessorEngine::new(0);
        let cal = sample_calibrations();
        let tel = sample_telemetry();
        let tx = make_test_rsfq_node(0xAA);
        let rx = make_test_rsfq_node(0xBB);

        let (_desc, canonical_wire) = engine
            .execute_full_rsfq_lifecycle(
                PROFILE_NIOBIUM_ALUMINUM_OXIDE_JOSEPHSON_RSFQ,
                &cal,
                &tel,
                4200,
                1,
                &tx,
                &rx,
            )
            .unwrap();

        let tamper_indices: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            2,   // Point 2: Magic byte 2
            4,   // Point 3: Protocol version
            5,   // Point 4: Flags
            6,   // Point 5: Profile ID
            8,   // Point 6: Epoch
            12,  // Point 7: Gate count
            16,  // Point 8: Clock frequency
            20,  // Point 9: Bias margin
            24,  // Point 10: Switching energy
            28,  // Point 11: Bit-error rate
            32,  // Point 12: Operating temperature
            36,  // Point 13: Coherence preservation
            48,  // Point 14: TX master HGEI
            80,  // Point 15: RX target HGEI
            218, // Point 16: Keyed BLAKE3 MAC
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x55;
            let res = RsfqCoprocessorDescriptor::from_wire_bytes(&corrupted);
            assert!(
                res.is_err(),
                "Tampered wire at index {idx} must be rejected by integrity check"
            );
        }
    }
}
