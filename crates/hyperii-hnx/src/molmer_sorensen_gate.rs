#![forbid(unsafe_code)]
//! # Stage 174: Trapped-Ion Surface-Electrode Paul Trap & Coherent Phonon-Mediated Mølmer-Sørensen Entanglement Gate Mesh Engine
//!
//! Master Specification Chapter 3, 158, Table 13.9 (`CONF-156`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).
//!
//! Provides verifiable micro-fabricated surface-electrode Paul trap geometry profiling, quantized
//! vibrational phonon mode calibration, and bichromatic laser-driven Mølmer-Sørensen (MS) entangling
//! quantum logic gates across distributed ion trap quantum computing nodes and quantum network repeaters.
//! Enforces Calcium-40 ($^{40}\text{Ca}^+$), Ytterbium-171 ($^{171}\text{Yb}^+$), Beryllium-9 ($^9\text{Be}^+$),
//! and Barium-133 ($^{133}\text{Ba}^+$) profiles, secular motional frequencies ($100..=50{,}000\text{ kHz}$ = $0.1..=50.0\text{ MHz}$),
//! Lamb-Dicke parameter ($\eta \in 10..=300\text{ permille}$ = $0.01..=0.30$), gate duration ($1..=500\text{ }\mu\text{s}$),
//! anomalous heating rate ($\le 2{,}000\text{ quanta/s}$), trap temperatures ($10..=300{,}000\text{ mK}$),
//! two-qubit entanglement fidelity ($900..=999\text{ permille}$ = $90.0..=99.9\%$), strictly monotonic
//! epoch progression, and canonical 240-byte wire descriptors (`HMOL`) authenticated under domain
//! `HYPERII-V3-MOLMER-SORENSEN-GATE-MESH-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 174 Mølmer-Sørensen Gate Engine.
pub const DOMAIN_MOLMER_SORENSEN_GATE_STR: &str = "HYPERII-V3-MOLMER-SORENSEN-GATE-MESH-V1";

/// Domain separation byte slice.
pub const DOMAIN_MOLMER_SORENSEN_GATE: &[u8] = b"HYPERII-V3-MOLMER-SORENSEN-GATE-MESH-V1";

/// 4-byte wire magic header bytes `HMOL` (`[0x48, 0x4D, 0x4F, 0x4C]`).
pub const MOLMER_SORENSEN_GATE_MAGIC: [u8; 4] = [0x48, 0x4D, 0x4F, 0x4C];

/// Canonical wire length for `MolmerSorensenGateDescriptor` (240 bytes).
pub const MOLMER_SORENSEN_GATE_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const MOLMER_SORENSEN_GATE_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Calcium-40 Surface-Electrode Paul Trap.
pub const PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP: u16 = 1;

/// Profile 2: Ytterbium-171 Hyperfine Clock Qubit Cryogenic Trap.
pub const PROFILE_YTTERBIUM_171_HYPERFINE_CRYOGENIC_TRAP: u16 = 2;

/// Profile 3: Beryllium-9 Fast-Transport Shuttling Junction Mesh.
pub const PROFILE_BERYLLIUM_9_FAST_TRANSPORT_SHUTTLING_MESH: u16 = 3;

/// Profile 4: Barium-133 Optical Metrology & Quantum Network Trap.
pub const PROFILE_BARIUM_133_OPTICAL_CLOCK_METROLOGY_TRAP: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Trapped ion secular motional modes and Lamb-Dicke parameters calibrated.
pub const FLAG_MS_MOTIONAL_MODES_CALIBRATED: u8 = 0x01;

/// Step 2: Mølmer-Sørensen gate duration, heating rates, and fidelity measured.
pub const FLAG_MS_GATE_DYNAMICS_MEASURED: u8 = 0x02;

/// Step 3: Trapped ion entangling state root latched with monotonic epoch progression.
pub const FLAG_MS_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_MS_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_MS_STAGES: u8 = FLAG_MS_MOTIONAL_MODES_CALIBRATED
    | FLAG_MS_GATE_DYNAMICS_MEASURED
    | FLAG_MS_STATE_LATCHED
    | FLAG_MS_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated qubit pairs (1).
pub const MIN_MS_QUBIT_PAIRS: u32 = 1;
/// Maximum evaluated qubit pairs (4096).
pub const MAX_MS_QUBIT_PAIRS: u32 = 4096;

/// Minimum secular motional frequency in kHz (100 kHz = 0.1 MHz).
pub const MIN_MS_SECULAR_FREQ_KHZ: u32 = 100;
/// Maximum secular motional frequency in kHz (50,000 kHz = 50 MHz).
pub const MAX_MS_SECULAR_FREQ_KHZ: u32 = 50_000;

/// Minimum Lamb-Dicke parameter in permille (10 permille = 0.01).
pub const MIN_MS_LAMB_DICKE_PERMILLE: u32 = 10;
/// Maximum Lamb-Dicke parameter in permille (300 permille = 0.30).
pub const MAX_MS_LAMB_DICKE_PERMILLE: u32 = 300;

/// Minimum Mølmer-Sørensen gate duration in microseconds (1 µs).
pub const MIN_MS_GATE_DURATION_US: u32 = 1;
/// Maximum Mølmer-Sørensen gate duration in microseconds (500 µs).
pub const MAX_MS_GATE_DURATION_US: u32 = 500;

/// Maximum anomalous motional heating rate in quanta per second (2,000 quanta/s).
pub const MAX_MS_HEATING_RATE_QUANTA_S: u32 = 2_000;

/// Minimum trap temperature in mK (10 mK).
pub const MIN_MS_TRAP_TEMP_MK: u32 = 10;
/// Maximum trap temperature in mK (300,000 mK = 300 K).
pub const MAX_MS_TRAP_TEMP_MK: u32 = 300_000;

/// Minimum two-qubit entanglement fidelity in permille (900 = 90.0%).
pub const MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 900;
/// Maximum two-qubit entanglement fidelity in permille (999 = 99.9%).
pub const MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_MS_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual trapped ion qubit pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MolmerSorensenQubitCalibrationEntry {
    /// Qubit pair index (0..=4095).
    pub qubit_pair_index: u32,
    /// Center-of-mass secular motional frequency in kHz.
    pub secular_frequency_khz: u32,
    /// Lamb-Dicke coupling parameter in permille.
    pub lamb_dicke_parameter_permille: u32,
    /// Carrier Rabi transition frequency in kHz.
    pub carrier_rabi_frequency_khz: u32,
    /// Bichromatic Raman laser sideband detuning in kHz.
    pub sideband_detuning_khz: u32,
}

/// Telemetry measurement record for Mølmer-Sørensen entanglement gate dynamics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MolmerSorensenGateTelemetryEntry {
    /// Qubit pair index.
    pub qubit_pair_index: u32,
    /// Gate duration in microseconds.
    pub gate_duration_us: u32,
    /// Motional heating rate in quanta/second.
    pub motional_heating_rate_quanta_s: u32,
    /// Trap ambient temperature in mK.
    pub trap_temperature_mk: u32,
    /// Two-qubit Bell-state entanglement fidelity in permille.
    pub entanglement_fidelity_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_duration_us, mean_heating_quanta_s, mean_temp_mk, mean_fidelity).
pub type MolmerSorensenTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 174 Mølmer-Sørensen Gate Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MolmerSorensenGateDescriptor {
    /// Magic header bytes (`HMOL` = `[0x48, 0x4D, 0x4F, 0x4C]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected ion trap profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated qubit pair count (1..=4096).
    pub qubit_pair_count: u32,
    /// Mean secular motional frequency in kHz.
    pub secular_frequency_khz: u32,
    /// Mean Lamb-Dicke parameter in permille.
    pub lamb_dicke_parameter_permille: u32,
    /// Mean gate duration in microseconds.
    pub gate_duration_us: u32,
    /// Mean motional heating rate in quanta/second.
    pub motional_heating_rate_quanta_s: u32,
    /// Trap ambient operating temperature in mK.
    pub trap_temperature_mk: u32,
    /// Mean two-qubit entanglement fidelity in permille.
    pub entanglement_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all qubit pair calibration records (32 bytes).
    pub ms_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over gate dynamics and heating rate measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after Mølmer-Sørensen gate synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<MolmerSorensenGateDescriptor>() == MOLMER_SORENSEN_GATE_WIRE_LEN,
    "MolmerSorensenGateDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 174 Mølmer-Sørensen Gate operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MolmerSorensenError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HMOL`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Qubit pair count was outside permissible bounds.
    InvalidQubitPairCount { count: u32, min: u32, max: u32 },
    /// Secular frequency was outside permissible bounds.
    InvalidSecularFrequency { freq_khz: u32, min: u32, max: u32 },
    /// Lamb-Dicke parameter was outside permissible bounds.
    InvalidLambDickeParameter {
        param_permille: u32,
        min: u32,
        max: u32,
    },
    /// Gate duration was outside permissible bounds.
    InvalidGateDuration {
        duration_us: u32,
        min: u32,
        max: u32,
    },
    /// Heating rate exceeded maximum threshold.
    InvalidHeatingRate { rate_quanta_s: u32, max: u32 },
    /// Trap temperature was outside permissible bounds.
    InvalidTrapTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Entanglement fidelity was outside permissible bounds.
    InvalidEntanglementFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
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

impl fmt::Display for MolmerSorensenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid MS gate wire length: {len} (expected 240)")
            }
            Self::InvalidMagic(magic) => write!(f, "Invalid MS gate magic: {magic:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported MS gate version: {v}"),
            Self::UnknownProfile(p) => write!(f, "Unknown MS gate profile: {p}"),
            Self::EmptyCalibrationEntries => write!(f, "Empty MS gate calibration entries"),
            Self::EmptyTelemetryEntries => write!(f, "Empty MS gate telemetry entries"),
            Self::InvalidQubitPairCount { count, min, max } => {
                write!(f, "Qubit pair count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidSecularFrequency { freq_khz, min, max } => {
                write!(
                    f,
                    "Secular frequency {freq_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidLambDickeParameter {
                param_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Lamb-Dicke parameter {param_permille} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidGateDuration {
                duration_us,
                min,
                max,
            } => {
                write!(
                    f,
                    "Gate duration {duration_us} µs out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidHeatingRate { rate_quanta_s, max } => {
                write!(
                    f,
                    "Heating rate {rate_quanta_s} quanta/s exceeds maximum {max}"
                )
            }
            Self::InvalidTrapTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Trap temperature {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidEntanglementFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Entanglement fidelity {fidelity_permille} out of bounds [{min}..={max}]"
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

impl std::error::Error for MolmerSorensenError {}

// ============================================================================
// DESCRIPTOR IMPLEMENTATION
// ============================================================================

impl MolmerSorensenGateDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_MOLMER_SORENSEN_GATE_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serialize descriptor to canonical 240-byte wire representation.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; MOLMER_SORENSEN_GATE_WIRE_LEN] {
        let mut buf = [0u8; MOLMER_SORENSEN_GATE_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.qubit_pair_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.secular_frequency_khz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.lamb_dicke_parameter_permille.to_le_bytes());
        buf[24..28].copy_from_slice(&self.gate_duration_us.to_le_bytes());
        buf[28..32].copy_from_slice(&self.motional_heating_rate_quanta_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.trap_temperature_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.entanglement_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.ms_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserialize descriptor from canonical 240-byte wire representation and verify integrity.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, MolmerSorensenError> {
        if bytes.len() != MOLMER_SORENSEN_GATE_WIRE_LEN {
            return Err(MolmerSorensenError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MOLMER_SORENSEN_GATE_MAGIC {
            return Err(MolmerSorensenError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != MOLMER_SORENSEN_GATE_VERSION {
            return Err(MolmerSorensenError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(MolmerSorensenError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let qubit_pair_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MS_QUBIT_PAIRS..=MAX_MS_QUBIT_PAIRS).contains(&qubit_pair_count) {
            return Err(MolmerSorensenError::InvalidQubitPairCount {
                count: qubit_pair_count,
                min: MIN_MS_QUBIT_PAIRS,
                max: MAX_MS_QUBIT_PAIRS,
            });
        }

        let secular_frequency_khz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MS_SECULAR_FREQ_KHZ..=MAX_MS_SECULAR_FREQ_KHZ).contains(&secular_frequency_khz) {
            return Err(MolmerSorensenError::InvalidSecularFrequency {
                freq_khz: secular_frequency_khz,
                min: MIN_MS_SECULAR_FREQ_KHZ,
                max: MAX_MS_SECULAR_FREQ_KHZ,
            });
        }

        let lamb_dicke_parameter_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MS_LAMB_DICKE_PERMILLE..=MAX_MS_LAMB_DICKE_PERMILLE)
            .contains(&lamb_dicke_parameter_permille)
        {
            return Err(MolmerSorensenError::InvalidLambDickeParameter {
                param_permille: lamb_dicke_parameter_permille,
                min: MIN_MS_LAMB_DICKE_PERMILLE,
                max: MAX_MS_LAMB_DICKE_PERMILLE,
            });
        }

        let gate_duration_us = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MS_GATE_DURATION_US..=MAX_MS_GATE_DURATION_US).contains(&gate_duration_us) {
            return Err(MolmerSorensenError::InvalidGateDuration {
                duration_us: gate_duration_us,
                min: MIN_MS_GATE_DURATION_US,
                max: MAX_MS_GATE_DURATION_US,
            });
        }

        let motional_heating_rate_quanta_s =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if motional_heating_rate_quanta_s > MAX_MS_HEATING_RATE_QUANTA_S {
            return Err(MolmerSorensenError::InvalidHeatingRate {
                rate_quanta_s: motional_heating_rate_quanta_s,
                max: MAX_MS_HEATING_RATE_QUANTA_S,
            });
        }

        let trap_temperature_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MS_TRAP_TEMP_MK..=MAX_MS_TRAP_TEMP_MK).contains(&trap_temperature_mk) {
            return Err(MolmerSorensenError::InvalidTrapTemperature {
                temp_mk: trap_temperature_mk,
                min: MIN_MS_TRAP_TEMP_MK,
                max: MAX_MS_TRAP_TEMP_MK,
            });
        }

        let entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&entanglement_fidelity_permille)
        {
            return Err(MolmerSorensenError::InvalidEntanglementFidelity {
                fidelity_permille: entanglement_fidelity_permille,
                min: MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE,
                max: MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_MS_LATENCY_NS {
            return Err(MolmerSorensenError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_MS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(MolmerSorensenError::IdenticalEndpoints);
        }

        let mut ms_calibration_merkle_root = [0u8; 32];
        ms_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            qubit_pair_count,
            secular_frequency_khz,
            lamb_dicke_parameter_permille,
            gate_duration_us,
            motional_heating_rate_quanta_s,
            trap_temperature_mk,
            entanglement_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ms_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(MolmerSorensenError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 174 Mølmer-Sørensen Gate operations.
#[derive(Debug)]
pub struct MolmerSorensenGateEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    qubit_pair_count: u32,
    mean_secular_freq_khz: u32,
    mean_lamb_dicke_permille: u32,
    mean_gate_duration_us: u32,
    mean_heating_quanta_s: u32,
    mean_trap_temp_mk: u32,
    mean_entanglement_fidelity_permille: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    auth_key: [u8; 32],
}

impl MolmerSorensenGateEngine {
    /// Initialize a new Mølmer-Sørensen gate engine at given epoch.
    #[must_use]
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_step: 0,
            profile_id: 1,
            qubit_pair_count: 0,
            mean_secular_freq_khz: 0,
            mean_lamb_dicke_permille: 0,
            mean_gate_duration_us: 0,
            mean_heating_quanta_s: 0,
            mean_trap_temp_mk: 0,
            mean_entanglement_fidelity_permille: 0,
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

    /// Step 1: Calibrate ion trap motional modes, secular frequencies, and Lamb-Dicke parameters.
    pub fn step1_calibrate_motional_modes(
        &mut self,
        profile_id: u16,
        entries: &[MolmerSorensenQubitCalibrationEntry],
    ) -> Result<[u8; 32], MolmerSorensenError> {
        if !(1..=4).contains(&profile_id) {
            return Err(MolmerSorensenError::UnknownProfile(profile_id));
        }
        if entries.is_empty() {
            return Err(MolmerSorensenError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_MS_QUBIT_PAIRS..=MAX_MS_QUBIT_PAIRS).contains(&count) {
            return Err(MolmerSorensenError::InvalidQubitPairCount {
                count,
                min: MIN_MS_QUBIT_PAIRS,
                max: MAX_MS_QUBIT_PAIRS,
            });
        }

        let mut total_freq: u64 = 0;
        let mut total_ld: u64 = 0;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(entries.len());

        for entry in entries {
            if !(MIN_MS_SECULAR_FREQ_KHZ..=MAX_MS_SECULAR_FREQ_KHZ)
                .contains(&entry.secular_frequency_khz)
            {
                return Err(MolmerSorensenError::InvalidSecularFrequency {
                    freq_khz: entry.secular_frequency_khz,
                    min: MIN_MS_SECULAR_FREQ_KHZ,
                    max: MAX_MS_SECULAR_FREQ_KHZ,
                });
            }
            if !(MIN_MS_LAMB_DICKE_PERMILLE..=MAX_MS_LAMB_DICKE_PERMILLE)
                .contains(&entry.lamb_dicke_parameter_permille)
            {
                return Err(MolmerSorensenError::InvalidLambDickeParameter {
                    param_permille: entry.lamb_dicke_parameter_permille,
                    min: MIN_MS_LAMB_DICKE_PERMILLE,
                    max: MAX_MS_LAMB_DICKE_PERMILLE,
                });
            }

            total_freq += entry.secular_frequency_khz as u64;
            total_ld += entry.lamb_dicke_parameter_permille as u64;

            let mut leaf_buf = [0u8; 20];
            leaf_buf[0..4].copy_from_slice(&entry.qubit_pair_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.secular_frequency_khz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.lamb_dicke_parameter_permille.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.carrier_rabi_frequency_khz.to_le_bytes());
            leaf_buf[16..20].copy_from_slice(&entry.sideband_detuning_khz.to_le_bytes());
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
        self.qubit_pair_count = count;
        self.mean_secular_freq_khz = (total_freq / count as u64) as u32;
        self.mean_lamb_dicke_permille = (total_ld / count as u64) as u32;
        self.calibration_merkle_root = root;
        self.lifecycle_step = 1;

        Ok(root)
    }

    /// Step 2: Measure Mølmer-Sørensen gate duration, heating rates, and entanglement fidelity.
    pub fn step2_measure_gate_dynamics(
        &mut self,
        telemetry_entries: &[MolmerSorensenGateTelemetryEntry],
    ) -> Result<MolmerSorensenTelemetryOutput, MolmerSorensenError> {
        if self.lifecycle_step != 1 {
            return Err(MolmerSorensenError::StepOutOfSequence {
                expected_step: 1,
                actual_step: self.lifecycle_step,
            });
        }
        if telemetry_entries.is_empty() {
            return Err(MolmerSorensenError::EmptyTelemetryEntries);
        }

        let count = telemetry_entries.len() as u32;
        let mut total_duration: u64 = 0;
        let mut total_heating: u64 = 0;
        let mut total_temp: u64 = 0;
        let mut total_fidelity: u64 = 0;
        let mut combined_telemetry = Vec::with_capacity(telemetry_entries.len() * 20);

        for entry in telemetry_entries {
            if !(MIN_MS_GATE_DURATION_US..=MAX_MS_GATE_DURATION_US)
                .contains(&entry.gate_duration_us)
            {
                return Err(MolmerSorensenError::InvalidGateDuration {
                    duration_us: entry.gate_duration_us,
                    min: MIN_MS_GATE_DURATION_US,
                    max: MAX_MS_GATE_DURATION_US,
                });
            }
            if entry.motional_heating_rate_quanta_s > MAX_MS_HEATING_RATE_QUANTA_S {
                return Err(MolmerSorensenError::InvalidHeatingRate {
                    rate_quanta_s: entry.motional_heating_rate_quanta_s,
                    max: MAX_MS_HEATING_RATE_QUANTA_S,
                });
            }
            if !(MIN_MS_TRAP_TEMP_MK..=MAX_MS_TRAP_TEMP_MK).contains(&entry.trap_temperature_mk) {
                return Err(MolmerSorensenError::InvalidTrapTemperature {
                    temp_mk: entry.trap_temperature_mk,
                    min: MIN_MS_TRAP_TEMP_MK,
                    max: MAX_MS_TRAP_TEMP_MK,
                });
            }
            if !(MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE)
                .contains(&entry.entanglement_fidelity_permille)
            {
                return Err(MolmerSorensenError::InvalidEntanglementFidelity {
                    fidelity_permille: entry.entanglement_fidelity_permille,
                    min: MIN_MS_ENTANGLEMENT_FIDELITY_PERMILLE,
                    max: MAX_MS_ENTANGLEMENT_FIDELITY_PERMILLE,
                });
            }

            total_duration += entry.gate_duration_us as u64;
            total_heating += entry.motional_heating_rate_quanta_s as u64;
            total_temp += entry.trap_temperature_mk as u64;
            total_fidelity += entry.entanglement_fidelity_permille as u64;

            combined_telemetry.extend_from_slice(&entry.qubit_pair_index.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.gate_duration_us.to_le_bytes());
            combined_telemetry
                .extend_from_slice(&entry.motional_heating_rate_quanta_s.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.trap_temperature_mk.to_le_bytes());
            combined_telemetry
                .extend_from_slice(&entry.entanglement_fidelity_permille.to_le_bytes());
        }

        let digest = blake3_hash(&combined_telemetry);
        let mean_duration = (total_duration / count as u64) as u32;
        let mean_heating = (total_heating / count as u64) as u32;
        let mean_temp = (total_temp / count as u64) as u32;
        let mean_fidelity = (total_fidelity / count as u64) as u32;

        self.mean_gate_duration_us = mean_duration;
        self.mean_heating_quanta_s = mean_heating;
        self.mean_trap_temp_mk = mean_temp;
        self.mean_entanglement_fidelity_permille = mean_fidelity;
        self.telemetry_digest = digest;
        self.lifecycle_step = 2;

        Ok((
            digest,
            mean_duration,
            mean_heating,
            mean_temp,
            mean_fidelity,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_ms_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<
        (
            MolmerSorensenGateDescriptor,
            [u8; MOLMER_SORENSEN_GATE_WIRE_LEN],
        ),
        MolmerSorensenError,
    > {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(MolmerSorensenError::StepOutOfSequence {
                expected_step: 2,
                actual_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(MolmerSorensenError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(MolmerSorensenError::IdenticalEndpoints);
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

        let mut desc = MolmerSorensenGateDescriptor {
            magic: MOLMER_SORENSEN_GATE_MAGIC,
            version: MOLMER_SORENSEN_GATE_VERSION,
            flags: FLAG_ALL_MS_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            qubit_pair_count: self.qubit_pair_count,
            secular_frequency_khz: self.mean_secular_freq_khz,
            lamb_dicke_parameter_permille: self.mean_lamb_dicke_permille,
            gate_duration_us: self.mean_gate_duration_us,
            motional_heating_rate_quanta_s: self.mean_heating_quanta_s,
            trap_temperature_mk: self.mean_trap_temp_mk,
            entanglement_fidelity_permille: self.mean_entanglement_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ms_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_ms_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[MolmerSorensenQubitCalibrationEntry],
        telemetry: &[MolmerSorensenGateTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            MolmerSorensenGateDescriptor,
            [u8; MOLMER_SORENSEN_GATE_WIRE_LEN],
        ),
        MolmerSorensenError,
    > {
        self.step1_calibrate_motional_modes(profile_id, calibrations)?;
        self.step2_measure_gate_dynamics(telemetry)?;
        self.step3_latch_ms_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_molmer_sorensen_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x4D; // 'M'
    node[2] = 0x4F; // 'O'
    node[3] = 0x4C; // 'L'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<MolmerSorensenQubitCalibrationEntry> {
        (0..16)
            .map(|i| MolmerSorensenQubitCalibrationEntry {
                qubit_pair_index: i,
                secular_frequency_khz: 3_000 + (i % 10) * 100, // 3 MHz
                lamb_dicke_parameter_permille: 85 + (i % 5) * 5, // eta ~ 0.085
                carrier_rabi_frequency_khz: 250 + (i % 5) * 10,
                sideband_detuning_khz: 30 + (i % 5) * 2,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<MolmerSorensenGateTelemetryEntry> {
        (0..16)
            .map(|i| MolmerSorensenGateTelemetryEntry {
                qubit_pair_index: i,
                gate_duration_us: 45 + (i % 5) * 2,
                motional_heating_rate_quanta_s: 15 + (i % 10) * 5,
                trap_temperature_mk: 4_200, // Cryogenic 4.2 K trap
                entanglement_fidelity_permille: 985 + (i % 10),
            })
            .collect()
    }

    #[test]
    fn test_molmer_sorensen_full_lifecycle_and_wire_roundtrip() {
        let mut engine = MolmerSorensenGateEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = make_test_molmer_sorensen_node(0x11);
        let rx = make_test_molmer_sorensen_node(0x22);

        let (desc, wire) = engine
            .execute_full_ms_lifecycle(
                PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, MOLMER_SORENSEN_GATE_MAGIC);
        assert_eq!(desc.version, MOLMER_SORENSEN_GATE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MS_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.qubit_pair_count, 16);
        assert!(desc.secular_frequency_khz >= 3_000);
        assert!(desc.lamb_dicke_parameter_permille >= 85);
        assert!(desc.gate_duration_us >= 45);
        assert!(desc.motional_heating_rate_quanta_s <= 100);
        assert_eq!(desc.trap_temperature_mk, 4_200);
        assert!(desc.entanglement_fidelity_permille >= 985);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);

        let parsed = MolmerSorensenGateDescriptor::from_wire_bytes(&wire)
            .expect("Wire roundtrip deserialization must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_molmer_sorensen_bounds_and_validations() {
        let mut engine = MolmerSorensenGateEngine::new(5);

        // Unknown profile
        let cal = sample_calibrations();
        assert!(matches!(
            engine.step1_calibrate_motional_modes(999, &cal),
            Err(MolmerSorensenError::UnknownProfile(999))
        ));

        // Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_motional_modes(
                PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP,
                &[]
            ),
            Err(MolmerSorensenError::EmptyCalibrationEntries)
        ));

        // Out of sequence
        let tel = sample_telemetry();
        assert!(matches!(
            engine.step2_measure_gate_dynamics(&tel),
            Err(MolmerSorensenError::StepOutOfSequence { .. })
        ));

        // Non-monotonic epoch
        let mut valid_engine = MolmerSorensenGateEngine::new(5);
        valid_engine
            .step1_calibrate_motional_modes(PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP, &cal)
            .unwrap();
        valid_engine.step2_measure_gate_dynamics(&tel).unwrap();
        let tx = make_test_molmer_sorensen_node(1);
        let rx = make_test_molmer_sorensen_node(2);
        assert!(matches!(
            valid_engine.step3_latch_ms_state(5, &tx, &rx),
            Err(MolmerSorensenError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_ms_state(6, &tx, &tx),
            Err(MolmerSorensenError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_molmer_sorensen_16_point_tamper_matrix() {
        let mut engine = MolmerSorensenGateEngine::new(0);
        let cal = sample_calibrations();
        let tel = sample_telemetry();
        let tx = make_test_molmer_sorensen_node(0xAA);
        let rx = make_test_molmer_sorensen_node(0xBB);

        let (_desc, canonical_wire) = engine
            .execute_full_ms_lifecycle(
                PROFILE_CALCIUM_40_SURFACE_ELECTRODE_PAUL_TRAP,
                &cal,
                &tel,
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
            12,  // Point 7: Qubit pair count
            16,  // Point 8: Secular frequency
            20,  // Point 9: Lamb-Dicke parameter
            24,  // Point 10: Gate duration
            28,  // Point 11: Motional heating rate
            32,  // Point 12: Trap temperature
            36,  // Point 13: Entanglement fidelity
            48,  // Point 14: TX master HGEI
            80,  // Point 15: RX target HGEI
            216, // Point 16: Keyed BLAKE3 MAC
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x55;
            let res = MolmerSorensenGateDescriptor::from_wire_bytes(&corrupted);
            assert!(
                res.is_err(),
                "Tampered wire at index {idx} must be rejected by integrity check"
            );
        }
    }
}
