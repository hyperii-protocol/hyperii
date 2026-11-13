#![forbid(unsafe_code)]
//! # Stage 169: Cavity Optomechanical Squeezed State Pumping & Multimode Entanglement Interface Engine
//!
//! Master Specification Chapter 3, 153, Table 13.4 (`CONF-151`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Provides verifiable cavity optomechanical squeezed state pumping, radiation pressure sideband
//! cooling, and macroscopic mechanical oscillator quantum state entanglement routing across distributed
//! cryogenic and room-temperature quantum network relays. Enforces silicon-nitride membrane-in-the-middle,
//! phononic crystal nanobeam, bulk acoustic wave (BAW), and aluminum-nitride piezoelectric profiles,
//! optomechanical coupling rate ($g_0/2\pi \in 1..=10{,}000\text{ kHz}$), cooperativity ($C \in 10..=100{,}000$),
//! nullifier squeezing ($100..=2{,}500\text{ centi-dB}$ = $1.00..=25.00\text{ dB}$ below zero-point fluctuations),
//! operating temperatures ($10..=300{,}000\text{ mK}$), strictly monotonic epoch progression, and canonical
//! 240-byte wire descriptors (`HOSP`) authenticated under domain `HYPERII-V3-OPTOMECHANICAL-SQUEEZED-PUMPING-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 169 Cavity Optomechanical Squeezed Pumping.
pub const DOMAIN_OPTOMECHANICAL_SQUEEZED_PUMPING_STR: &str =
    "HYPERII-V3-OPTOMECHANICAL-SQUEEZED-PUMPING-V1";

/// Domain separation byte slice.
pub const DOMAIN_OPTOMECHANICAL_SQUEEZED_PUMPING: &[u8] =
    b"HYPERII-V3-OPTOMECHANICAL-SQUEEZED-PUMPING-V1";

/// 4-byte wire magic header bytes `HOSP` (`[0x48, 0x4F, 0x53, 0x50]`).
pub const CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC: [u8; 4] = [0x48, 0x4F, 0x53, 0x50];

/// Canonical wire length for `CavityOptomechanicalSqueezedPumpingDescriptor` (240 bytes).
pub const CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN: usize = 240;

/// Wire protocol version (`1`).
pub const CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: High-Q Silicon-Nitride Membrane-in-the-Middle Fabry-Pérot Cavity.
pub const PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE: u16 = 1;

/// Profile 2: 1D Phononic Crystal Nanobeam Optomechanical Cavity.
pub const PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS: u16 = 2;

/// Profile 3: Cryogenic Quartz High-Overtone Bulk Acoustic Resonator (HBAR).
pub const PROFILE_CRYOGENIC_QUARTZ_BULK_ACOUSTIC_WAVE_BAW: u16 = 3;

/// Profile 4: Aluminum-Nitride (AlN) Piezoelectric Integrated Optomechanical Circuit.
pub const PROFILE_ALUMINUM_NITRIDE_PIEZO_OPTOMECHANICAL_CIRCUIT: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Optomechanical cavity pump lasers and mechanical modes calibrated.
pub const FLAG_OPTOMECHANICAL_PUMPING_CALIBRATED: u8 = 0x01;

/// Step 2: Cooperativity, phonon squeezing level, and operating temperature measured.
pub const FLAG_OPTOMECHANICAL_PHONON_SQUEEZING_MEASURED: u8 = 0x02;

/// Step 3: Optomechanical post-state root latched with monotonic epoch progression.
pub const FLAG_OPTOMECHANICAL_SQUEEZED_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_OPTOMECHANICAL_SQUEEZED_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES: u8 =
    FLAG_OPTOMECHANICAL_PUMPING_CALIBRATED
        | FLAG_OPTOMECHANICAL_PHONON_SQUEEZING_MEASURED
        | FLAG_OPTOMECHANICAL_SQUEEZED_STATE_LATCHED
        | FLAG_OPTOMECHANICAL_SQUEEZED_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated optical/acoustic modes (1).
pub const MIN_CAVITY_OPTOMECHANICAL_MODES: u32 = 1;
/// Maximum evaluated optical/acoustic modes (4096).
pub const MAX_CAVITY_OPTOMECHANICAL_MODES: u32 = 4096;

/// Minimum optical pump carrier frequency in GHz (100 GHz).
pub const MIN_OPTICAL_PUMP_FREQ_GHZ: u32 = 100;
/// Maximum optical pump carrier frequency in GHz (500,000 GHz = 500 THz).
pub const MAX_OPTICAL_PUMP_FREQ_GHZ: u32 = 500_000;

/// Minimum mechanical resonance frequency in MHz (1 MHz).
pub const MIN_MECHANICAL_RESONANCE_MHZ: u32 = 1;
/// Maximum mechanical resonance frequency in MHz (20,000 MHz = 20 GHz).
pub const MAX_MECHANICAL_RESONANCE_MHZ: u32 = 20_000;

/// Minimum single-photon optomechanical coupling rate g0 in kHz (1 kHz).
pub const MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ: u32 = 1;
/// Maximum single-photon optomechanical coupling rate g0 in kHz (10,000 kHz = 10 MHz).
pub const MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ: u32 = 10_000;

/// Minimum optomechanical cooperativity parameter C (10).
pub const MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY: u32 = 10;
/// Maximum optomechanical cooperativity parameter C (100,000).
pub const MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY: u32 = 100_000;

/// Minimum phonon squeezing level in centi-dB below zero-point fluctuations (100 = 1.00 dB).
pub const MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB: u32 = 100;
/// Maximum phonon squeezing level in centi-dB below zero-point fluctuations (2,500 = 25.00 dB).
pub const MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB: u32 = 2_500;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_CAVITY_OPTOMECHANICAL_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (300,000 mK = 300 K).
pub const MAX_CAVITY_OPTOMECHANICAL_TEMP_MK: u32 = 300_000;

/// Minimum optomechanical entanglement fidelity in permille (800 = 80.0%).
pub const MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 800;
/// Maximum optomechanical entanglement fidelity in permille (999 = 99.9%).
pub const MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual optomechanical cavity mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavityOptomechanicalModeCalibrationEntry {
    /// Mode channel index (0..=4095).
    pub mode_index: u32,
    /// Optical pump laser frequency in GHz.
    pub pump_frequency_ghz: u32,
    /// Mechanical resonator frequency in MHz.
    pub mechanical_resonance_mhz: u32,
    /// Single-photon optomechanical coupling rate g0 in kHz.
    pub optomechanical_coupling_g0_khz: u32,
}

/// Telemetry measurement record for optomechanical squeezing and cooperativity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavityOptomechanicalSqueezingTelemetryEntry {
    /// Mode channel index.
    pub mode_index: u32,
    /// Optomechanical cooperativity parameter C.
    pub cooperativity_c: u32,
    /// Squeezed phonon noise level in centi-dB below vacuum.
    pub squeezing_level_centidb: u32,
    /// Operating ambient temperature in mK.
    pub operating_temp_mk: u32,
    /// Optomechanical state entanglement fidelity in permille.
    pub entanglement_fidelity_permille: u32,
}

/// Output of step 2 squeezing telemetry: (telemetry_digest, mean_cooperativity, mean_squeezing, mean_temp, mean_fidelity).
pub type CavityOptomechanicalSqueezingOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 169 Cavity Optomechanical Squeezed Pumping Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavityOptomechanicalSqueezedPumpingDescriptor {
    /// Magic header bytes (`HOSP` = `[0x48, 0x4F, 0x53, 0x50]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected optomechanical profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated mode count (1..=4096).
    pub mode_count: u32,
    /// Mean optical pump frequency in GHz.
    pub pump_frequency_ghz: u32,
    /// Mean single-photon optomechanical coupling rate in kHz.
    pub optomechanical_coupling_g0_khz: u32,
    /// Mean optomechanical cooperativity parameter C.
    pub cooperativity_c: u32,
    /// Mean phonon squeezing level in centi-dB.
    pub squeezing_level_centidb: u32,
    /// Mean operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean optomechanical entanglement fidelity in permille.
    pub entanglement_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all mode calibration records (32 bytes).
    pub optomechanical_merkle_root: [u8; 32],
    /// Telemetry digest over squeezing and cooperativity measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after optomechanical transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<CavityOptomechanicalSqueezedPumpingDescriptor>()
        == CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN,
    "CavityOptomechanicalSqueezedPumpingDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 169 Cavity Optomechanical Squeezed Pumping operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CavityOptomechanicalError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HOSP`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Mode count was outside permissible bounds.
    InvalidModeCount { count: u32, min: u32, max: u32 },
    /// Pump frequency was outside permissible bounds.
    InvalidPumpFrequency { freq_ghz: u32, min: u32, max: u32 },
    /// Mechanical resonance frequency was outside permissible bounds.
    InvalidMechanicalResonance { freq_mhz: u32, min: u32, max: u32 },
    /// Single-photon coupling g0 was outside permissible bounds.
    InvalidCouplingRate { rate_khz: u32, min: u32, max: u32 },
    /// Optomechanical cooperativity C was outside permissible bounds.
    InvalidCooperativity {
        cooperativity: u32,
        min: u32,
        max: u32,
    },
    /// Squeezing level was outside permissible bounds.
    InvalidSqueezingLevel {
        squeezing_centidb: u32,
        min: u32,
        max: u32,
    },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Entanglement fidelity was outside permissible bounds.
    InvalidEntanglementFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Transmitter and receiver share identical HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms budget.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
    /// Lifecycle state flags were incomplete.
    IncompleteLifecycleFlags(u8),
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
}

impl fmt::Display for CavityOptomechanicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HOSP)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown optomechanical profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidModeCount { count, min, max } => {
                write!(
                    f,
                    "Invalid mode count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidPumpFrequency { freq_ghz, min, max } => {
                write!(
                    f,
                    "Invalid pump frequency: {} GHz (valid: {}..={})",
                    freq_ghz, min, max
                )
            }
            Self::InvalidMechanicalResonance { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid mechanical resonance: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidCouplingRate { rate_khz, min, max } => {
                write!(
                    f,
                    "Invalid coupling rate: {} kHz (valid: {}..={})",
                    rate_khz, min, max
                )
            }
            Self::InvalidCooperativity {
                cooperativity,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid cooperativity C: {} (valid: {}..={})",
                    cooperativity, min, max
                )
            }
            Self::InvalidSqueezingLevel {
                squeezing_centidb,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid squeezing level: {} centi-dB (valid: {}..={})",
                    squeezing_centidb, min, max
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidEntanglementFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid entanglement fidelity: {} permille (valid: {}..={})",
                    fidelity_permille, min, max
                )
            }
            Self::NonMonotonicEpoch { previous, offered } => {
                write!(
                    f,
                    "Non-monotonic epoch: offered {} <= previous {}",
                    offered, previous
                )
            }
            Self::EndpointCollision(hgei) => {
                write!(
                    f,
                    "Endpoint collision: Tx and Rx share HGEI {:02x?}",
                    &hgei[..8]
                )
            }
            Self::LatencyBudgetExceeded {
                latency_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {} ns > {} ns",
                    latency_ns, max_budget_ns
                )
            }
            Self::IncompleteLifecycleFlags(flags) => {
                write!(
                    f,
                    "Incomplete lifecycle flags: 0x{:02x} (expected 0x0F)",
                    flags
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for CavityOptomechanicalError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl CavityOptomechanicalSqueezedPumpingDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN] {
        let mut buf = [0u8; CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.mode_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pump_frequency_ghz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.optomechanical_coupling_g0_khz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cooperativity_c.to_le_bytes());
        buf[28..32].copy_from_slice(&self.squeezing_level_centidb.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.entanglement_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.optomechanical_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and strictly validates descriptor from 240-byte wire representation.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, CavityOptomechanicalError> {
        if bytes.len() != CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN {
            return Err(CavityOptomechanicalError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC {
            return Err(CavityOptomechanicalError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_VERSION {
            return Err(CavityOptomechanicalError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES
            != FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES
        {
            return Err(CavityOptomechanicalError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(CavityOptomechanicalError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let mode_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_CAVITY_OPTOMECHANICAL_MODES..=MAX_CAVITY_OPTOMECHANICAL_MODES)
            .contains(&mode_count)
        {
            return Err(CavityOptomechanicalError::InvalidModeCount {
                count: mode_count,
                min: MIN_CAVITY_OPTOMECHANICAL_MODES,
                max: MAX_CAVITY_OPTOMECHANICAL_MODES,
            });
        }

        let pump_frequency_ghz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OPTICAL_PUMP_FREQ_GHZ..=MAX_OPTICAL_PUMP_FREQ_GHZ).contains(&pump_frequency_ghz) {
            return Err(CavityOptomechanicalError::InvalidPumpFrequency {
                freq_ghz: pump_frequency_ghz,
                min: MIN_OPTICAL_PUMP_FREQ_GHZ,
                max: MAX_OPTICAL_PUMP_FREQ_GHZ,
            });
        }

        let optomechanical_coupling_g0_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ..=MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ)
            .contains(&optomechanical_coupling_g0_khz)
        {
            return Err(CavityOptomechanicalError::InvalidCouplingRate {
                rate_khz: optomechanical_coupling_g0_khz,
                min: MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ,
                max: MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ,
            });
        }

        let cooperativity_c = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY..=MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY)
            .contains(&cooperativity_c)
        {
            return Err(CavityOptomechanicalError::InvalidCooperativity {
                cooperativity: cooperativity_c,
                min: MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
                max: MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
            });
        }

        let squeezing_level_centidb =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB
            ..=MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB)
            .contains(&squeezing_level_centidb)
        {
            return Err(CavityOptomechanicalError::InvalidSqueezingLevel {
                squeezing_centidb: squeezing_level_centidb,
                min: MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB,
                max: MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_CAVITY_OPTOMECHANICAL_TEMP_MK..=MAX_CAVITY_OPTOMECHANICAL_TEMP_MK)
            .contains(&operating_temp_mk)
        {
            return Err(CavityOptomechanicalError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_CAVITY_OPTOMECHANICAL_TEMP_MK,
                max: MAX_CAVITY_OPTOMECHANICAL_TEMP_MK,
            });
        }

        let entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE
            ..=MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&entanglement_fidelity_permille)
        {
            return Err(CavityOptomechanicalError::InvalidEntanglementFidelity {
                fidelity_permille: entanglement_fidelity_permille,
                min: MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
                max: MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS {
            return Err(CavityOptomechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(CavityOptomechanicalError::EndpointCollision(tx_master_hgei));
        }

        let mut optomechanical_merkle_root = [0u8; 32];
        optomechanical_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(CavityOptomechanicalError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            mode_count,
            pump_frequency_ghz,
            optomechanical_coupling_g0_khz,
            cooperativity_c,
            squeezing_level_centidb,
            operating_temp_mk,
            entanglement_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            optomechanical_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 169 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 169 Cavity Optomechanical Squeezed Pumping Engine coordinator.
pub struct CavityOptomechanicalSqueezedPumpingEngine {
    mac_key: [u8; 32],
}

impl CavityOptomechanicalSqueezedPumpingEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_OPTOMECHANICAL_SQUEEZED_PUMPING_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate optomechanical modes, pump frequencies, mechanical resonances, and coupling rates.
    pub fn execute_step1_calibrate_pumping_modes(
        &self,
        profile_id: u16,
        calibrations: &[CavityOptomechanicalModeCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), CavityOptomechanicalError> {
        if !(1..=4).contains(&profile_id) {
            return Err(CavityOptomechanicalError::UnknownProfile(profile_id));
        }
        if calibrations.is_empty() {
            return Err(CavityOptomechanicalError::EmptyCalibrationEntries);
        }
        let mode_count = calibrations.len() as u32;
        if !(MIN_CAVITY_OPTOMECHANICAL_MODES..=MAX_CAVITY_OPTOMECHANICAL_MODES)
            .contains(&mode_count)
        {
            return Err(CavityOptomechanicalError::InvalidModeCount {
                count: mode_count,
                min: MIN_CAVITY_OPTOMECHANICAL_MODES,
                max: MAX_CAVITY_OPTOMECHANICAL_MODES,
            });
        }

        let mut sum_pump_freq = 0u64;
        let mut sum_coupling_g0 = 0u64;

        for entry in calibrations {
            if !(MIN_OPTICAL_PUMP_FREQ_GHZ..=MAX_OPTICAL_PUMP_FREQ_GHZ)
                .contains(&entry.pump_frequency_ghz)
            {
                return Err(CavityOptomechanicalError::InvalidPumpFrequency {
                    freq_ghz: entry.pump_frequency_ghz,
                    min: MIN_OPTICAL_PUMP_FREQ_GHZ,
                    max: MAX_OPTICAL_PUMP_FREQ_GHZ,
                });
            }
            if !(MIN_MECHANICAL_RESONANCE_MHZ..=MAX_MECHANICAL_RESONANCE_MHZ)
                .contains(&entry.mechanical_resonance_mhz)
            {
                return Err(CavityOptomechanicalError::InvalidMechanicalResonance {
                    freq_mhz: entry.mechanical_resonance_mhz,
                    min: MIN_MECHANICAL_RESONANCE_MHZ,
                    max: MAX_MECHANICAL_RESONANCE_MHZ,
                });
            }
            if !(MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ
                ..=MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ)
                .contains(&entry.optomechanical_coupling_g0_khz)
            {
                return Err(CavityOptomechanicalError::InvalidCouplingRate {
                    rate_khz: entry.optomechanical_coupling_g0_khz,
                    min: MIN_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ,
                    max: MAX_CAVITY_OPTOMECHANICAL_COUPLING_G0_KHZ,
                });
            }

            sum_pump_freq += entry.pump_frequency_ghz as u64;
            sum_coupling_g0 += entry.optomechanical_coupling_g0_khz as u64;
        }

        let mean_pump_freq = (sum_pump_freq / mode_count as u64) as u32;
        let mean_coupling_g0 = (sum_coupling_g0 / mode_count as u64) as u32;

        let merkle_root = compute_calibration_merkle_root(calibrations);

        Ok((merkle_root, mode_count, mean_pump_freq, mean_coupling_g0))
    }

    /// Step 2: Measure optomechanical cooperativity, phonon squeezing level, operating temp, and entanglement fidelity.
    pub fn execute_step2_measure_squeezing_and_entanglement(
        &self,
        telemetry: &[CavityOptomechanicalSqueezingTelemetryEntry],
    ) -> Result<CavityOptomechanicalSqueezingOutput, CavityOptomechanicalError> {
        if telemetry.is_empty() {
            return Err(CavityOptomechanicalError::EmptyTelemetryEntries);
        }

        let mut sum_cooperativity = 0u64;
        let mut sum_squeezing = 0u64;
        let mut sum_temp = 0u64;
        let mut sum_fidelity = 0u64;
        let count = telemetry.len() as u64;

        for reading in telemetry {
            if !(MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY..=MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY)
                .contains(&reading.cooperativity_c)
            {
                return Err(CavityOptomechanicalError::InvalidCooperativity {
                    cooperativity: reading.cooperativity_c,
                    min: MIN_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
                    max: MAX_CAVITY_OPTOMECHANICAL_COOPERATIVITY,
                });
            }
            if !(MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB
                ..=MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB)
                .contains(&reading.squeezing_level_centidb)
            {
                return Err(CavityOptomechanicalError::InvalidSqueezingLevel {
                    squeezing_centidb: reading.squeezing_level_centidb,
                    min: MIN_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB,
                    max: MAX_CAVITY_OPTOMECHANICAL_SQUEEZING_CENTIDB,
                });
            }
            if !(MIN_CAVITY_OPTOMECHANICAL_TEMP_MK..=MAX_CAVITY_OPTOMECHANICAL_TEMP_MK)
                .contains(&reading.operating_temp_mk)
            {
                return Err(CavityOptomechanicalError::InvalidTemperature {
                    temp_mk: reading.operating_temp_mk,
                    min: MIN_CAVITY_OPTOMECHANICAL_TEMP_MK,
                    max: MAX_CAVITY_OPTOMECHANICAL_TEMP_MK,
                });
            }
            if !(MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE
                ..=MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE)
                .contains(&reading.entanglement_fidelity_permille)
            {
                return Err(CavityOptomechanicalError::InvalidEntanglementFidelity {
                    fidelity_permille: reading.entanglement_fidelity_permille,
                    min: MIN_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
                    max: MAX_OPTOMECHANICAL_ENTANGLEMENT_FIDELITY_PERMILLE,
                });
            }

            sum_cooperativity += reading.cooperativity_c as u64;
            sum_squeezing += reading.squeezing_level_centidb as u64;
            sum_temp += reading.operating_temp_mk as u64;
            sum_fidelity += reading.entanglement_fidelity_permille as u64;
        }

        let mean_cooperativity = (sum_cooperativity / count) as u32;
        let mean_squeezing = (sum_squeezing / count) as u32;
        let mean_temp = (sum_temp / count) as u32;
        let mean_fidelity = (sum_fidelity / count) as u32;

        let telemetry_digest = compute_telemetry_digest(telemetry);

        Ok((
            telemetry_digest,
            mean_cooperativity,
            mean_squeezing,
            mean_temp,
            mean_fidelity,
        ))
    }

    /// Step 3: Latch post-state root, verify monotonic epoch progression, and seal canonical 240-byte wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_optomechanical_state(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        mode_count: u32,
        pump_frequency_ghz: u32,
        optomechanical_coupling_g0_khz: u32,
        cooperativity_c: u32,
        squeezing_level_centidb: u32,
        operating_temp_mk: u32,
        entanglement_fidelity_permille: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        optomechanical_merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        execution_latency_ns: u64,
    ) -> Result<CavityOptomechanicalSqueezedPumpingDescriptor, CavityOptomechanicalError> {
        if offered_epoch <= previous_epoch {
            return Err(CavityOptomechanicalError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(CavityOptomechanicalError::EndpointCollision(*tx_master));
        }
        if execution_latency_ns > MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS {
            return Err(CavityOptomechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_OPTOMECHANICAL_PUMPING_LATENCY_NS,
            });
        }

        let mut state_buf = [0u8; 196];
        state_buf[0..32].copy_from_slice(DOMAIN_OPTOMECHANICAL_SQUEEZED_PUMPING.split_at(32).0);
        state_buf[32..64].copy_from_slice(previous_state_root);
        state_buf[64..96].copy_from_slice(optomechanical_merkle_root);
        state_buf[96..128].copy_from_slice(telemetry_digest);
        state_buf[128..132].copy_from_slice(&offered_epoch.to_le_bytes());
        state_buf[132..164].copy_from_slice(tx_master);
        state_buf[164..196].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&state_buf);

        let mut desc = CavityOptomechanicalSqueezedPumpingDescriptor {
            magic: CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC,
            version: CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_VERSION,
            flags: FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES,
            profile_id,
            epoch: offered_epoch,
            mode_count,
            pump_frequency_ghz,
            optomechanical_coupling_g0_khz,
            cooperativity_c,
            squeezing_level_centidb,
            operating_temp_mk,
            entanglement_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            optomechanical_merkle_root: *optomechanical_merkle_root,
            telemetry_digest: *telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_wire = desc.to_bytes();
        let mac = blake3_keyed_hash(&self.mac_key, &raw_wire[0..208]);
        desc.keyed_blake3_mac = mac;

        Ok(desc)
    }

    /// Executes the full 3-step optomechanical lifecycle end-to-end.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_optomechanical_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        calibrations: &[CavityOptomechanicalModeCalibrationEntry],
        telemetry: &[CavityOptomechanicalSqueezingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<CavityOptomechanicalSqueezedPumpingDescriptor, CavityOptomechanicalError> {
        let t0 = Instant::now();

        let (merkle_root, mode_count, pump_freq, coupling_g0) =
            self.execute_step1_calibrate_pumping_modes(profile_id, calibrations)?;

        let (telem_digest, cooperativity_c, squeezing, temp, fidelity) =
            self.execute_step2_measure_squeezing_and_entanglement(telemetry)?;

        let latency_ns = t0.elapsed().as_nanos() as u64;

        self.execute_step3_latch_optomechanical_state(
            previous_epoch,
            offered_epoch,
            profile_id,
            mode_count,
            pump_freq,
            coupling_g0,
            cooperativity_c,
            squeezing,
            temp,
            fidelity,
            tx_master,
            rx_target,
            &merkle_root,
            &telem_digest,
            previous_state_root,
            latency_ns,
        )
    }
}

// ============================================================================
// INTERNAL CRYPTOGRAPHIC HELPERS
// ============================================================================

fn compute_calibration_merkle_root(
    entries: &[CavityOptomechanicalModeCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 20];
            leaf_buf[0..4].copy_from_slice(&entry.mode_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.pump_frequency_ghz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.mechanical_resonance_mhz.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.optomechanical_coupling_g0_khz.to_le_bytes());
            leaf_buf[16..20].copy_from_slice(&[0x4F, 0x53, 0x50, 0x01]);
            blake3_hash(&leaf_buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut parent_buf = [0u8; 64];
                parent_buf[0..32].copy_from_slice(&chunk[0]);
                parent_buf[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&parent_buf));
            } else {
                let mut parent_buf = [0u8; 64];
                parent_buf[0..32].copy_from_slice(&chunk[0]);
                parent_buf[32..64].copy_from_slice(&chunk[0]);
                next_level.push(blake3_hash(&parent_buf));
            }
        }
        current_hashes = next_level;
    }

    current_hashes[0]
}

fn compute_telemetry_digest(telemetry: &[CavityOptomechanicalSqueezingTelemetryEntry]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(telemetry.len() * 20);
    for item in telemetry {
        buf.extend_from_slice(&item.mode_index.to_le_bytes());
        buf.extend_from_slice(&item.cooperativity_c.to_le_bytes());
        buf.extend_from_slice(&item.squeezing_level_centidb.to_le_bytes());
        buf.extend_from_slice(&item.operating_temp_mk.to_le_bytes());
        buf.extend_from_slice(&item.entanglement_fidelity_permille.to_le_bytes());
    }
    blake3_hash(&buf)
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_optomechanical_squeezed_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x4F; // 'O'
    node[2] = 0x53; // 'S'
    node[3] = 0x50; // 'P'
    node
}

// ============================================================================
// UNIT TESTS (3 in-file tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<CavityOptomechanicalModeCalibrationEntry> {
        (0..count)
            .map(|i| CavityOptomechanicalModeCalibrationEntry {
                mode_index: i as u32,
                pump_frequency_ghz: 193_400 + ((i as u32 % 20) * 100),
                mechanical_resonance_mhz: 50 + ((i as u32 % 10) * 5),
                optomechanical_coupling_g0_khz: 850 + ((i as u32 % 15) * 20),
            })
            .collect()
    }

    fn sample_telemetry(count: usize) -> Vec<CavityOptomechanicalSqueezingTelemetryEntry> {
        (0..count)
            .map(|i| CavityOptomechanicalSqueezingTelemetryEntry {
                mode_index: i as u32,
                cooperativity_c: 120 + ((i as u32 % 20) * 5),
                squeezing_level_centidb: 850 + ((i as u32 % 15) * 20),
                operating_temp_mk: 20 + (i as u32 % 10),
                entanglement_fidelity_permille: 950 + (i as u32 % 20),
            })
            .collect()
    }

    #[test]
    fn test_cavity_optomechanical_pumping_lifecycle_and_wire_roundtrip() {
        let seed = [0x7Au8; 32];
        let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
        let master = make_test_optomechanical_squeezed_node(0x11);
        let target = make_test_optomechanical_squeezed_node(0x22);
        let prev_root = [0x33u8; 32];

        let cals = sample_calibrations(16);
        let readings = sample_telemetry(16);

        let desc = engine
            .execute_full_optomechanical_lifecycle(
                0,
                1,
                PROFILE_SILICON_NITRIDE_MEMBRANE_IN_THE_MIDDLE,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.flags, FLAG_ALL_OPTOMECHANICAL_SQUEEZED_PUMPING_STAGES);
        assert_eq!(desc.mode_count, 16);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), CAVITY_OPTOMECHANICAL_SQUEEZED_PUMPING_WIRE_LEN);

        let decoded =
            CavityOptomechanicalSqueezedPumpingDescriptor::from_bytes(&wire, engine.mac_key())
                .expect("Decoding must succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_cavity_optomechanical_pumping_bounds_and_validations() {
        let seed = [0x7Bu8; 32];
        let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
        let master = make_test_optomechanical_squeezed_node(0x44);
        let target = make_test_optomechanical_squeezed_node(0x55);
        let prev_root = [0x66u8; 32];

        let cals = sample_calibrations(8);
        let readings = sample_telemetry(8);

        // Non-monotonic epoch rejection
        let err_epoch = engine.execute_full_optomechanical_lifecycle(
            2,
            2,
            PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS,
            &cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_epoch,
            Err(CavityOptomechanicalError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err_collision = engine.execute_full_optomechanical_lifecycle(
            0,
            1,
            PROFILE_PHONONIC_CRYSTAL_NANOBEAM_OPTOMECHANICS,
            &cals,
            &readings,
            &master,
            &master,
            &prev_root,
        );
        assert!(matches!(
            err_collision,
            Err(CavityOptomechanicalError::EndpointCollision(_))
        ));

        // Invalid profile rejection
        let err_prof = engine.execute_full_optomechanical_lifecycle(
            0, 1, 99, &cals, &readings, &master, &target, &prev_root,
        );
        assert!(matches!(
            err_prof,
            Err(CavityOptomechanicalError::UnknownProfile(99))
        ));
    }

    #[test]
    fn test_cavity_optomechanical_pumping_16_point_tamper_matrix() {
        let seed = [0x7Cu8; 32];
        let engine = CavityOptomechanicalSqueezedPumpingEngine::new(&seed);
        let master = make_test_optomechanical_squeezed_node(0x77);
        let target = make_test_optomechanical_squeezed_node(0x88);
        let prev_root = [0x99u8; 32];

        let cals = sample_calibrations(12);
        let readings = sample_telemetry(12);

        let desc = engine
            .execute_full_optomechanical_lifecycle(
                0,
                1,
                PROFILE_CRYOGENIC_QUARTZ_BULK_ACOUSTIC_WAVE_BAW,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let wire = desc.to_bytes();

        let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 208];
        assert_eq!(tamper_offsets.len(), 16);

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;
            let res = CavityOptomechanicalSqueezedPumpingDescriptor::from_bytes(
                &tampered,
                engine.mac_key(),
            );
            assert!(
                res.is_err(),
                "Tamper at byte offset {} must be rejected",
                offset
            );
        }
    }
}
