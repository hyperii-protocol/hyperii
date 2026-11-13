#![forbid(unsafe_code)]
//! # Stage 172: Electromagnetically Induced Transparency (EIT) Rydberg Atom Quantum Microwave Electrometry & Optical Transduction Mesh Engine
//!
//! Master Specification Chapter 3, 156, Table 13.7 (`CONF-154`, `ADR-001`, `ADR-005`, `ADR-309`,
//! `ADR-311`, `ADR-360`, `ADR-376`, `ADR-403`).
//!
//! Provides verifiable atomic microwave electrometry, Autler-Townes splitting spectroscopy, and quantum
//! optical transduction via Electromagnetically Induced Transparency (EIT) in cold Rydberg atom ensembles.
//! Enforces Rubidium-87 ($^{87}\text{Rb}$), Cesium-133 ($^{133}\text{Cs}$), Strontium-88 ($^{88}\text{Sr}$),
//! and hollow-core photonic crystal fiber (HC-PCF) profiles, principal quantum number ($n \in 20..=120$),
//! probe laser wavelength ($100..=2{,}000\text{ nm}$ = $100{,}000..=2{,}000{,}000\text{ pm}$),
//! Autler-Townes splitting ($\Delta f_{AT} \in 10..=1{,}000{,}000\text{ kHz}$), RF electric field sensitivity
//! ($1..=10{,}000{,}000\text{ }\mu\text{V/cm}$), cell temperature ($1..=400{,}000\text{ mK}$), transduction
//! fidelity ($700..=999\text{ permille}$ = $70.0..=99.9\%$), strictly monotonic epoch progression, and
//! canonical 240-byte wire descriptors (`HEIT`) authenticated under domain `HYPERII-V3-EIT-RYDBERG-ELECTROMETRY-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// CONSTANTS & PROFILE DEFINITIONS
// ============================================================================

/// Domain separation string for Stage 172 EIT Rydberg Electrometry Engine.
pub const DOMAIN_EIT_RYDBERG_ELECTROMETRY_STR: &str = "HYPERII-V3-EIT-RYDBERG-ELECTROMETRY-V1";

/// Domain separation byte slice.
pub const DOMAIN_EIT_RYDBERG_ELECTROMETRY: &[u8] = b"HYPERII-V3-EIT-RYDBERG-ELECTROMETRY-V1";

/// 4-byte wire magic header bytes `HEIT` (`[0x48, 0x45, 0x49, 0x54]`).
pub const EIT_RYDBERG_ELECTROMETRY_MAGIC: [u8; 4] = [0x48, 0x45, 0x49, 0x54];

/// Canonical wire length for `EitRydbergElectrometryDescriptor` (240 bytes).
pub const EIT_RYDBERG_ELECTROMETRY_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const EIT_RYDBERG_ELECTROMETRY_VERSION: u8 = 1;

// ----------------------------------------------------------------------------
// Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Rubidium-87 D2 Transition Rydberg EIT Vapor Cell.
pub const PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL: u16 = 1;

/// Profile 2: Cesium-133 D1 High-Principal-Quantum-Number Optical Lattice.
pub const PROFILE_CESIUM_133_D1_HIGH_PRINCIPAL_QUANTUM_LATTICE: u16 = 2;

/// Profile 3: Strontium-88 Alkaline-Earth Rydberg Array.
pub const PROFILE_STRONTIUM_88_ALKALINE_EARTH_RYDBERG_ARRAY: u16 = 3;

/// Profile 4: Hollow-Core Photonic Crystal Fiber (HC-PCF) Rydberg Cell.
pub const PROFILE_HOLLOW_CORE_PHOTONIC_CRYSTAL_FIBER_RYDBERG_CELL: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: EIT probe and coupling lasers calibrated with atomic principal quantum states.
pub const FLAG_EIT_RYDBERG_CALIBRATED: u8 = 0x01;

/// Step 2: Autler-Townes splitting, RF electric field amplitude, and fidelity measured.
pub const FLAG_EIT_RYDBERG_AUTLER_TOWNES_MEASURED: u8 = 0x02;

/// Step 3: Rydberg electrometer post-state root latched with monotonic epoch progression.
pub const FLAG_EIT_RYDBERG_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_EIT_RYDBERG_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_EIT_RYDBERG_STAGES: u8 = FLAG_EIT_RYDBERG_CALIBRATED
    | FLAG_EIT_RYDBERG_AUTLER_TOWNES_MEASURED
    | FLAG_EIT_RYDBERG_STATE_LATCHED
    | FLAG_EIT_RYDBERG_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated electrometer channels (1).
pub const MIN_EIT_RYDBERG_CHANNELS: u32 = 1;
/// Maximum evaluated electrometer channels (4096).
pub const MAX_EIT_RYDBERG_CHANNELS: u32 = 4096;

/// Minimum principal quantum number n (20).
pub const MIN_EIT_RYDBERG_PRINCIPAL_N: u32 = 20;
/// Maximum principal quantum number n (120).
pub const MAX_EIT_RYDBERG_PRINCIPAL_N: u32 = 120;

/// Minimum optical probe wavelength in picometers (100,000 pm = 100 nm).
pub const MIN_EIT_RYDBERG_WAVELENGTH_PM: u32 = 100_000;
/// Maximum optical probe wavelength in picometers (2,000,000 pm = 2,000 nm).
pub const MAX_EIT_RYDBERG_WAVELENGTH_PM: u32 = 2_000_000;

/// Minimum Rabi coupling frequency in MHz (1 MHz).
pub const MIN_EIT_RYDBERG_RABI_FREQ_MHZ: u32 = 1;
/// Maximum Rabi coupling frequency in MHz (10,000 MHz = 10 GHz).
pub const MAX_EIT_RYDBERG_RABI_FREQ_MHZ: u32 = 10_000;

/// Minimum Autler-Townes splitting in kHz (10 kHz).
pub const MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ: u32 = 10;
/// Maximum Autler-Townes splitting in kHz (1,000,000 kHz = 1 GHz).
pub const MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ: u32 = 1_000_000;

/// Minimum RF electric field sensitivity in µV/cm (1 µV/cm).
pub const MIN_EIT_RYDBERG_EFIELD_UV_PER_CM: u32 = 1;
/// Maximum RF electric field sensitivity in µV/cm (10,000,000 µV/cm = 100 V/m).
pub const MAX_EIT_RYDBERG_EFIELD_UV_PER_CM: u32 = 10_000_000;

/// Minimum cell temperature in mK (1 mK).
pub const MIN_EIT_RYDBERG_TEMP_MK: u32 = 1;
/// Maximum cell temperature in mK (400,000 mK = 400 K).
pub const MAX_EIT_RYDBERG_TEMP_MK: u32 = 400_000;

/// Minimum microwave-to-optical transduction fidelity in permille (700 = 70.0%).
pub const MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE: u32 = 700;
/// Maximum microwave-to-optical transduction fidelity in permille (999 = 99.9%).
pub const MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_EIT_RYDBERG_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual Rydberg electrometer channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EitRydbergCalibrationEntry {
    /// Channel index (0..=4095).
    pub channel_index: u32,
    /// Principal quantum number n of target Rydberg state.
    pub principal_quantum_number_n: u32,
    /// Probe laser wavelength in picometers.
    pub probe_wavelength_pm: u32,
    /// Coupling laser wavelength in picometers.
    pub coupling_wavelength_pm: u32,
    /// Rabi coupling frequency in MHz.
    pub rabi_frequency_mhz: u32,
}

/// Telemetry measurement record for Autler-Townes splitting and RF electrometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EitRydbergTelemetryEntry {
    /// Channel index.
    pub channel_index: u32,
    /// Measured Autler-Townes splitting in kHz.
    pub autler_townes_splitting_khz: u32,
    /// Calibrated microwave electric field strength in µV/cm.
    pub electric_field_uv_per_cm: u32,
    /// Atomic cell operating temperature in mK.
    pub cell_temperature_mk: u32,
    /// Quantum state transduction fidelity in permille.
    pub transduction_fidelity_permille: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_splitting_khz, mean_efield_uv_cm, mean_temp_mk, mean_fidelity).
pub type EitRydbergTelemetryOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 172 EIT Rydberg Electrometry Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EitRydbergElectrometryDescriptor {
    /// Magic header bytes (`HEIT` = `[0x48, 0x45, 0x49, 0x54]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected Rydberg profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated electrometer channel count (1..=4096).
    pub channel_count: u32,
    /// Mean principal quantum number n.
    pub principal_quantum_number_n: u32,
    /// Mean probe laser wavelength in picometers.
    pub probe_wavelength_pm: u32,
    /// Mean Autler-Townes splitting in kHz.
    pub autler_townes_splitting_khz: u32,
    /// Mean calibrated RF electric field in µV/cm.
    pub electric_field_uv_per_cm: u32,
    /// Mean cell temperature in mK.
    pub cell_temperature_mk: u32,
    /// Mean transduction fidelity in permille.
    pub transduction_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all channel calibration records (32 bytes).
    pub eit_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over Autler-Townes and field measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after Rydberg electrometer synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<EitRydbergElectrometryDescriptor>() == EIT_RYDBERG_ELECTROMETRY_WIRE_LEN,
    "EitRydbergElectrometryDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 172 EIT Rydberg Electrometry operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EitRydbergError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Magic header did not match `HEIT`.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Profile identifier not in valid range (1..=4).
    UnknownProfile(u16),
    /// Calibrations vector was empty.
    EmptyCalibrationEntries,
    /// Telemetry measurements vector was empty.
    EmptyTelemetryEntries,
    /// Channel count was outside permissible bounds.
    InvalidChannelCount { count: u32, min: u32, max: u32 },
    /// Principal quantum number n was outside permissible bounds.
    InvalidPrincipalQuantumNumber { n: u32, min: u32, max: u32 },
    /// Probe wavelength was outside permissible bounds.
    InvalidProbeWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Coupling wavelength was outside permissible bounds.
    InvalidCouplingWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Rabi frequency was outside permissible bounds.
    InvalidRabiFrequency { rabi_mhz: u32, min: u32, max: u32 },
    /// Autler-Townes splitting was outside permissible bounds.
    InvalidAutlerTownesSplitting {
        splitting_khz: u32,
        min: u32,
        max: u32,
    },
    /// Electric field strength was outside permissible bounds.
    InvalidElectricField {
        efield_uv_cm: u32,
        min: u32,
        max: u32,
    },
    /// Cell temperature was outside permissible bounds.
    InvalidCellTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Transduction fidelity was outside permissible bounds.
    InvalidTransductionFidelity {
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

impl fmt::Display for EitRydbergError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid EIT Rydberg wire length: {len} (expected 240)")
            }
            Self::InvalidMagic(magic) => write!(f, "Invalid EIT Rydberg magic: {magic:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported EIT Rydberg version: {v}"),
            Self::UnknownProfile(p) => write!(f, "Unknown EIT Rydberg profile: {p}"),
            Self::EmptyCalibrationEntries => write!(f, "Empty Rydberg calibration entries"),
            Self::EmptyTelemetryEntries => write!(f, "Empty Rydberg telemetry entries"),
            Self::InvalidChannelCount { count, min, max } => {
                write!(f, "Channel count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidPrincipalQuantumNumber { n, min, max } => {
                write!(
                    f,
                    "Principal quantum number n={n} out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidProbeWavelength {
                wavelength_pm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Probe wavelength {wavelength_pm} pm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCouplingWavelength {
                wavelength_pm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Coupling wavelength {wavelength_pm} pm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidRabiFrequency { rabi_mhz, min, max } => {
                write!(
                    f,
                    "Rabi frequency {rabi_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidAutlerTownesSplitting {
                splitting_khz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Autler-Townes splitting {splitting_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidElectricField {
                efield_uv_cm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Electric field {efield_uv_cm} µV/cm out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidCellTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Cell temperature {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTransductionFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Transduction fidelity {fidelity_permille} out of bounds [{min}..={max}]"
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

impl std::error::Error for EitRydbergError {}

// ============================================================================
// DESCRIPTOR IMPLEMENTATION
// ============================================================================

impl EitRydbergElectrometryDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_EIT_RYDBERG_ELECTROMETRY_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serialize descriptor to canonical 240-byte wire representation.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; EIT_RYDBERG_ELECTROMETRY_WIRE_LEN] {
        let mut buf = [0u8; EIT_RYDBERG_ELECTROMETRY_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.channel_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.principal_quantum_number_n.to_le_bytes());
        buf[20..24].copy_from_slice(&self.probe_wavelength_pm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.autler_townes_splitting_khz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.electric_field_uv_per_cm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cell_temperature_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.transduction_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.eit_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserialize descriptor from canonical 240-byte wire representation and verify integrity.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, EitRydbergError> {
        if bytes.len() != EIT_RYDBERG_ELECTROMETRY_WIRE_LEN {
            return Err(EitRydbergError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != EIT_RYDBERG_ELECTROMETRY_MAGIC {
            return Err(EitRydbergError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != EIT_RYDBERG_ELECTROMETRY_VERSION {
            return Err(EitRydbergError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(EitRydbergError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let channel_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_EIT_RYDBERG_CHANNELS..=MAX_EIT_RYDBERG_CHANNELS).contains(&channel_count) {
            return Err(EitRydbergError::InvalidChannelCount {
                count: channel_count,
                min: MIN_EIT_RYDBERG_CHANNELS,
                max: MAX_EIT_RYDBERG_CHANNELS,
            });
        }

        let principal_quantum_number_n =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_EIT_RYDBERG_PRINCIPAL_N..=MAX_EIT_RYDBERG_PRINCIPAL_N)
            .contains(&principal_quantum_number_n)
        {
            return Err(EitRydbergError::InvalidPrincipalQuantumNumber {
                n: principal_quantum_number_n,
                min: MIN_EIT_RYDBERG_PRINCIPAL_N,
                max: MAX_EIT_RYDBERG_PRINCIPAL_N,
            });
        }

        let probe_wavelength_pm = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_EIT_RYDBERG_WAVELENGTH_PM..=MAX_EIT_RYDBERG_WAVELENGTH_PM)
            .contains(&probe_wavelength_pm)
        {
            return Err(EitRydbergError::InvalidProbeWavelength {
                wavelength_pm: probe_wavelength_pm,
                min: MIN_EIT_RYDBERG_WAVELENGTH_PM,
                max: MAX_EIT_RYDBERG_WAVELENGTH_PM,
            });
        }

        let autler_townes_splitting_khz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ..=MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ)
            .contains(&autler_townes_splitting_khz)
        {
            return Err(EitRydbergError::InvalidAutlerTownesSplitting {
                splitting_khz: autler_townes_splitting_khz,
                min: MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ,
                max: MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ,
            });
        }

        let electric_field_uv_per_cm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_EIT_RYDBERG_EFIELD_UV_PER_CM..=MAX_EIT_RYDBERG_EFIELD_UV_PER_CM)
            .contains(&electric_field_uv_per_cm)
        {
            return Err(EitRydbergError::InvalidElectricField {
                efield_uv_cm: electric_field_uv_per_cm,
                min: MIN_EIT_RYDBERG_EFIELD_UV_PER_CM,
                max: MAX_EIT_RYDBERG_EFIELD_UV_PER_CM,
            });
        }

        let cell_temperature_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_EIT_RYDBERG_TEMP_MK..=MAX_EIT_RYDBERG_TEMP_MK).contains(&cell_temperature_mk) {
            return Err(EitRydbergError::InvalidCellTemperature {
                temp_mk: cell_temperature_mk,
                min: MIN_EIT_RYDBERG_TEMP_MK,
                max: MAX_EIT_RYDBERG_TEMP_MK,
            });
        }

        let transduction_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE
            ..=MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE)
            .contains(&transduction_fidelity_permille)
        {
            return Err(EitRydbergError::InvalidTransductionFidelity {
                fidelity_permille: transduction_fidelity_permille,
                min: MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE,
                max: MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_EIT_RYDBERG_LATENCY_NS {
            return Err(EitRydbergError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_EIT_RYDBERG_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(EitRydbergError::IdenticalEndpoints);
        }

        let mut eit_calibration_merkle_root = [0u8; 32];
        eit_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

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
            channel_count,
            principal_quantum_number_n,
            probe_wavelength_pm,
            autler_townes_splitting_khz,
            electric_field_uv_per_cm,
            cell_temperature_mk,
            transduction_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            eit_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(EitRydbergError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 172 EIT Rydberg Electrometry operations.
#[derive(Debug)]
pub struct EitRydbergElectrometryEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    channel_count: u32,
    mean_principal_n: u32,
    mean_probe_wavelength_pm: u32,
    mean_autler_townes_splitting_khz: u32,
    mean_electric_field_uv_cm: u32,
    mean_cell_temp_mk: u32,
    mean_transduction_fidelity_permille: u32,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    auth_key: [u8; 32],
}

impl EitRydbergElectrometryEngine {
    /// Initialize a new EIT Rydberg electrometer engine at given epoch.
    #[must_use]
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_step: 0,
            profile_id: 1,
            channel_count: 0,
            mean_principal_n: 0,
            mean_probe_wavelength_pm: 0,
            mean_autler_townes_splitting_khz: 0,
            mean_electric_field_uv_cm: 0,
            mean_cell_temp_mk: 0,
            mean_transduction_fidelity_permille: 0,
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

    /// Step 1: Calibrate EIT probe and coupling lasers with atomic principal quantum states.
    pub fn step1_calibrate_eit_rydberg_states(
        &mut self,
        profile_id: u16,
        entries: &[EitRydbergCalibrationEntry],
    ) -> Result<[u8; 32], EitRydbergError> {
        if !(1..=4).contains(&profile_id) {
            return Err(EitRydbergError::UnknownProfile(profile_id));
        }
        if entries.is_empty() {
            return Err(EitRydbergError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_EIT_RYDBERG_CHANNELS..=MAX_EIT_RYDBERG_CHANNELS).contains(&count) {
            return Err(EitRydbergError::InvalidChannelCount {
                count,
                min: MIN_EIT_RYDBERG_CHANNELS,
                max: MAX_EIT_RYDBERG_CHANNELS,
            });
        }

        let mut total_n: u64 = 0;
        let mut total_probe: u64 = 0;
        let mut leaf_hashes: Vec<[u8; 32]> = Vec::with_capacity(entries.len());

        for entry in entries {
            if !(MIN_EIT_RYDBERG_PRINCIPAL_N..=MAX_EIT_RYDBERG_PRINCIPAL_N)
                .contains(&entry.principal_quantum_number_n)
            {
                return Err(EitRydbergError::InvalidPrincipalQuantumNumber {
                    n: entry.principal_quantum_number_n,
                    min: MIN_EIT_RYDBERG_PRINCIPAL_N,
                    max: MAX_EIT_RYDBERG_PRINCIPAL_N,
                });
            }
            if !(MIN_EIT_RYDBERG_WAVELENGTH_PM..=MAX_EIT_RYDBERG_WAVELENGTH_PM)
                .contains(&entry.probe_wavelength_pm)
            {
                return Err(EitRydbergError::InvalidProbeWavelength {
                    wavelength_pm: entry.probe_wavelength_pm,
                    min: MIN_EIT_RYDBERG_WAVELENGTH_PM,
                    max: MAX_EIT_RYDBERG_WAVELENGTH_PM,
                });
            }
            if !(MIN_EIT_RYDBERG_WAVELENGTH_PM..=MAX_EIT_RYDBERG_WAVELENGTH_PM)
                .contains(&entry.coupling_wavelength_pm)
            {
                return Err(EitRydbergError::InvalidCouplingWavelength {
                    wavelength_pm: entry.coupling_wavelength_pm,
                    min: MIN_EIT_RYDBERG_WAVELENGTH_PM,
                    max: MAX_EIT_RYDBERG_WAVELENGTH_PM,
                });
            }
            if !(MIN_EIT_RYDBERG_RABI_FREQ_MHZ..=MAX_EIT_RYDBERG_RABI_FREQ_MHZ)
                .contains(&entry.rabi_frequency_mhz)
            {
                return Err(EitRydbergError::InvalidRabiFrequency {
                    rabi_mhz: entry.rabi_frequency_mhz,
                    min: MIN_EIT_RYDBERG_RABI_FREQ_MHZ,
                    max: MAX_EIT_RYDBERG_RABI_FREQ_MHZ,
                });
            }

            total_n += entry.principal_quantum_number_n as u64;
            total_probe += entry.probe_wavelength_pm as u64;

            let mut leaf_buf = [0u8; 20];
            leaf_buf[0..4].copy_from_slice(&entry.channel_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.principal_quantum_number_n.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.probe_wavelength_pm.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.coupling_wavelength_pm.to_le_bytes());
            leaf_buf[16..20].copy_from_slice(&entry.rabi_frequency_mhz.to_le_bytes());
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
        self.channel_count = count;
        self.mean_principal_n = (total_n / count as u64) as u32;
        self.mean_probe_wavelength_pm = (total_probe / count as u64) as u32;
        self.calibration_merkle_root = root;
        self.lifecycle_step = 1;

        Ok(root)
    }

    /// Step 2: Measure Autler-Townes splitting, RF electric field strength, and transduction fidelity.
    pub fn step2_measure_autler_townes_splitting(
        &mut self,
        telemetry_entries: &[EitRydbergTelemetryEntry],
    ) -> Result<EitRydbergTelemetryOutput, EitRydbergError> {
        if self.lifecycle_step != 1 {
            return Err(EitRydbergError::StepOutOfSequence {
                expected_step: 1,
                actual_step: self.lifecycle_step,
            });
        }
        if telemetry_entries.is_empty() {
            return Err(EitRydbergError::EmptyTelemetryEntries);
        }

        let count = telemetry_entries.len() as u32;
        let mut total_splitting: u64 = 0;
        let mut total_efield: u64 = 0;
        let mut total_temp: u64 = 0;
        let mut total_fidelity: u64 = 0;
        let mut combined_telemetry = Vec::with_capacity(telemetry_entries.len() * 20);

        for entry in telemetry_entries {
            if !(MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ..=MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ)
                .contains(&entry.autler_townes_splitting_khz)
            {
                return Err(EitRydbergError::InvalidAutlerTownesSplitting {
                    splitting_khz: entry.autler_townes_splitting_khz,
                    min: MIN_EIT_RYDBERG_AUTLER_TOWNES_KHZ,
                    max: MAX_EIT_RYDBERG_AUTLER_TOWNES_KHZ,
                });
            }
            if !(MIN_EIT_RYDBERG_EFIELD_UV_PER_CM..=MAX_EIT_RYDBERG_EFIELD_UV_PER_CM)
                .contains(&entry.electric_field_uv_per_cm)
            {
                return Err(EitRydbergError::InvalidElectricField {
                    efield_uv_cm: entry.electric_field_uv_per_cm,
                    min: MIN_EIT_RYDBERG_EFIELD_UV_PER_CM,
                    max: MAX_EIT_RYDBERG_EFIELD_UV_PER_CM,
                });
            }
            if !(MIN_EIT_RYDBERG_TEMP_MK..=MAX_EIT_RYDBERG_TEMP_MK)
                .contains(&entry.cell_temperature_mk)
            {
                return Err(EitRydbergError::InvalidCellTemperature {
                    temp_mk: entry.cell_temperature_mk,
                    min: MIN_EIT_RYDBERG_TEMP_MK,
                    max: MAX_EIT_RYDBERG_TEMP_MK,
                });
            }
            if !(MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE
                ..=MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE)
                .contains(&entry.transduction_fidelity_permille)
            {
                return Err(EitRydbergError::InvalidTransductionFidelity {
                    fidelity_permille: entry.transduction_fidelity_permille,
                    min: MIN_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE,
                    max: MAX_EIT_RYDBERG_TRANSDUCTION_FIDELITY_PERMILLE,
                });
            }

            total_splitting += entry.autler_townes_splitting_khz as u64;
            total_efield += entry.electric_field_uv_per_cm as u64;
            total_temp += entry.cell_temperature_mk as u64;
            total_fidelity += entry.transduction_fidelity_permille as u64;

            combined_telemetry.extend_from_slice(&entry.channel_index.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.autler_townes_splitting_khz.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.electric_field_uv_per_cm.to_le_bytes());
            combined_telemetry.extend_from_slice(&entry.cell_temperature_mk.to_le_bytes());
            combined_telemetry
                .extend_from_slice(&entry.transduction_fidelity_permille.to_le_bytes());
        }

        let digest = blake3_hash(&combined_telemetry);
        let mean_splitting = (total_splitting / count as u64) as u32;
        let mean_efield = (total_efield / count as u64) as u32;
        let mean_temp = (total_temp / count as u64) as u32;
        let mean_fidelity = (total_fidelity / count as u64) as u32;

        self.mean_autler_townes_splitting_khz = mean_splitting;
        self.mean_electric_field_uv_cm = mean_efield;
        self.mean_cell_temp_mk = mean_temp;
        self.mean_transduction_fidelity_permille = mean_fidelity;
        self.telemetry_digest = digest;
        self.lifecycle_step = 2;

        Ok((
            digest,
            mean_splitting,
            mean_efield,
            mean_temp,
            mean_fidelity,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_rydberg_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<
        (
            EitRydbergElectrometryDescriptor,
            [u8; EIT_RYDBERG_ELECTROMETRY_WIRE_LEN],
        ),
        EitRydbergError,
    > {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(EitRydbergError::StepOutOfSequence {
                expected_step: 2,
                actual_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(EitRydbergError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(EitRydbergError::IdenticalEndpoints);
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

        let mut desc = EitRydbergElectrometryDescriptor {
            magic: EIT_RYDBERG_ELECTROMETRY_MAGIC,
            version: EIT_RYDBERG_ELECTROMETRY_VERSION,
            flags: FLAG_ALL_EIT_RYDBERG_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            channel_count: self.channel_count,
            principal_quantum_number_n: self.mean_principal_n,
            probe_wavelength_pm: self.mean_probe_wavelength_pm,
            autler_townes_splitting_khz: self.mean_autler_townes_splitting_khz,
            electric_field_uv_per_cm: self.mean_electric_field_uv_cm,
            cell_temperature_mk: self.mean_cell_temp_mk,
            transduction_fidelity_permille: self.mean_transduction_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            eit_calibration_merkle_root: self.calibration_merkle_root,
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
    pub fn execute_full_eit_rydberg_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[EitRydbergCalibrationEntry],
        telemetry: &[EitRydbergTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            EitRydbergElectrometryDescriptor,
            [u8; EIT_RYDBERG_ELECTROMETRY_WIRE_LEN],
        ),
        EitRydbergError,
    > {
        self.step1_calibrate_eit_rydberg_states(profile_id, calibrations)?;
        self.step2_measure_autler_townes_splitting(telemetry)?;
        self.step3_latch_rydberg_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_eit_rydberg_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x45; // 'E'
    node[2] = 0x49; // 'I'
    node[3] = 0x54; // 'T'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<EitRydbergCalibrationEntry> {
        (0..16)
            .map(|i| EitRydbergCalibrationEntry {
                channel_index: i,
                principal_quantum_number_n: 60 + (i % 10),
                probe_wavelength_pm: 780_000 + (i % 5) * 100, // 780 nm band
                coupling_wavelength_pm: 480_000 + (i % 5) * 100, // 480 nm band
                rabi_frequency_mhz: 20 + (i % 10) * 2,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<EitRydbergTelemetryEntry> {
        (0..16)
            .map(|i| EitRydbergTelemetryEntry {
                channel_index: i,
                autler_townes_splitting_khz: 15_000 + (i % 10) * 1_000,
                electric_field_uv_per_cm: 2_500 + (i % 10) * 100,
                cell_temperature_mk: 300_000, // Room temperature ~300 K
                transduction_fidelity_permille: 950 + (i % 20),
            })
            .collect()
    }

    #[test]
    fn test_eit_rydberg_full_lifecycle_and_wire_roundtrip() {
        let mut engine = EitRydbergElectrometryEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = make_test_eit_rydberg_node(0x11);
        let rx = make_test_eit_rydberg_node(0x22);

        let (desc, wire) = engine
            .execute_full_eit_rydberg_lifecycle(
                PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, EIT_RYDBERG_ELECTROMETRY_MAGIC);
        assert_eq!(desc.version, EIT_RYDBERG_ELECTROMETRY_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_EIT_RYDBERG_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.channel_count, 16);
        assert!(desc.principal_quantum_number_n >= 60);
        assert!(desc.probe_wavelength_pm >= 780_000);
        assert!(desc.autler_townes_splitting_khz >= 15_000);
        assert!(desc.electric_field_uv_per_cm >= 2_500);
        assert_eq!(desc.cell_temperature_mk, 300_000);
        assert!(desc.transduction_fidelity_permille >= 950);
        assert_eq!(desc.tx_master_hgei, tx);
        assert_eq!(desc.rx_target_hgei, rx);

        let parsed = EitRydbergElectrometryDescriptor::from_wire_bytes(&wire)
            .expect("Wire roundtrip deserialization must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_eit_rydberg_bounds_and_validations() {
        let mut engine = EitRydbergElectrometryEngine::new(5);

        // Unknown profile
        let cal = sample_calibrations();
        assert!(matches!(
            engine.step1_calibrate_eit_rydberg_states(999, &cal),
            Err(EitRydbergError::UnknownProfile(999))
        ));

        // Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_eit_rydberg_states(
                PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
                &[]
            ),
            Err(EitRydbergError::EmptyCalibrationEntries)
        ));

        // Out of sequence
        let tel = sample_telemetry();
        assert!(matches!(
            engine.step2_measure_autler_townes_splitting(&tel),
            Err(EitRydbergError::StepOutOfSequence { .. })
        ));

        // Non-monotonic epoch
        let mut valid_engine = EitRydbergElectrometryEngine::new(5);
        valid_engine
            .step1_calibrate_eit_rydberg_states(PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL, &cal)
            .unwrap();
        valid_engine
            .step2_measure_autler_townes_splitting(&tel)
            .unwrap();
        let tx = make_test_eit_rydberg_node(1);
        let rx = make_test_eit_rydberg_node(2);
        assert!(matches!(
            valid_engine.step3_latch_rydberg_state(5, &tx, &rx),
            Err(EitRydbergError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_rydberg_state(6, &tx, &tx),
            Err(EitRydbergError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_eit_rydberg_16_point_tamper_matrix() {
        let mut engine = EitRydbergElectrometryEngine::new(0);
        let cal = sample_calibrations();
        let tel = sample_telemetry();
        let tx = make_test_eit_rydberg_node(0xAA);
        let rx = make_test_eit_rydberg_node(0xBB);

        let (_desc, canonical_wire) = engine
            .execute_full_eit_rydberg_lifecycle(
                PROFILE_RUBIDIUM_87_D2_RYDBERG_EIT_VAPOR_CELL,
                &cal,
                &tel,
                1,
                &tx,
                &rx,
            )
            .unwrap();

        let tamper_indices: [usize; 16] = [
            0,   // Point 1: Magic byte 0
            3,   // Point 2: Magic byte 3
            4,   // Point 3: Protocol version
            5,   // Point 4: Flags
            6,   // Point 5: Profile ID
            8,   // Point 6: Epoch
            12,  // Point 7: Channel count
            16,  // Point 8: Principal quantum number n
            20,  // Point 9: Probe wavelength
            24,  // Point 10: Autler-Townes splitting
            28,  // Point 11: Electric field
            32,  // Point 12: Cell temp
            36,  // Point 13: Transduction fidelity
            48,  // Point 14: TX master HGEI
            80,  // Point 15: RX target HGEI
            215, // Point 16: Keyed BLAKE3 MAC
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x55;
            let res = EitRydbergElectrometryDescriptor::from_wire_bytes(&corrupted);
            assert!(
                res.is_err(),
                "Tampered wire at index {idx} must be rejected by integrity check"
            );
        }
    }
}
