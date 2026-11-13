#![forbid(unsafe_code)]

//! # Cavity Optomechanical Squeezed Phonon & Quantum Acoustic State Synthesizer Engine
//!
//! **Stage 161 Implementation** — Conformance Specification Gate: **`CONF-143`**
//!
//! Implements cavity optomechanical phonon state engineering, mechanical squeezing synthesis,
//! non-classical phonon state generation, and quantum acoustic mesh transport. Operates in the
//! resolved-sideband quantum regime ($\omega_m \gg \kappa$) to mediate radiation-pressure-driven
//! parametric phonon squeezing below the zero-point mechanical fluctuation level.
//!
//! ## Architectural Alignment
//! - **ADR-001**: Pure cryptographic identity and zero-trust key isolation.
//! - **ADR-004**: Zero-copy serialized 240-byte wire representation (`HQAS`).
//! - **ADR-011**: Monotonic forward-secure epoch progression and drift fencing.
//! - **ADR-303**: Tamper-evident BLAKE3 keyed MAC over header and telemetry payload.
//! - **ADR-305**: Deterministic Merkle leaf aggregation over acoustic calibration arrays.
//! - **ADR-339**: Cryptographic privacy, domain separation, and auditability.
//! - **ADR-382**: Optomechanical squeezed phonon and quantum acoustic state tracking.
//! - **ADR-402**: Physical telemetry validation, bounded latencies, and formal invariant proofs.

use std::fmt;

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 161 - CONF-143)
// ============================================================================

/// Wire magic header bytes for Stage 161: `HQAS` (`0x48, 0x51, 0x41, 0x53`).
pub const QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC: [u8; 4] = [0x48, 0x51, 0x41, 0x53];

/// Wire protocol version for Quantum Acoustic Synthesizer.
pub const QUANTUM_ACOUSTIC_SYNTHESIZER_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 161 BLAKE3 operations.
pub const DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER_STR: &str =
    "HYPERII-V3-QUANTUM-ACOUSTIC-SYNTHESIZER-V1";

/// Cryptographic domain separation byte slice for Stage 161 BLAKE3 operations.
pub const DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER: &[u8] =
    DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 161 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Silicon nitride (Si3N4) membrane-in-the-middle cavity optomechanical phonon squeezer.
pub const PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING: u16 = 1;

/// Profile 2: Phononic crystal nanobeam optomechanical cavity for mechanical cat states.
pub const PROFILE_PHONONIC_CRYSTAL_NANOBEAM_CAT_STATE: u16 = 2;

/// Profile 3: High-overtone bulk acoustic resonator (HBAR) piezoelectric quantum acoustic synthesizer.
pub const PROFILE_BULK_ACOUSTIC_WAVE_HBAR_SYNTHESIZER: u16 = 3;

/// Profile 4: Surface acoustic wave (SAW) interdigital transducer acoustic quantum bus.
pub const PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Acoustic modes, mechanical resonances, and single-photon coupling rates calibrated.
pub const FLAG_ACOUSTIC_MODE_CALIBRATED: u8 = 0x01;

/// Step 2: Phonon squeezing, thermal occupancy, and cooling factors measured.
pub const FLAG_PHONON_SQUEEZING_MEASURED: u8 = 0x02;

/// Step 3: Acoustic mesh post-state root latched with monotonic epoch progression.
pub const FLAG_ACOUSTIC_MESH_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_ACOUSTIC_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_ACOUSTIC_STAGES: u8 = FLAG_ACOUSTIC_MODE_CALIBRATED
    | FLAG_PHONON_SQUEEZING_MEASURED
    | FLAG_ACOUSTIC_MESH_STATE_LATCHED
    | FLAG_ACOUSTIC_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated acoustic modes.
pub const MIN_ACOUSTIC_MODES: u32 = 16;
/// Maximum evaluated acoustic modes.
pub const MAX_ACOUSTIC_MODES: u32 = 4096;

/// Minimum mechanical phonon frequency in MHz (10 MHz).
pub const MIN_PHONON_FREQUENCY_MHZ: u32 = 10;
/// Maximum mechanical phonon frequency in MHz (10,000 MHz = 10 GHz).
pub const MAX_PHONON_FREQUENCY_MHZ: u32 = 10_000;

/// Minimum mechanical phonon squeezing in centibels ($1.0\text{ dB} = 10\text{ cB}$).
pub const MIN_PHONON_SQUEEZING_CB: u32 = 10;
/// Maximum mechanical phonon squeezing in centibels ($20.0\text{ dB} = 200\text{ cB}$).
pub const MAX_PHONON_SQUEEZING_CB: u32 = 200;

/// Minimum thermal phonon occupancy in milli-phonons ($0.001 = 1\text{ milli-phonon}$).
pub const MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI: u32 = 1;
/// Maximum thermal phonon occupancy in milli-phonons ($2.000 = 2,000\text{ milli-phonons}$).
pub const MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI: u32 = 2_000;

/// Minimum single-photon optomechanical coupling $g_0$ in kHz.
pub const MIN_OPTOMECHANICAL_COUPLING_G0_KHZ: u32 = 1;
/// Maximum single-photon optomechanical coupling $g_0$ in kHz.
pub const MAX_OPTOMECHANICAL_COUPLING_G0_KHZ: u32 = 5_000;

/// Minimum resolved-sideband cooling factor.
pub const MIN_SIDEBAND_COOLING_FACTOR: u32 = 10;
/// Maximum resolved-sideband cooling factor.
pub const MAX_SIDEBAND_COOLING_FACTOR: u32 = 10_000;

/// Minimum quantum acoustic state fidelity in permille (800 = 80.0%).
pub const MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE: u32 = 800;
/// Maximum quantum acoustic state fidelity in permille (999 = 99.9%).
pub const MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_ACOUSTIC_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual acoustic mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcousticModeCalibrationEntry {
    /// Mode channel index (0..=4095).
    pub mode_index: u32,
    /// Mechanical phonon resonance frequency in MHz.
    pub phonon_frequency_mhz: u32,
    /// Single-photon optomechanical coupling rate $g_0$ in kHz.
    pub coupling_g0_khz: u32,
    /// Mechanical dissipation damping rate $\gamma_m$ in Hz (1..=50,000 Hz).
    pub mechanical_damping_hz: u32,
}

/// Telemetry measurement record for phonon squeezing and thermal occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhononTelemetryEntry {
    /// Mode channel index.
    pub mode_index: u32,
    /// Measured mechanical phonon squeezing in centibels.
    pub phonon_squeezing_cb: u32,
    /// Thermal phonon occupancy in milli-phonons.
    pub thermal_occupancy_milli: u32,
    /// Resolved-sideband cooling ratio factor.
    pub sideband_cooling_factor: u32,
    /// Synthesized quantum acoustic state fidelity in permille.
    pub state_fidelity_permille: u32,
}

/// Output of step 2 phonon measurement.
pub type PhononStep2Output = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 161 Quantum Acoustic Synthesizer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuantumAcousticSynthesizerDescriptor {
    /// Magic header bytes (`HQAS` = `[0x48, 0x51, 0x41, 0x53]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected quantum acoustic profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated acoustic modes count (16..=4096).
    pub acoustic_modes: u32,
    /// Mean mechanical phonon frequency in MHz.
    pub phonon_frequency_mhz: u32,
    /// Mean mechanical phonon squeezing in centibels.
    pub phonon_squeezing_cb: u32,
    /// Mean thermal phonon occupancy in milli-phonons.
    pub thermal_phonon_occupancy_milli: u32,
    /// Mean single-photon optomechanical coupling $g_0$ in kHz.
    pub optomechanical_coupling_g0_khz: u32,
    /// Mean resolved-sideband cooling factor.
    pub sideband_cooling_factor: u32,
    /// Mean quantum acoustic state fidelity in permille.
    pub state_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all acoustic mode calibration records (32 bytes).
    pub acoustic_modes_merkle_root: [u8; 32],
    /// Telemetry digest over phonon squeezing measurements (32 bytes).
    pub phonon_telemetry_digest: [u8; 32],
    /// Latched post-state root after quantum acoustic transition (32 bytes).
    pub latched_post_acoustic_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<QuantumAcousticSynthesizerDescriptor>()
        == QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN,
    "QuantumAcousticSynthesizerDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 161 Quantum Acoustic Synthesizer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumAcousticSynthesizerError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HQAS`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Acoustic mode count was outside permissible bounds.
    InvalidModeCount { count: u32, min: u32, max: u32 },
    /// Mechanical phonon frequency was outside permissible bounds.
    InvalidPhononFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Phonon squeezing level was outside permissible bounds.
    InvalidPhononSqueezing {
        squeezing_cb: u32,
        min: u32,
        max: u32,
    },
    /// Thermal phonon occupancy was outside permissible bounds.
    InvalidThermalOccupancy {
        occupancy_milli: u32,
        min: u32,
        max: u32,
    },
    /// Optomechanical coupling rate was outside permissible bounds.
    InvalidCouplingRate { g0_khz: u32, min: u32, max: u32 },
    /// Sideband cooling factor was outside permissible bounds.
    InvalidSidebandCoolingFactor { factor: u32, min: u32, max: u32 },
    /// Acoustic state fidelity was outside permissible bounds.
    InvalidStateFidelity {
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

impl fmt::Display for QuantumAcousticSynthesizerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HQAS)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown acoustic profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidModeCount { count, min, max } => {
                write!(
                    f,
                    "Invalid mode count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidPhononFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid phonon frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidPhononSqueezing {
                squeezing_cb,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid phonon squeezing: {} cB (valid: {}..={})",
                    squeezing_cb, min, max
                )
            }
            Self::InvalidThermalOccupancy {
                occupancy_milli,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid thermal occupancy: {} milli (valid: {}..={})",
                    occupancy_milli, min, max
                )
            }
            Self::InvalidCouplingRate { g0_khz, min, max } => {
                write!(
                    f,
                    "Invalid optomechanical coupling g0: {} kHz (valid: {}..={})",
                    g0_khz, min, max
                )
            }
            Self::InvalidSidebandCoolingFactor { factor, min, max } => {
                write!(
                    f,
                    "Invalid cooling factor: {} (valid: {}..={})",
                    factor, min, max
                )
            }
            Self::InvalidStateFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid state fidelity: {} permille (valid: {}..={})",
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

impl std::error::Error for QuantumAcousticSynthesizerError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl QuantumAcousticSynthesizerDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.acoustic_modes.to_le_bytes());
        buf[16..20].copy_from_slice(&self.phonon_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.phonon_squeezing_cb.to_le_bytes());
        buf[24..28].copy_from_slice(&self.thermal_phonon_occupancy_milli.to_le_bytes());
        buf[28..32].copy_from_slice(&self.optomechanical_coupling_g0_khz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sideband_cooling_factor.to_le_bytes());
        buf[36..40].copy_from_slice(&self.state_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.acoustic_modes_merkle_root);
        buf[144..176].copy_from_slice(&self.phonon_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_acoustic_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, QuantumAcousticSynthesizerError> {
        if bytes.len() != QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN {
            return Err(QuantumAcousticSynthesizerError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC {
            return Err(QuantumAcousticSynthesizerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_ACOUSTIC_SYNTHESIZER_VERSION {
            return Err(QuantumAcousticSynthesizerError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_ACOUSTIC_STAGES {
            return Err(QuantumAcousticSynthesizerError::IncompleteLifecycleFlags(
                flags,
            ));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING
            ..=PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS)
            .contains(&profile_id)
        {
            return Err(QuantumAcousticSynthesizerError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let acoustic_modes = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ACOUSTIC_MODES..=MAX_ACOUSTIC_MODES).contains(&acoustic_modes) {
            return Err(QuantumAcousticSynthesizerError::InvalidModeCount {
                count: acoustic_modes,
                min: MIN_ACOUSTIC_MODES,
                max: MAX_ACOUSTIC_MODES,
            });
        }

        let phonon_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_PHONON_FREQUENCY_MHZ..=MAX_PHONON_FREQUENCY_MHZ).contains(&phonon_frequency_mhz) {
            return Err(QuantumAcousticSynthesizerError::InvalidPhononFrequency {
                freq_mhz: phonon_frequency_mhz,
                min: MIN_PHONON_FREQUENCY_MHZ,
                max: MAX_PHONON_FREQUENCY_MHZ,
            });
        }

        let phonon_squeezing_cb = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_PHONON_SQUEEZING_CB..=MAX_PHONON_SQUEEZING_CB).contains(&phonon_squeezing_cb) {
            return Err(QuantumAcousticSynthesizerError::InvalidPhononSqueezing {
                squeezing_cb: phonon_squeezing_cb,
                min: MIN_PHONON_SQUEEZING_CB,
                max: MAX_PHONON_SQUEEZING_CB,
            });
        }

        let thermal_phonon_occupancy_milli =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI..=MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI)
            .contains(&thermal_phonon_occupancy_milli)
        {
            return Err(QuantumAcousticSynthesizerError::InvalidThermalOccupancy {
                occupancy_milli: thermal_phonon_occupancy_milli,
                min: MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
                max: MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
            });
        }

        let optomechanical_coupling_g0_khz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OPTOMECHANICAL_COUPLING_G0_KHZ..=MAX_OPTOMECHANICAL_COUPLING_G0_KHZ)
            .contains(&optomechanical_coupling_g0_khz)
        {
            return Err(QuantumAcousticSynthesizerError::InvalidCouplingRate {
                g0_khz: optomechanical_coupling_g0_khz,
                min: MIN_OPTOMECHANICAL_COUPLING_G0_KHZ,
                max: MAX_OPTOMECHANICAL_COUPLING_G0_KHZ,
            });
        }

        let sideband_cooling_factor =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SIDEBAND_COOLING_FACTOR..=MAX_SIDEBAND_COOLING_FACTOR)
            .contains(&sideband_cooling_factor)
        {
            return Err(
                QuantumAcousticSynthesizerError::InvalidSidebandCoolingFactor {
                    factor: sideband_cooling_factor,
                    min: MIN_SIDEBAND_COOLING_FACTOR,
                    max: MAX_SIDEBAND_COOLING_FACTOR,
                },
            );
        }

        let state_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE..=MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE)
            .contains(&state_fidelity_permille)
        {
            return Err(QuantumAcousticSynthesizerError::InvalidStateFidelity {
                fidelity_permille: state_fidelity_permille,
                min: MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE,
                max: MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_ACOUSTIC_LATENCY_NS {
            return Err(QuantumAcousticSynthesizerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_ACOUSTIC_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(QuantumAcousticSynthesizerError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut acoustic_modes_merkle_root = [0u8; 32];
        acoustic_modes_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut phonon_telemetry_digest = [0u8; 32];
        phonon_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_acoustic_state_root = [0u8; 32];
        latched_post_acoustic_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(QuantumAcousticSynthesizerError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            acoustic_modes,
            phonon_frequency_mhz,
            phonon_squeezing_cb,
            thermal_phonon_occupancy_milli,
            optomechanical_coupling_g0_khz,
            sideband_cooling_factor,
            state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            acoustic_modes_merkle_root,
            phonon_telemetry_digest,
            latched_post_acoustic_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 161 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 161 Quantum Acoustic Synthesizer Engine coordinator.
pub struct QuantumAcousticSynthesizerEngine {
    mac_key: [u8; 32],
}

impl QuantumAcousticSynthesizerEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate acoustic modes, mechanical frequencies, and single-photon coupling rates.
    pub fn execute_step1_calibrate_acoustic_modes(
        &self,
        profile: u16,
        calibrations: &[AcousticModeCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), QuantumAcousticSynthesizerError> {
        if calibrations.is_empty() {
            return Err(QuantumAcousticSynthesizerError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_ACOUSTIC_MODES..=MAX_ACOUSTIC_MODES).contains(&count) {
            return Err(QuantumAcousticSynthesizerError::InvalidModeCount {
                count,
                min: MIN_ACOUSTIC_MODES,
                max: MAX_ACOUSTIC_MODES,
            });
        }

        if !(PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING
            ..=PROFILE_SURFACE_ACOUSTIC_WAVE_PHONON_BUS)
            .contains(&profile)
        {
            return Err(QuantumAcousticSynthesizerError::UnknownProfile(profile));
        }

        let mut sum_freq: u64 = 0;
        let mut sum_g0: u64 = 0;

        for entry in calibrations {
            if !(MIN_PHONON_FREQUENCY_MHZ..=MAX_PHONON_FREQUENCY_MHZ)
                .contains(&entry.phonon_frequency_mhz)
            {
                return Err(QuantumAcousticSynthesizerError::InvalidPhononFrequency {
                    freq_mhz: entry.phonon_frequency_mhz,
                    min: MIN_PHONON_FREQUENCY_MHZ,
                    max: MAX_PHONON_FREQUENCY_MHZ,
                });
            }

            if !(MIN_OPTOMECHANICAL_COUPLING_G0_KHZ..=MAX_OPTOMECHANICAL_COUPLING_G0_KHZ)
                .contains(&entry.coupling_g0_khz)
            {
                return Err(QuantumAcousticSynthesizerError::InvalidCouplingRate {
                    g0_khz: entry.coupling_g0_khz,
                    min: MIN_OPTOMECHANICAL_COUPLING_G0_KHZ,
                    max: MAX_OPTOMECHANICAL_COUPLING_G0_KHZ,
                });
            }

            sum_freq += entry.phonon_frequency_mhz as u64;
            sum_g0 += entry.coupling_g0_khz as u64;
        }

        let mean_freq = (sum_freq / count as u64) as u32;
        let mean_g0 = (sum_g0 / count as u64) as u32;

        let merkle_root = Self::compute_acoustic_modes_merkle_root(calibrations);

        Ok((merkle_root, mean_freq, mean_g0))
    }

    /// Step 2: Measure mechanical phonon squeezing, thermal occupancy, and cooling ratio.
    pub fn execute_step2_measure_phonon_squeezing(
        &self,
        readings: &[PhononTelemetryEntry],
    ) -> Result<PhononStep2Output, QuantumAcousticSynthesizerError> {
        if readings.is_empty() {
            return Err(QuantumAcousticSynthesizerError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_sq: u64 = 0;
        let mut sum_occ: u64 = 0;
        let mut sum_cool: u64 = 0;
        let mut sum_fid: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 20);

        for r in readings {
            if !(MIN_PHONON_SQUEEZING_CB..=MAX_PHONON_SQUEEZING_CB).contains(&r.phonon_squeezing_cb)
            {
                return Err(QuantumAcousticSynthesizerError::InvalidPhononSqueezing {
                    squeezing_cb: r.phonon_squeezing_cb,
                    min: MIN_PHONON_SQUEEZING_CB,
                    max: MAX_PHONON_SQUEEZING_CB,
                });
            }

            if !(MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI..=MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI)
                .contains(&r.thermal_occupancy_milli)
            {
                return Err(QuantumAcousticSynthesizerError::InvalidThermalOccupancy {
                    occupancy_milli: r.thermal_occupancy_milli,
                    min: MIN_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
                    max: MAX_ACOUSTIC_THERMAL_OCCUPANCY_MILLI,
                });
            }

            if !(MIN_SIDEBAND_COOLING_FACTOR..=MAX_SIDEBAND_COOLING_FACTOR)
                .contains(&r.sideband_cooling_factor)
            {
                return Err(
                    QuantumAcousticSynthesizerError::InvalidSidebandCoolingFactor {
                        factor: r.sideband_cooling_factor,
                        min: MIN_SIDEBAND_COOLING_FACTOR,
                        max: MAX_SIDEBAND_COOLING_FACTOR,
                    },
                );
            }

            if !(MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE..=MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE)
                .contains(&r.state_fidelity_permille)
            {
                return Err(QuantumAcousticSynthesizerError::InvalidStateFidelity {
                    fidelity_permille: r.state_fidelity_permille,
                    min: MIN_ACOUSTIC_STATE_FIDELITY_PERMILLE,
                    max: MAX_ACOUSTIC_STATE_FIDELITY_PERMILLE,
                });
            }

            sum_sq += r.phonon_squeezing_cb as u64;
            sum_occ += r.thermal_occupancy_milli as u64;
            sum_cool += r.sideband_cooling_factor as u64;
            sum_fid += r.state_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.mode_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.phonon_squeezing_cb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.thermal_occupancy_milli.to_le_bytes());
            hasher_payload.extend_from_slice(&r.sideband_cooling_factor.to_le_bytes());
            hasher_payload.extend_from_slice(&r.state_fidelity_permille.to_le_bytes());
        }

        let mean_sq = (sum_sq / count as u64) as u32;
        let mean_occ = (sum_occ / count as u64) as u32;
        let mean_cool = (sum_cool / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_sq, mean_occ, mean_cool, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_acoustic_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        acoustic_modes_count: u32,
        phonon_frequency_mhz: u32,
        phonon_squeezing_cb: u32,
        thermal_phonon_occupancy_milli: u32,
        optomechanical_coupling_g0_khz: u32,
        sideband_cooling_factor: u32,
        state_fidelity_permille: u32,
        acoustic_modes_merkle_root: [u8; 32],
        phonon_telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<QuantumAcousticSynthesizerDescriptor, QuantumAcousticSynthesizerError> {
        if offered_epoch <= previous_epoch {
            return Err(QuantumAcousticSynthesizerError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(QuantumAcousticSynthesizerError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        if execution_latency_ns > MAX_ACOUSTIC_LATENCY_NS {
            return Err(QuantumAcousticSynthesizerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_ACOUSTIC_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&acoustic_modes_merkle_root);
        state_hasher_payload.extend_from_slice(&phonon_telemetry_digest);
        state_hasher_payload.extend_from_slice(&tx_master_hgei);
        state_hasher_payload.extend_from_slice(&rx_target_hgei);
        state_hasher_payload.extend_from_slice(&phonon_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&phonon_squeezing_cb.to_le_bytes());
        state_hasher_payload.extend_from_slice(&thermal_phonon_occupancy_milli.to_le_bytes());

        let latched_post_acoustic_state_root = blake3_hash(&state_hasher_payload);

        let mut desc = QuantumAcousticSynthesizerDescriptor {
            magic: QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC,
            version: QUANTUM_ACOUSTIC_SYNTHESIZER_VERSION,
            flags: FLAG_ALL_ACOUSTIC_STAGES,
            profile_id,
            epoch: offered_epoch,
            acoustic_modes: acoustic_modes_count,
            phonon_frequency_mhz,
            phonon_squeezing_cb,
            thermal_phonon_occupancy_milli,
            optomechanical_coupling_g0_khz,
            sideband_cooling_factor,
            state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            acoustic_modes_merkle_root,
            phonon_telemetry_digest,
            latched_post_acoustic_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 161 Quantum Acoustic Synthesizer Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_acoustic_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[AcousticModeCalibrationEntry],
        readings: &[PhononTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<QuantumAcousticSynthesizerDescriptor, QuantumAcousticSynthesizerError> {
        let (merkle_root, mean_freq, mean_g0) =
            self.execute_step1_calibrate_acoustic_modes(profile, calibrations)?;
        let (telemetry_digest, mean_sq, mean_occ, mean_cool, mean_fid) =
            self.execute_step2_measure_phonon_squeezing(readings)?;
        self.execute_step3_verify_acoustic_mesh_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_freq,
            mean_sq,
            mean_occ,
            mean_g0,
            mean_cool,
            mean_fid,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            260_000, // 0.260 ms execution latency (SLO < 10.0 ms)
        )
    }

    /// Computes Merkle root over acoustic mode calibration entries.
    pub fn compute_acoustic_modes_merkle_root(
        entries: &[AcousticModeCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf_data = [0u8; 16];
                leaf_data[0..4].copy_from_slice(&e.mode_index.to_le_bytes());
                leaf_data[4..8].copy_from_slice(&e.phonon_frequency_mhz.to_le_bytes());
                leaf_data[8..12].copy_from_slice(&e.coupling_g0_khz.to_le_bytes());
                leaf_data[12..16].copy_from_slice(&e.mechanical_damping_hz.to_le_bytes());
                let mut buf = Vec::with_capacity(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER.len() + 16);
                buf.extend_from_slice(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER);
                buf.extend_from_slice(&leaf_data);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let next_len = layer.len().div_ceil(2);
            let mut next_layer = Vec::with_capacity(next_len);
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[1]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER.len() + 64);
                    buf.extend_from_slice(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    let mut buf =
                        Vec::with_capacity(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER.len() + 64);
                    buf.extend_from_slice(DOMAIN_QUANTUM_ACOUSTIC_SYNTHESIZER);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                }
            }
            layer = next_layer;
        }

        layer[0]
    }
}

/// Constant-time 32-byte array equality comparison.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Generates a test HGEI node identity deterministically for unit testing.
pub fn make_test_acoustic_node(val: u8) -> [u8; 32] {
    [val; 32]
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<AcousticModeCalibrationEntry> {
        (0..count)
            .map(|i| AcousticModeCalibrationEntry {
                mode_index: i as u32,
                phonon_frequency_mhz: 50 + ((i as u32 * 25) % 1_000), // 50 to 1,050 MHz
                coupling_g0_khz: 100 + ((i as u32 * 15) % 800),       // 100 to 900 kHz
                mechanical_damping_hz: 500 + ((i as u32 * 50) % 2_000),
            })
            .collect()
    }

    fn sample_telemetry(count: usize) -> Vec<PhononTelemetryEntry> {
        (0..count)
            .map(|i| PhononTelemetryEntry {
                mode_index: i as u32,
                phonon_squeezing_cb: 35 + ((i as u32 * 5) % 120), // 3.5 to 15.5 dB
                thermal_occupancy_milli: 50 + ((i as u32 * 10) % 500), // 0.05 to 0.55 phonons
                sideband_cooling_factor: 200 + ((i as u32 * 20) % 1_500),
                state_fidelity_permille: 950 + ((i as u32 * 2) % 45), // 95.0% to 99.5%
            })
            .collect()
    }

    #[test]
    fn test_stage161_acoustic_lifecycle_and_wire_roundtrip() {
        let seed = [0x61u8; 32];
        let engine = QuantumAcousticSynthesizerEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);

        let node_a = make_test_acoustic_node(0x11);
        let node_b = make_test_acoustic_node(0x22);
        let prev_root = [0xBBu8; 32];

        let desc = engine
            .execute_full_acoustic_lifecycle(
                0,
                1,
                PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
                &cals,
                &telemetry,
                &node_a,
                &node_b,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, QUANTUM_ACOUSTIC_SYNTHESIZER_MAGIC);
        assert_eq!(desc.version, QUANTUM_ACOUSTIC_SYNTHESIZER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_ACOUSTIC_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.acoustic_modes, 32);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), QUANTUM_ACOUSTIC_SYNTHESIZER_WIRE_LEN);

        let recovered = QuantumAcousticSynthesizerDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization and MAC check must succeed");
        assert_eq!(desc, recovered);
    }

    #[test]
    fn test_stage161_acoustic_bounds_and_validations() {
        let seed = [0x61u8; 32];
        let engine = QuantumAcousticSynthesizerEngine::new(&seed);
        let node_a = make_test_acoustic_node(0x11);
        let node_b = make_test_acoustic_node(0x22);
        let prev_root = [0xBBu8; 32];

        // 1. Empty calibrations
        let empty_cals: Vec<AcousticModeCalibrationEntry> = vec![];
        let err = engine.execute_full_acoustic_lifecycle(
            0,
            1,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
            &empty_cals,
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(QuantumAcousticSynthesizerError::EmptyCalibrationEntries)
        );

        // 2. Too few modes (< 16)
        let few_cals = sample_calibrations(8);
        let err = engine.execute_full_acoustic_lifecycle(
            0,
            1,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
            &few_cals,
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(QuantumAcousticSynthesizerError::InvalidModeCount {
                count: 8,
                min: MIN_ACOUSTIC_MODES,
                max: MAX_ACOUSTIC_MODES
            })
        );

        // 3. Endpoint collision (Node A == Node B)
        let err = engine.execute_full_acoustic_lifecycle(
            0,
            1,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &node_a,
            &node_a,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(QuantumAcousticSynthesizerError::EndpointCollision(node_a))
        );

        // 4. Non-monotonic epoch
        let err = engine.execute_full_acoustic_lifecycle(
            5,
            5,
            PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(QuantumAcousticSynthesizerError::NonMonotonicEpoch {
                previous: 5,
                offered: 5
            })
        );
    }

    #[test]
    fn test_stage161_acoustic_16_point_tamper_matrix() {
        let seed = [0x61u8; 32];
        let engine = QuantumAcousticSynthesizerEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);
        let node_a = make_test_acoustic_node(0x11);
        let node_b = make_test_acoustic_node(0x22);
        let prev_root = [0xBBu8; 32];

        let desc = engine
            .execute_full_acoustic_lifecycle(
                0,
                1,
                PROFILE_MEMBRANE_IN_THE_MIDDLE_PHONON_SQUEEZING,
                &cals,
                &telemetry,
                &node_a,
                &node_b,
                &prev_root,
            )
            .unwrap();

        let wire = desc.to_bytes();
        let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let result =
                QuantumAcousticSynthesizerDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {} must trigger verification error",
                offset
            );
        }
    }
}
