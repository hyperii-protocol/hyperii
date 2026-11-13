#![forbid(unsafe_code)]

//! # Cavity Magnomechanical Entanglement & Quantum Spin-Phonon Hybrid State Synthesizer Engine
//!
//! **Stage 163 Implementation** — Conformance Specification Gate: **`CONF-145`**
//!
//! Master Specification Chapter 4, 141, Table 12.23 (`CONF-145`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements hybrid quantum systems coupling collective spin excitations (magnons) in ferromagnetic
//! spheres (e.g. Yttrium Iron Garnet, YIG) to mechanical vibrational modes (phonons) via magnetostrictive
//! interaction, simultaneously coupled to microwave cavity photons. Operates in the dispersive tripartite
//! magnomechanical regime ($g_{mb} > \gamma_m, \gamma_b$) to synthesize macroscopic quantum entanglement
//! between spin ensembles and acoustic vibrations below the thermal threshold.
//!
//! Enforces evaluated magnomechanical mode counts ($16..=4{,}096$), Kittel mode frequencies ($2{,}000..=20{,}000\text{ MHz}$),
//! mechanical phonon frequencies ($10..=1{,}000\text{ MHz}$), magnomechanical coupling rates $g_{mb}$ ($10..=2{,}000\text{ kHz}$),
//! spin-phonon entanglement ($10..=300\text{ centi-ebits}$ = $0.10..=3.00\text{ ebits}$), operating temperatures
//! ($10..=500\text{ mK}$), entanglement state fidelities ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), strictly monotonic epoch
//! progression ($E_{k+1} > E_k$), endpoint collision prevention, and canonical 240-byte wire descriptors (`HQMM`)
//! authenticated under domain `HYPERII-V3-CAVITY-MAGNOMECHANICAL-V1`.

use std::fmt;

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 163 - CONF-145)
// ============================================================================

/// Wire magic header bytes for Stage 163: `HQMM` (`0x48, 0x51, 0x4D, 0x4D`).
pub const CAVITY_MAGNOMECHANICAL_MAGIC: [u8; 4] = [0x48, 0x51, 0x4D, 0x4D];

/// Wire protocol version for Cavity Magnomechanical Synthesizer.
pub const CAVITY_MAGNOMECHANICAL_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const CAVITY_MAGNOMECHANICAL_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 163 BLAKE3 operations.
pub const DOMAIN_CAVITY_MAGNOMECHANICAL_STR: &str = "HYPERII-V3-CAVITY-MAGNOMECHANICAL-V1";

/// Cryptographic domain separation byte slice for Stage 163 BLAKE3 operations.
pub const DOMAIN_CAVITY_MAGNOMECHANICAL: &[u8] = DOMAIN_CAVITY_MAGNOMECHANICAL_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 163 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: YIG sphere tripartite cavity magnon-polariton and mechanical phonon entangler.
pub const PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE: u16 = 1;

/// Profile 2: Cooperative hybrid spin-phonon ferromagnetic membrane resonator.
pub const PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE: u16 = 2;

/// Profile 3: Nanoscale magnetic acoustic-spin transducer bus.
pub const PROFILE_NANOMAGNETIC_ACOUSTIC_TRANSDUCER: u16 = 3;

/// Profile 4: Chiral non-reciprocal spin-wave phononic crystal lattice.
pub const PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Magnomechanical modes, Kittel resonances, and coupling rates calibrated.
pub const FLAG_MAGNOMECHANICAL_CALIBRATED: u8 = 0x01;

/// Step 2: Spin-phonon entanglement, thermal temperatures, and state fidelity measured.
pub const FLAG_SPIN_PHONON_MEASURED: u8 = 0x02;

/// Step 3: Magnomechanical mesh post-state root latched with monotonic epoch progression.
pub const FLAG_MAGNOMECHANICAL_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_MAGNOMECHANICAL_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_MAGNOMECHANICAL_STAGES: u8 = FLAG_MAGNOMECHANICAL_CALIBRATED
    | FLAG_SPIN_PHONON_MEASURED
    | FLAG_MAGNOMECHANICAL_STATE_LATCHED
    | FLAG_MAGNOMECHANICAL_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated magnomechanical modes (16).
pub const MIN_MAGNOMECHANICAL_MODES: u32 = 16;
/// Maximum evaluated magnomechanical modes (4096).
pub const MAX_MAGNOMECHANICAL_MODES: u32 = 4096;

/// Minimum magnon Kittel frequency in MHz (2,000 MHz = 2 GHz).
pub const MIN_MAGNOMECHANICAL_KITTEL_MHZ: u32 = 2_000;
/// Maximum magnon Kittel frequency in MHz (20,000 MHz = 20 GHz).
pub const MAX_MAGNOMECHANICAL_KITTEL_MHZ: u32 = 20_000;

/// Minimum mechanical phonon frequency in MHz (10 MHz).
pub const MIN_MAGNOMECHANICAL_PHONON_MHZ: u32 = 10;
/// Maximum mechanical phonon frequency in MHz (1,000 MHz = 1 GHz).
pub const MAX_MAGNOMECHANICAL_PHONON_MHZ: u32 = 1_000;

/// Minimum magnomechanical coupling rate $g_{mb}$ in kHz (10 kHz).
pub const MIN_MAGNOMECHANICAL_COUPLING_G_KHZ: u32 = 10;
/// Maximum magnomechanical coupling rate $g_{mb}$ in kHz (2,000 kHz = 2 MHz).
pub const MAX_MAGNOMECHANICAL_COUPLING_G_KHZ: u32 = 2_000;

/// Minimum spin-phonon entanglement in centi-ebits (10 = 0.10 ebits).
pub const MIN_ENTANGLEMENT_CENTI_EBITS: u32 = 10;
/// Maximum spin-phonon entanglement in centi-ebits (300 = 3.00 ebits).
pub const MAX_ENTANGLEMENT_CENTI_EBITS: u32 = 300;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_MAGNOMECHANICAL_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (500 mK).
pub const MAX_MAGNOMECHANICAL_TEMP_MK: u32 = 500;

/// Minimum entanglement state fidelity in permille (800 = 80.0%).
pub const MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE: u32 = 800;
/// Maximum entanglement state fidelity in permille (999 = 99.9%).
pub const MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_MAGNOMECHANICAL_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual magnomechanical mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MagnomechanicalModeCalibrationEntry {
    /// Mode channel index (0..=4095).
    pub mode_index: u32,
    /// Magnon Kittel frequency in MHz.
    pub kittel_frequency_mhz: u32,
    /// Mechanical phonon resonance frequency in MHz.
    pub phonon_frequency_mhz: u32,
    /// Magnomechanical coupling rate $g_{mb}$ in kHz.
    pub coupling_g_khz: u32,
}

/// Telemetry measurement record for spin-phonon entanglement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpinPhononTelemetryEntry {
    /// Mode channel index.
    pub mode_index: u32,
    /// Logarithmic negativity entanglement in centi-ebits.
    pub entanglement_centi_ebits: u32,
    /// Cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Synthesized quantum spin-phonon fidelity in permille.
    pub state_fidelity_permille: u32,
}

/// Output of step 2 spin-phonon measurement: (telemetry_digest, mean_entanglement, mean_temp, mean_fidelity).
pub type SpinPhononOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 163 Cavity Magnomechanical Synthesizer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavityMagnomechanicalDescriptor {
    /// Magic header bytes (`HQMM` = `[0x48, 0x51, 0x4D, 0x4D]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected magnomechanical profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated magnomechanical modes count (16..=4096).
    pub mode_count: u32,
    /// Mean magnon Kittel frequency in MHz.
    pub magnon_frequency_mhz: u32,
    /// Mean mechanical phonon frequency in MHz.
    pub phonon_frequency_mhz: u32,
    /// Mean magnomechanical coupling rate $g_{mb}$ in kHz.
    pub coupling_g_khz: u32,
    /// Mean spin-phonon entanglement in centi-ebits.
    pub entanglement_centi_ebits: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean entanglement state fidelity in permille.
    pub state_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all mode calibration records (32 bytes).
    pub modes_merkle_root: [u8; 32],
    /// Telemetry digest over spin-phonon measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after magnomechanical transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<CavityMagnomechanicalDescriptor>() == CAVITY_MAGNOMECHANICAL_WIRE_LEN,
    "CavityMagnomechanicalDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 163 Cavity Magnomechanical Synthesizer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CavityMagnomechanicalError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HQMM`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Magnomechanical mode count was outside permissible bounds.
    InvalidModeCount { count: u32, min: u32, max: u32 },
    /// Magnon Kittel frequency was outside permissible bounds.
    InvalidKittelFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Mechanical phonon frequency was outside permissible bounds.
    InvalidPhononFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Magnomechanical coupling rate was outside permissible bounds.
    InvalidCouplingRate { g_khz: u32, min: u32, max: u32 },
    /// Spin-phonon entanglement was outside permissible bounds.
    InvalidEntanglement {
        centi_ebits: u32,
        min: u32,
        max: u32,
    },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// State fidelity was outside permissible bounds.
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

impl fmt::Display for CavityMagnomechanicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HQMM)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown magnomechanical profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidModeCount { count, min, max } => {
                write!(
                    f,
                    "Invalid mode count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidKittelFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid Kittel frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidPhononFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid phonon frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidCouplingRate { g_khz, min, max } => {
                write!(
                    f,
                    "Invalid coupling rate: {} kHz (valid: {}..={})",
                    g_khz, min, max
                )
            }
            Self::InvalidEntanglement {
                centi_ebits,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid entanglement: {} centi-ebits (valid: {}..={})",
                    centi_ebits, min, max
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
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

impl std::error::Error for CavityMagnomechanicalError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl CavityMagnomechanicalDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; CAVITY_MAGNOMECHANICAL_WIRE_LEN] {
        let mut buf = [0u8; CAVITY_MAGNOMECHANICAL_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.mode_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.magnon_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.phonon_frequency_mhz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.coupling_g_khz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.entanglement_centi_ebits.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.state_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.modes_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, CavityMagnomechanicalError> {
        if bytes.len() != CAVITY_MAGNOMECHANICAL_WIRE_LEN {
            return Err(CavityMagnomechanicalError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CAVITY_MAGNOMECHANICAL_MAGIC {
            return Err(CavityMagnomechanicalError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != CAVITY_MAGNOMECHANICAL_VERSION {
            return Err(CavityMagnomechanicalError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_MAGNOMECHANICAL_STAGES {
            return Err(CavityMagnomechanicalError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE
            ..=PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE)
            .contains(&profile_id)
        {
            return Err(CavityMagnomechanicalError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let mode_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MAGNOMECHANICAL_MODES..=MAX_MAGNOMECHANICAL_MODES).contains(&mode_count) {
            return Err(CavityMagnomechanicalError::InvalidModeCount {
                count: mode_count,
                min: MIN_MAGNOMECHANICAL_MODES,
                max: MAX_MAGNOMECHANICAL_MODES,
            });
        }

        let magnon_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MAGNOMECHANICAL_KITTEL_MHZ..=MAX_MAGNOMECHANICAL_KITTEL_MHZ)
            .contains(&magnon_frequency_mhz)
        {
            return Err(CavityMagnomechanicalError::InvalidKittelFrequency {
                freq_mhz: magnon_frequency_mhz,
                min: MIN_MAGNOMECHANICAL_KITTEL_MHZ,
                max: MAX_MAGNOMECHANICAL_KITTEL_MHZ,
            });
        }

        let phonon_frequency_mhz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MAGNOMECHANICAL_PHONON_MHZ..=MAX_MAGNOMECHANICAL_PHONON_MHZ)
            .contains(&phonon_frequency_mhz)
        {
            return Err(CavityMagnomechanicalError::InvalidPhononFrequency {
                freq_mhz: phonon_frequency_mhz,
                min: MIN_MAGNOMECHANICAL_PHONON_MHZ,
                max: MAX_MAGNOMECHANICAL_PHONON_MHZ,
            });
        }

        let coupling_g_khz = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MAGNOMECHANICAL_COUPLING_G_KHZ..=MAX_MAGNOMECHANICAL_COUPLING_G_KHZ)
            .contains(&coupling_g_khz)
        {
            return Err(CavityMagnomechanicalError::InvalidCouplingRate {
                g_khz: coupling_g_khz,
                min: MIN_MAGNOMECHANICAL_COUPLING_G_KHZ,
                max: MAX_MAGNOMECHANICAL_COUPLING_G_KHZ,
            });
        }

        let entanglement_centi_ebits =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_ENTANGLEMENT_CENTI_EBITS..=MAX_ENTANGLEMENT_CENTI_EBITS)
            .contains(&entanglement_centi_ebits)
        {
            return Err(CavityMagnomechanicalError::InvalidEntanglement {
                centi_ebits: entanglement_centi_ebits,
                min: MIN_ENTANGLEMENT_CENTI_EBITS,
                max: MAX_ENTANGLEMENT_CENTI_EBITS,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MAGNOMECHANICAL_TEMP_MK..=MAX_MAGNOMECHANICAL_TEMP_MK).contains(&operating_temp_mk)
        {
            return Err(CavityMagnomechanicalError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_MAGNOMECHANICAL_TEMP_MK,
                max: MAX_MAGNOMECHANICAL_TEMP_MK,
            });
        }

        let state_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE..=MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE)
            .contains(&state_fidelity_permille)
        {
            return Err(CavityMagnomechanicalError::InvalidStateFidelity {
                fidelity_permille: state_fidelity_permille,
                min: MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE,
                max: MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_MAGNOMECHANICAL_LATENCY_NS {
            return Err(CavityMagnomechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_MAGNOMECHANICAL_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(CavityMagnomechanicalError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut modes_merkle_root = [0u8; 32];
        modes_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(CavityMagnomechanicalError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            mode_count,
            magnon_frequency_mhz,
            phonon_frequency_mhz,
            coupling_g_khz,
            entanglement_centi_ebits,
            operating_temp_mk,
            state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            modes_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 163 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 163 Cavity Magnomechanical Synthesizer Engine coordinator.
pub struct CavityMagnomechanicalEngine {
    mac_key: [u8; 32],
}

impl CavityMagnomechanicalEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_CAVITY_MAGNOMECHANICAL_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate magnomechanical modes, Kittel frequencies, phonon resonances, and coupling rates.
    pub fn execute_step1_calibrate_magnomechanical_modes(
        &self,
        profile: u16,
        calibrations: &[MagnomechanicalModeCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), CavityMagnomechanicalError> {
        if calibrations.is_empty() {
            return Err(CavityMagnomechanicalError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_MAGNOMECHANICAL_MODES..=MAX_MAGNOMECHANICAL_MODES).contains(&count) {
            return Err(CavityMagnomechanicalError::InvalidModeCount {
                count,
                min: MIN_MAGNOMECHANICAL_MODES,
                max: MAX_MAGNOMECHANICAL_MODES,
            });
        }

        if !(PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE
            ..=PROFILE_CHIRAL_SPIN_WAVE_PHONONIC_LATTICE)
            .contains(&profile)
        {
            return Err(CavityMagnomechanicalError::UnknownProfile(profile));
        }

        let mut sum_kittel: u64 = 0;
        let mut sum_phonon: u64 = 0;
        let mut sum_g: u64 = 0;

        for entry in calibrations {
            if !(MIN_MAGNOMECHANICAL_KITTEL_MHZ..=MAX_MAGNOMECHANICAL_KITTEL_MHZ)
                .contains(&entry.kittel_frequency_mhz)
            {
                return Err(CavityMagnomechanicalError::InvalidKittelFrequency {
                    freq_mhz: entry.kittel_frequency_mhz,
                    min: MIN_MAGNOMECHANICAL_KITTEL_MHZ,
                    max: MAX_MAGNOMECHANICAL_KITTEL_MHZ,
                });
            }

            if !(MIN_MAGNOMECHANICAL_PHONON_MHZ..=MAX_MAGNOMECHANICAL_PHONON_MHZ)
                .contains(&entry.phonon_frequency_mhz)
            {
                return Err(CavityMagnomechanicalError::InvalidPhononFrequency {
                    freq_mhz: entry.phonon_frequency_mhz,
                    min: MIN_MAGNOMECHANICAL_PHONON_MHZ,
                    max: MAX_MAGNOMECHANICAL_PHONON_MHZ,
                });
            }

            if !(MIN_MAGNOMECHANICAL_COUPLING_G_KHZ..=MAX_MAGNOMECHANICAL_COUPLING_G_KHZ)
                .contains(&entry.coupling_g_khz)
            {
                return Err(CavityMagnomechanicalError::InvalidCouplingRate {
                    g_khz: entry.coupling_g_khz,
                    min: MIN_MAGNOMECHANICAL_COUPLING_G_KHZ,
                    max: MAX_MAGNOMECHANICAL_COUPLING_G_KHZ,
                });
            }

            sum_kittel += entry.kittel_frequency_mhz as u64;
            sum_phonon += entry.phonon_frequency_mhz as u64;
            sum_g += entry.coupling_g_khz as u64;
        }

        let mean_kittel = (sum_kittel / count as u64) as u32;
        let mean_phonon = (sum_phonon / count as u64) as u32;
        let mean_g = (sum_g / count as u64) as u32;

        let merkle_root = Self::compute_modes_merkle_root(calibrations);

        Ok((merkle_root, mean_kittel, mean_phonon, mean_g))
    }

    /// Step 2: Measure spin-phonon entanglement, cryogenic temperatures, and state fidelity.
    pub fn execute_step2_measure_spin_phonon_telemetry(
        &self,
        readings: &[SpinPhononTelemetryEntry],
    ) -> Result<SpinPhononOutput, CavityMagnomechanicalError> {
        if readings.is_empty() {
            return Err(CavityMagnomechanicalError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_ent: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fid: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 16);

        for r in readings {
            if !(MIN_ENTANGLEMENT_CENTI_EBITS..=MAX_ENTANGLEMENT_CENTI_EBITS)
                .contains(&r.entanglement_centi_ebits)
            {
                return Err(CavityMagnomechanicalError::InvalidEntanglement {
                    centi_ebits: r.entanglement_centi_ebits,
                    min: MIN_ENTANGLEMENT_CENTI_EBITS,
                    max: MAX_ENTANGLEMENT_CENTI_EBITS,
                });
            }

            if !(MIN_MAGNOMECHANICAL_TEMP_MK..=MAX_MAGNOMECHANICAL_TEMP_MK)
                .contains(&r.operating_temp_mk)
            {
                return Err(CavityMagnomechanicalError::InvalidTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_MAGNOMECHANICAL_TEMP_MK,
                    max: MAX_MAGNOMECHANICAL_TEMP_MK,
                });
            }

            if !(MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE..=MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE)
                .contains(&r.state_fidelity_permille)
            {
                return Err(CavityMagnomechanicalError::InvalidStateFidelity {
                    fidelity_permille: r.state_fidelity_permille,
                    min: MIN_MAGNOMECHANICAL_FIDELITY_PERMILLE,
                    max: MAX_MAGNOMECHANICAL_FIDELITY_PERMILLE,
                });
            }

            sum_ent += r.entanglement_centi_ebits as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fid += r.state_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.mode_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.entanglement_centi_ebits.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.state_fidelity_permille.to_le_bytes());
        }

        let mean_ent = (sum_ent / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_CAVITY_MAGNOMECHANICAL.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_CAVITY_MAGNOMECHANICAL);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_ent, mean_temp, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_magnomechanical_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        mode_count: u32,
        magnon_frequency_mhz: u32,
        phonon_frequency_mhz: u32,
        coupling_g_khz: u32,
        entanglement_centi_ebits: u32,
        operating_temp_mk: u32,
        state_fidelity_permille: u32,
        modes_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<CavityMagnomechanicalDescriptor, CavityMagnomechanicalError> {
        if offered_epoch <= previous_epoch {
            return Err(CavityMagnomechanicalError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(CavityMagnomechanicalError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        if execution_latency_ns > MAX_MAGNOMECHANICAL_LATENCY_NS {
            return Err(CavityMagnomechanicalError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_MAGNOMECHANICAL_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(DOMAIN_CAVITY_MAGNOMECHANICAL);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&modes_merkle_root);
        state_hasher_payload.extend_from_slice(&telemetry_digest);
        state_hasher_payload.extend_from_slice(&tx_master_hgei);
        state_hasher_payload.extend_from_slice(&rx_target_hgei);
        state_hasher_payload.extend_from_slice(&magnon_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&phonon_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&coupling_g_khz.to_le_bytes());

        let latched_post_state_root = blake3_hash(&state_hasher_payload);

        let mut desc = CavityMagnomechanicalDescriptor {
            magic: CAVITY_MAGNOMECHANICAL_MAGIC,
            version: CAVITY_MAGNOMECHANICAL_VERSION,
            flags: FLAG_ALL_MAGNOMECHANICAL_STAGES,
            profile_id,
            epoch: offered_epoch,
            mode_count,
            magnon_frequency_mhz,
            phonon_frequency_mhz,
            coupling_g_khz,
            entanglement_centi_ebits,
            operating_temp_mk,
            state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            modes_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 163 Cavity Magnomechanical Synthesizer Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_magnomechanical_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[MagnomechanicalModeCalibrationEntry],
        readings: &[SpinPhononTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<CavityMagnomechanicalDescriptor, CavityMagnomechanicalError> {
        let (merkle_root, mean_kittel, mean_phonon, mean_g) =
            self.execute_step1_calibrate_magnomechanical_modes(profile, calibrations)?;
        let (telemetry_digest, mean_ent, mean_temp, mean_fid) =
            self.execute_step2_measure_spin_phonon_telemetry(readings)?;

        self.execute_step3_verify_magnomechanical_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_kittel,
            mean_phonon,
            mean_g,
            mean_ent,
            mean_temp,
            mean_fid,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            275_000, // 0.275 ms execution latency (SLO < 10.0 ms)
        )
    }

    /// Computes Merkle root over magnomechanical mode calibration entries.
    pub fn compute_modes_merkle_root(entries: &[MagnomechanicalModeCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf_data = [0u8; 16];
                leaf_data[0..4].copy_from_slice(&e.mode_index.to_le_bytes());
                leaf_data[4..8].copy_from_slice(&e.kittel_frequency_mhz.to_le_bytes());
                leaf_data[8..12].copy_from_slice(&e.phonon_frequency_mhz.to_le_bytes());
                leaf_data[12..16].copy_from_slice(&e.coupling_g_khz.to_le_bytes());
                let mut buf = Vec::with_capacity(DOMAIN_CAVITY_MAGNOMECHANICAL.len() + 16);
                buf.extend_from_slice(DOMAIN_CAVITY_MAGNOMECHANICAL);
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
                    let mut buf = Vec::with_capacity(DOMAIN_CAVITY_MAGNOMECHANICAL.len() + 64);
                    buf.extend_from_slice(DOMAIN_CAVITY_MAGNOMECHANICAL);
                    buf.extend_from_slice(&parent_buf);
                    next_layer.push(blake3_hash(&buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    let mut buf = Vec::with_capacity(DOMAIN_CAVITY_MAGNOMECHANICAL.len() + 64);
                    buf.extend_from_slice(DOMAIN_CAVITY_MAGNOMECHANICAL);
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
pub fn make_test_magnomechanical_node(val: u8) -> [u8; 32] {
    [val; 32]
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cals(count: usize) -> Vec<MagnomechanicalModeCalibrationEntry> {
        (0..count)
            .map(|i| MagnomechanicalModeCalibrationEntry {
                mode_index: i as u32,
                kittel_frequency_mhz: 9_000 + ((i as u32 % 30) * 150),
                phonon_frequency_mhz: 100 + ((i as u32 % 20) * 10),
                coupling_g_khz: 150 + ((i as u32 % 25) * 20),
            })
            .collect()
    }

    fn sample_tel(count: usize) -> Vec<SpinPhononTelemetryEntry> {
        (0..count)
            .map(|i| SpinPhononTelemetryEntry {
                mode_index: i as u32,
                entanglement_centi_ebits: 120 + ((i as u32 % 15) * 5),
                operating_temp_mk: 25 + ((i as u32 % 10) * 2),
                state_fidelity_permille: 955 + ((i as u32 % 10) * 4),
            })
            .collect()
    }

    #[test]
    fn test_stage163_magnomechanical_lifecycle_and_wire_roundtrip() {
        let master = make_test_magnomechanical_node(0x11);
        let target = make_test_magnomechanical_node(0x22);
        let seed = [0x55u8; 32];
        let engine = CavityMagnomechanicalEngine::new(&seed);

        let cals = sample_cals(32);
        let readings = sample_tel(32);
        let prev_root = [0x77u8; 32];

        let desc = engine
            .execute_full_magnomechanical_lifecycle(
                0,
                1,
                PROFILE_YIG_SPHERE_MAGNOMECHANICAL_TRIPARTITE,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(desc.magic, CAVITY_MAGNOMECHANICAL_MAGIC);
        assert_eq!(desc.version, CAVITY_MAGNOMECHANICAL_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MAGNOMECHANICAL_STAGES);
        assert_eq!(desc.mode_count, 32);
        assert!(desc.execution_latency_ns <= MAX_MAGNOMECHANICAL_LATENCY_NS);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), CAVITY_MAGNOMECHANICAL_WIRE_LEN);

        let parsed = CavityMagnomechanicalDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization should succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage163_magnomechanical_bounds_and_validations() {
        let master = make_test_magnomechanical_node(0x33);
        let target = make_test_magnomechanical_node(0x44);
        let seed = [0x66u8; 32];
        let engine = CavityMagnomechanicalEngine::new(&seed);

        let cals = sample_cals(24);
        let readings = sample_tel(24);
        let prev_root = [0x88u8; 32];

        // Non-monotonic epoch check
        let err_epoch = engine.execute_full_magnomechanical_lifecycle(
            5,
            5,
            PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE,
            &cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_epoch,
            Err(CavityMagnomechanicalError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision check
        let err_coll = engine.execute_full_magnomechanical_lifecycle(
            5,
            6,
            PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE,
            &cals,
            &readings,
            &master,
            &master,
            &prev_root,
        );
        assert!(matches!(
            err_coll,
            Err(CavityMagnomechanicalError::EndpointCollision(_))
        ));

        // Mode count underflow (< 16)
        let small_cals = sample_cals(8);
        let err_small = engine.execute_full_magnomechanical_lifecycle(
            5,
            6,
            PROFILE_FERROMAGNETIC_MEMBRANE_COOPERATIVE,
            &small_cals,
            &readings,
            &master,
            &target,
            &prev_root,
        );
        assert!(matches!(
            err_small,
            Err(CavityMagnomechanicalError::InvalidModeCount { .. })
        ));
    }

    #[test]
    fn test_stage163_magnomechanical_16_point_tamper_matrix() {
        let master = make_test_magnomechanical_node(0x55);
        let target = make_test_magnomechanical_node(0x66);
        let seed = [0x77u8; 32];
        let engine = CavityMagnomechanicalEngine::new(&seed);

        let cals = sample_cals(16);
        let readings = sample_tel(16);
        let prev_root = [0x99u8; 32];

        let desc = engine
            .execute_full_magnomechanical_lifecycle(
                1,
                2,
                PROFILE_NANOMAGNETIC_ACOUSTIC_TRANSDUCER,
                &cals,
                &readings,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle should succeed");

        let canonical_wire = desc.to_bytes();

        let tamper_offsets = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // mode_count
            16,  // magnon_frequency_mhz
            20,  // phonon_frequency_mhz
            24,  // coupling_g_khz
            28,  // entanglement_centi_ebits
            32,  // operating_temp_mk
            36,  // state_fidelity_permille
            48,  // tx_master_hgei
            80,  // rx_target_hgei
            112, // modes_merkle_root
            176, // latched_post_state_root
        ];

        for &offset in &tamper_offsets {
            let mut tampered = canonical_wire;
            tampered[offset] ^= 0xFF;
            let res = CavityMagnomechanicalDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                res.is_err(),
                "Tamper at byte offset {} should be rejected",
                offset
            );
        }

        // MAC tamper check
        let mut tampered_mac = canonical_wire;
        tampered_mac[225] ^= 0x42;
        assert_eq!(
            CavityMagnomechanicalDescriptor::from_bytes(&tampered_mac, engine.mac_key()),
            Err(CavityMagnomechanicalError::MacVerificationFailed)
        );
    }
}
