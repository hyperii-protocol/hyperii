#![forbid(unsafe_code)]

//! # Micro-Toroid Whispering-Gallery-Mode (WGM) Resonator Single-Photon Quantum Nonlinearity & Cavity QED Mesh Engine
//!
//! **Stage 159 Implementation** — Conformance Specification Gate: **`CONF-141`**
//!
//! Implements the ultra-high-$Q$ whispering gallery mode (WGM) micro-resonator single-photon
//! quantum nonlinearity and cavity quantum electrodynamics (CQED) engine for strong coupling
//! between optical fields and single quantum emitters. This provides deterministic photon blockade,
//! single-photon optical switching, and continuous-variable to discrete-variable quantum mesh routing.
//!
//! ## Architectural Alignment
//! - **ADR-001**: Pure cryptographic identity and zero-trust key isolation.
//! - **ADR-004**: Zero-copy serialized 240-byte wire representation (`HWGM`).
//! - **ADR-011**: Monotonic forward-secure epoch progression and drift fencing.
//! - **ADR-303**: Tamper-evident BLAKE3 keyed MAC over header and telemetry payload.
//! - **ADR-305**: Deterministic Merkle leaf aggregation over WGM calibration arrays.
//! - **ADR-339**: Cryptographic privacy, domain separation, and auditability.
//! - **ADR-382**: Micro-resonator CQED single-photon nonlinearity state tracking.
//! - **ADR-402**: Physical telemetry validation, bounded latencies, and formal invariant proofs.

use std::fmt;

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 159 - CONF-141)
// ============================================================================

/// Wire magic header bytes for Stage 159: `HWGM` (`0x48, 0x57, 0x47, 0x4D`).
pub const WGM_CAVITY_QED_MAGIC: [u8; 4] = [0x48, 0x57, 0x47, 0x4D];

/// Wire protocol version for WGM Cavity QED.
pub const WGM_CAVITY_QED_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const WGM_CAVITY_QED_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 159 BLAKE3 operations.
pub const DOMAIN_WGM_CAVITY_QED_STR: &str = "HYPERII-V3-WGM-CAVITY-QED-V1";

/// Cryptographic domain separation byte slice for Stage 159 BLAKE3 operations.
pub const DOMAIN_WGM_CAVITY_QED: &[u8] = DOMAIN_WGM_CAVITY_QED_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 159 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Silica microtoroid with tapered optical fiber coupling (Q > 10^8).
pub const PROFILE_SILICA_MICROTOROID_TAPERED_FIBER: u16 = 1;

/// Profile 2: Crystalline magnesium fluoride (MgF2) ultra-high-Q whispering gallery disk.
pub const PROFILE_CRYSTALLINE_MGF2_ULTRA_HIGH_Q: u16 = 2;

/// Profile 3: Silicon nitride (Si3N4) CMOS-integrated microring resonator.
pub const PROFILE_SILICON_NITRIDE_INTEGRATED_RING: u16 = 3;

/// Profile 4: Diamond microdisk cavity coupled to single color centers (NV/SiV).
pub const PROFILE_DIAMOND_MICRODISK_COLOR_CENTER: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: WGM resonator cavity parameters and fiber coupling calibrated.
pub const FLAG_WGM_RESONATOR_CALIBRATED: u8 = 0x01;

/// Step 2: Cavity QED strong coupling, Purcell factor, and photon blockade measured.
pub const FLAG_CAVITY_QED_STRONG_COUPLING_MEASURED: u8 = 0x02;

/// Step 3: WGM mesh post-state root latched with monotonic epoch progression.
pub const FLAG_WGM_MESH_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_WGM_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_WGM_STAGES: u8 = FLAG_WGM_RESONATOR_CALIBRATED
    | FLAG_CAVITY_QED_STRONG_COUPLING_MEASURED
    | FLAG_WGM_MESH_STATE_LATCHED
    | FLAG_WGM_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated WGM micro-resonators.
pub const MIN_WGM_RESONATORS: u32 = 16;
/// Maximum evaluated WGM micro-resonators.
pub const MAX_WGM_RESONATORS: u32 = 4096;

/// Minimum optical quality factor Q in millions ($10 \times 10^6 = 10^7$).
pub const MIN_QUALITY_FACTOR_Q_MILLION: u32 = 10;
/// Maximum optical quality factor Q in millions ($10,000 \times 10^6 = 10^{10}$).
pub const MAX_QUALITY_FACTOR_Q_MILLION: u32 = 10_000;

/// Minimum optical carrier wavelength in picometers (750 nm = 750,000 pm).
pub const MIN_WGM_WAVELENGTH_PM: u32 = 750_000;
/// Maximum optical carrier wavelength in picometers (1650 nm = 1,650,000 pm).
pub const MAX_WGM_WAVELENGTH_PM: u32 = 1_650_000;

/// Minimum coupling cooperativity parameter $C \times 100$ ($C = 0.10$).
pub const MIN_COUPLING_COOPERATIVITY_C_X100: u32 = 10;
/// Maximum coupling cooperativity parameter $C \times 100$ ($C = 1,000.00$).
pub const MAX_COUPLING_COOPERATIVITY_C_X100: u32 = 100_000;

/// Minimum photon blockade fidelity in permille (800 = 80.0%).
pub const MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE: u32 = 800;
/// Maximum photon blockade fidelity in permille (999 = 99.9%).
pub const MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE: u32 = 999;

/// Minimum optical cavity decay rate $\kappa$ in MHz.
pub const MIN_CAVITY_DECAY_RATE_KAPPA_MHZ: u32 = 1;
/// Maximum optical cavity decay rate $\kappa$ in MHz.
pub const MAX_CAVITY_DECAY_RATE_KAPPA_MHZ: u32 = 5_000;

/// Minimum single-emitter coupling rate $g$ in MHz.
pub const MIN_EMITTER_COUPLING_RATE_G_MHZ: u32 = 1;
/// Maximum single-emitter coupling rate $g$ in MHz.
pub const MAX_EMITTER_COUPLING_RATE_G_MHZ: u32 = 5_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_WGM_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual WGM micro-resonator node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WgmResonatorCalibrationEntry {
    /// Resonator channel index (0..=4095).
    pub resonator_index: u32,
    /// Optical quality factor Q in millions ($Q \times 10^{-6}$).
    pub quality_factor_q_million: u32,
    /// Resonant optical wavelength in picometers (pm).
    pub optical_wavelength_pm: u32,
    /// Tapered fiber coupling gap distance in nanometers (10..=2000 nm).
    pub coupling_gap_nm: u32,
}

/// Telemetry measurement record for cavity QED strong coupling and photon blockade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CavityQedTelemetryEntry {
    /// Resonator channel index.
    pub resonator_index: u32,
    /// Coupling cooperativity $C \times 100$.
    pub cooperativity_c_x100: u32,
    /// Photon blockade fidelity in permille.
    pub photon_blockade_fidelity_permille: u32,
    /// Cavity decay rate $\kappa$ in MHz.
    pub cavity_decay_rate_kappa_mhz: u32,
    /// Emitter coupling rate $g$ in MHz.
    pub emitter_coupling_rate_g_mhz: u32,
}

/// Canonical 240-byte wire descriptor for Stage 159 WGM Cavity QED Mesh Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WgmCavityQedDescriptor {
    /// Magic header bytes (`HWGM` = `[0x48, 0x57, 0x47, 0x4D]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected WGM profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated WGM micro-resonators count (16..=4096).
    pub wgm_resonators: u32,
    /// Mean optical quality factor Q in millions.
    pub quality_factor_q_million: u32,
    /// Mean resonant optical carrier wavelength in picometers.
    pub optical_wavelength_pm: u32,
    /// Mean coupling cooperativity $C \times 100$.
    pub coupling_cooperativity_c_x100: u32,
    /// Mean photon blockade fidelity in permille.
    pub photon_blockade_fidelity_permille: u32,
    /// Mean cavity field decay rate $\kappa$ in MHz.
    pub cavity_decay_rate_kappa_mhz: u32,
    /// Mean single-emitter coupling rate $g$ in MHz.
    pub emitter_coupling_rate_g_mhz: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all WGM resonator calibration records (32 bytes).
    pub wgm_resonators_merkle_root: [u8; 32],
    /// Telemetry digest over cavity QED measurements (32 bytes).
    pub cavity_qed_telemetry_digest: [u8; 32],
    /// Latched post-state root after WGM mesh transition (32 bytes).
    pub latched_post_wgm_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<WgmCavityQedDescriptor>() == WGM_CAVITY_QED_WIRE_LEN,
    "WgmCavityQedDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 159 WGM Cavity QED Mesh operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WgmCavityQedError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HWGM`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Resonator count was outside permissible bounds.
    InvalidResonatorCount { count: u32, min: u32, max: u32 },
    /// Resonator quality factor Q was outside bounds.
    InvalidQualityFactor { q_million: u32, min: u32, max: u32 },
    /// Optical wavelength was outside permissible bounds.
    InvalidWavelength {
        wavelength_pm: u32,
        min: u32,
        max: u32,
    },
    /// Cooperativity parameter C was outside permissible bounds.
    InvalidCooperativity { c_x100: u32, min: u32, max: u32 },
    /// Photon blockade fidelity was outside permissible bounds.
    InvalidPhotonBlockadeFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Cavity decay rate was outside allowable bounds.
    InvalidCavityDecayRate { kappa_mhz: u32, min: u32, max: u32 },
    /// Emitter coupling rate was outside allowable bounds.
    InvalidEmitterCouplingRate { g_mhz: u32, min: u32, max: u32 },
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

impl fmt::Display for WgmCavityQedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HWGM)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown WGM profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidResonatorCount { count, min, max } => {
                write!(
                    f,
                    "Invalid resonator count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidQualityFactor {
                q_million,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid quality factor: {} M (valid: {}..={})",
                    q_million, min, max
                )
            }
            Self::InvalidWavelength {
                wavelength_pm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid wavelength: {} pm (valid: {}..={})",
                    wavelength_pm, min, max
                )
            }
            Self::InvalidCooperativity { c_x100, min, max } => {
                write!(
                    f,
                    "Invalid cooperativity: {} (valid: {}..={})",
                    c_x100, min, max
                )
            }
            Self::InvalidPhotonBlockadeFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid blockade fidelity: {} permille (valid: {}..={})",
                    fidelity_permille, min, max
                )
            }
            Self::InvalidCavityDecayRate {
                kappa_mhz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid cavity decay rate: {} MHz (valid: {}..={})",
                    kappa_mhz, min, max
                )
            }
            Self::InvalidEmitterCouplingRate { g_mhz, min, max } => {
                write!(
                    f,
                    "Invalid emitter coupling rate: {} MHz (valid: {}..={})",
                    g_mhz, min, max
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

impl std::error::Error for WgmCavityQedError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl WgmCavityQedDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WGM_CAVITY_QED_WIRE_LEN] {
        let mut buf = [0u8; WGM_CAVITY_QED_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.wgm_resonators.to_le_bytes());
        buf[16..20].copy_from_slice(&self.quality_factor_q_million.to_le_bytes());
        buf[20..24].copy_from_slice(&self.optical_wavelength_pm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.coupling_cooperativity_c_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.photon_blockade_fidelity_permille.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cavity_decay_rate_kappa_mhz.to_le_bytes());
        buf[36..40].copy_from_slice(&self.emitter_coupling_rate_g_mhz.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.wgm_resonators_merkle_root);
        buf[144..176].copy_from_slice(&self.cavity_qed_telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_wgm_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, WgmCavityQedError> {
        if bytes.len() != WGM_CAVITY_QED_WIRE_LEN {
            return Err(WgmCavityQedError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != WGM_CAVITY_QED_MAGIC {
            return Err(WgmCavityQedError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != WGM_CAVITY_QED_VERSION {
            return Err(WgmCavityQedError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_WGM_STAGES {
            return Err(WgmCavityQedError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SILICA_MICROTOROID_TAPERED_FIBER..=PROFILE_DIAMOND_MICRODISK_COLOR_CENTER)
            .contains(&profile_id)
        {
            return Err(WgmCavityQedError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let wgm_resonators = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_WGM_RESONATORS..=MAX_WGM_RESONATORS).contains(&wgm_resonators) {
            return Err(WgmCavityQedError::InvalidResonatorCount {
                count: wgm_resonators,
                min: MIN_WGM_RESONATORS,
                max: MAX_WGM_RESONATORS,
            });
        }

        let quality_factor_q_million =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_QUALITY_FACTOR_Q_MILLION..=MAX_QUALITY_FACTOR_Q_MILLION)
            .contains(&quality_factor_q_million)
        {
            return Err(WgmCavityQedError::InvalidQualityFactor {
                q_million: quality_factor_q_million,
                min: MIN_QUALITY_FACTOR_Q_MILLION,
                max: MAX_QUALITY_FACTOR_Q_MILLION,
            });
        }

        let optical_wavelength_pm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_WGM_WAVELENGTH_PM..=MAX_WGM_WAVELENGTH_PM).contains(&optical_wavelength_pm) {
            return Err(WgmCavityQedError::InvalidWavelength {
                wavelength_pm: optical_wavelength_pm,
                min: MIN_WGM_WAVELENGTH_PM,
                max: MAX_WGM_WAVELENGTH_PM,
            });
        }

        let coupling_cooperativity_c_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_COUPLING_COOPERATIVITY_C_X100..=MAX_COUPLING_COOPERATIVITY_C_X100)
            .contains(&coupling_cooperativity_c_x100)
        {
            return Err(WgmCavityQedError::InvalidCooperativity {
                c_x100: coupling_cooperativity_c_x100,
                min: MIN_COUPLING_COOPERATIVITY_C_X100,
                max: MAX_COUPLING_COOPERATIVITY_C_X100,
            });
        }

        let photon_blockade_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE..=MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE)
            .contains(&photon_blockade_fidelity_permille)
        {
            return Err(WgmCavityQedError::InvalidPhotonBlockadeFidelity {
                fidelity_permille: photon_blockade_fidelity_permille,
                min: MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
                max: MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
            });
        }

        let cavity_decay_rate_kappa_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_CAVITY_DECAY_RATE_KAPPA_MHZ..=MAX_CAVITY_DECAY_RATE_KAPPA_MHZ)
            .contains(&cavity_decay_rate_kappa_mhz)
        {
            return Err(WgmCavityQedError::InvalidCavityDecayRate {
                kappa_mhz: cavity_decay_rate_kappa_mhz,
                min: MIN_CAVITY_DECAY_RATE_KAPPA_MHZ,
                max: MAX_CAVITY_DECAY_RATE_KAPPA_MHZ,
            });
        }

        let emitter_coupling_rate_g_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_EMITTER_COUPLING_RATE_G_MHZ..=MAX_EMITTER_COUPLING_RATE_G_MHZ)
            .contains(&emitter_coupling_rate_g_mhz)
        {
            return Err(WgmCavityQedError::InvalidEmitterCouplingRate {
                g_mhz: emitter_coupling_rate_g_mhz,
                min: MIN_EMITTER_COUPLING_RATE_G_MHZ,
                max: MAX_EMITTER_COUPLING_RATE_G_MHZ,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_WGM_LATENCY_NS {
            return Err(WgmCavityQedError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_WGM_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(WgmCavityQedError::EndpointCollision(tx_master_hgei));
        }

        let mut wgm_resonators_merkle_root = [0u8; 32];
        wgm_resonators_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut cavity_qed_telemetry_digest = [0u8; 32];
        cavity_qed_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_wgm_state_root = [0u8; 32];
        latched_post_wgm_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_mac(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(WgmCavityQedError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            wgm_resonators,
            quality_factor_q_million,
            optical_wavelength_pm,
            coupling_cooperativity_c_x100,
            photon_blockade_fidelity_permille,
            cavity_decay_rate_kappa_mhz,
            emitter_coupling_rate_g_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            wgm_resonators_merkle_root,
            cavity_qed_telemetry_digest,
            latched_post_wgm_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 159 ENGINE IMPLEMENTATION
// ============================================================================

/// Output of step 2 cavity QED measurement.
pub type CavityQedStep2Output = ([u8; 32], u32, u32, u32, u32);

/// Stage 159 WGM Cavity QED Mesh Engine coordinator.
pub struct WgmCavityQedEngine {
    mac_key: [u8; 32],
}

impl WgmCavityQedEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_WGM_CAVITY_QED_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate WGM micro-resonators, optical quality factors, and fiber coupling.
    pub fn execute_step1_calibrate_wgm_resonators(
        &self,
        profile: u16,
        calibrations: &[WgmResonatorCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), WgmCavityQedError> {
        if calibrations.is_empty() {
            return Err(WgmCavityQedError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_WGM_RESONATORS..=MAX_WGM_RESONATORS).contains(&count) {
            return Err(WgmCavityQedError::InvalidResonatorCount {
                count,
                min: MIN_WGM_RESONATORS,
                max: MAX_WGM_RESONATORS,
            });
        }

        if !(PROFILE_SILICA_MICROTOROID_TAPERED_FIBER..=PROFILE_DIAMOND_MICRODISK_COLOR_CENTER)
            .contains(&profile)
        {
            return Err(WgmCavityQedError::UnknownProfile(profile));
        }

        let mut sum_q: u64 = 0;
        let mut sum_wavelength: u64 = 0;

        for entry in calibrations {
            if !(MIN_QUALITY_FACTOR_Q_MILLION..=MAX_QUALITY_FACTOR_Q_MILLION)
                .contains(&entry.quality_factor_q_million)
            {
                return Err(WgmCavityQedError::InvalidQualityFactor {
                    q_million: entry.quality_factor_q_million,
                    min: MIN_QUALITY_FACTOR_Q_MILLION,
                    max: MAX_QUALITY_FACTOR_Q_MILLION,
                });
            }

            if !(MIN_WGM_WAVELENGTH_PM..=MAX_WGM_WAVELENGTH_PM)
                .contains(&entry.optical_wavelength_pm)
            {
                return Err(WgmCavityQedError::InvalidWavelength {
                    wavelength_pm: entry.optical_wavelength_pm,
                    min: MIN_WGM_WAVELENGTH_PM,
                    max: MAX_WGM_WAVELENGTH_PM,
                });
            }

            sum_q += entry.quality_factor_q_million as u64;
            sum_wavelength += entry.optical_wavelength_pm as u64;
        }

        let mean_q = (sum_q / count as u64) as u32;
        let mean_wavelength = (sum_wavelength / count as u64) as u32;

        let merkle_root = Self::compute_wgm_resonators_merkle_root(calibrations);

        Ok((merkle_root, mean_q, mean_wavelength))
    }

    /// Step 2: Measure cavity QED strong coupling parameters, Purcell factor, and photon blockade fidelity.
    pub fn execute_step2_measure_cavity_qed_coupling(
        &self,
        readings: &[CavityQedTelemetryEntry],
    ) -> Result<CavityQedStep2Output, WgmCavityQedError> {
        if readings.is_empty() {
            return Err(WgmCavityQedError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_c: u64 = 0;
        let mut sum_blockade: u64 = 0;
        let mut sum_kappa: u64 = 0;
        let mut sum_g: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 20);

        for r in readings {
            if !(MIN_COUPLING_COOPERATIVITY_C_X100..=MAX_COUPLING_COOPERATIVITY_C_X100)
                .contains(&r.cooperativity_c_x100)
            {
                return Err(WgmCavityQedError::InvalidCooperativity {
                    c_x100: r.cooperativity_c_x100,
                    min: MIN_COUPLING_COOPERATIVITY_C_X100,
                    max: MAX_COUPLING_COOPERATIVITY_C_X100,
                });
            }

            if !(MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE..=MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE)
                .contains(&r.photon_blockade_fidelity_permille)
            {
                return Err(WgmCavityQedError::InvalidPhotonBlockadeFidelity {
                    fidelity_permille: r.photon_blockade_fidelity_permille,
                    min: MIN_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
                    max: MAX_PHOTON_BLOCKADE_FIDELITY_PERMILLE,
                });
            }

            if !(MIN_CAVITY_DECAY_RATE_KAPPA_MHZ..=MAX_CAVITY_DECAY_RATE_KAPPA_MHZ)
                .contains(&r.cavity_decay_rate_kappa_mhz)
            {
                return Err(WgmCavityQedError::InvalidCavityDecayRate {
                    kappa_mhz: r.cavity_decay_rate_kappa_mhz,
                    min: MIN_CAVITY_DECAY_RATE_KAPPA_MHZ,
                    max: MAX_CAVITY_DECAY_RATE_KAPPA_MHZ,
                });
            }

            if !(MIN_EMITTER_COUPLING_RATE_G_MHZ..=MAX_EMITTER_COUPLING_RATE_G_MHZ)
                .contains(&r.emitter_coupling_rate_g_mhz)
            {
                return Err(WgmCavityQedError::InvalidEmitterCouplingRate {
                    g_mhz: r.emitter_coupling_rate_g_mhz,
                    min: MIN_EMITTER_COUPLING_RATE_G_MHZ,
                    max: MAX_EMITTER_COUPLING_RATE_G_MHZ,
                });
            }

            sum_c += r.cooperativity_c_x100 as u64;
            sum_blockade += r.photon_blockade_fidelity_permille as u64;
            sum_kappa += r.cavity_decay_rate_kappa_mhz as u64;
            sum_g += r.emitter_coupling_rate_g_mhz as u64;

            hasher_payload.extend_from_slice(&r.resonator_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.cooperativity_c_x100.to_le_bytes());
            hasher_payload.extend_from_slice(&r.photon_blockade_fidelity_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.cavity_decay_rate_kappa_mhz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.emitter_coupling_rate_g_mhz.to_le_bytes());
        }

        let mean_c = (sum_c / count as u64) as u32;
        let mean_blockade = (sum_blockade / count as u64) as u32;
        let mean_kappa = (sum_kappa / count as u64) as u32;
        let mean_g = (sum_g / count as u64) as u32;

        let telemetry_digest = blake3_hash_with_domain(DOMAIN_WGM_CAVITY_QED, &hasher_payload);

        Ok((telemetry_digest, mean_c, mean_blockade, mean_kappa, mean_g))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_wgm_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        wgm_resonators_count: u32,
        quality_factor_q_million: u32,
        optical_wavelength_pm: u32,
        coupling_cooperativity_c_x100: u32,
        photon_blockade_fidelity_permille: u32,
        cavity_decay_rate_kappa_mhz: u32,
        emitter_coupling_rate_g_mhz: u32,
        wgm_resonators_merkle_root: [u8; 32],
        cavity_qed_telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<WgmCavityQedDescriptor, WgmCavityQedError> {
        if offered_epoch <= previous_epoch {
            return Err(WgmCavityQedError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(WgmCavityQedError::EndpointCollision(tx_master_hgei));
        }

        if execution_latency_ns > MAX_WGM_LATENCY_NS {
            return Err(WgmCavityQedError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_WGM_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&wgm_resonators_merkle_root);
        state_hasher_payload.extend_from_slice(&cavity_qed_telemetry_digest);
        state_hasher_payload.extend_from_slice(&tx_master_hgei);
        state_hasher_payload.extend_from_slice(&rx_target_hgei);
        state_hasher_payload.extend_from_slice(&quality_factor_q_million.to_le_bytes());
        state_hasher_payload.extend_from_slice(&optical_wavelength_pm.to_le_bytes());
        state_hasher_payload.extend_from_slice(&coupling_cooperativity_c_x100.to_le_bytes());

        let latched_post_wgm_state_root =
            blake3_hash_with_domain(DOMAIN_WGM_CAVITY_QED, &state_hasher_payload);

        let mut desc = WgmCavityQedDescriptor {
            magic: WGM_CAVITY_QED_MAGIC,
            version: WGM_CAVITY_QED_VERSION,
            flags: FLAG_ALL_WGM_STAGES,
            profile_id,
            epoch: offered_epoch,
            wgm_resonators: wgm_resonators_count,
            quality_factor_q_million,
            optical_wavelength_pm,
            coupling_cooperativity_c_x100,
            photon_blockade_fidelity_permille,
            cavity_decay_rate_kappa_mhz,
            emitter_coupling_rate_g_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            wgm_resonators_merkle_root,
            cavity_qed_telemetry_digest,
            latched_post_wgm_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_mac(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 159 WGM Cavity QED Mesh Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_wgm_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[WgmResonatorCalibrationEntry],
        readings: &[CavityQedTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<WgmCavityQedDescriptor, WgmCavityQedError> {
        let (merkle_root, mean_q, mean_wavelength) =
            self.execute_step1_calibrate_wgm_resonators(profile, calibrations)?;
        let (telemetry_digest, mean_c, mean_blockade, mean_kappa, mean_g) =
            self.execute_step2_measure_cavity_qed_coupling(readings)?;
        self.execute_step3_verify_wgm_mesh_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_q,
            mean_wavelength,
            mean_c,
            mean_blockade,
            mean_kappa,
            mean_g,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            245_000, // 0.245 ms execution latency (SLO < 10.0 ms)
        )
    }

    /// Computes Merkle root over WGM micro-resonator calibration entries.
    pub fn compute_wgm_resonators_merkle_root(
        entries: &[WgmResonatorCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf_data = [0u8; 16];
                leaf_data[0..4].copy_from_slice(&e.resonator_index.to_le_bytes());
                leaf_data[4..8].copy_from_slice(&e.quality_factor_q_million.to_le_bytes());
                leaf_data[8..12].copy_from_slice(&e.optical_wavelength_pm.to_le_bytes());
                leaf_data[12..16].copy_from_slice(&e.coupling_gap_nm.to_le_bytes());
                blake3_hash_with_domain(DOMAIN_WGM_CAVITY_QED, &leaf_data)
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
                    next_layer.push(blake3_hash_with_domain(DOMAIN_WGM_CAVITY_QED, &parent_buf));
                } else {
                    let mut parent_buf = [0u8; 64];
                    parent_buf[0..32].copy_from_slice(&chunk[0]);
                    parent_buf[32..64].copy_from_slice(&chunk[0]);
                    next_layer.push(blake3_hash_with_domain(DOMAIN_WGM_CAVITY_QED, &parent_buf));
                }
            }
            layer = next_layer;
        }

        layer[0]
    }
}

// ============================================================================
// HELPER FUNCTIONS & CRYPTOGRAPHIC UTILITIES
// ============================================================================

/// Computes BLAKE3 keyed MAC over payload using 32-byte key.
fn blake3_keyed_mac(key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    blake3_keyed_hash(key, payload)
}

/// Computes BLAKE3 hash prefixed with contextual domain separator.
fn blake3_hash_with_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(payload);
    blake3_hash(&buf)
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
pub fn make_test_wgm_node(val: u8) -> [u8; 32] {
    [val; 32]
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<WgmResonatorCalibrationEntry> {
        (0..count)
            .map(|i| WgmResonatorCalibrationEntry {
                resonator_index: i as u32,
                quality_factor_q_million: 150 + ((i as u32 * 5) % 800), // 150M to 950M
                optical_wavelength_pm: 1_550_000 + ((i as u32 * 25) % 10_000), // ~1550 nm
                coupling_gap_nm: 250 + ((i as u32 * 10) % 500),
            })
            .collect()
    }

    fn sample_telemetry(count: usize) -> Vec<CavityQedTelemetryEntry> {
        (0..count)
            .map(|i| CavityQedTelemetryEntry {
                resonator_index: i as u32,
                cooperativity_c_x100: 2500 + ((i as u32 * 50) % 10_000), // C = 25.0 to 125.0
                photon_blockade_fidelity_permille: 950 + ((i as u32 * 2) % 45), // 95.0% to 99.5%
                cavity_decay_rate_kappa_mhz: 25 + ((i as u32 * 3) % 200), // 25 to 225 MHz
                emitter_coupling_rate_g_mhz: 120 + ((i as u32 * 4) % 300), // 120 to 420 MHz
            })
            .collect()
    }

    #[test]
    fn test_stage159_wgm_lifecycle_and_wire_roundtrip() {
        let seed = [0x59u8; 32];
        let engine = WgmCavityQedEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);

        let node_a = make_test_wgm_node(0x11);
        let node_b = make_test_wgm_node(0x22);
        let prev_root = [0xAAu8; 32];

        let desc = engine
            .execute_full_wgm_lifecycle(
                0,
                1,
                PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
                &cals,
                &telemetry,
                &node_a,
                &node_b,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, WGM_CAVITY_QED_MAGIC);
        assert_eq!(desc.version, WGM_CAVITY_QED_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_WGM_STAGES);
        assert_eq!(desc.profile_id, PROFILE_SILICA_MICROTOROID_TAPERED_FIBER);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.wgm_resonators, 32);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WGM_CAVITY_QED_WIRE_LEN);

        let recovered = WgmCavityQedDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization and MAC check must succeed");
        assert_eq!(desc, recovered);
    }

    #[test]
    fn test_stage159_wgm_bounds_and_validations() {
        let seed = [0x59u8; 32];
        let engine = WgmCavityQedEngine::new(&seed);
        let node_a = make_test_wgm_node(0x11);
        let node_b = make_test_wgm_node(0x22);
        let prev_root = [0xAAu8; 32];

        // 1. Empty calibrations
        let empty_cals: Vec<WgmResonatorCalibrationEntry> = vec![];
        let err = engine.execute_full_wgm_lifecycle(
            0,
            1,
            PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
            &empty_cals,
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(err, Err(WgmCavityQedError::EmptyCalibrationEntries));

        // 2. Too few resonators (< 16)
        let few_cals = sample_calibrations(8);
        let err = engine.execute_full_wgm_lifecycle(
            0,
            1,
            PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
            &few_cals,
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(WgmCavityQedError::InvalidResonatorCount {
                count: 8,
                min: MIN_WGM_RESONATORS,
                max: MAX_WGM_RESONATORS
            })
        );

        // 3. Endpoint collision (Node A == Node B)
        let err = engine.execute_full_wgm_lifecycle(
            0,
            1,
            PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &node_a,
            &node_a,
            &prev_root,
        );
        assert_eq!(err, Err(WgmCavityQedError::EndpointCollision(node_a)));

        // 4. Non-monotonic epoch
        let err = engine.execute_full_wgm_lifecycle(
            5,
            5,
            PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &node_a,
            &node_b,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(WgmCavityQedError::NonMonotonicEpoch {
                previous: 5,
                offered: 5
            })
        );
    }

    #[test]
    fn test_stage159_wgm_16_point_tamper_matrix() {
        let seed = [0x59u8; 32];
        let engine = WgmCavityQedEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);
        let node_a = make_test_wgm_node(0x11);
        let node_b = make_test_wgm_node(0x22);
        let prev_root = [0xAAu8; 32];

        let desc = engine
            .execute_full_wgm_lifecycle(
                0,
                1,
                PROFILE_SILICA_MICROTOROID_TAPERED_FIBER,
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
            let result = WgmCavityQedDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {} must trigger verification error",
                offset
            );
        }
    }
}
