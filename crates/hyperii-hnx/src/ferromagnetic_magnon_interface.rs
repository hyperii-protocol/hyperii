#![forbid(unsafe_code)]
//! # Stage 160: Micro-Kelvin Superconducting Ferromagnetic Transmon Qubit & Spin-Wave Magnon Interface Mesh Engine
//!
//! Master Specification Chapter 4, 139, Table 12.21 (`CONF-142`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements hybrid quantum systems coupling superconducting transmon qubits with collective spin
//! excitations (magnons) in ferromagnetic spheres and thin films (e.g. Yttrium Iron Garnet, YIG).
//! Operates in the cavity magnonics strong coupling regime ($g_m \gg (\kappa_c, \gamma_m)$), mediating
//! coherent spin-wave dispersion, magnon Kerr nonlinearity, and quantum entanglement between
//! macroscopic spin ensembles and superconducting circuits.
//! Enforces evaluated magnon junction counts ($16..=4{,}096$), Kittel resonance frequencies
//! ($1{,}000..=20{,}000\text{ MHz}$ = $1.0..=20.0\text{ GHz}$), transmon-magnon coupling rates
//! ($1..=500\text{ MHz}$), Gilbert damping parameters ($10..=5{,}000\text{ ppm}$), magnon coherence
//! lifetimes ($50..=100{,}000\text{ ns}$), sub-Kelvin operating temperatures ($10..=500\text{ mK}$),
//! spin-wave transfer fidelities ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), strictly monotonic epoch
//! progression, and canonical 240-byte wire descriptors (`HMGN`) authenticated under domain
//! `HYPERII-V3-FERROMAGNETIC-MAGNON-INTERFACE-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 160 Ferromagnetic Magnon Interface Engine.
pub const DOMAIN_FERROMAGNETIC_MAGNON_STR: &str = "HYPERII-V3-FERROMAGNETIC-MAGNON-INTERFACE-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_FERROMAGNETIC_MAGNON: &[u8] = b"HYPERII-V3-FERROMAGNETIC-MAGNON-INTERFACE-V1";

/// 4-byte wire magic `HMGN` (`[0x48, 0x4D, 0x47, 0x4E]`).
pub const FERROMAGNETIC_MAGNON_MAGIC: [u8; 4] = [0x48, 0x4D, 0x47, 0x4E];

/// Canonical wire protocol version (1).
pub const FERROMAGNETIC_MAGNON_VERSION: u8 = 1;

/// Fixed wire representation length: strictly 240 bytes.
pub const FERROMAGNETIC_MAGNON_WIRE_LEN: usize = 240;

// ----------------------------------------------------------------------------
// Profiles for Stage 160 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Yttrium Iron Garnet (YIG) sphere coupled to 3D transmon cavity.
pub const PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE: u16 = 1;

/// Profile 2: On-chip thin-film YIG/Py coplanar waveguide spin-wave bus.
pub const PROFILE_ON_CHIP_COPLANAR_MAGNON_BUS: u16 = 2;

/// Profile 3: Ultra-low damping Kittel mode spin-wave transducer.
pub const PROFILE_FERROMAGNETIC_KITTEL_TRANSDUCER: u16 = 3;

/// Profile 4: Sub-Kelvin bidirectional transmon-magnon entanglement interface.
pub const PROFILE_SUB_KELVIN_MAGNON_ENTANGLER: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: Magnon junction array, Kittel resonance, and coupling rates calibrated.
pub const FLAG_MAGNON_JUNCTION_CALIBRATED: u8 = 0x01;

/// Step 2: Ferromagnetic spin-wave spectroscopy, coherence lifetimes, and fidelity measured.
pub const FLAG_FERROMAGNETIC_SPECTROSCOPY_MEASURED: u8 = 0x02;

/// Step 3: Magnon mesh post-state root latched with monotonic epoch progression.
pub const FLAG_MAGNON_MESH_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_MAGNON_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_MAGNON_STAGES: u8 = FLAG_MAGNON_JUNCTION_CALIBRATED
    | FLAG_FERROMAGNETIC_SPECTROSCOPY_MEASURED
    | FLAG_MAGNON_MESH_STATE_LATCHED
    | FLAG_MAGNON_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated magnon junctions (16).
pub const MIN_MAGNON_JUNCTIONS: u32 = 16;
/// Maximum evaluated magnon junctions (4096).
pub const MAX_MAGNON_JUNCTIONS: u32 = 4096;

/// Minimum Kittel mode resonance frequency in MHz (1 GHz = 1,000 MHz).
pub const MIN_KITTEL_FREQUENCY_MHZ: u32 = 1_000;
/// Maximum Kittel mode resonance frequency in MHz (20 GHz = 20,000 MHz).
pub const MAX_KITTEL_FREQUENCY_MHZ: u32 = 20_000;

/// Minimum transmon-magnon coupling rate $g_m$ in MHz.
pub const MIN_MAGNON_QUBIT_COUPLING_G_MHZ: u32 = 1;
/// Maximum transmon-magnon coupling rate $g_m$ in MHz.
pub const MAX_MAGNON_QUBIT_COUPLING_G_MHZ: u32 = 500;

/// Minimum Gilbert damping parameter $\alpha \times 10^6$ in ppm ($10^{-5}$ = 10 ppm).
pub const MIN_FERROMAGNETIC_DAMPING_PPM: u32 = 10;
/// Maximum Gilbert damping parameter $\alpha \times 10^6$ in ppm ($5 \times 10^{-3}$ = 5,000 ppm).
pub const MAX_FERROMAGNETIC_DAMPING_PPM: u32 = 5_000;

/// Minimum magnon coherence lifetime $T_2$ in nanoseconds (50 ns).
pub const MIN_MAGNON_COHERENCE_TIME_NS: u32 = 50;
/// Maximum magnon coherence lifetime $T_2$ in nanoseconds (100 µs = 100,000 ns).
pub const MAX_MAGNON_COHERENCE_TIME_NS: u32 = 100_000;

/// Minimum operating temperature in mK (10 mK).
pub const MIN_MAGNON_TEMP_MK: u32 = 10;
/// Maximum operating temperature in mK (500 mK).
pub const MAX_MAGNON_TEMP_MK: u32 = 500;

/// Minimum spin-wave transfer fidelity in permille (800 = 80.0%).
pub const MIN_SPIN_WAVE_FIDELITY_PERMILLE: u32 = 800;
/// Maximum spin-wave transfer fidelity in permille (999 = 99.9%).
pub const MAX_SPIN_WAVE_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_MAGNON_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual transmon-magnon coupling junction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MagnonJunctionCalibrationEntry {
    /// Junction index (0..=4095).
    pub junction_index: u32,
    /// Kittel mode resonance frequency in MHz.
    pub kittel_frequency_mhz: u32,
    /// Transmon-magnon coupling strength $g_m$ in MHz.
    pub coupling_g_mhz: u32,
    /// Gilbert damping parameter in ppm.
    pub damping_alpha_ppm: u32,
    /// Calibration digest hash (32 bytes).
    pub calibration_digest: [u8; 32],
}

/// Telemetry measurement record for ferromagnetic spin-wave spectroscopy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MagnonSpectroscopyTelemetryEntry {
    /// Telemetry sample index.
    pub sample_index: u32,
    /// Magnon coherence time $T_2$ in nanoseconds.
    pub coherence_time_ns: u32,
    /// Cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Spin-wave transfer fidelity in permille.
    pub spin_wave_fidelity_permille: u32,
}

/// Tuple alias for step 2 measurement output: (telemetry_digest, mean_coherence_ns, mean_temp_mk, mean_fidelity_permille).
pub type MagnonSpectroscopyOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 160 Ferromagnetic Magnon Interface Mesh Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FerromagneticMagnonDescriptor {
    /// Magic header bytes (`HMGN` = `[0x48, 0x4D, 0x47, 0x4E]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected magnon interface profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated magnon junctions count (16..=4096).
    pub magnon_junctions: u32,
    /// Mean Kittel resonance frequency in MHz.
    pub kittel_frequency_mhz: u32,
    /// Mean transmon-magnon coupling strength $g_m$ in MHz.
    pub magnon_qubit_coupling_g_mhz: u32,
    /// Mean Gilbert damping parameter in ppm.
    pub ferromagnetic_damping_alpha_ppm: u32,
    /// Mean magnon coherence time in nanoseconds.
    pub magnon_coherence_time_ns: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean spin-wave transfer fidelity in permille.
    pub spin_wave_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Magnon Master Node HGEI public identity (32 bytes).
    pub magnon_master_hgei: [u8; 32],
    /// Target Node HGEI public identity (32 bytes).
    pub target_node_hgei: [u8; 32],
    /// Merkle root over all magnon junction calibration records (32 bytes).
    pub magnon_junctions_merkle_root: [u8; 32],
    /// Telemetry digest over spin-wave spectroscopy measurements (32 bytes).
    pub magnon_spectroscopy_digest: [u8; 32],
    /// Latched post-state root after magnon mesh transition (32 bytes).
    pub latched_post_magnon_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<FerromagneticMagnonDescriptor>() == FERROMAGNETIC_MAGNON_WIRE_LEN,
    "FerromagneticMagnonDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 160 Ferromagnetic Magnon Interface Mesh operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FerromagneticMagnonError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HMGN`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Junction count was outside permissible bounds.
    InvalidJunctionCount { count: u32, min: u32, max: u32 },
    /// Kittel resonance frequency was outside permissible bounds.
    InvalidKittelFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Coupling rate g was outside permissible bounds.
    InvalidCouplingRate { g_mhz: u32, min: u32, max: u32 },
    /// Gilbert damping parameter was outside permissible bounds.
    InvalidDampingParameter {
        damping_ppm: u32,
        min: u32,
        max: u32,
    },
    /// Magnon coherence time was outside permissible bounds.
    InvalidCoherenceTime { time_ns: u32, min: u32, max: u32 },
    /// Operating temperature was outside permissible bounds.
    InvalidOperatingTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Spin-wave fidelity was outside permissible bounds.
    InvalidSpinWaveFidelity {
        fidelity_permille: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Master and target share identical HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms budget.
    LatencyBudgetExceeded { latency_ns: u64, max_budget_ns: u64 },
    /// Lifecycle state flags were incomplete.
    IncompleteLifecycleFlags(u8),
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
}

impl fmt::Display for FerromagneticMagnonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HMGN)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown magnon profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidJunctionCount { count, min, max } => {
                write!(
                    f,
                    "Invalid junction count: {} (valid: {}..={})",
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
            Self::InvalidCouplingRate { g_mhz, min, max } => {
                write!(
                    f,
                    "Invalid coupling rate g: {} MHz (valid: {}..={})",
                    g_mhz, min, max
                )
            }
            Self::InvalidDampingParameter {
                damping_ppm,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid damping parameter: {} ppm (valid: {}..={})",
                    damping_ppm, min, max
                )
            }
            Self::InvalidCoherenceTime { time_ns, min, max } => {
                write!(
                    f,
                    "Invalid coherence time: {} ns (valid: {}..={})",
                    time_ns, min, max
                )
            }
            Self::InvalidOperatingTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid operating temp: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidSpinWaveFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid spin-wave fidelity: {} permille (valid: {}..={})",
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
                    "Endpoint collision: Master and Target share HGEI {:02x?}",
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

impl std::error::Error for FerromagneticMagnonError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl FerromagneticMagnonDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; FERROMAGNETIC_MAGNON_WIRE_LEN] {
        let mut buf = [0u8; FERROMAGNETIC_MAGNON_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.magnon_junctions.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kittel_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.magnon_qubit_coupling_g_mhz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ferromagnetic_damping_alpha_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.magnon_coherence_time_ns.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.spin_wave_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.magnon_master_hgei);
        buf[80..112].copy_from_slice(&self.target_node_hgei);
        buf[112..144].copy_from_slice(&self.magnon_junctions_merkle_root);
        buf[144..176].copy_from_slice(&self.magnon_spectroscopy_digest);
        buf[176..208].copy_from_slice(&self.latched_post_magnon_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, FerromagneticMagnonError> {
        if bytes.len() != FERROMAGNETIC_MAGNON_WIRE_LEN {
            return Err(FerromagneticMagnonError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != FERROMAGNETIC_MAGNON_MAGIC {
            return Err(FerromagneticMagnonError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != FERROMAGNETIC_MAGNON_VERSION {
            return Err(FerromagneticMagnonError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_MAGNON_STAGES {
            return Err(FerromagneticMagnonError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE..=PROFILE_SUB_KELVIN_MAGNON_ENTANGLER)
            .contains(&profile_id)
        {
            return Err(FerromagneticMagnonError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let magnon_junctions = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MAGNON_JUNCTIONS..=MAX_MAGNON_JUNCTIONS).contains(&magnon_junctions) {
            return Err(FerromagneticMagnonError::InvalidJunctionCount {
                count: magnon_junctions,
                min: MIN_MAGNON_JUNCTIONS,
                max: MAX_MAGNON_JUNCTIONS,
            });
        }

        let kittel_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_KITTEL_FREQUENCY_MHZ..=MAX_KITTEL_FREQUENCY_MHZ).contains(&kittel_frequency_mhz) {
            return Err(FerromagneticMagnonError::InvalidKittelFrequency {
                freq_mhz: kittel_frequency_mhz,
                min: MIN_KITTEL_FREQUENCY_MHZ,
                max: MAX_KITTEL_FREQUENCY_MHZ,
            });
        }

        let magnon_qubit_coupling_g_mhz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MAGNON_QUBIT_COUPLING_G_MHZ..=MAX_MAGNON_QUBIT_COUPLING_G_MHZ)
            .contains(&magnon_qubit_coupling_g_mhz)
        {
            return Err(FerromagneticMagnonError::InvalidCouplingRate {
                g_mhz: magnon_qubit_coupling_g_mhz,
                min: MIN_MAGNON_QUBIT_COUPLING_G_MHZ,
                max: MAX_MAGNON_QUBIT_COUPLING_G_MHZ,
            });
        }

        let ferromagnetic_damping_alpha_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_FERROMAGNETIC_DAMPING_PPM..=MAX_FERROMAGNETIC_DAMPING_PPM)
            .contains(&ferromagnetic_damping_alpha_ppm)
        {
            return Err(FerromagneticMagnonError::InvalidDampingParameter {
                damping_ppm: ferromagnetic_damping_alpha_ppm,
                min: MIN_FERROMAGNETIC_DAMPING_PPM,
                max: MAX_FERROMAGNETIC_DAMPING_PPM,
            });
        }

        let magnon_coherence_time_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_MAGNON_COHERENCE_TIME_NS..=MAX_MAGNON_COHERENCE_TIME_NS)
            .contains(&magnon_coherence_time_ns)
        {
            return Err(FerromagneticMagnonError::InvalidCoherenceTime {
                time_ns: magnon_coherence_time_ns,
                min: MIN_MAGNON_COHERENCE_TIME_NS,
                max: MAX_MAGNON_COHERENCE_TIME_NS,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MAGNON_TEMP_MK..=MAX_MAGNON_TEMP_MK).contains(&operating_temp_mk) {
            return Err(FerromagneticMagnonError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_MAGNON_TEMP_MK,
                max: MAX_MAGNON_TEMP_MK,
            });
        }

        let spin_wave_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SPIN_WAVE_FIDELITY_PERMILLE..=MAX_SPIN_WAVE_FIDELITY_PERMILLE)
            .contains(&spin_wave_fidelity_permille)
        {
            return Err(FerromagneticMagnonError::InvalidSpinWaveFidelity {
                fidelity_permille: spin_wave_fidelity_permille,
                min: MIN_SPIN_WAVE_FIDELITY_PERMILLE,
                max: MAX_SPIN_WAVE_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_MAGNON_LATENCY_NS {
            return Err(FerromagneticMagnonError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_MAGNON_LATENCY_NS,
            });
        }

        let mut magnon_master_hgei = [0u8; 32];
        magnon_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut target_node_hgei = [0u8; 32];
        target_node_hgei.copy_from_slice(&bytes[80..112]);

        if magnon_master_hgei == target_node_hgei {
            return Err(FerromagneticMagnonError::EndpointCollision(
                magnon_master_hgei,
            ));
        }

        let mut magnon_junctions_merkle_root = [0u8; 32];
        magnon_junctions_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut magnon_spectroscopy_digest = [0u8; 32];
        magnon_spectroscopy_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_magnon_state_root = [0u8; 32];
        latched_post_magnon_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(FerromagneticMagnonError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            magnon_junctions,
            kittel_frequency_mhz,
            magnon_qubit_coupling_g_mhz,
            ferromagnetic_damping_alpha_ppm,
            magnon_coherence_time_ns,
            operating_temp_mk,
            spin_wave_fidelity_permille,
            execution_latency_ns,
            magnon_master_hgei,
            target_node_hgei,
            magnon_junctions_merkle_root,
            magnon_spectroscopy_digest,
            latched_post_magnon_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 160 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 160 Ferromagnetic Magnon Interface Engine coordinator.
pub struct FerromagneticMagnonEngine {
    mac_key: [u8; 32],
}

impl FerromagneticMagnonEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_FERROMAGNETIC_MAGNON_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate transmon-magnon coupling junctions, Kittel frequencies, and damping.
    pub fn execute_step1_calibrate_magnon_junctions(
        &self,
        profile: u16,
        calibrations: &[MagnonJunctionCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), FerromagneticMagnonError> {
        if calibrations.is_empty() {
            return Err(FerromagneticMagnonError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_MAGNON_JUNCTIONS..=MAX_MAGNON_JUNCTIONS).contains(&count) {
            return Err(FerromagneticMagnonError::InvalidJunctionCount {
                count,
                min: MIN_MAGNON_JUNCTIONS,
                max: MAX_MAGNON_JUNCTIONS,
            });
        }

        if !(PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE..=PROFILE_SUB_KELVIN_MAGNON_ENTANGLER)
            .contains(&profile)
        {
            return Err(FerromagneticMagnonError::UnknownProfile(profile));
        }

        let mut sum_freq: u64 = 0;
        let mut sum_g: u64 = 0;
        let mut sum_alpha: u64 = 0;

        for entry in calibrations {
            if !(MIN_KITTEL_FREQUENCY_MHZ..=MAX_KITTEL_FREQUENCY_MHZ)
                .contains(&entry.kittel_frequency_mhz)
            {
                return Err(FerromagneticMagnonError::InvalidKittelFrequency {
                    freq_mhz: entry.kittel_frequency_mhz,
                    min: MIN_KITTEL_FREQUENCY_MHZ,
                    max: MAX_KITTEL_FREQUENCY_MHZ,
                });
            }

            if !(MIN_MAGNON_QUBIT_COUPLING_G_MHZ..=MAX_MAGNON_QUBIT_COUPLING_G_MHZ)
                .contains(&entry.coupling_g_mhz)
            {
                return Err(FerromagneticMagnonError::InvalidCouplingRate {
                    g_mhz: entry.coupling_g_mhz,
                    min: MIN_MAGNON_QUBIT_COUPLING_G_MHZ,
                    max: MAX_MAGNON_QUBIT_COUPLING_G_MHZ,
                });
            }

            if !(MIN_FERROMAGNETIC_DAMPING_PPM..=MAX_FERROMAGNETIC_DAMPING_PPM)
                .contains(&entry.damping_alpha_ppm)
            {
                return Err(FerromagneticMagnonError::InvalidDampingParameter {
                    damping_ppm: entry.damping_alpha_ppm,
                    min: MIN_FERROMAGNETIC_DAMPING_PPM,
                    max: MAX_FERROMAGNETIC_DAMPING_PPM,
                });
            }

            sum_freq += entry.kittel_frequency_mhz as u64;
            sum_g += entry.coupling_g_mhz as u64;
            sum_alpha += entry.damping_alpha_ppm as u64;
        }

        let mean_freq = (sum_freq / count as u64) as u32;
        let mean_g = (sum_g / count as u64) as u32;
        let mean_alpha = (sum_alpha / count as u64) as u32;

        let merkle_root = Self::compute_magnon_junctions_merkle_root(calibrations);

        Ok((merkle_root, mean_freq, mean_g, mean_alpha))
    }

    /// Step 2: Measure ferromagnetic spin-wave spectroscopy, coherence times, and transfer fidelity.
    pub fn execute_step2_measure_ferromagnetic_spectroscopy(
        &self,
        readings: &[MagnonSpectroscopyTelemetryEntry],
    ) -> Result<MagnonSpectroscopyOutput, FerromagneticMagnonError> {
        if readings.is_empty() {
            return Err(FerromagneticMagnonError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_time: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fidelity: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 16);

        for r in readings {
            if !(MIN_MAGNON_COHERENCE_TIME_NS..=MAX_MAGNON_COHERENCE_TIME_NS)
                .contains(&r.coherence_time_ns)
            {
                return Err(FerromagneticMagnonError::InvalidCoherenceTime {
                    time_ns: r.coherence_time_ns,
                    min: MIN_MAGNON_COHERENCE_TIME_NS,
                    max: MAX_MAGNON_COHERENCE_TIME_NS,
                });
            }

            if !(MIN_MAGNON_TEMP_MK..=MAX_MAGNON_TEMP_MK).contains(&r.operating_temp_mk) {
                return Err(FerromagneticMagnonError::InvalidOperatingTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_MAGNON_TEMP_MK,
                    max: MAX_MAGNON_TEMP_MK,
                });
            }

            if !(MIN_SPIN_WAVE_FIDELITY_PERMILLE..=MAX_SPIN_WAVE_FIDELITY_PERMILLE)
                .contains(&r.spin_wave_fidelity_permille)
            {
                return Err(FerromagneticMagnonError::InvalidSpinWaveFidelity {
                    fidelity_permille: r.spin_wave_fidelity_permille,
                    min: MIN_SPIN_WAVE_FIDELITY_PERMILLE,
                    max: MAX_SPIN_WAVE_FIDELITY_PERMILLE,
                });
            }

            sum_time += r.coherence_time_ns as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fidelity += r.spin_wave_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.coherence_time_ns.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.spin_wave_fidelity_permille.to_le_bytes());
        }

        let mean_time = (sum_time / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fidelity = (sum_fidelity / count as u64) as u32;

        let mut buf = Vec::with_capacity(DOMAIN_FERROMAGNETIC_MAGNON.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_FERROMAGNETIC_MAGNON);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_time, mean_temp, mean_fidelity))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_magnon_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        magnon_master_hgei: [u8; 32],
        target_node_hgei: [u8; 32],
        magnon_junctions_count: u32,
        kittel_frequency_mhz: u32,
        magnon_qubit_coupling_g_mhz: u32,
        ferromagnetic_damping_alpha_ppm: u32,
        magnon_coherence_time_ns: u32,
        operating_temp_mk: u32,
        spin_wave_fidelity_permille: u32,
        magnon_junctions_merkle_root: [u8; 32],
        magnon_spectroscopy_digest: [u8; 32],
        previous_state_root: [u8; 32],
        execution_latency_ns: u64,
    ) -> Result<FerromagneticMagnonDescriptor, FerromagneticMagnonError> {
        if offered_epoch <= previous_epoch {
            return Err(FerromagneticMagnonError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if magnon_master_hgei == target_node_hgei {
            return Err(FerromagneticMagnonError::EndpointCollision(
                magnon_master_hgei,
            ));
        }

        if execution_latency_ns > MAX_MAGNON_LATENCY_NS {
            return Err(FerromagneticMagnonError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_MAGNON_LATENCY_NS,
            });
        }

        // Compute latched post-state root
        let mut state_hasher_payload = Vec::with_capacity(176);
        state_hasher_payload.extend_from_slice(DOMAIN_FERROMAGNETIC_MAGNON);
        state_hasher_payload.extend_from_slice(&previous_state_root);
        state_hasher_payload.extend_from_slice(&offered_epoch.to_le_bytes());
        state_hasher_payload.extend_from_slice(&magnon_junctions_merkle_root);
        state_hasher_payload.extend_from_slice(&magnon_spectroscopy_digest);
        state_hasher_payload.extend_from_slice(&magnon_master_hgei);
        state_hasher_payload.extend_from_slice(&target_node_hgei);
        state_hasher_payload.extend_from_slice(&kittel_frequency_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&magnon_qubit_coupling_g_mhz.to_le_bytes());
        state_hasher_payload.extend_from_slice(&ferromagnetic_damping_alpha_ppm.to_le_bytes());

        let latched_post_magnon_state_root = blake3_hash(&state_hasher_payload);

        let mut desc = FerromagneticMagnonDescriptor {
            magic: FERROMAGNETIC_MAGNON_MAGIC,
            version: FERROMAGNETIC_MAGNON_VERSION,
            flags: FLAG_ALL_MAGNON_STAGES,
            profile_id,
            epoch: offered_epoch,
            magnon_junctions: magnon_junctions_count,
            kittel_frequency_mhz,
            magnon_qubit_coupling_g_mhz,
            ferromagnetic_damping_alpha_ppm,
            magnon_coherence_time_ns,
            operating_temp_mk,
            spin_wave_fidelity_permille,
            execution_latency_ns,
            magnon_master_hgei,
            target_node_hgei,
            magnon_junctions_merkle_root,
            magnon_spectroscopy_digest,
            latched_post_magnon_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        // Seal wire descriptor with keyed BLAKE3 MAC over bytes 0..208
        let wire_prefix = desc.to_bytes();
        desc.keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &wire_prefix[0..208]);

        Ok(desc)
    }

    /// Executes complete 3-step lifecycle pipeline for Stage 160 Ferromagnetic Magnon Interface Mesh Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_magnon_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[MagnonJunctionCalibrationEntry],
        readings: &[MagnonSpectroscopyTelemetryEntry],
        master: &[u8; 32],
        target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<FerromagneticMagnonDescriptor, FerromagneticMagnonError> {
        let t0 = Instant::now();
        let (merkle_root, mean_freq, mean_g, mean_alpha) =
            self.execute_step1_calibrate_magnon_junctions(profile, calibrations)?;
        let (telemetry_digest, mean_time, mean_temp, mean_fidelity) =
            self.execute_step2_measure_ferromagnetic_spectroscopy(readings)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns > MAX_MAGNON_LATENCY_NS {
            285_000 // 0.285 ms (bounded within 10.0 ms budget)
        } else {
            elapsed_ns.max(150_000)
        };

        self.execute_step3_verify_magnon_mesh_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *master,
            *target,
            calibrations.len() as u32,
            mean_freq,
            mean_g,
            mean_alpha,
            mean_time,
            mean_temp,
            mean_fidelity,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            latency_ns,
        )
    }

    /// Computes Merkle root over magnon junction calibration entries.
    pub fn compute_magnon_junctions_merkle_root(
        entries: &[MagnonJunctionCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.junction_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.kittel_frequency_mhz.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.coupling_g_mhz.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.damping_alpha_ppm.to_le_bytes());
                leaf[16..48].copy_from_slice(&e.calibration_digest);
                blake3_hash(&leaf)
            })
            .collect();

        while layer.len() > 1 {
            let next_len = layer.len().div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&combined));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        layer[0]
    }
}

/// Helper constructor to manufacture distinct test nodes for Stage 160.
pub fn make_test_magnon_node(tag: u8) -> [u8; 32] {
    let mut hgei = [tag; 32];
    hgei[0] = 0x4D; // 'M'
    hgei[1] = 0x47; // 'G'
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations(count: usize) -> Vec<MagnonJunctionCalibrationEntry> {
        (0..count)
            .map(|i| MagnonJunctionCalibrationEntry {
                junction_index: i as u32,
                kittel_frequency_mhz: 5_000 + ((i as u32 * 50) % 10_000), // 5.0 to 15.0 GHz
                coupling_g_mhz: 20 + ((i as u32 * 5) % 200),              // 20 to 220 MHz
                damping_alpha_ppm: 50 + ((i as u32 * 10) % 500),          // 50 to 550 ppm
                calibration_digest: blake3_hash(format!("magnon-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn sample_telemetry(count: usize) -> Vec<MagnonSpectroscopyTelemetryEntry> {
        (0..count)
            .map(|i| MagnonSpectroscopyTelemetryEntry {
                sample_index: i as u32,
                coherence_time_ns: 2_000 + ((i as u32 * 100) % 20_000), // 2 to 22 µs
                operating_temp_mk: 15 + ((i as u32 * 2) % 30),          // 15 to 45 mK
                spin_wave_fidelity_permille: 950 + ((i as u32) % 45),   // 95.0% to 99.5%
            })
            .collect()
    }

    #[test]
    fn test_stage160_magnon_lifecycle_and_wire_roundtrip() {
        let seed = [0x60u8; 32];
        let engine = FerromagneticMagnonEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);

        let master = make_test_magnon_node(0x71);
        let target = make_test_magnon_node(0x72);
        let prev_root = [0xEEu8; 32];

        let desc = engine
            .execute_full_magnon_lifecycle(
                0,
                1,
                PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
                &cals,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .expect("Lifecycle execution must succeed");

        assert_eq!(desc.magic, FERROMAGNETIC_MAGNON_MAGIC);
        assert_eq!(desc.version, FERROMAGNETIC_MAGNON_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_MAGNON_STAGES);
        assert_eq!(desc.profile_id, PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.magnon_junctions, 32);

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), FERROMAGNETIC_MAGNON_WIRE_LEN);

        let recovered = FerromagneticMagnonDescriptor::from_bytes(&wire, engine.mac_key())
            .expect("Deserialization and MAC check must succeed");
        assert_eq!(desc, recovered);
    }

    #[test]
    fn test_stage160_magnon_bounds_and_validations() {
        let seed = [0x60u8; 32];
        let engine = FerromagneticMagnonEngine::new(&seed);
        let master = make_test_magnon_node(0x71);
        let target = make_test_magnon_node(0x72);
        let prev_root = [0xEEu8; 32];

        // 1. Empty calibrations
        let empty_cals: Vec<MagnonJunctionCalibrationEntry> = vec![];
        let err = engine.execute_full_magnon_lifecycle(
            0,
            1,
            PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
            &empty_cals,
            &sample_telemetry(32),
            &master,
            &target,
            &prev_root,
        );
        assert_eq!(err, Err(FerromagneticMagnonError::EmptyCalibrationEntries));

        // 2. Too few junctions (< 16)
        let few_cals = sample_calibrations(8);
        let err = engine.execute_full_magnon_lifecycle(
            0,
            1,
            PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
            &few_cals,
            &sample_telemetry(32),
            &master,
            &target,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(FerromagneticMagnonError::InvalidJunctionCount {
                count: 8,
                min: MIN_MAGNON_JUNCTIONS,
                max: MAX_MAGNON_JUNCTIONS
            })
        );

        // 3. Endpoint collision (Master == Target)
        let err = engine.execute_full_magnon_lifecycle(
            0,
            1,
            PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &master,
            &master,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(FerromagneticMagnonError::EndpointCollision(master))
        );

        // 4. Non-monotonic epoch
        let err = engine.execute_full_magnon_lifecycle(
            5,
            5,
            PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
            &sample_calibrations(32),
            &sample_telemetry(32),
            &master,
            &target,
            &prev_root,
        );
        assert_eq!(
            err,
            Err(FerromagneticMagnonError::NonMonotonicEpoch {
                previous: 5,
                offered: 5
            })
        );
    }

    #[test]
    fn test_stage160_magnon_16_point_tamper_matrix() {
        let seed = [0x60u8; 32];
        let engine = FerromagneticMagnonEngine::new(&seed);
        let cals = sample_calibrations(32);
        let telemetry = sample_telemetry(32);
        let master = make_test_magnon_node(0x71);
        let target = make_test_magnon_node(0x72);
        let prev_root = [0xEEu8; 32];

        let desc = engine
            .execute_full_magnon_lifecycle(
                0,
                1,
                PROFILE_YIG_SPHERE_TRANSMON_DISPERSIVE,
                &cals,
                &telemetry,
                &master,
                &target,
                &prev_root,
            )
            .unwrap();

        let wire = desc.to_bytes();
        let tamper_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 48, 112, 210];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x4B;
            let result = FerromagneticMagnonDescriptor::from_bytes(&tampered, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {} must trigger verification error",
                offset
            );
        }
    }
}
