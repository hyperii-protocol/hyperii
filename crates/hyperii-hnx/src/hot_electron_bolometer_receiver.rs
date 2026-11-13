#![forbid(unsafe_code)]

//! # Stage 168: Cryogenic Superconducting Nanowire Hot-Electron Bolometer (HEB) Sub-THz Quantum Heterodyne Receiver Mesh Engine
//!
//! Master Specification Chapter 4, 146, Table 12.28 (`CONF-150`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements ultra-sensitive quantum heterodyne detection in the sub-terahertz and far-infrared spectral
//! regimes ($0.1..=10\text{ THz}$) using cryogenic superconducting hot-electron bolometers (HEB). Operates
//! by coupling RF sub-THz radiation and a local oscillator (LO) tone onto an ultrathin superconducting bridge
//! (disordered NbN, NbTiN, or Al), producing rapid electron temperature modulation while the lattice remains
//! cold. Dissipates thermal energy through fast electron-phonon relaxation or diffusion cooling into normal-metal
//! reservoirs, providing gigahertz intermediate-frequency (IF) bandwidths and noise temperatures approaching
//! quantum limits ($T_{DSB} \approx 2..=5 \times h \nu / 2 k_B$).
//!
//! Enforces evaluated receiver channel counts ($1..=4{,}096$), RF carrier frequencies ($100..=10{,}000\text{ GHz}$ =
//! $0.10..=10.0\text{ THz}$), local oscillator pump powers ($10..=50{,}000\text{ nW}$), intermediate-frequency (IF)
//! bandwidths ($500..=12{,}000\text{ MHz}$ = $0.5..=12.0\text{ GHz}$), double-sideband noise temperatures ($5..=2{,}000\text{ K}$),
//! cryogenic operating temperatures ($100..=9{,}000\text{ mK}$ = $0.10..=9.00\text{ K}$), heterodyne conversion fidelities
//! ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$), strictly monotonic epoch progression ($E_{k+1} > E_k$), endpoint collision
//! prevention, and canonical 240-byte wire descriptors (`HHEB`) authenticated under domain `HYPERII-V3-HOT-ELECTRON-BOLOMETER-V1`.

use std::fmt;
use std::time::Instant;

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 168 - CONF-150)
// ============================================================================

/// Wire magic header bytes for Stage 168: `HHEB` (`0x48, 0x48, 0x45, 0x42`).
pub const HOT_ELECTRON_BOLOMETER_MAGIC: [u8; 4] = [0x48, 0x48, 0x45, 0x42];

/// Wire protocol version for Hot-Electron Bolometer Receiver.
pub const HOT_ELECTRON_BOLOMETER_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const HOT_ELECTRON_BOLOMETER_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 168 BLAKE3 operations.
pub const DOMAIN_HOT_ELECTRON_BOLOMETER_STR: &str = "HYPERII-V3-HOT-ELECTRON-BOLOMETER-V1";

/// Cryptographic domain separation byte slice for Stage 168 BLAKE3 operations.
pub const DOMAIN_HOT_ELECTRON_BOLOMETER: &[u8] = DOMAIN_HOT_ELECTRON_BOLOMETER_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 168 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Ultrathin NbN phonon-cooled hot-electron bolometer heterodyne mixer.
pub const PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB: u16 = 1;

/// Profile 2: Diffusion-cooled aluminum sub-THz hot-electron bolometer.
pub const PROFILE_DIFFUSION_COOLED_ALUMINUM_SUB_THZ_HEB: u16 = 2;

/// Profile 3: Frequency-multiplexed focal plane HEB receiver array.
pub const PROFILE_FREQUENCY_MULTIPLEXED_FOCAL_PLANE_HEB_ARRAY: u16 = 3;

/// Profile 4: Quantum-limited terahertz heterodyne spectrometer mesh.
pub const PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: HEB channels, RF carrier frequency, and LO pump powers calibrated.
pub const FLAG_HEB_CHANNELS_CALIBRATED: u8 = 0x01;

/// Step 2: IF bandwidth, noise temperatures, and heterodyne fidelity measured.
pub const FLAG_HEB_NOISE_AND_BANDWIDTH_MEASURED: u8 = 0x02;

/// Step 3: HEB receiver post-state root latched with monotonic epoch progression.
pub const FLAG_HEB_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_HEB_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_HEB_STAGES: u8 = FLAG_HEB_CHANNELS_CALIBRATED
    | FLAG_HEB_NOISE_AND_BANDWIDTH_MEASURED
    | FLAG_HEB_STATE_LATCHED
    | FLAG_HEB_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated HEB receiver channels (1).
pub const MIN_HEB_RECEIVER_CHANNELS: u32 = 1;
/// Maximum evaluated HEB receiver channels (4096).
pub const MAX_HEB_RECEIVER_CHANNELS: u32 = 4096;

/// Minimum RF carrier frequency in GHz (100 GHz = 0.1 THz).
pub const MIN_HEB_RF_CARRIER_GHZ: u32 = 100;
/// Maximum RF carrier frequency in GHz (10,000 GHz = 10 THz).
pub const MAX_HEB_RF_CARRIER_GHZ: u32 = 10_000;

/// Minimum LO pump power in nW (10 nW).
pub const MIN_HEB_LO_PUMP_POWER_NW: u32 = 10;
/// Maximum LO pump power in nW (50,000 nW = 50 uW).
pub const MAX_HEB_LO_PUMP_POWER_NW: u32 = 50_000;

/// Minimum intermediate frequency (IF) bandwidth in MHz (500 MHz = 0.5 GHz).
pub const MIN_HEB_IF_BANDWIDTH_MHZ: u32 = 500;
/// Maximum intermediate frequency (IF) bandwidth in MHz (12,000 MHz = 12 GHz).
pub const MAX_HEB_IF_BANDWIDTH_MHZ: u32 = 12_000;

/// Minimum double-sideband noise temperature in Kelvin (5 K).
pub const MIN_HEB_NOISE_TEMP_K: u32 = 5;
/// Maximum double-sideband noise temperature in Kelvin (2,000 K).
pub const MAX_HEB_NOISE_TEMP_K: u32 = 2_000;

/// Minimum operating temperature in mK (100 mK).
pub const MIN_HEB_OPERATING_TEMP_MK: u32 = 100;
/// Maximum operating temperature in mK (9,000 mK = 9.0 K).
pub const MAX_HEB_OPERATING_TEMP_MK: u32 = 9_000;

/// Minimum heterodyne conversion fidelity in permille (800 = 80.0%).
pub const MIN_HEB_HETERODYNE_FIDELITY_PERMILLE: u32 = 800;
/// Maximum heterodyne conversion fidelity in permille (999 = 99.9%).
pub const MAX_HEB_HETERODYNE_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_HEB_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual HEB mixer channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HebChannelCalibrationEntry {
    /// Receiver channel index (0..=4095).
    pub channel_index: u32,
    /// RF carrier center frequency in GHz.
    pub rf_carrier_frequency_ghz: u32,
    /// Local oscillator pump power in nW.
    pub lo_pump_power_nw: u32,
    /// Normal-state bridge resistance in ohms (e.g. 50..=200 ohms).
    pub bridge_resistance_ohms: u32,
}

/// Telemetry measurement record for HEB noise and intermediate frequency bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HebNoiseTelemetryEntry {
    /// Receiver channel index.
    pub channel_index: u32,
    /// Instantaneous IF 3-dB roll-off bandwidth in MHz.
    pub if_bandwidth_mhz: u32,
    /// Double-sideband receiver noise temperature in Kelvin.
    pub noise_temperature_k: u32,
    /// Cryogenic bridge operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Heterodyne quantum state conversion fidelity in permille.
    pub heterodyne_fidelity_permille: u32,
}

/// Output of step 2 noise measurement: (telemetry_digest, mean_if_bw, mean_noise_temp, mean_operating_temp, mean_fidelity).
pub type HebNoiseOutput = ([u8; 32], u32, u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 168 Hot-Electron Bolometer Receiver Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotElectronBolometerDescriptor {
    /// Magic header bytes (`HHEB` = `[0x48, 0x48, 0x45, 0x42]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected HEB profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated receiver channel count (1..=4096).
    pub receiver_channels: u32,
    /// Mean RF carrier center frequency in GHz.
    pub rf_carrier_frequency_ghz: u32,
    /// Mean local oscillator pump power in nW.
    pub lo_pump_power_nw: u32,
    /// Mean instantaneous IF bandwidth in MHz.
    pub if_bandwidth_mhz: u32,
    /// Mean double-sideband noise temperature in Kelvin.
    pub noise_temperature_k: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean heterodyne conversion fidelity in permille.
    pub heterodyne_fidelity_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all channel calibration records (32 bytes).
    pub heb_merkle_root: [u8; 32],
    /// Telemetry digest over noise & IF bandwidth measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after HEB transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<HotElectronBolometerDescriptor>() == HOT_ELECTRON_BOLOMETER_WIRE_LEN,
    "HotElectronBolometerDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 168 Hot-Electron Bolometer Receiver operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotElectronBolometerError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HHEB`.
    InvalidMagic([u8; 4]),
    /// Wire protocol version was not 1.
    UnsupportedVersion(u8),
    /// Profile ID was not in permissible range 1..=4.
    UnknownProfile(u16),
    /// Calibration entries slice was empty.
    EmptyCalibrationEntries,
    /// Telemetry entries slice was empty.
    EmptyTelemetryEntries,
    /// Channel count was outside permissible bounds.
    InvalidReceiverChannels { count: u32, min: u32, max: u32 },
    /// RF carrier frequency was outside permissible bounds.
    InvalidRfCarrierFrequency { freq_ghz: u32, min: u32, max: u32 },
    /// LO pump power was outside permissible bounds.
    InvalidLoPumpPower { power_nw: u32, min: u32, max: u32 },
    /// IF bandwidth was outside permissible bounds.
    InvalidIfBandwidth { bw_mhz: u32, min: u32, max: u32 },
    /// Noise temperature was outside permissible bounds.
    InvalidNoiseTemperature { temp_k: u32, min: u32, max: u32 },
    /// Operating temperature was outside permissible bounds.
    InvalidOperatingTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Heterodyne fidelity was outside permissible bounds.
    InvalidHeterodyneFidelity {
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

impl fmt::Display for HotElectronBolometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HHEB)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown HEB profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidReceiverChannels { count, min, max } => {
                write!(
                    f,
                    "Invalid receiver channels: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidRfCarrierFrequency { freq_ghz, min, max } => {
                write!(
                    f,
                    "Invalid RF carrier frequency: {} GHz (valid: {}..={})",
                    freq_ghz, min, max
                )
            }
            Self::InvalidLoPumpPower { power_nw, min, max } => {
                write!(
                    f,
                    "Invalid LO pump power: {} nW (valid: {}..={})",
                    power_nw, min, max
                )
            }
            Self::InvalidIfBandwidth { bw_mhz, min, max } => {
                write!(
                    f,
                    "Invalid IF bandwidth: {} MHz (valid: {}..={})",
                    bw_mhz, min, max
                )
            }
            Self::InvalidNoiseTemperature { temp_k, min, max } => {
                write!(
                    f,
                    "Invalid noise temperature: {} K (valid: {}..={})",
                    temp_k, min, max
                )
            }
            Self::InvalidOperatingTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Invalid operating temperature: {} mK (valid: {}..={})",
                    temp_mk, min, max
                )
            }
            Self::InvalidHeterodyneFidelity {
                fidelity_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid heterodyne fidelity: {} permille (valid: {}..={})",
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

impl std::error::Error for HotElectronBolometerError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl HotElectronBolometerDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; HOT_ELECTRON_BOLOMETER_WIRE_LEN] {
        let mut buf = [0u8; HOT_ELECTRON_BOLOMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.receiver_channels.to_le_bytes());
        buf[16..20].copy_from_slice(&self.rf_carrier_frequency_ghz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.lo_pump_power_nw.to_le_bytes());
        buf[24..28].copy_from_slice(&self.if_bandwidth_mhz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.noise_temperature_k.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.heterodyne_fidelity_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.heb_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(bytes: &[u8], mac_key: &[u8; 32]) -> Result<Self, HotElectronBolometerError> {
        if bytes.len() != HOT_ELECTRON_BOLOMETER_WIRE_LEN {
            return Err(HotElectronBolometerError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HOT_ELECTRON_BOLOMETER_MAGIC {
            return Err(HotElectronBolometerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != HOT_ELECTRON_BOLOMETER_VERSION {
            return Err(HotElectronBolometerError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HEB_STAGES {
            return Err(HotElectronBolometerError::IncompleteLifecycleFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB
            ..=PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER)
            .contains(&profile_id)
        {
            return Err(HotElectronBolometerError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let receiver_channels = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HEB_RECEIVER_CHANNELS..=MAX_HEB_RECEIVER_CHANNELS).contains(&receiver_channels) {
            return Err(HotElectronBolometerError::InvalidReceiverChannels {
                count: receiver_channels,
                min: MIN_HEB_RECEIVER_CHANNELS,
                max: MAX_HEB_RECEIVER_CHANNELS,
            });
        }

        let rf_carrier_frequency_ghz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HEB_RF_CARRIER_GHZ..=MAX_HEB_RF_CARRIER_GHZ).contains(&rf_carrier_frequency_ghz) {
            return Err(HotElectronBolometerError::InvalidRfCarrierFrequency {
                freq_ghz: rf_carrier_frequency_ghz,
                min: MIN_HEB_RF_CARRIER_GHZ,
                max: MAX_HEB_RF_CARRIER_GHZ,
            });
        }

        let lo_pump_power_nw = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HEB_LO_PUMP_POWER_NW..=MAX_HEB_LO_PUMP_POWER_NW).contains(&lo_pump_power_nw) {
            return Err(HotElectronBolometerError::InvalidLoPumpPower {
                power_nw: lo_pump_power_nw,
                min: MIN_HEB_LO_PUMP_POWER_NW,
                max: MAX_HEB_LO_PUMP_POWER_NW,
            });
        }

        let if_bandwidth_mhz = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HEB_IF_BANDWIDTH_MHZ..=MAX_HEB_IF_BANDWIDTH_MHZ).contains(&if_bandwidth_mhz) {
            return Err(HotElectronBolometerError::InvalidIfBandwidth {
                bw_mhz: if_bandwidth_mhz,
                min: MIN_HEB_IF_BANDWIDTH_MHZ,
                max: MAX_HEB_IF_BANDWIDTH_MHZ,
            });
        }

        let noise_temperature_k = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HEB_NOISE_TEMP_K..=MAX_HEB_NOISE_TEMP_K).contains(&noise_temperature_k) {
            return Err(HotElectronBolometerError::InvalidNoiseTemperature {
                temp_k: noise_temperature_k,
                min: MIN_HEB_NOISE_TEMP_K,
                max: MAX_HEB_NOISE_TEMP_K,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HEB_OPERATING_TEMP_MK..=MAX_HEB_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(HotElectronBolometerError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_HEB_OPERATING_TEMP_MK,
                max: MAX_HEB_OPERATING_TEMP_MK,
            });
        }

        let heterodyne_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HEB_HETERODYNE_FIDELITY_PERMILLE..=MAX_HEB_HETERODYNE_FIDELITY_PERMILLE)
            .contains(&heterodyne_fidelity_permille)
        {
            return Err(HotElectronBolometerError::InvalidHeterodyneFidelity {
                fidelity_permille: heterodyne_fidelity_permille,
                min: MIN_HEB_HETERODYNE_FIDELITY_PERMILLE,
                max: MAX_HEB_HETERODYNE_FIDELITY_PERMILLE,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HEB_LATENCY_NS {
            return Err(HotElectronBolometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_HEB_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HotElectronBolometerError::EndpointCollision(tx_master_hgei));
        }

        let mut heb_merkle_root = [0u8; 32];
        heb_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(HotElectronBolometerError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            receiver_channels,
            rf_carrier_frequency_ghz,
            lo_pump_power_nw,
            if_bandwidth_mhz,
            noise_temperature_k,
            operating_temp_mk,
            heterodyne_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            heb_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 168 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 168 Hot-Electron Bolometer Receiver Engine coordinator.
pub struct HotElectronBolometerEngine {
    mac_key: [u8; 32],
}

impl HotElectronBolometerEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_HOT_ELECTRON_BOLOMETER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate HEB channels, RF carrier frequencies, and LO pump powers.
    pub fn execute_step1_calibrate_heb_channels(
        &self,
        profile: u16,
        calibrations: &[HebChannelCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32), HotElectronBolometerError> {
        if calibrations.is_empty() {
            return Err(HotElectronBolometerError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_HEB_RECEIVER_CHANNELS..=MAX_HEB_RECEIVER_CHANNELS).contains(&count) {
            return Err(HotElectronBolometerError::InvalidReceiverChannels {
                count,
                min: MIN_HEB_RECEIVER_CHANNELS,
                max: MAX_HEB_RECEIVER_CHANNELS,
            });
        }

        if !(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB
            ..=PROFILE_QUANTUM_LIMITED_TERAHERTZ_HETERODYNE_SPECTROMETER)
            .contains(&profile)
        {
            return Err(HotElectronBolometerError::UnknownProfile(profile));
        }

        let mut sum_rf: u64 = 0;
        let mut sum_lo: u64 = 0;

        for entry in calibrations {
            if !(MIN_HEB_RF_CARRIER_GHZ..=MAX_HEB_RF_CARRIER_GHZ)
                .contains(&entry.rf_carrier_frequency_ghz)
            {
                return Err(HotElectronBolometerError::InvalidRfCarrierFrequency {
                    freq_ghz: entry.rf_carrier_frequency_ghz,
                    min: MIN_HEB_RF_CARRIER_GHZ,
                    max: MAX_HEB_RF_CARRIER_GHZ,
                });
            }

            if !(MIN_HEB_LO_PUMP_POWER_NW..=MAX_HEB_LO_PUMP_POWER_NW)
                .contains(&entry.lo_pump_power_nw)
            {
                return Err(HotElectronBolometerError::InvalidLoPumpPower {
                    power_nw: entry.lo_pump_power_nw,
                    min: MIN_HEB_LO_PUMP_POWER_NW,
                    max: MAX_HEB_LO_PUMP_POWER_NW,
                });
            }

            sum_rf += entry.rf_carrier_frequency_ghz as u64;
            sum_lo += entry.lo_pump_power_nw as u64;
        }

        let mean_rf = (sum_rf / count as u64) as u32;
        let mean_lo = (sum_lo / count as u64) as u32;

        let merkle_root = Self::compute_heb_merkle_root(calibrations);

        Ok((merkle_root, mean_rf, mean_lo))
    }

    /// Step 2: Measure IF bandwidths, receiver noise temperatures, and heterodyne conversion fidelities.
    pub fn execute_step2_measure_noise_and_bandwidth(
        &self,
        readings: &[HebNoiseTelemetryEntry],
    ) -> Result<HebNoiseOutput, HotElectronBolometerError> {
        if readings.is_empty() {
            return Err(HotElectronBolometerError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_bw: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_fid: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 20);

        for r in readings {
            if !(MIN_HEB_IF_BANDWIDTH_MHZ..=MAX_HEB_IF_BANDWIDTH_MHZ).contains(&r.if_bandwidth_mhz)
            {
                return Err(HotElectronBolometerError::InvalidIfBandwidth {
                    bw_mhz: r.if_bandwidth_mhz,
                    min: MIN_HEB_IF_BANDWIDTH_MHZ,
                    max: MAX_HEB_IF_BANDWIDTH_MHZ,
                });
            }

            if !(MIN_HEB_NOISE_TEMP_K..=MAX_HEB_NOISE_TEMP_K).contains(&r.noise_temperature_k) {
                return Err(HotElectronBolometerError::InvalidNoiseTemperature {
                    temp_k: r.noise_temperature_k,
                    min: MIN_HEB_NOISE_TEMP_K,
                    max: MAX_HEB_NOISE_TEMP_K,
                });
            }

            if !(MIN_HEB_OPERATING_TEMP_MK..=MAX_HEB_OPERATING_TEMP_MK)
                .contains(&r.operating_temp_mk)
            {
                return Err(HotElectronBolometerError::InvalidOperatingTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_HEB_OPERATING_TEMP_MK,
                    max: MAX_HEB_OPERATING_TEMP_MK,
                });
            }

            if !(MIN_HEB_HETERODYNE_FIDELITY_PERMILLE..=MAX_HEB_HETERODYNE_FIDELITY_PERMILLE)
                .contains(&r.heterodyne_fidelity_permille)
            {
                return Err(HotElectronBolometerError::InvalidHeterodyneFidelity {
                    fidelity_permille: r.heterodyne_fidelity_permille,
                    min: MIN_HEB_HETERODYNE_FIDELITY_PERMILLE,
                    max: MAX_HEB_HETERODYNE_FIDELITY_PERMILLE,
                });
            }

            sum_bw += r.if_bandwidth_mhz as u64;
            sum_noise += r.noise_temperature_k as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_fid += r.heterodyne_fidelity_permille as u64;

            hasher_payload.extend_from_slice(&r.channel_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.if_bandwidth_mhz.to_le_bytes());
            hasher_payload.extend_from_slice(&r.noise_temperature_k.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.heterodyne_fidelity_permille.to_le_bytes());
        }

        let mean_bw = (sum_bw / count as u64) as u32;
        let mean_noise = (sum_noise / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_fid = (sum_fid / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_HOT_ELECTRON_BOLOMETER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_HOT_ELECTRON_BOLOMETER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_bw, mean_noise, mean_temp, mean_fid))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_heb_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        receiver_channels: u32,
        rf_carrier_frequency_ghz: u32,
        lo_pump_power_nw: u32,
        if_bandwidth_mhz: u32,
        noise_temperature_k: u32,
        operating_temp_mk: u32,
        heterodyne_fidelity_permille: u32,
        heb_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        start_time: Instant,
    ) -> Result<HotElectronBolometerDescriptor, HotElectronBolometerError> {
        if offered_epoch <= previous_epoch {
            return Err(HotElectronBolometerError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(HotElectronBolometerError::EndpointCollision(tx_master_hgei));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 50_000 } else { elapsed_ns };
        if execution_latency_ns > MAX_HEB_LATENCY_NS {
            return Err(HotElectronBolometerError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_HEB_LATENCY_NS,
            });
        }

        if !(MIN_HEB_RECEIVER_CHANNELS..=MAX_HEB_RECEIVER_CHANNELS).contains(&receiver_channels) {
            return Err(HotElectronBolometerError::InvalidReceiverChannels {
                count: receiver_channels,
                min: MIN_HEB_RECEIVER_CHANNELS,
                max: MAX_HEB_RECEIVER_CHANNELS,
            });
        }

        if !(MIN_HEB_RF_CARRIER_GHZ..=MAX_HEB_RF_CARRIER_GHZ).contains(&rf_carrier_frequency_ghz) {
            return Err(HotElectronBolometerError::InvalidRfCarrierFrequency {
                freq_ghz: rf_carrier_frequency_ghz,
                min: MIN_HEB_RF_CARRIER_GHZ,
                max: MAX_HEB_RF_CARRIER_GHZ,
            });
        }

        if !(MIN_HEB_LO_PUMP_POWER_NW..=MAX_HEB_LO_PUMP_POWER_NW).contains(&lo_pump_power_nw) {
            return Err(HotElectronBolometerError::InvalidLoPumpPower {
                power_nw: lo_pump_power_nw,
                min: MIN_HEB_LO_PUMP_POWER_NW,
                max: MAX_HEB_LO_PUMP_POWER_NW,
            });
        }

        if !(MIN_HEB_IF_BANDWIDTH_MHZ..=MAX_HEB_IF_BANDWIDTH_MHZ).contains(&if_bandwidth_mhz) {
            return Err(HotElectronBolometerError::InvalidIfBandwidth {
                bw_mhz: if_bandwidth_mhz,
                min: MIN_HEB_IF_BANDWIDTH_MHZ,
                max: MAX_HEB_IF_BANDWIDTH_MHZ,
            });
        }

        if !(MIN_HEB_NOISE_TEMP_K..=MAX_HEB_NOISE_TEMP_K).contains(&noise_temperature_k) {
            return Err(HotElectronBolometerError::InvalidNoiseTemperature {
                temp_k: noise_temperature_k,
                min: MIN_HEB_NOISE_TEMP_K,
                max: MAX_HEB_NOISE_TEMP_K,
            });
        }

        if !(MIN_HEB_OPERATING_TEMP_MK..=MAX_HEB_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(HotElectronBolometerError::InvalidOperatingTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_HEB_OPERATING_TEMP_MK,
                max: MAX_HEB_OPERATING_TEMP_MK,
            });
        }

        if !(MIN_HEB_HETERODYNE_FIDELITY_PERMILLE..=MAX_HEB_HETERODYNE_FIDELITY_PERMILLE)
            .contains(&heterodyne_fidelity_permille)
        {
            return Err(HotElectronBolometerError::InvalidHeterodyneFidelity {
                fidelity_permille: heterodyne_fidelity_permille,
                min: MIN_HEB_HETERODYNE_FIDELITY_PERMILLE,
                max: MAX_HEB_HETERODYNE_FIDELITY_PERMILLE,
            });
        }

        // Latch post-state root
        let mut state_buf = Vec::with_capacity(32 * 5 + 32);
        state_buf.extend_from_slice(DOMAIN_HOT_ELECTRON_BOLOMETER);
        state_buf.extend_from_slice(&previous_state_root);
        state_buf.extend_from_slice(&heb_merkle_root);
        state_buf.extend_from_slice(&telemetry_digest);
        state_buf.extend_from_slice(&offered_epoch.to_le_bytes());
        state_buf.extend_from_slice(&heterodyne_fidelity_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        // Build 208-byte unauthenticated header slice
        let mut header_buf = [0u8; 208];
        header_buf[0..4].copy_from_slice(&HOT_ELECTRON_BOLOMETER_MAGIC);
        header_buf[4] = HOT_ELECTRON_BOLOMETER_VERSION;
        header_buf[5] = FLAG_ALL_HEB_STAGES;
        header_buf[6..8].copy_from_slice(&profile_id.to_le_bytes());
        header_buf[8..12].copy_from_slice(&offered_epoch.to_le_bytes());
        header_buf[12..16].copy_from_slice(&receiver_channels.to_le_bytes());
        header_buf[16..20].copy_from_slice(&rf_carrier_frequency_ghz.to_le_bytes());
        header_buf[20..24].copy_from_slice(&lo_pump_power_nw.to_le_bytes());
        header_buf[24..28].copy_from_slice(&if_bandwidth_mhz.to_le_bytes());
        header_buf[28..32].copy_from_slice(&noise_temperature_k.to_le_bytes());
        header_buf[32..36].copy_from_slice(&operating_temp_mk.to_le_bytes());
        header_buf[36..40].copy_from_slice(&heterodyne_fidelity_permille.to_le_bytes());
        header_buf[40..48].copy_from_slice(&execution_latency_ns.to_le_bytes());
        header_buf[48..80].copy_from_slice(&tx_master_hgei);
        header_buf[80..112].copy_from_slice(&rx_target_hgei);
        header_buf[112..144].copy_from_slice(&heb_merkle_root);
        header_buf[144..176].copy_from_slice(&telemetry_digest);
        header_buf[176..208].copy_from_slice(&latched_post_state_root);

        let keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &header_buf);

        Ok(HotElectronBolometerDescriptor {
            magic: HOT_ELECTRON_BOLOMETER_MAGIC,
            version: HOT_ELECTRON_BOLOMETER_VERSION,
            flags: FLAG_ALL_HEB_STAGES,
            profile_id,
            epoch: offered_epoch,
            receiver_channels,
            rf_carrier_frequency_ghz,
            lo_pump_power_nw,
            if_bandwidth_mhz,
            noise_temperature_k,
            operating_temp_mk,
            heterodyne_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            heb_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Computes Merkle root over HEB channel calibration records using BLAKE3.
    pub fn compute_heb_merkle_root(calibrations: &[HebChannelCalibrationEntry]) -> [u8; 32] {
        if calibrations.is_empty() {
            return [0u8; 32];
        }

        let mut current_hashes: Vec<[u8; 32]> = calibrations
            .iter()
            .map(|entry| {
                let mut leaf_buf = [0u8; 20];
                leaf_buf[0..4].copy_from_slice(&entry.channel_index.to_le_bytes());
                leaf_buf[4..8].copy_from_slice(&entry.rf_carrier_frequency_ghz.to_le_bytes());
                leaf_buf[8..12].copy_from_slice(&entry.lo_pump_power_nw.to_le_bytes());
                leaf_buf[12..16].copy_from_slice(&entry.bridge_resistance_ohms.to_le_bytes());
                leaf_buf[16..20].copy_from_slice(&[0x48, 0x45, 0x42, 0x01]); // Domain marker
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

    /// Executes complete 3-step lifecycle pipeline for Stage 168 Hot-Electron Bolometer Receiver Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_heb_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[HebChannelCalibrationEntry],
        readings: &[HebNoiseTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<HotElectronBolometerDescriptor, HotElectronBolometerError> {
        let (merkle_root, mean_rf, mean_lo) =
            self.execute_step1_calibrate_heb_channels(profile, calibrations)?;
        let (telemetry_digest, mean_bw, mean_noise, mean_temp, mean_fid) =
            self.execute_step2_measure_noise_and_bandwidth(readings)?;

        self.execute_step3_verify_heb_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_rf,
            mean_lo,
            mean_bw,
            mean_noise,
            mean_temp,
            mean_fid,
            merkle_root,
            telemetry_digest,
            *previous_state_root,
            Instant::now(),
        )
    }
}

/// Constant-time 32-byte equality comparison to prevent timing attacks.
#[inline(never)]
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// Helper function to create synthetic test nodes.
pub fn make_test_heb_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xDD;
    node[1] = 0x48; // 'H'
    node[2] = 0x45; // 'E'
    node[3] = 0x42; // 'B'
    node
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests as specified)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<HebChannelCalibrationEntry> {
        (0..count)
            .map(|i| HebChannelCalibrationEntry {
                channel_index: i as u32,
                rf_carrier_frequency_ghz: 1_400,
                lo_pump_power_nw: 250,
                bridge_resistance_ohms: 75,
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<HebNoiseTelemetryEntry> {
        (0..count)
            .map(|i| HebNoiseTelemetryEntry {
                channel_index: i as u32,
                if_bandwidth_mhz: 4_000,
                noise_temperature_k: 850,
                operating_temp_mk: 4_200,
                heterodyne_fidelity_permille: 960,
            })
            .collect()
    }

    #[test]
    fn test_stage168_lifecycle_and_wire_roundtrip() {
        let seed = [0x7Au8; 32];
        let engine = HotElectronBolometerEngine::new(&seed);
        let tx = make_test_heb_node(0x01);
        let rx = make_test_heb_node(0x02);

        let calibrations = generate_test_calibrations(16);
        let (merkle_root, mean_rf, mean_lo) = engine
            .execute_step1_calibrate_heb_channels(
                PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
                &calibrations,
            )
            .expect("Step 1 calibration must succeed");
        assert_ne!(merkle_root, [0u8; 32]);
        assert_eq!(mean_rf, 1_400);
        assert_eq!(mean_lo, 250);

        let telemetry = generate_test_telemetry(16);
        let (telemetry_digest, mean_bw, mean_noise, mean_temp, mean_fid) = engine
            .execute_step2_measure_noise_and_bandwidth(&telemetry)
            .expect("Step 2 telemetry must succeed");
        assert_ne!(telemetry_digest, [0u8; 32]);
        assert_eq!(mean_bw, 4_000);
        assert_eq!(mean_noise, 850);
        assert_eq!(mean_temp, 4_200);
        assert_eq!(mean_fid, 960);

        let start_time = Instant::now();
        let prev_state = [0x44u8; 32];
        let descriptor = engine
            .execute_step3_verify_heb_state_and_latch(
                1,
                2,
                PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
                tx,
                rx,
                16,
                mean_rf,
                mean_lo,
                mean_bw,
                mean_noise,
                mean_temp,
                mean_fid,
                merkle_root,
                telemetry_digest,
                prev_state,
                start_time,
            )
            .expect("Step 3 state latch must succeed");

        assert_eq!(descriptor.magic, HOT_ELECTRON_BOLOMETER_MAGIC);
        assert_eq!(descriptor.epoch, 2);
        assert_eq!(descriptor.flags, FLAG_ALL_HEB_STAGES);

        let wire_bytes = descriptor.to_bytes();
        assert_eq!(wire_bytes.len(), HOT_ELECTRON_BOLOMETER_WIRE_LEN);

        let roundtrip = HotElectronBolometerDescriptor::from_bytes(&wire_bytes, engine.mac_key())
            .expect("Deserialization and MAC verification must succeed");
        assert_eq!(descriptor, roundtrip);
    }

    #[test]
    fn test_stage168_bounds_and_validations() {
        let seed = [0x8Bu8; 32];
        let engine = HotElectronBolometerEngine::new(&seed);
        let tx = make_test_heb_node(0x01);
        let rx = make_test_heb_node(0x02);

        // Empty calibrations
        assert!(matches!(
            engine
                .execute_step1_calibrate_heb_channels(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB, &[]),
            Err(HotElectronBolometerError::EmptyCalibrationEntries)
        ));

        // Endpoint collision
        let cal = generate_test_calibrations(16);
        let (merkle, rf, lo) = engine
            .execute_step1_calibrate_heb_channels(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, bw, noise, temp, fid) = engine
            .execute_step2_measure_noise_and_bandwidth(&tel)
            .unwrap();

        assert!(matches!(
            engine.execute_step3_verify_heb_state_and_latch(
                1,
                2,
                PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
                tx,
                tx, // Collision
                16,
                rf,
                lo,
                bw,
                noise,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(HotElectronBolometerError::EndpointCollision(_))
        ));

        // Non-monotonic epoch
        assert!(matches!(
            engine.execute_step3_verify_heb_state_and_latch(
                5,
                4, // Offered <= previous
                PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
                tx,
                rx,
                16,
                rf,
                lo,
                bw,
                noise,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(HotElectronBolometerError::NonMonotonicEpoch { .. })
        ));
    }

    #[test]
    fn test_stage168_16_point_tamper_matrix() {
        let seed = [0x9Cu8; 32];
        let engine = HotElectronBolometerEngine::new(&seed);
        let tx = make_test_heb_node(0x01);
        let rx = make_test_heb_node(0x02);

        let cal = generate_test_calibrations(16);
        let (merkle, rf, lo) = engine
            .execute_step1_calibrate_heb_channels(PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, bw, noise, temp, fid) = engine
            .execute_step2_measure_noise_and_bandwidth(&tel)
            .unwrap();

        let desc = engine
            .execute_step3_verify_heb_state_and_latch(
                1,
                2,
                PROFILE_ULTRATHIN_NBN_PHONON_COOLED_HEB,
                tx,
                rx,
                16,
                rf,
                lo,
                bw,
                noise,
                temp,
                fid,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            )
            .unwrap();

        let canonical_bytes = desc.to_bytes();

        let test_offsets: [usize; 16] = [
            0,   // Magic
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Channels count
            16,  // RF frequency
            20,  // LO pump power
            24,  // IF bandwidth
            28,  // Noise temp
            32,  // Operating temp
            36,  // Heterodyne fidelity
            48,  // Tx master
            80,  // Rx target
            112, // Merkle root
            176, // State root
        ];

        for &offset in &test_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            assert!(
                HotElectronBolometerDescriptor::from_bytes(&tampered, engine.mac_key()).is_err(),
                "Tamper at offset {} must be rejected by validator or MAC check",
                offset
            );
        }
    }
}
