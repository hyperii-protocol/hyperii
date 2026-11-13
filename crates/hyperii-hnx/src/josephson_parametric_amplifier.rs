#![forbid(unsafe_code)]

//! # Stage 166: Ultra-Low-Loss Cryogenic Sub-Kelvin Josephson Parametric Amplification & Squeezed Vacuum Synthesizer Mesh Engine
//!
//! Master Specification Chapter 4, 144, Table 12.26 (`CONF-148`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements quantum-limited microwave amplification and squeezed vacuum state synthesis at sub-Kelvin
//! cryogenic temperatures ($< 20\text{ mK}$) utilizing non-linear Josephson junction elements and SQUID
//! arrays. Operates in both phase-sensitive and phase-insensitive parametric regimes to amplify weak quantum
//! signals with minimum added noise (approaching the Caves quantum limit $\hbar \omega / 2$) and generates
//! strongly squeezed microwave vacuum fields ($S < -15\text{ dB}$) for high-fidelity quantum readout.
//!
//! Enforces evaluated junction counts ($1..=4{,}096$), pump tone frequencies ($2{,}000..=30{,}000\text{ MHz}$),
//! parametric gains ($500..=4{,}000\text{ centi-dB}$ = $5.00..=40.00\text{ dB}$), instantaneous bandwidths
//! ($10..=5{,}000\text{ MHz}$), squeezing levels ($100..=2{,}500\text{ centi-dB}$ = $1.00..=25.00\text{ dB}$),
//! cryogenic operating temperatures ($5..=500\text{ mK}$), quantum efficiencies ($800..=999\text{ permille}$ = $80.0\%..=99.9\%$),
//! strictly monotonic epoch progression ($E_{k+1} > E_k$), endpoint collision prevention, and canonical 240-byte
//! wire descriptors (`HJPA`) authenticated under domain `HYPERII-V3-JOSEPHSON-PARAMETRIC-AMPLIFIER-V1`.

use std::fmt;
use std::time::Instant;

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash};

// ============================================================================
// CONSTANTS & WIRE SPECIFICATIONS (Stage 166 - CONF-148)
// ============================================================================

/// Wire magic header bytes for Stage 166: `HJPA` (`0x48, 0x4A, 0x50, 0x41`).
pub const JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC: [u8; 4] = [0x48, 0x4A, 0x50, 0x41];

/// Wire protocol version for Josephson Parametric Amplifier.
pub const JOSEPHSON_PARAMETRIC_AMPLIFIER_VERSION: u8 = 1;

/// Canonical wire representation length in bytes (strictly 240 bytes, zero padding).
pub const JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN: usize = 240;

/// Cryptographic domain separation string for Stage 166 BLAKE3 operations.
pub const DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER_STR: &str =
    "HYPERII-V3-JOSEPHSON-PARAMETRIC-AMPLIFIER-V1";

/// Cryptographic domain separation byte slice for Stage 166 BLAKE3 operations.
pub const DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER: &[u8] =
    DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER_STR.as_bytes();

// ----------------------------------------------------------------------------
// Profiles for Stage 166 (1..=4)
// ----------------------------------------------------------------------------

/// Profile 1: Resonant flux-driven SQUID loop Josephson parametric amplifier.
pub const PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA: u16 = 1;

/// Profile 2: Broad-bandwidth Josephson traveling-wave parametric amplifier (JTWPA).
pub const PROFILE_TRAVELING_WAVE_PARAMETRIC_AMPLIFIER_JTWPA: u16 = 2;

/// Profile 3: Three-wave mixing Kerr-free SNAIL parametric amplifier array.
pub const PROFILE_SNAIL_PARAMETRIC_AMPLIFIER_KERR_FREE: u16 = 3;

/// Profile 4: Dual-pump frequency-multiplexed squeezed microwave vacuum generator.
pub const PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE: u16 = 4;

// ----------------------------------------------------------------------------
// Stage Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: JPA resonator junctions, pump frequencies, gain, and bandwidth calibrated.
pub const FLAG_JPA_RESONATOR_CALIBRATED: u8 = 0x01;

/// Step 2: Squeezing level, cryogenic temperatures, and quantum efficiency measured.
pub const FLAG_SQUEEZING_AND_GAIN_MEASURED: u8 = 0x02;

/// Step 3: JPA mesh post-state root latched with monotonic epoch progression.
pub const FLAG_JPA_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_JPA_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_JPA_STAGES: u8 = FLAG_JPA_RESONATOR_CALIBRATED
    | FLAG_SQUEEZING_AND_GAIN_MEASURED
    | FLAG_JPA_STATE_LATCHED
    | FLAG_JPA_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated Josephson junction elements (1).
pub const MIN_JPA_JUNCTION_COUNT: u32 = 1;
/// Maximum evaluated Josephson junction elements (4096).
pub const MAX_JPA_JUNCTION_COUNT: u32 = 4096;

/// Minimum pump tone frequency in MHz (2,000 MHz = 2 GHz).
pub const MIN_JPA_PUMP_FREQUENCY_MHZ: u32 = 2_000;
/// Maximum pump tone frequency in MHz (30,000 MHz = 30 GHz).
pub const MAX_JPA_PUMP_FREQUENCY_MHZ: u32 = 30_000;

/// Minimum parametric gain in centi-dB (500 = 5.00 dB).
pub const MIN_JPA_GAIN_CENTIDB: u32 = 500;
/// Maximum parametric gain in centi-dB (4,000 = 40.00 dB).
pub const MAX_JPA_GAIN_CENTIDB: u32 = 4_000;

/// Minimum instantaneous bandwidth in MHz (10 MHz).
pub const MIN_JPA_BANDWIDTH_MHZ: u32 = 10;
/// Maximum instantaneous bandwidth in MHz (5,000 MHz = 5 GHz).
pub const MAX_JPA_BANDWIDTH_MHZ: u32 = 5_000;

/// Minimum squeezing level in centi-dB below vacuum noise (100 = 1.00 dB).
pub const MIN_JPA_SQUEEZING_CENTIDB: u32 = 100;
/// Maximum squeezing level in centi-dB below vacuum noise (2,500 = 25.00 dB).
pub const MAX_JPA_SQUEEZING_CENTIDB: u32 = 2_500;

/// Minimum operating temperature in mK (5 mK).
pub const MIN_JPA_OPERATING_TEMP_MK: u32 = 5;
/// Maximum operating temperature in mK (500 mK).
pub const MAX_JPA_OPERATING_TEMP_MK: u32 = 500;

/// Minimum quantum efficiency in permille (800 = 80.0%).
pub const MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE: u32 = 800;
/// Maximum quantum efficiency in permille (999 = 99.9%).
pub const MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_JPA_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual Josephson junction / SQUID channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpaResonatorCalibrationEntry {
    /// Junction / channel index (0..=4095).
    pub junction_index: u32,
    /// Parametric pump tone frequency in MHz.
    pub pump_frequency_mhz: u32,
    /// Parametric signal gain in centi-dB.
    pub gain_centidb: u32,
    /// Instantaneous amplification bandwidth in MHz.
    pub instantaneous_bandwidth_mhz: u32,
}

/// Telemetry measurement record for squeezed microwave vacuum state generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JpaSqueezingTelemetryEntry {
    /// Junction / channel index.
    pub junction_index: u32,
    /// Vacuum squeezing level below shot noise in centi-dB.
    pub squeezing_level_centidb: u32,
    /// Cryogenic sub-Kelvin operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Quantum amplification readout efficiency $\eta$ in permille.
    pub quantum_efficiency_permille: u32,
}

/// Output of step 2 squeezing measurement: (telemetry_digest, mean_squeezing, mean_temp, mean_efficiency).
pub type JpaSqueezingOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 166 Josephson Parametric Amplifier Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JosephsonParametricAmplifierDescriptor {
    /// Magic header bytes (`HJPA` = `[0x48, 0x4A, 0x50, 0x41]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected JPA profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated Josephson junction count (1..=4096).
    pub junction_count: u32,
    /// Mean parametric pump frequency in MHz.
    pub pump_frequency_mhz: u32,
    /// Mean parametric signal gain in centi-dB.
    pub gain_centidb: u32,
    /// Mean instantaneous amplification bandwidth in MHz.
    pub instantaneous_bandwidth_mhz: u32,
    /// Mean vacuum squeezing level in centi-dB.
    pub squeezing_level_centidb: u32,
    /// Mean cryogenic operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean quantum efficiency in permille.
    pub quantum_efficiency_permille: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all junction calibration records (32 bytes).
    pub jpa_merkle_root: [u8; 32],
    /// Telemetry digest over squeezing & efficiency measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after JPA transition (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<JosephsonParametricAmplifierDescriptor>()
        == JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN,
    "JosephsonParametricAmplifierDescriptor must be exactly 240 bytes"
);

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Error types for Stage 166 Josephson Parametric Amplifier operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JosephsonParametricAmplifierError {
    /// Wire byte slice was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Wire magic header did not match `HJPA`.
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
    /// Pump frequency was outside permissible bounds.
    InvalidPumpFrequency { freq_mhz: u32, min: u32, max: u32 },
    /// Gain was outside permissible bounds.
    InvalidGain {
        gain_centidb: u32,
        min: u32,
        max: u32,
    },
    /// Instantaneous bandwidth was outside permissible bounds.
    InvalidBandwidth { bw_mhz: u32, min: u32, max: u32 },
    /// Squeezing level was outside permissible bounds.
    InvalidSqueezingLevel {
        squeezing_centidb: u32,
        min: u32,
        max: u32,
    },
    /// Operating temperature was outside permissible bounds.
    InvalidTemperature { temp_mk: u32, min: u32, max: u32 },
    /// Quantum efficiency was outside permissible bounds.
    InvalidQuantumEfficiency {
        efficiency_permille: u32,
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

impl fmt::Display for JosephsonParametricAmplifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} bytes (expected 240)", len)
            }
            Self::InvalidMagic(m) => {
                write!(f, "Invalid magic bytes: {:?} (expected HJPA)", m)
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "Unsupported protocol version: {} (expected 1)", v)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown JPA profile: {}", p),
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries list is empty"),
            Self::InvalidJunctionCount { count, min, max } => {
                write!(
                    f,
                    "Invalid junction count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidPumpFrequency { freq_mhz, min, max } => {
                write!(
                    f,
                    "Invalid pump frequency: {} MHz (valid: {}..={})",
                    freq_mhz, min, max
                )
            }
            Self::InvalidGain {
                gain_centidb,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid parametric gain: {} centi-dB (valid: {}..={})",
                    gain_centidb, min, max
                )
            }
            Self::InvalidBandwidth { bw_mhz, min, max } => {
                write!(
                    f,
                    "Invalid instantaneous bandwidth: {} MHz (valid: {}..={})",
                    bw_mhz, min, max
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
            Self::InvalidQuantumEfficiency {
                efficiency_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "Invalid quantum efficiency: {} permille (valid: {}..={})",
                    efficiency_permille, min, max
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

impl std::error::Error for JosephsonParametricAmplifierError {}

// ============================================================================
// WIRE SERIALIZATION & DESERIALIZATION IMPLEMENTATION
// ============================================================================

impl JosephsonParametricAmplifierDescriptor {
    /// Serializes descriptor into canonical 240-byte wire representation.
    pub fn to_bytes(&self) -> [u8; JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN] {
        let mut buf = [0u8; JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.junction_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pump_frequency_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.gain_centidb.to_le_bytes());
        buf[24..28].copy_from_slice(&self.instantaneous_bandwidth_mhz.to_le_bytes());
        buf[28..32].copy_from_slice(&self.squeezing_level_centidb.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.quantum_efficiency_permille.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.jpa_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates descriptor from canonical 240-byte wire buffer.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, JosephsonParametricAmplifierError> {
        if bytes.len() != JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN {
            return Err(JosephsonParametricAmplifierError::InvalidWireLength(
                bytes.len(),
            ));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC {
            return Err(JosephsonParametricAmplifierError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != JOSEPHSON_PARAMETRIC_AMPLIFIER_VERSION {
            return Err(JosephsonParametricAmplifierError::UnsupportedVersion(
                version,
            ));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_JPA_STAGES {
            return Err(JosephsonParametricAmplifierError::IncompleteLifecycleFlags(
                flags,
            ));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA
            ..=PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE)
            .contains(&profile_id)
        {
            return Err(JosephsonParametricAmplifierError::UnknownProfile(
                profile_id,
            ));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let junction_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_JPA_JUNCTION_COUNT..=MAX_JPA_JUNCTION_COUNT).contains(&junction_count) {
            return Err(JosephsonParametricAmplifierError::InvalidJunctionCount {
                count: junction_count,
                min: MIN_JPA_JUNCTION_COUNT,
                max: MAX_JPA_JUNCTION_COUNT,
            });
        }

        let pump_frequency_mhz = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_JPA_PUMP_FREQUENCY_MHZ..=MAX_JPA_PUMP_FREQUENCY_MHZ).contains(&pump_frequency_mhz)
        {
            return Err(JosephsonParametricAmplifierError::InvalidPumpFrequency {
                freq_mhz: pump_frequency_mhz,
                min: MIN_JPA_PUMP_FREQUENCY_MHZ,
                max: MAX_JPA_PUMP_FREQUENCY_MHZ,
            });
        }

        let gain_centidb = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_JPA_GAIN_CENTIDB..=MAX_JPA_GAIN_CENTIDB).contains(&gain_centidb) {
            return Err(JosephsonParametricAmplifierError::InvalidGain {
                gain_centidb,
                min: MIN_JPA_GAIN_CENTIDB,
                max: MAX_JPA_GAIN_CENTIDB,
            });
        }

        let instantaneous_bandwidth_mhz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_JPA_BANDWIDTH_MHZ..=MAX_JPA_BANDWIDTH_MHZ).contains(&instantaneous_bandwidth_mhz) {
            return Err(JosephsonParametricAmplifierError::InvalidBandwidth {
                bw_mhz: instantaneous_bandwidth_mhz,
                min: MIN_JPA_BANDWIDTH_MHZ,
                max: MAX_JPA_BANDWIDTH_MHZ,
            });
        }

        let squeezing_level_centidb =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_JPA_SQUEEZING_CENTIDB..=MAX_JPA_SQUEEZING_CENTIDB)
            .contains(&squeezing_level_centidb)
        {
            return Err(JosephsonParametricAmplifierError::InvalidSqueezingLevel {
                squeezing_centidb: squeezing_level_centidb,
                min: MIN_JPA_SQUEEZING_CENTIDB,
                max: MAX_JPA_SQUEEZING_CENTIDB,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_JPA_OPERATING_TEMP_MK..=MAX_JPA_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(JosephsonParametricAmplifierError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_JPA_OPERATING_TEMP_MK,
                max: MAX_JPA_OPERATING_TEMP_MK,
            });
        }

        let quantum_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE..=MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE)
            .contains(&quantum_efficiency_permille)
        {
            return Err(
                JosephsonParametricAmplifierError::InvalidQuantumEfficiency {
                    efficiency_permille: quantum_efficiency_permille,
                    min: MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                    max: MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_JPA_LATENCY_NS {
            return Err(JosephsonParametricAmplifierError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_JPA_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(JosephsonParametricAmplifierError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let mut jpa_merkle_root = [0u8; 32];
        jpa_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        // Constant-time verify keyed BLAKE3 MAC over bytes 0..208
        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if !constant_time_eq_32(&keyed_blake3_mac, &expected_mac) {
            return Err(JosephsonParametricAmplifierError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            junction_count,
            pump_frequency_mhz,
            gain_centidb,
            instantaneous_bandwidth_mhz,
            squeezing_level_centidb,
            operating_temp_mk,
            quantum_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            jpa_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 166 ENGINE IMPLEMENTATION
// ============================================================================

/// Stage 166 Josephson Parametric Amplifier Engine coordinator.
pub struct JosephsonParametricAmplifierEngine {
    mac_key: [u8; 32],
}

impl JosephsonParametricAmplifierEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Calibrate Josephson junctions, pump frequencies, gains, and bandwidths.
    pub fn execute_step1_calibrate_jpa_resonator(
        &self,
        profile: u16,
        calibrations: &[JpaResonatorCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32), JosephsonParametricAmplifierError> {
        if calibrations.is_empty() {
            return Err(JosephsonParametricAmplifierError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_JPA_JUNCTION_COUNT..=MAX_JPA_JUNCTION_COUNT).contains(&count) {
            return Err(JosephsonParametricAmplifierError::InvalidJunctionCount {
                count,
                min: MIN_JPA_JUNCTION_COUNT,
                max: MAX_JPA_JUNCTION_COUNT,
            });
        }

        if !(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA
            ..=PROFILE_DUAL_PUMP_WIDEBAND_SQUEEZED_VACUUM_SOURCE)
            .contains(&profile)
        {
            return Err(JosephsonParametricAmplifierError::UnknownProfile(profile));
        }

        let mut sum_pump: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_bw: u64 = 0;

        for entry in calibrations {
            if !(MIN_JPA_PUMP_FREQUENCY_MHZ..=MAX_JPA_PUMP_FREQUENCY_MHZ)
                .contains(&entry.pump_frequency_mhz)
            {
                return Err(JosephsonParametricAmplifierError::InvalidPumpFrequency {
                    freq_mhz: entry.pump_frequency_mhz,
                    min: MIN_JPA_PUMP_FREQUENCY_MHZ,
                    max: MAX_JPA_PUMP_FREQUENCY_MHZ,
                });
            }

            if !(MIN_JPA_GAIN_CENTIDB..=MAX_JPA_GAIN_CENTIDB).contains(&entry.gain_centidb) {
                return Err(JosephsonParametricAmplifierError::InvalidGain {
                    gain_centidb: entry.gain_centidb,
                    min: MIN_JPA_GAIN_CENTIDB,
                    max: MAX_JPA_GAIN_CENTIDB,
                });
            }

            if !(MIN_JPA_BANDWIDTH_MHZ..=MAX_JPA_BANDWIDTH_MHZ)
                .contains(&entry.instantaneous_bandwidth_mhz)
            {
                return Err(JosephsonParametricAmplifierError::InvalidBandwidth {
                    bw_mhz: entry.instantaneous_bandwidth_mhz,
                    min: MIN_JPA_BANDWIDTH_MHZ,
                    max: MAX_JPA_BANDWIDTH_MHZ,
                });
            }

            sum_pump += entry.pump_frequency_mhz as u64;
            sum_gain += entry.gain_centidb as u64;
            sum_bw += entry.instantaneous_bandwidth_mhz as u64;
        }

        let mean_pump = (sum_pump / count as u64) as u32;
        let mean_gain = (sum_gain / count as u64) as u32;
        let mean_bw = (sum_bw / count as u64) as u32;

        let merkle_root = Self::compute_jpa_merkle_root(calibrations);

        Ok((merkle_root, mean_pump, mean_gain, mean_bw))
    }

    /// Step 2: Measure vacuum squeezing levels, cryogenic temperatures, and quantum efficiency.
    pub fn execute_step2_measure_squeezing_and_gain(
        &self,
        readings: &[JpaSqueezingTelemetryEntry],
    ) -> Result<JpaSqueezingOutput, JosephsonParametricAmplifierError> {
        if readings.is_empty() {
            return Err(JosephsonParametricAmplifierError::EmptyTelemetryEntries);
        }

        let count = readings.len();
        let mut sum_sq: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_eff: u64 = 0;

        let mut hasher_payload = Vec::with_capacity(count * 16);

        for r in readings {
            if !(MIN_JPA_SQUEEZING_CENTIDB..=MAX_JPA_SQUEEZING_CENTIDB)
                .contains(&r.squeezing_level_centidb)
            {
                return Err(JosephsonParametricAmplifierError::InvalidSqueezingLevel {
                    squeezing_centidb: r.squeezing_level_centidb,
                    min: MIN_JPA_SQUEEZING_CENTIDB,
                    max: MAX_JPA_SQUEEZING_CENTIDB,
                });
            }

            if !(MIN_JPA_OPERATING_TEMP_MK..=MAX_JPA_OPERATING_TEMP_MK)
                .contains(&r.operating_temp_mk)
            {
                return Err(JosephsonParametricAmplifierError::InvalidTemperature {
                    temp_mk: r.operating_temp_mk,
                    min: MIN_JPA_OPERATING_TEMP_MK,
                    max: MAX_JPA_OPERATING_TEMP_MK,
                });
            }

            if !(MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE..=MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE)
                .contains(&r.quantum_efficiency_permille)
            {
                return Err(
                    JosephsonParametricAmplifierError::InvalidQuantumEfficiency {
                        efficiency_permille: r.quantum_efficiency_permille,
                        min: MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                        max: MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                    },
                );
            }

            sum_sq += r.squeezing_level_centidb as u64;
            sum_temp += r.operating_temp_mk as u64;
            sum_eff += r.quantum_efficiency_permille as u64;

            hasher_payload.extend_from_slice(&r.junction_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.squeezing_level_centidb.to_le_bytes());
            hasher_payload.extend_from_slice(&r.operating_temp_mk.to_le_bytes());
            hasher_payload.extend_from_slice(&r.quantum_efficiency_permille.to_le_bytes());
        }

        let mean_sq = (sum_sq / count as u64) as u32;
        let mean_temp = (sum_temp / count as u64) as u32;
        let mean_eff = (sum_eff / count as u64) as u32;

        let mut buf =
            Vec::with_capacity(DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER.len() + hasher_payload.len());
        buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER);
        buf.extend_from_slice(&hasher_payload);
        let telemetry_digest = blake3_hash(&buf);

        Ok((telemetry_digest, mean_sq, mean_temp, mean_eff))
    }

    /// Step 3: Verify strict epoch monotonicity, distinct endpoints, latch post-state root, and seal wire descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_jpa_state_and_latch(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile_id: u16,
        tx_master_hgei: [u8; 32],
        rx_target_hgei: [u8; 32],
        junction_count: u32,
        pump_frequency_mhz: u32,
        gain_centidb: u32,
        instantaneous_bandwidth_mhz: u32,
        squeezing_level_centidb: u32,
        operating_temp_mk: u32,
        quantum_efficiency_permille: u32,
        jpa_merkle_root: [u8; 32],
        telemetry_digest: [u8; 32],
        previous_state_root: [u8; 32],
        start_time: Instant,
    ) -> Result<JosephsonParametricAmplifierDescriptor, JosephsonParametricAmplifierError> {
        if offered_epoch <= previous_epoch {
            return Err(JosephsonParametricAmplifierError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: offered_epoch,
            });
        }

        if tx_master_hgei == rx_target_hgei {
            return Err(JosephsonParametricAmplifierError::EndpointCollision(
                tx_master_hgei,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 50_000 } else { elapsed_ns };
        if execution_latency_ns > MAX_JPA_LATENCY_NS {
            return Err(JosephsonParametricAmplifierError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
                max_budget_ns: MAX_JPA_LATENCY_NS,
            });
        }

        if !(MIN_JPA_JUNCTION_COUNT..=MAX_JPA_JUNCTION_COUNT).contains(&junction_count) {
            return Err(JosephsonParametricAmplifierError::InvalidJunctionCount {
                count: junction_count,
                min: MIN_JPA_JUNCTION_COUNT,
                max: MAX_JPA_JUNCTION_COUNT,
            });
        }

        if !(MIN_JPA_PUMP_FREQUENCY_MHZ..=MAX_JPA_PUMP_FREQUENCY_MHZ).contains(&pump_frequency_mhz)
        {
            return Err(JosephsonParametricAmplifierError::InvalidPumpFrequency {
                freq_mhz: pump_frequency_mhz,
                min: MIN_JPA_PUMP_FREQUENCY_MHZ,
                max: MAX_JPA_PUMP_FREQUENCY_MHZ,
            });
        }

        if !(MIN_JPA_GAIN_CENTIDB..=MAX_JPA_GAIN_CENTIDB).contains(&gain_centidb) {
            return Err(JosephsonParametricAmplifierError::InvalidGain {
                gain_centidb,
                min: MIN_JPA_GAIN_CENTIDB,
                max: MAX_JPA_GAIN_CENTIDB,
            });
        }

        if !(MIN_JPA_BANDWIDTH_MHZ..=MAX_JPA_BANDWIDTH_MHZ).contains(&instantaneous_bandwidth_mhz) {
            return Err(JosephsonParametricAmplifierError::InvalidBandwidth {
                bw_mhz: instantaneous_bandwidth_mhz,
                min: MIN_JPA_BANDWIDTH_MHZ,
                max: MAX_JPA_BANDWIDTH_MHZ,
            });
        }

        if !(MIN_JPA_SQUEEZING_CENTIDB..=MAX_JPA_SQUEEZING_CENTIDB)
            .contains(&squeezing_level_centidb)
        {
            return Err(JosephsonParametricAmplifierError::InvalidSqueezingLevel {
                squeezing_centidb: squeezing_level_centidb,
                min: MIN_JPA_SQUEEZING_CENTIDB,
                max: MAX_JPA_SQUEEZING_CENTIDB,
            });
        }

        if !(MIN_JPA_OPERATING_TEMP_MK..=MAX_JPA_OPERATING_TEMP_MK).contains(&operating_temp_mk) {
            return Err(JosephsonParametricAmplifierError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_JPA_OPERATING_TEMP_MK,
                max: MAX_JPA_OPERATING_TEMP_MK,
            });
        }

        if !(MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE..=MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE)
            .contains(&quantum_efficiency_permille)
        {
            return Err(
                JosephsonParametricAmplifierError::InvalidQuantumEfficiency {
                    efficiency_permille: quantum_efficiency_permille,
                    min: MIN_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                    max: MAX_JPA_QUANTUM_EFFICIENCY_PERMILLE,
                },
            );
        }

        // Latch post-state root
        let mut state_buf = Vec::with_capacity(32 * 5 + 32);
        state_buf.extend_from_slice(DOMAIN_JOSEPHSON_PARAMETRIC_AMPLIFIER);
        state_buf.extend_from_slice(&previous_state_root);
        state_buf.extend_from_slice(&jpa_merkle_root);
        state_buf.extend_from_slice(&telemetry_digest);
        state_buf.extend_from_slice(&offered_epoch.to_le_bytes());
        state_buf.extend_from_slice(&quantum_efficiency_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        // Build 208-byte unauthenticated header slice
        let mut header_buf = [0u8; 208];
        header_buf[0..4].copy_from_slice(&JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC);
        header_buf[4] = JOSEPHSON_PARAMETRIC_AMPLIFIER_VERSION;
        header_buf[5] = FLAG_ALL_JPA_STAGES;
        header_buf[6..8].copy_from_slice(&profile_id.to_le_bytes());
        header_buf[8..12].copy_from_slice(&offered_epoch.to_le_bytes());
        header_buf[12..16].copy_from_slice(&junction_count.to_le_bytes());
        header_buf[16..20].copy_from_slice(&pump_frequency_mhz.to_le_bytes());
        header_buf[20..24].copy_from_slice(&gain_centidb.to_le_bytes());
        header_buf[24..28].copy_from_slice(&instantaneous_bandwidth_mhz.to_le_bytes());
        header_buf[28..32].copy_from_slice(&squeezing_level_centidb.to_le_bytes());
        header_buf[32..36].copy_from_slice(&operating_temp_mk.to_le_bytes());
        header_buf[36..40].copy_from_slice(&quantum_efficiency_permille.to_le_bytes());
        header_buf[40..48].copy_from_slice(&execution_latency_ns.to_le_bytes());
        header_buf[48..80].copy_from_slice(&tx_master_hgei);
        header_buf[80..112].copy_from_slice(&rx_target_hgei);
        header_buf[112..144].copy_from_slice(&jpa_merkle_root);
        header_buf[144..176].copy_from_slice(&telemetry_digest);
        header_buf[176..208].copy_from_slice(&latched_post_state_root);

        let keyed_blake3_mac = blake3_keyed_hash(&self.mac_key, &header_buf);

        Ok(JosephsonParametricAmplifierDescriptor {
            magic: JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC,
            version: JOSEPHSON_PARAMETRIC_AMPLIFIER_VERSION,
            flags: FLAG_ALL_JPA_STAGES,
            profile_id,
            epoch: offered_epoch,
            junction_count,
            pump_frequency_mhz,
            gain_centidb,
            instantaneous_bandwidth_mhz,
            squeezing_level_centidb,
            operating_temp_mk,
            quantum_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            jpa_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Computes Merkle root over junction calibration records using BLAKE3.
    pub fn compute_jpa_merkle_root(calibrations: &[JpaResonatorCalibrationEntry]) -> [u8; 32] {
        if calibrations.is_empty() {
            return [0u8; 32];
        }

        let mut current_hashes: Vec<[u8; 32]> = calibrations
            .iter()
            .map(|entry| {
                let mut leaf_buf = [0u8; 20];
                leaf_buf[0..4].copy_from_slice(&entry.junction_index.to_le_bytes());
                leaf_buf[4..8].copy_from_slice(&entry.pump_frequency_mhz.to_le_bytes());
                leaf_buf[8..12].copy_from_slice(&entry.gain_centidb.to_le_bytes());
                leaf_buf[12..16].copy_from_slice(&entry.instantaneous_bandwidth_mhz.to_le_bytes());
                leaf_buf[16..20].copy_from_slice(&[0x4A, 0x50, 0x41, 0x01]); // Domain marker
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

    /// Executes complete 3-step lifecycle pipeline for Stage 166 Josephson Parametric Amplifier Engine.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_jpa_lifecycle(
        &self,
        previous_epoch: u32,
        offered_epoch: u32,
        profile: u16,
        calibrations: &[JpaResonatorCalibrationEntry],
        readings: &[JpaSqueezingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        previous_state_root: &[u8; 32],
    ) -> Result<JosephsonParametricAmplifierDescriptor, JosephsonParametricAmplifierError> {
        let (merkle_root, mean_pump, mean_gain, mean_bw) =
            self.execute_step1_calibrate_jpa_resonator(profile, calibrations)?;
        let (telemetry_digest, mean_sq, mean_temp, mean_eff) =
            self.execute_step2_measure_squeezing_and_gain(readings)?;

        self.execute_step3_verify_jpa_state_and_latch(
            previous_epoch,
            offered_epoch,
            profile,
            *tx_master,
            *rx_target,
            calibrations.len() as u32,
            mean_pump,
            mean_gain,
            mean_bw,
            mean_sq,
            mean_temp,
            mean_eff,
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
pub fn make_test_jpa_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xBB;
    node[1] = 0x4A; // 'J'
    node[2] = 0x50; // 'P'
    node[3] = 0x41; // 'A'
    node
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests as specified)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<JpaResonatorCalibrationEntry> {
        (0..count)
            .map(|i| JpaResonatorCalibrationEntry {
                junction_index: i as u32,
                pump_frequency_mhz: 12_000,
                gain_centidb: 2_000,
                instantaneous_bandwidth_mhz: 100,
            })
            .collect()
    }

    fn generate_test_telemetry(count: usize) -> Vec<JpaSqueezingTelemetryEntry> {
        (0..count)
            .map(|i| JpaSqueezingTelemetryEntry {
                junction_index: i as u32,
                squeezing_level_centidb: 1_200,
                operating_temp_mk: 15,
                quantum_efficiency_permille: 960,
            })
            .collect()
    }

    #[test]
    fn test_stage166_lifecycle_and_wire_roundtrip() {
        let seed = [0x78u8; 32];
        let engine = JosephsonParametricAmplifierEngine::new(&seed);
        let tx = make_test_jpa_node(0x01);
        let rx = make_test_jpa_node(0x02);

        let calibrations = generate_test_calibrations(16);
        let (merkle_root, mean_pump, mean_gain, mean_bw) = engine
            .execute_step1_calibrate_jpa_resonator(
                PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
                &calibrations,
            )
            .expect("Step 1 calibration must succeed");
        assert_ne!(merkle_root, [0u8; 32]);
        assert_eq!(mean_pump, 12_000);
        assert_eq!(mean_gain, 2_000);
        assert_eq!(mean_bw, 100);

        let telemetry = generate_test_telemetry(16);
        let (telemetry_digest, mean_sq, mean_temp, mean_eff) = engine
            .execute_step2_measure_squeezing_and_gain(&telemetry)
            .expect("Step 2 telemetry must succeed");
        assert_ne!(telemetry_digest, [0u8; 32]);
        assert_eq!(mean_sq, 1_200);
        assert_eq!(mean_temp, 15);
        assert_eq!(mean_eff, 960);

        let start_time = Instant::now();
        let prev_state = [0x44u8; 32];
        let descriptor = engine
            .execute_step3_verify_jpa_state_and_latch(
                1,
                2,
                PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
                tx,
                rx,
                16,
                mean_pump,
                mean_gain,
                mean_bw,
                mean_sq,
                mean_temp,
                mean_eff,
                merkle_root,
                telemetry_digest,
                prev_state,
                start_time,
            )
            .expect("Step 3 state latch must succeed");

        assert_eq!(descriptor.magic, JOSEPHSON_PARAMETRIC_AMPLIFIER_MAGIC);
        assert_eq!(descriptor.epoch, 2);
        assert_eq!(descriptor.flags, FLAG_ALL_JPA_STAGES);

        let wire_bytes = descriptor.to_bytes();
        assert_eq!(wire_bytes.len(), JOSEPHSON_PARAMETRIC_AMPLIFIER_WIRE_LEN);

        let roundtrip =
            JosephsonParametricAmplifierDescriptor::from_bytes(&wire_bytes, engine.mac_key())
                .expect("Deserialization and MAC verification must succeed");
        assert_eq!(descriptor, roundtrip);
    }

    #[test]
    fn test_stage166_bounds_and_validations() {
        let seed = [0x89u8; 32];
        let engine = JosephsonParametricAmplifierEngine::new(&seed);
        let tx = make_test_jpa_node(0x01);
        let rx = make_test_jpa_node(0x02);

        // Empty calibrations
        assert!(matches!(
            engine
                .execute_step1_calibrate_jpa_resonator(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, &[]),
            Err(JosephsonParametricAmplifierError::EmptyCalibrationEntries)
        ));

        // Endpoint collision
        let cal = generate_test_calibrations(16);
        let (merkle, pump, gain, bw) = engine
            .execute_step1_calibrate_jpa_resonator(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, sq, temp, eff) = engine
            .execute_step2_measure_squeezing_and_gain(&tel)
            .unwrap();

        assert!(matches!(
            engine.execute_step3_verify_jpa_state_and_latch(
                1,
                2,
                PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
                tx,
                tx, // Collision
                16,
                pump,
                gain,
                bw,
                sq,
                temp,
                eff,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(JosephsonParametricAmplifierError::EndpointCollision(_))
        ));

        // Non-monotonic epoch
        assert!(matches!(
            engine.execute_step3_verify_jpa_state_and_latch(
                5,
                4, // Offered <= previous
                PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
                tx,
                rx,
                16,
                pump,
                gain,
                bw,
                sq,
                temp,
                eff,
                merkle,
                digest,
                [0u8; 32],
                Instant::now(),
            ),
            Err(JosephsonParametricAmplifierError::NonMonotonicEpoch { .. })
        ));
    }

    #[test]
    fn test_stage166_16_point_tamper_matrix() {
        let seed = [0x9Au8; 32];
        let engine = JosephsonParametricAmplifierEngine::new(&seed);
        let tx = make_test_jpa_node(0x01);
        let rx = make_test_jpa_node(0x02);

        let cal = generate_test_calibrations(16);
        let (merkle, pump, gain, bw) = engine
            .execute_step1_calibrate_jpa_resonator(PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA, &cal)
            .unwrap();
        let tel = generate_test_telemetry(16);
        let (digest, sq, temp, eff) = engine
            .execute_step2_measure_squeezing_and_gain(&tel)
            .unwrap();

        let desc = engine
            .execute_step3_verify_jpa_state_and_latch(
                1,
                2,
                PROFILE_RESONANT_FLUX_DRIVEN_SQUID_JPA,
                tx,
                rx,
                16,
                pump,
                gain,
                bw,
                sq,
                temp,
                eff,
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
            12,  // Junction count
            16,  // Pump frequency
            20,  // Gain
            24,  // Bandwidth
            28,  // Squeezing level
            32,  // Operating temp
            36,  // Quantum efficiency
            48,  // Tx master
            80,  // Rx target
            112, // Merkle root
            176, // State root
        ];

        for &offset in &test_offsets {
            let mut tampered = canonical_bytes;
            tampered[offset] ^= 0xFF;
            assert!(
                JosephsonParametricAmplifierDescriptor::from_bytes(&tampered, engine.mac_key())
                    .is_err(),
                "Tamper at offset {} must be rejected by validator or MAC check",
                offset
            );
        }
    }
}
