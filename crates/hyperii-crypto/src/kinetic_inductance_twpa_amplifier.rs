#![forbid(unsafe_code)]
//! # Stage 229: Cryogenic Superconducting Kinetic Inductance Traveling-Wave Parametric Amplifier Engine (`TWPA`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Broadband Quantum-Limited Amplification & Multi-Qubit Dispersive Readout
//! - ADR-460: Cryogenic Superconducting Kinetic Inductance Traveling-Wave Parametric Amplifier Engine (Stage 229)
//!
//! Conformance: CONF-211 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 229 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "TWPA" (0x54, 0x57, 0x50, 0x41).
pub const TWPA_PARAMETRIC_AMPLIFIER_MAGIC: [u8; 4] = [0x54, 0x57, 0x50, 0x41];

/// Current Protocol Version for Stage 229.
pub const TWPA_PARAMETRIC_AMPLIFIER_VERSION: u8 = 1;

/// Canonical wire length for Stage 229: strictly 240 bytes.
pub const TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_TWPA_PARAMETRIC_AMPLIFIER_STR: &str = "HYPERII-V3-TWPA-PARAMETRIC-AMPLIFIER-V1";

// ============================================================================
// STAGE 229 PROFILES
// ============================================================================

/// Profile 1: NbTiN Dispersion-Engineered TWPA (periodic capacitive loading, 4-wave mixing).
pub const PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA: u16 = 1;

/// Profile 2: Granular Aluminum High-Impedance TWPA (grAl ultra-low loss, high kinetic inductance).
pub const PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_TWPA: u16 = 2;

/// Profile 3: SQUID-Array SNAIL Three-Wave Mixing TWPA (Kerr-free, flux-pumped 3-wave mixing).
pub const PROFILE_SQUID_ARRAY_SNAIL_THREE_WAVE_MIXING_TWPA: u16 = 3;

/// Profile 4: Cryogenic Dilution Multi-Qubit Readout (10 mK multiplexed 64-qubit dispersive readout).
pub const PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT: u16 = 4;

// ============================================================================
// STAGE 229 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_TWPA_PUMP_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_TWPA_READOUT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_TWPA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_TWPA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_TWPA_STAGES: u8 = FLAG_TWPA_PUMP_ARRAY_INITIALIZED
    | FLAG_TWPA_READOUT_TELEMETRY_RESOLVED
    | FLAG_TWPA_STATE_LATCHED
    | FLAG_TWPA_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 229 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_TWPA_READOUT_MODES: u32 = 1;
pub const MAX_TWPA_READOUT_MODES: u32 = 256;
pub const MIN_TWPA_GAIN_DB_SCALED_100: u32 = 1000; // 10.00 dB
pub const MAX_TWPA_GAIN_DB_SCALED_100: u32 = 3500; // 35.00 dB
pub const MIN_TWPA_ADDED_NOISE_QUANTA_MILLI: u32 = 450; // 0.450 quanta (quantum limit = 0.500)
pub const MAX_TWPA_ADDED_NOISE_QUANTA_MILLI: u32 = 2500; // 2.500 quanta
pub const MIN_TWPA_BANDWIDTH_MHZ: u32 = 500; // 500 MHz
pub const MAX_TWPA_BANDWIDTH_MHZ: u32 = 10_000; // 10.0 GHz
pub const MIN_TWPA_PHASE_MATCHING_PERMILLE: u32 = 800; // 80.0%
pub const MAX_TWPA_PHASE_MATCHING_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_TWPA_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single TWPA pump tone and transmission line segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwpaPumpCalibrationEntry {
    pub channel_id: u32,
    pub pump_frequency_mhz: u32,
    pub pump_power_dbm_scaled_100: u32,
    pub phase_mismatch_rad_scaled_1e4: u32,
}

/// Telemetry entry representing measured readout mode performance under cryogenic excitation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwpaTelemetryEntry {
    pub mode_id: u32,
    pub measured_gain_db_scaled_100: u32,
    pub added_noise_quanta_milli: u32,
    pub saturation_power_dbm_scaled_100: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 229 TWPA Parametric Amplifier Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TwpaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_readout_modes_count: u32,
    pub mean_gain_db_scaled_100: u32,
    pub mean_added_noise_quanta_milli: u32,
    pub mean_instantaneous_bandwidth_mhz: u32,
    pub mean_saturation_power_dbm_scaled_100: u32,
    pub mean_phase_matching_efficiency_permille: u32,
    pub mean_noise_temperature_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub pump_calibration_merkle_root: [u8; 32],
    pub readout_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<TwpaDescriptor>() == TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

impl TwpaDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN] {
        let mut bytes = [0u8; TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_readout_modes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_gain_db_scaled_100.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_added_noise_quanta_milli.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_instantaneous_bandwidth_mhz.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_saturation_power_dbm_scaled_100.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_phase_matching_efficiency_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_noise_temperature_mk.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.pump_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.readout_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_twpa_mac(&wire[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let computed = self.compute_mac(auth_key);
        computed == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, TwpaParametricAmplifierError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != TWPA_PARAMETRIC_AMPLIFIER_MAGIC {
            return Err(TwpaParametricAmplifierError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != TWPA_PARAMETRIC_AMPLIFIER_VERSION {
            return Err(TwpaParametricAmplifierError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_TWPA_STAGES {
            return Err(TwpaParametricAmplifierError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA
            ..=PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT)
            .contains(&profile_id)
        {
            return Err(TwpaParametricAmplifierError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_readout_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TWPA_READOUT_MODES..=MAX_TWPA_READOUT_MODES)
            .contains(&evaluated_readout_modes_count)
        {
            return Err(TwpaParametricAmplifierError::ReadoutModesOutOfBounds {
                count: evaluated_readout_modes_count,
            });
        }

        let mean_gain_db_scaled_100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_TWPA_GAIN_DB_SCALED_100..=MAX_TWPA_GAIN_DB_SCALED_100)
            .contains(&mean_gain_db_scaled_100)
        {
            return Err(TwpaParametricAmplifierError::GainOutOfBounds {
                gain_scaled: mean_gain_db_scaled_100,
            });
        }

        let mean_added_noise_quanta_milli =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_TWPA_ADDED_NOISE_QUANTA_MILLI..=MAX_TWPA_ADDED_NOISE_QUANTA_MILLI)
            .contains(&mean_added_noise_quanta_milli)
        {
            return Err(TwpaParametricAmplifierError::AddedNoiseOutOfBounds {
                noise_milli: mean_added_noise_quanta_milli,
            });
        }

        let mean_instantaneous_bandwidth_mhz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_TWPA_BANDWIDTH_MHZ..=MAX_TWPA_BANDWIDTH_MHZ)
            .contains(&mean_instantaneous_bandwidth_mhz)
        {
            return Err(TwpaParametricAmplifierError::BandwidthOutOfBounds {
                bandwidth_mhz: mean_instantaneous_bandwidth_mhz,
            });
        }

        let mean_saturation_power_dbm_scaled_100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_phase_matching_efficiency_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_TWPA_PHASE_MATCHING_PERMILLE..=MAX_TWPA_PHASE_MATCHING_PERMILLE)
            .contains(&mean_phase_matching_efficiency_permille)
        {
            return Err(TwpaParametricAmplifierError::PhaseMatchingOutOfBounds {
                efficiency_permille: mean_phase_matching_efficiency_permille,
            });
        }

        let mean_noise_temperature_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_TWPA_LATENCY_NS {
            return Err(TwpaParametricAmplifierError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(TwpaParametricAmplifierError::EndpointIdentityCollision);
        }

        let mut pump_calibration_merkle_root = [0u8; 32];
        pump_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut readout_telemetry_digest = [0u8; 32];
        readout_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_readout_modes_count,
            mean_gain_db_scaled_100,
            mean_added_noise_quanta_milli,
            mean_instantaneous_bandwidth_mhz,
            mean_saturation_power_dbm_scaled_100,
            mean_phase_matching_efficiency_permille,
            mean_noise_temperature_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            pump_calibration_merkle_root,
            readout_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(TwpaParametricAmplifierError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 229 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwpaParametricAmplifierError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    ReadoutModesOutOfBounds {
        count: u32,
    },
    GainOutOfBounds {
        gain_scaled: u32,
    },
    AddedNoiseOutOfBounds {
        noise_milli: u32,
    },
    BandwidthOutOfBounds {
        bandwidth_mhz: u32,
    },
    PhaseMatchingOutOfBounds {
        efficiency_permille: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for TwpaParametricAmplifierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid TWPA magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported TWPA version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid TWPA flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid TWPA profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::ReadoutModesOutOfBounds { count } => {
                write!(f, "Readout modes out of bounds: {}", count)
            }
            Self::GainOutOfBounds { gain_scaled } => {
                write!(f, "Gain out of bounds: {} dB/100", gain_scaled)
            }
            Self::AddedNoiseOutOfBounds { noise_milli } => {
                write!(f, "Added noise quanta out of bounds: {} milli", noise_milli)
            }
            Self::BandwidthOutOfBounds { bandwidth_mhz } => {
                write!(f, "Bandwidth out of bounds: {} MHz", bandwidth_mhz)
            }
            Self::PhaseMatchingOutOfBounds {
                efficiency_permille,
            } => write!(
                f,
                "Phase matching out of bounds: {} permille",
                efficiency_permille
            ),
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => write!(
                f,
                "Entry count mismatch: cal={}, telem={}",
                calibration_count, telemetry_count
            ),
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current={}, next={}", current, next)
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Tx master and Rx target identities cannot be identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency exceeded SLO: {} ns", latency_ns)
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                required, current
            ),
        }
    }
}

impl std::error::Error for TwpaParametricAmplifierError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_twpa_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_TWPA_PARAMETRIC_AMPLIFIER_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_TWPA_PARAMETRIC_AMPLIFIER_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_twpa_merkle_root(entries: &[TwpaPumpCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.pump_frequency_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.pump_power_dbm_scaled_100.to_le_bytes());
            buf[12..16].copy_from_slice(&e.phase_mismatch_rad_scaled_1e4.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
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
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_twpa_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xAA;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 229 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 229 TWPA Parametric Amplifier.
pub struct TwpaParametricAmplifierEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_readout_modes: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    pump_calibration_merkle_root: [u8; 32],
    readout_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_gain_db_scaled_100: u32,
    pub mean_added_noise_quanta_milli: u32,
    pub mean_instantaneous_bandwidth_mhz: u32,
    pub mean_saturation_power_dbm_scaled_100: u32,
    pub mean_phase_matching_efficiency_permille: u32,
    pub mean_noise_temperature_mk: u32,
}

impl TwpaParametricAmplifierEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_readout_modes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            pump_calibration_merkle_root: [0u8; 32],
            readout_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_gain_db_scaled_100: 0,
            mean_added_noise_quanta_milli: 0,
            mean_instantaneous_bandwidth_mhz: 0,
            mean_saturation_power_dbm_scaled_100: 0,
            mean_phase_matching_efficiency_permille: 0,
            mean_noise_temperature_mk: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize pump calibration array and dispersion engineering.
    pub fn initialize_pump_calibration_and_dispersion(
        &mut self,
        profile_id: u16,
        entries: &[TwpaPumpCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], TwpaParametricAmplifierError> {
        if !(PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA
            ..=PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT)
            .contains(&profile_id)
        {
            return Err(TwpaParametricAmplifierError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(TwpaParametricAmplifierError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_TWPA_READOUT_MODES..=MAX_TWPA_READOUT_MODES).contains(&count) {
            return Err(TwpaParametricAmplifierError::ReadoutModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(TwpaParametricAmplifierError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_readout_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_mismatch: u64 = entries
            .iter()
            .map(|e| e.phase_mismatch_rad_scaled_1e4 as u64)
            .sum();
        let avg_mismatch = (total_mismatch / count as u64) as u32;

        // Phase matching efficiency scales inversely with phase mismatch
        let eff = (1000u32.saturating_sub(avg_mismatch / 50)).clamp(
            MIN_TWPA_PHASE_MATCHING_PERMILLE,
            MAX_TWPA_PHASE_MATCHING_PERMILLE,
        );
        self.mean_phase_matching_efficiency_permille = eff;

        // Instantaneous bandwidth derived from profile & dispersion tuning
        let bw = match profile_id {
            PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA => 4000,
            PROFILE_GRANULAR_ALUMINUM_HIGH_IMPEDANCE_TWPA => 3500,
            PROFILE_SQUID_ARRAY_SNAIL_THREE_WAVE_MIXING_TWPA => 3000,
            PROFILE_CRYOGENIC_DILUTION_MULTI_QUBIT_READOUT => 4500,
            _ => 3000,
        };
        self.mean_instantaneous_bandwidth_mhz = bw;

        let root = compute_twpa_merkle_root(entries);
        self.pump_calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_TWPA_PUMP_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce readout signals and compute gain, noise quanta, and noise temperature.
    pub fn transduce_readout_and_noise_telemetry(
        &mut self,
        telemetry: &[TwpaTelemetryEntry],
    ) -> Result<[u8; 32], TwpaParametricAmplifierError> {
        if (self.lifecycle_flags & FLAG_TWPA_PUMP_ARRAY_INITIALIZED) == 0 {
            return Err(TwpaParametricAmplifierError::InvalidLifecycleOrder {
                required: FLAG_TWPA_PUMP_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(TwpaParametricAmplifierError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_readout_modes {
            return Err(TwpaParametricAmplifierError::MismatchedEntryCount {
                calibration_count: self.evaluated_readout_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_gain = 0u64;
        let mut sum_noise = 0u64;
        let mut sum_sat = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.measured_gain_db_scaled_100.to_le_bytes());
            buf[8..12].copy_from_slice(&t.added_noise_quanta_milli.to_le_bytes());
            buf[12..16].copy_from_slice(&t.saturation_power_dbm_scaled_100.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_gain += t.measured_gain_db_scaled_100 as u64;
            sum_noise += t.added_noise_quanta_milli as u64;
            sum_sat += t.saturation_power_dbm_scaled_100 as u64;
        }

        let n = telemetry.len() as u64;
        let avg_gain = (sum_gain / n) as u32;
        let avg_noise = (sum_noise / n) as u32;
        let avg_sat = (sum_sat / n) as u32;

        self.mean_gain_db_scaled_100 =
            avg_gain.clamp(MIN_TWPA_GAIN_DB_SCALED_100, MAX_TWPA_GAIN_DB_SCALED_100);
        self.mean_added_noise_quanta_milli = avg_noise.clamp(
            MIN_TWPA_ADDED_NOISE_QUANTA_MILLI,
            MAX_TWPA_ADDED_NOISE_QUANTA_MILLI,
        );
        self.mean_saturation_power_dbm_scaled_100 = avg_sat;

        // Noise temperature in mK = added_noise_quanta * h * f / k_B (approx 240 mK at 5 GHz near quantum limit)
        self.mean_noise_temperature_mk = (avg_noise * 480 / 1000).max(200);

        let digest = blake3_hash(&telem_bytes);
        self.readout_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_TWPA_READOUT_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (TwpaDescriptor, [u8; TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN]),
        TwpaParametricAmplifierError,
    > {
        if (self.lifecycle_flags & FLAG_TWPA_READOUT_TELEMETRY_RESOLVED) == 0 {
            return Err(TwpaParametricAmplifierError::InvalidLifecycleOrder {
                required: FLAG_TWPA_READOUT_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(TwpaParametricAmplifierError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_TWPA_LATENCY_NS {
            return Err(TwpaParametricAmplifierError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_TWPA_STATE_LATCHED | FLAG_TWPA_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, and endpoints
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.pump_calibration_merkle_root);
        state_buf[36..68].copy_from_slice(&self.readout_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_gain_db_scaled_100.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = TwpaDescriptor {
            magic: TWPA_PARAMETRIC_AMPLIFIER_MAGIC,
            version: TWPA_PARAMETRIC_AMPLIFIER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_readout_modes_count: self.evaluated_readout_modes,
            mean_gain_db_scaled_100: self.mean_gain_db_scaled_100,
            mean_added_noise_quanta_milli: self.mean_added_noise_quanta_milli,
            mean_instantaneous_bandwidth_mhz: self.mean_instantaneous_bandwidth_mhz,
            mean_saturation_power_dbm_scaled_100: self.mean_saturation_power_dbm_scaled_100,
            mean_phase_matching_efficiency_permille: self.mean_phase_matching_efficiency_permille,
            mean_noise_temperature_mk: self.mean_noise_temperature_mk,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            pump_calibration_merkle_root: self.pump_calibration_merkle_root,
            readout_telemetry_digest: self.readout_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_twpa_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[TwpaPumpCalibrationEntry],
        telemetry: &[TwpaTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (TwpaDescriptor, [u8; TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN]),
        TwpaParametricAmplifierError,
    > {
        let t0 = Instant::now();
        self.initialize_pump_calibration_and_dispersion(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.transduce_readout_and_noise_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage229_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<TwpaDescriptor>(),
            TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN,
            "TwpaDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage229_merkle_root_single_and_odd() {
        let single = vec![TwpaPumpCalibrationEntry {
            channel_id: 1,
            pump_frequency_mhz: 7_500,
            pump_power_dbm_scaled_100: 1200,
            phase_mismatch_rad_scaled_1e4: 45,
        }];
        let r1 = compute_twpa_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            TwpaPumpCalibrationEntry {
                channel_id: 2,
                pump_frequency_mhz: 7_600,
                pump_power_dbm_scaled_100: 1250,
                phase_mismatch_rad_scaled_1e4: 55,
            },
            TwpaPumpCalibrationEntry {
                channel_id: 3,
                pump_frequency_mhz: 7_700,
                pump_power_dbm_scaled_100: 1300,
                phase_mismatch_rad_scaled_1e4: 65,
            },
        ];
        let r_odd = compute_twpa_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage229_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_twpa_node(0x11);
        let target = make_test_twpa_node(0x22);

        let calibration = vec![
            TwpaPumpCalibrationEntry {
                channel_id: 1,
                pump_frequency_mhz: 7_500,
                pump_power_dbm_scaled_100: 1200,
                phase_mismatch_rad_scaled_1e4: 50,
            },
            TwpaPumpCalibrationEntry {
                channel_id: 2,
                pump_frequency_mhz: 7_600,
                pump_power_dbm_scaled_100: 1220,
                phase_mismatch_rad_scaled_1e4: 40,
            },
        ];

        let telemetry = vec![
            TwpaTelemetryEntry {
                mode_id: 1,
                measured_gain_db_scaled_100: 2050,
                added_noise_quanta_milli: 520,
                saturation_power_dbm_scaled_100: 9500,
            },
            TwpaTelemetryEntry {
                mode_id: 2,
                measured_gain_db_scaled_100: 2100,
                added_noise_quanta_milli: 540,
                saturation_power_dbm_scaled_100: 9600,
            },
        ];

        let mut engine = TwpaParametricAmplifierEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_twpa_lifecycle(
                PROFILE_NBTI_N_DISPERSION_ENGINEERED_TWPA,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 229 TWPA lifecycle failed");

        assert_eq!(desc.magic, TWPA_PARAMETRIC_AMPLIFIER_MAGIC);
        assert_eq!(desc.version, TWPA_PARAMETRIC_AMPLIFIER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_TWPA_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_readout_modes_count, 2);
        assert_eq!(desc.mean_gain_db_scaled_100, 2075);
        assert_eq!(desc.mean_added_noise_quanta_milli, 530);
        assert!(desc.mean_noise_temperature_mk >= 200);
        assert_eq!(wire.len(), TWPA_PARAMETRIC_AMPLIFIER_WIRE_LEN);

        let decoded =
            TwpaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
