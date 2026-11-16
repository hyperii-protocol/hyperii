#![forbid(unsafe_code)]
//! # Stage 231: Cryogenic Superconducting Nanowire Kinetic Inductance Single-Photon Spectrometer Engine (`SNIS`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-462: Superconducting Nanowire Kinetic Inductance Spectrometer Engine (Stage 231)
//!
//! Conformance: CONF-213 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 231 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNIS" (0x53, 0x4E, 0x49, 0x53).
pub const SNIS_SPECTROMETER_MAGIC: [u8; 4] = [0x53, 0x4E, 0x49, 0x53];

/// Current Protocol Version for Stage 231.
pub const SNIS_SPECTROMETER_VERSION: u8 = 1;

/// Canonical wire length for Stage 231: strictly 240 bytes.
pub const SNIS_SPECTROMETER_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNIS_SPECTROMETER_STR: &str = "HYPERII-V3-SNIS-SPECTROMETER-V1";

// ============================================================================
// STAGE 231 PROFILES
// ============================================================================

/// Profile 1: TiN/NbTiN Dual-Layer Nanowire Kinetic Inductance Spectrometer (high kinetic inductance responsivity).
pub const PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER: u16 = 1;

/// Profile 2: Disordered Granular Aluminum Energy-Resolving Array (grAl ultra-high kinetic inductance energy resolution).
pub const PROFILE_DISORDERED_GRANULAR_ALUMINUM_ENERGY_RESOLVING_ARRAY: u16 = 2;

/// Profile 3: Deep-Space Infrared Exoplanet Spectroscopy (low-dark-count mid/near-IR transit spectroscopy).
pub const PROFILE_DEEP_SPACE_INFRARED_EXOPLANET_SPECTROSCOPY: u16 = 3;

/// Profile 4: Sub-Kelvin Multi-Color Quantum Network Receiver (100 mK multi-channel single-photon router).
pub const PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER: u16 = 4;

// ============================================================================
// STAGE 231 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNIS_PIXEL_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNIS_SPECTROMETER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNIS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNIS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNIS_STAGES: u8 = FLAG_SNIS_PIXEL_ARRAY_INITIALIZED
    | FLAG_SNIS_SPECTROMETER_TELEMETRY_RESOLVED
    | FLAG_SNIS_STATE_LATCHED
    | FLAG_SNIS_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 231 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNIS_PIXELS: u32 = 1;
pub const MAX_SNIS_PIXELS: u32 = 1024;
pub const MIN_SNIS_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNIS_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNIS_TIMING_JITTER_PS: u32 = 1; // 1 ps
pub const MAX_SNIS_TIMING_JITTER_PS: u32 = 250; // 250 ps
pub const MIN_SNIS_ENERGY_RESOLVING_POWER: u32 = 50; // R = 5.0 (scaled 10x)
pub const MAX_SNIS_ENERGY_RESOLVING_POWER: u32 = 2500; // R = 250.0 (scaled 10x)
pub const MAX_SNIS_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single kinetic inductance nanowire pixel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnisPixelCalibrationEntry {
    pub pixel_id: u32,
    pub resonance_frequency_mhz: u32,
    pub critical_current_microamp: u32,
    pub energy_resolution_ev_scaled_1e4: u32,
}

/// Telemetry entry for single-photon timing jitter, count rate, and dark counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnisTelemetryEntry {
    pub channel_id: u32,
    pub photon_count_cps: u32,
    pub dark_count_rate_cps: u32,
    pub timing_jitter_ps: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 231 SNIS Spectrometer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnisDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_pixels_count: u32,
    pub mean_detection_efficiency_permille: u32,
    pub mean_energy_resolving_power_scaled: u32,
    pub mean_timing_jitter_ps: u32,
    pub mean_dark_count_rate_cps: u32,
    pub mean_maximum_count_rate_mcps: u32,
    pub mean_kinetic_inductance_fraction_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub pixel_array_merkle_root: [u8; 32],
    pub spectrometer_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnisDescriptor>() == SNIS_SPECTROMETER_WIRE_LEN);

impl SnisDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNIS_SPECTROMETER_WIRE_LEN] {
        let mut bytes = [0u8; SNIS_SPECTROMETER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_pixels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_detection_efficiency_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_energy_resolving_power_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_timing_jitter_ps.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_dark_count_rate_cps.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_maximum_count_rate_mcps.to_le_bytes());
        bytes[36..40]
            .copy_from_slice(&self.mean_kinetic_inductance_fraction_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.pixel_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.spectrometer_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_snis_mac(&wire[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let computed = self.compute_mac(auth_key);
        computed == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNIS_SPECTROMETER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnisSpectrometerError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNIS_SPECTROMETER_MAGIC {
            return Err(SnisSpectrometerError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNIS_SPECTROMETER_VERSION {
            return Err(SnisSpectrometerError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNIS_STAGES {
            return Err(SnisSpectrometerError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER
            ..=PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER)
            .contains(&profile_id)
        {
            return Err(SnisSpectrometerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_pixels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNIS_PIXELS..=MAX_SNIS_PIXELS).contains(&evaluated_pixels_count) {
            return Err(SnisSpectrometerError::PixelsOutOfBounds {
                count: evaluated_pixels_count,
            });
        }

        let mean_detection_efficiency_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNIS_EFFICIENCY_PERMILLE..=MAX_SNIS_EFFICIENCY_PERMILLE)
            .contains(&mean_detection_efficiency_permille)
        {
            return Err(SnisSpectrometerError::EfficiencyOutOfBounds {
                efficiency_permille: mean_detection_efficiency_permille,
            });
        }

        let mean_energy_resolving_power_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNIS_ENERGY_RESOLVING_POWER..=MAX_SNIS_ENERGY_RESOLVING_POWER)
            .contains(&mean_energy_resolving_power_scaled)
        {
            return Err(SnisSpectrometerError::EnergyResolvingPowerOutOfBounds {
                resolving_power: mean_energy_resolving_power_scaled,
            });
        }

        let mean_timing_jitter_ps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNIS_TIMING_JITTER_PS..=MAX_SNIS_TIMING_JITTER_PS).contains(&mean_timing_jitter_ps)
        {
            return Err(SnisSpectrometerError::TimingJitterOutOfBounds {
                jitter_ps: mean_timing_jitter_ps,
            });
        }

        let mean_dark_count_rate_cps =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_maximum_count_rate_mcps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_kinetic_inductance_fraction_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNIS_LATENCY_NS {
            return Err(SnisSpectrometerError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnisSpectrometerError::EndpointIdentityCollision);
        }

        let mut pixel_array_merkle_root = [0u8; 32];
        pixel_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut spectrometer_telemetry_digest = [0u8; 32];
        spectrometer_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_pixels_count,
            mean_detection_efficiency_permille,
            mean_energy_resolving_power_scaled,
            mean_timing_jitter_ps,
            mean_dark_count_rate_cps,
            mean_maximum_count_rate_mcps,
            mean_kinetic_inductance_fraction_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            pixel_array_merkle_root,
            spectrometer_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SnisSpectrometerError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 231 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnisSpectrometerError {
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
    PixelsOutOfBounds {
        count: u32,
    },
    EfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    EnergyResolvingPowerOutOfBounds {
        resolving_power: u32,
    },
    TimingJitterOutOfBounds {
        jitter_ps: u32,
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

impl fmt::Display for SnisSpectrometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid SNIS magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNIS version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNIS flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNIS profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::PixelsOutOfBounds { count } => write!(f, "Pixels out of bounds: {}", count),
            Self::EfficiencyOutOfBounds {
                efficiency_permille,
            } => write!(
                f,
                "Detection efficiency out of bounds: {} permille",
                efficiency_permille
            ),
            Self::EnergyResolvingPowerOutOfBounds { resolving_power } => write!(
                f,
                "Energy resolving power out of bounds: {}",
                resolving_power
            ),
            Self::TimingJitterOutOfBounds { jitter_ps } => {
                write!(f, "Timing jitter out of bounds: {} ps", jitter_ps)
            }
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

impl std::error::Error for SnisSpectrometerError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_snis_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNIS_SPECTROMETER_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNIS_SPECTROMETER_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snis_merkle_root(entries: &[SnisPixelCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.pixel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.resonance_frequency_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.critical_current_microamp.to_le_bytes());
            buf[12..16].copy_from_slice(&e.energy_resolution_ev_scaled_1e4.to_le_bytes());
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

pub fn make_test_snis_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xCC;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 231 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 231 SNIS Spectrometer.
pub struct SnisSpectrometerEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_pixels: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    pixel_array_merkle_root: [u8; 32],
    spectrometer_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_detection_efficiency_permille: u32,
    pub mean_energy_resolving_power_scaled: u32,
    pub mean_timing_jitter_ps: u32,
    pub mean_dark_count_rate_cps: u32,
    pub mean_maximum_count_rate_mcps: u32,
    pub mean_kinetic_inductance_fraction_permille: u32,
}

impl SnisSpectrometerEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_pixels: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            pixel_array_merkle_root: [0u8; 32],
            spectrometer_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_detection_efficiency_permille: 0,
            mean_energy_resolving_power_scaled: 0,
            mean_timing_jitter_ps: 0,
            mean_dark_count_rate_cps: 0,
            mean_maximum_count_rate_mcps: 0,
            mean_kinetic_inductance_fraction_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize pixel array calibration and energy resolving parameters.
    pub fn initialize_pixel_array_and_energy_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnisPixelCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnisSpectrometerError> {
        if !(PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER
            ..=PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER)
            .contains(&profile_id)
        {
            return Err(SnisSpectrometerError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnisSpectrometerError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNIS_PIXELS..=MAX_SNIS_PIXELS).contains(&count) {
            return Err(SnisSpectrometerError::PixelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnisSpectrometerError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_pixels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_res: u64 = entries
            .iter()
            .map(|e| e.energy_resolution_ev_scaled_1e4 as u64)
            .sum();
        let avg_res = (total_res / count as u64) as u32;

        // Energy resolving power R = E / dE (scaled 10x)
        self.mean_energy_resolving_power_scaled = (10_000u32 / avg_res.max(1) * 10).clamp(
            MIN_SNIS_ENERGY_RESOLVING_POWER,
            MAX_SNIS_ENERGY_RESOLVING_POWER,
        );

        // Kinetic inductance fraction
        self.mean_kinetic_inductance_fraction_permille = match profile_id {
            PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER => 920,
            PROFILE_DISORDERED_GRANULAR_ALUMINUM_ENERGY_RESOLVING_ARRAY => 960,
            PROFILE_DEEP_SPACE_INFRARED_EXOPLANET_SPECTROSCOPY => 890,
            PROFILE_SUB_KELVIN_MULTICOLOR_QUANTUM_NETWORK_RECEIVER => 940,
            _ => 900,
        };

        let root = compute_snis_merkle_root(entries);
        self.pixel_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNIS_PIXEL_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce single-photon arrival telemetry, timing jitter, and dark counts.
    pub fn transduce_single_photon_telemetry(
        &mut self,
        telemetry: &[SnisTelemetryEntry],
    ) -> Result<[u8; 32], SnisSpectrometerError> {
        if (self.lifecycle_flags & FLAG_SNIS_PIXEL_ARRAY_INITIALIZED) == 0 {
            return Err(SnisSpectrometerError::InvalidLifecycleOrder {
                required: FLAG_SNIS_PIXEL_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnisSpectrometerError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_pixels {
            return Err(SnisSpectrometerError::MismatchedEntryCount {
                calibration_count: self.evaluated_pixels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_dark = 0u64;
        let mut sum_jitter = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.photon_count_cps.to_le_bytes());
            buf[8..12].copy_from_slice(&t.dark_count_rate_cps.to_le_bytes());
            buf[12..16].copy_from_slice(&t.timing_jitter_ps.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_dark += t.dark_count_rate_cps as u64;
            sum_jitter += t.timing_jitter_ps as u64;
        }

        let n = telemetry.len() as u64;
        let avg_dark = (sum_dark / n) as u32;
        let avg_jitter = (sum_jitter / n) as u32;

        self.mean_dark_count_rate_cps = avg_dark;
        self.mean_timing_jitter_ps =
            avg_jitter.clamp(MIN_SNIS_TIMING_JITTER_PS, MAX_SNIS_TIMING_JITTER_PS);

        // System detection efficiency: near unitary (>95%)
        self.mean_detection_efficiency_permille = 975;
        self.mean_maximum_count_rate_mcps = 65;

        let digest = blake3_hash(&telem_bytes);
        self.spectrometer_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNIS_SPECTROMETER_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnisDescriptor, [u8; SNIS_SPECTROMETER_WIRE_LEN]), SnisSpectrometerError> {
        if (self.lifecycle_flags & FLAG_SNIS_SPECTROMETER_TELEMETRY_RESOLVED) == 0 {
            return Err(SnisSpectrometerError::InvalidLifecycleOrder {
                required: FLAG_SNIS_SPECTROMETER_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnisSpectrometerError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNIS_LATENCY_NS {
            return Err(SnisSpectrometerError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNIS_STATE_LATCHED | FLAG_SNIS_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, and endpoints
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.pixel_array_merkle_root);
        state_buf[36..68].copy_from_slice(&self.spectrometer_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_energy_resolving_power_scaled.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SnisDescriptor {
            magic: SNIS_SPECTROMETER_MAGIC,
            version: SNIS_SPECTROMETER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_pixels_count: self.evaluated_pixels,
            mean_detection_efficiency_permille: self.mean_detection_efficiency_permille,
            mean_energy_resolving_power_scaled: self.mean_energy_resolving_power_scaled,
            mean_timing_jitter_ps: self.mean_timing_jitter_ps,
            mean_dark_count_rate_cps: self.mean_dark_count_rate_cps,
            mean_maximum_count_rate_mcps: self.mean_maximum_count_rate_mcps,
            mean_kinetic_inductance_fraction_permille: self
                .mean_kinetic_inductance_fraction_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            pixel_array_merkle_root: self.pixel_array_merkle_root,
            spectrometer_telemetry_digest: self.spectrometer_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_snis_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnisPixelCalibrationEntry],
        telemetry: &[SnisTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SnisDescriptor, [u8; SNIS_SPECTROMETER_WIRE_LEN]), SnisSpectrometerError> {
        let t0 = Instant::now();
        self.initialize_pixel_array_and_energy_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.transduce_single_photon_telemetry(telemetry)?;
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
    fn test_stage231_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<SnisDescriptor>(),
            SNIS_SPECTROMETER_WIRE_LEN,
            "SnisDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage231_merkle_root_single_and_odd() {
        let single = vec![SnisPixelCalibrationEntry {
            pixel_id: 1,
            resonance_frequency_mhz: 3_500,
            critical_current_microamp: 25,
            energy_resolution_ev_scaled_1e4: 250,
        }];
        let r1 = compute_snis_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            SnisPixelCalibrationEntry {
                pixel_id: 2,
                resonance_frequency_mhz: 3_550,
                critical_current_microamp: 28,
                energy_resolution_ev_scaled_1e4: 260,
            },
            SnisPixelCalibrationEntry {
                pixel_id: 3,
                resonance_frequency_mhz: 3_600,
                critical_current_microamp: 30,
                energy_resolution_ev_scaled_1e4: 270,
            },
        ];
        let r_odd = compute_snis_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage231_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_snis_node(0x11);
        let target = make_test_snis_node(0x22);

        let calibration = vec![
            SnisPixelCalibrationEntry {
                pixel_id: 1,
                resonance_frequency_mhz: 3_500,
                critical_current_microamp: 25,
                energy_resolution_ev_scaled_1e4: 200,
            },
            SnisPixelCalibrationEntry {
                pixel_id: 2,
                resonance_frequency_mhz: 3_550,
                critical_current_microamp: 27,
                energy_resolution_ev_scaled_1e4: 220,
            },
        ];

        let telemetry = vec![
            SnisTelemetryEntry {
                channel_id: 1,
                photon_count_cps: 50_000,
                dark_count_rate_cps: 5,
                timing_jitter_ps: 15,
            },
            SnisTelemetryEntry {
                channel_id: 2,
                photon_count_cps: 55_000,
                dark_count_rate_cps: 7,
                timing_jitter_ps: 18,
            },
        ];

        let mut engine = SnisSpectrometerEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snis_lifecycle(
                PROFILE_TIN_NBTI_N_NANOWIRE_KINETIC_INDUCTANCE_SPECTROMETER,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 231 SNIS lifecycle failed");

        assert_eq!(desc.magic, SNIS_SPECTROMETER_MAGIC);
        assert_eq!(desc.version, SNIS_SPECTROMETER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_SNIS_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_pixels_count, 2);
        assert_eq!(desc.mean_detection_efficiency_permille, 975);
        assert_eq!(desc.mean_timing_jitter_ps, 16);
        assert_eq!(desc.mean_dark_count_rate_cps, 6);
        assert_eq!(wire.len(), SNIS_SPECTROMETER_WIRE_LEN);

        let decoded =
            SnisDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
