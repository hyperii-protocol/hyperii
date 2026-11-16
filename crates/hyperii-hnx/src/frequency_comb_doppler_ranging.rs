#![forbid(unsafe_code)]
//! # Stage 226: Trans-Atmospheric Coherent Frequency Comb Phase-Locked Optical Doppler Velocity & Ranging Mesh Fabric (`FCDR`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-005: Microcomb Packet Envelopes and Optical Frame Framing
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-309: High-Speed Optical Serialization & Deterministic Framing
//! - ADR-311: Flow Control, CPCP Partitioning & Congestion Backpressure
//! - ADR-360: Trans-Planetary Laser Mesh & Dual-Comb Optical Ranging
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-457: Trans-Atmospheric Coherent Frequency Comb Phase-Locked Optical Doppler Velocity & Ranging Mesh Fabric (Stage 226)
//!
//! Conformance: CONF-208 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 226 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "FCDR" (0x46, 0x43, 0x44, 0x52).
pub const FCDR_DOPPLER_RANGING_MAGIC: [u8; 4] = [0x46, 0x43, 0x44, 0x52];

/// Current Protocol Version for Stage 226.
pub const FCDR_DOPPLER_RANGING_VERSION: u8 = 1;

/// Canonical wire length for Stage 226: strictly 240 bytes.
pub const FCDR_DOPPLER_RANGING_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_FCDR_DOPPLER_RANGING_STR: &str = "HYPERII-V3-FCDR-DOPPLER-RANGING-V1";

// ============================================================================
// STAGE 226 PROFILES
// ============================================================================

/// Profile 1: LEO-to-Ground Dual-Comb Ranging (sub-picosecond time-of-flight absolute ranging).
pub const PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING: u16 = 1;

/// Profile 2: Inter-Satellite Coherent Doppler Tracking (high-velocity orbital velocity sensing).
pub const PROFILE_INTER_SATELLITE_COHERENT_DOPPLER_TRACKING: u16 = 2;

/// Profile 3: Atmospheric Turbulence Dispersion Compensated (two-color optical comb dispersion cancellation).
pub const PROFILE_ATMOSPHERIC_TURBULENCE_DISPERSION_COMPENSATED: u16 = 3;

/// Profile 4: Deep-Space Transit Optical Metrology Mesh (ultra-long baseline navigation).
pub const PROFILE_DEEP_SPACE_TRANSIT_OPTICAL_METROLOGY_MESH: u16 = 4;

// ============================================================================
// STAGE 226 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_FCDR_COMB_FABRIC_INITIALIZED: u8 = 0x01;
pub const FLAG_FCDR_DOPPLER_RANGING_RESOLVED: u8 = 0x02;
pub const FLAG_FCDR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_FCDR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_FCDR_STAGES: u8 = FLAG_FCDR_COMB_FABRIC_INITIALIZED
    | FLAG_FCDR_DOPPLER_RANGING_RESOLVED
    | FLAG_FCDR_STATE_LATCHED
    | FLAG_FCDR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 226 BOUNDS & THRESHOLDS
// ============================================================================

pub const MIN_FCDR_COMB_TEETH_COUNT: u32 = 16;
pub const MAX_FCDR_COMB_TEETH_COUNT: u32 = 4_096;

pub const MIN_FCDR_REPETITION_RATE_MHZ: u32 = 100;
pub const MAX_FCDR_REPETITION_RATE_MHZ: u32 = 100_000;

pub const MIN_FCDR_RANGING_PRECISION_FS: u32 = 1;
pub const MAX_FCDR_RANGING_PRECISION_FS: u32 = 10_000;

pub const MIN_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC: u32 = 1;
pub const MAX_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC: u32 = 100_000;

pub const MIN_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE: u32 = 800;
pub const MAX_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE: u32 = 1_000;

pub const MIN_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS: u32 = 1;
pub const MAX_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS: u32 = 50_000;

pub const MIN_FCDR_OPTICAL_SNR_CB: u32 = 100; // 10.0 dB
pub const MAX_FCDR_OPTICAL_SNR_CB: u32 = 600; // 60.0 dB

pub const MAX_FCDR_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// STAGE 226 ERROR TYPES
// ============================================================================

/// Error type for Stage 226 FCDR operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FcdrDopplerRangingError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    IncompleteLifecycle {
        expected_flags: u8,
        actual_flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    CombTeethOutOfBounds {
        count: u32,
    },
    RepetitionRateOutOfBounds {
        rate_mhz: u32,
    },
    RangingPrecisionOutOfBounds {
        precision_fs: u32,
    },
    DopplerVelocityOutOfBounds {
        resolution_um_per_sec: u32,
    },
    CeoStabilityOutOfBounds {
        stability_permille: u32,
    },
    AtmosphericDispersionOutOfBounds {
        residual_fs: u32,
    },
    OpticalSnrOutOfBounds {
        snr_cb: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    MacVerificationFailed,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for FcdrDopplerRangingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid FCDR magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid FCDR version: expected {expected}, got {actual}")
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: expected {expected_flags:#04x}, got {actual_flags:#04x}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile id: {profile_id}")
            }
            Self::CombTeethOutOfBounds { count } => {
                write!(f, "Frequency comb teeth count out of bounds: {count}")
            }
            Self::RepetitionRateOutOfBounds { rate_mhz } => {
                write!(f, "Repetition rate out of bounds: {rate_mhz} MHz")
            }
            Self::RangingPrecisionOutOfBounds { precision_fs } => {
                write!(f, "Ranging precision out of bounds: {precision_fs} fs")
            }
            Self::DopplerVelocityOutOfBounds {
                resolution_um_per_sec,
            } => {
                write!(
                    f,
                    "Doppler velocity resolution out of bounds: {resolution_um_per_sec} um/s"
                )
            }
            Self::CeoStabilityOutOfBounds { stability_permille } => {
                write!(
                    f,
                    "Carrier-envelope offset stability out of bounds: {stability_permille} permille"
                )
            }
            Self::AtmosphericDispersionOutOfBounds { residual_fs } => {
                write!(
                    f,
                    "Atmospheric dispersion residual out of bounds: {residual_fs} fs"
                )
            }
            Self::OpticalSnrOutOfBounds { snr_cb } => {
                write!(f, "Optical SNR out of bounds: {snr_cb} cB")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Endpoint collision: tx_master and rx_target must differ")
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch offered: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed on FCDR descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Comb calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Ranging telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {calibration_count} calibrations vs {telemetry_count} telemetry entries"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle stage order: requires flag {required:#04x}, current {current:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for FcdrDopplerRangingError {}

// ============================================================================
// STAGE 226 DATA STRUCTURES
// ============================================================================

/// Comb calibration entry for Stage 226 FCDR Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FcdrCombCalibrationEntry {
    pub comb_tooth_id: u32,
    pub center_freq_thz_scaled: u32,
    pub repetition_rate_offset_hz: u32,
    pub comb_linewidth_khz: u32,
}

/// Dual-comb ranging and Doppler telemetry entry for Stage 226 FCDR Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FcdrRangingTelemetryEntry {
    pub link_id: u32,
    pub measured_range_ps: u32,
    pub doppler_frequency_shift_hz: u32,
    pub cross_correlation_snr_cb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 226 FCDR Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct FcdrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_comb_teeth_count: u32,
    pub mean_repetition_rate_mhz: u32,
    pub mean_ranging_precision_fs: u32,
    pub mean_doppler_velocity_resolution_um_per_sec: u32,
    pub mean_carrier_envelope_offset_stability_permille: u32,
    pub mean_atmospheric_dispersion_residual_fs: u32,
    pub mean_optical_snr_cb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub comb_fabric_merkle_root: [u8; 32],
    pub ranging_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl FcdrDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; FCDR_DOPPLER_RANGING_WIRE_LEN] {
        let mut bytes = [0u8; FCDR_DOPPLER_RANGING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_comb_teeth_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_repetition_rate_mhz.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_ranging_precision_fs.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_doppler_velocity_resolution_um_per_sec
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(
            &self
                .mean_carrier_envelope_offset_stability_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_atmospheric_dispersion_residual_fs.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_optical_snr_cb.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.comb_fabric_merkle_root);
        bytes[144..176].copy_from_slice(&self.ranging_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_fcdr_doppler_ranging_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, FcdrDopplerRangingError> {
        if bytes.len() != FCDR_DOPPLER_RANGING_WIRE_LEN {
            return Err(FcdrDopplerRangingError::InvalidWireLength {
                expected: FCDR_DOPPLER_RANGING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != FCDR_DOPPLER_RANGING_MAGIC {
            return Err(FcdrDopplerRangingError::InvalidMagic {
                expected: FCDR_DOPPLER_RANGING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != FCDR_DOPPLER_RANGING_VERSION {
            return Err(FcdrDopplerRangingError::InvalidVersion {
                expected: FCDR_DOPPLER_RANGING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(FcdrDopplerRangingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_comb_teeth_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_FCDR_COMB_TEETH_COUNT..=MAX_FCDR_COMB_TEETH_COUNT)
            .contains(&evaluated_comb_teeth_count)
        {
            return Err(FcdrDopplerRangingError::CombTeethOutOfBounds {
                count: evaluated_comb_teeth_count,
            });
        }

        let mean_repetition_rate_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_FCDR_REPETITION_RATE_MHZ..=MAX_FCDR_REPETITION_RATE_MHZ)
            .contains(&mean_repetition_rate_mhz)
        {
            return Err(FcdrDopplerRangingError::RepetitionRateOutOfBounds {
                rate_mhz: mean_repetition_rate_mhz,
            });
        }

        let mean_ranging_precision_fs =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_FCDR_RANGING_PRECISION_FS..=MAX_FCDR_RANGING_PRECISION_FS)
            .contains(&mean_ranging_precision_fs)
        {
            return Err(FcdrDopplerRangingError::RangingPrecisionOutOfBounds {
                precision_fs: mean_ranging_precision_fs,
            });
        }

        let mean_doppler_velocity_resolution_um_per_sec =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC
            ..=MAX_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC)
            .contains(&mean_doppler_velocity_resolution_um_per_sec)
        {
            return Err(FcdrDopplerRangingError::DopplerVelocityOutOfBounds {
                resolution_um_per_sec: mean_doppler_velocity_resolution_um_per_sec,
            });
        }

        let mean_carrier_envelope_offset_stability_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE
            ..=MAX_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE)
            .contains(&mean_carrier_envelope_offset_stability_permille)
        {
            return Err(FcdrDopplerRangingError::CeoStabilityOutOfBounds {
                stability_permille: mean_carrier_envelope_offset_stability_permille,
            });
        }

        let mean_atmospheric_dispersion_residual_fs =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS
            ..=MAX_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS)
            .contains(&mean_atmospheric_dispersion_residual_fs)
        {
            return Err(FcdrDopplerRangingError::AtmosphericDispersionOutOfBounds {
                residual_fs: mean_atmospheric_dispersion_residual_fs,
            });
        }

        let mean_optical_snr_cb = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FCDR_OPTICAL_SNR_CB..=MAX_FCDR_OPTICAL_SNR_CB).contains(&mean_optical_snr_cb) {
            return Err(FcdrDopplerRangingError::OpticalSnrOutOfBounds {
                snr_cb: mean_optical_snr_cb,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_FCDR_LATENCY_NS {
            return Err(FcdrDopplerRangingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_FCDR_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(FcdrDopplerRangingError::EndpointIdentityCollision);
        }

        let mut comb_fabric_merkle_root = [0u8; 32];
        comb_fabric_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut ranging_telemetry_digest = [0u8; 32];
        ranging_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_fcdr_doppler_ranging_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(FcdrDopplerRangingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_comb_teeth_count,
            mean_repetition_rate_mhz,
            mean_ranging_precision_fs,
            mean_doppler_velocity_resolution_um_per_sec,
            mean_carrier_envelope_offset_stability_permille,
            mean_atmospheric_dispersion_residual_fs,
            mean_optical_snr_cb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            comb_fabric_merkle_root,
            ranging_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 226 CRYPTOGRAPHIC HELPERS
// ============================================================================

/// Computes keyed BLAKE3 MAC over message slice under the FCDR domain context.
pub fn compute_fcdr_doppler_ranging_mac(msg: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_FCDR_DOPPLER_RANGING_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, msg)
}

/// Computes binary Merkle tree root over comb calibration entries using `div_ceil(2)`.
pub fn compute_fcdr_comb_merkle_root(entries: &[FcdrCombCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.comb_tooth_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.center_freq_thz_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&e.repetition_rate_offset_hz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.comb_linewidth_khz.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let parent_count = current_hashes.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);

        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                parents.push(blake3_hash(&concat));
            } else {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[0]); // duplicate odd node
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

/// Helper function to create test node HGEI identities.
pub fn make_test_fcdr_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x46;
    out[1] = 0x43;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 226 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 226 FCDR Engine.
#[derive(Debug, Clone)]
pub struct FcdrDopplerRangingEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub comb_fabric_merkle_root: [u8; 32],
    pub ranging_telemetry_digest: [u8; 32],
    pub mean_repetition_rate_mhz: u32,
    pub mean_ranging_precision_fs: u32,
    pub mean_doppler_velocity_resolution_um_per_sec: u32,
    pub mean_carrier_envelope_offset_stability_permille: u32,
    pub mean_atmospheric_dispersion_residual_fs: u32,
    pub mean_optical_snr_cb: u32,
    pub evaluated_comb_teeth: u32,
}

impl FcdrDopplerRangingEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            comb_fabric_merkle_root: [0u8; 32],
            ranging_telemetry_digest: [0u8; 32],
            mean_repetition_rate_mhz: 0,
            mean_ranging_precision_fs: 0,
            mean_doppler_velocity_resolution_um_per_sec: 0,
            mean_carrier_envelope_offset_stability_permille: 0,
            mean_atmospheric_dispersion_residual_fs: 0,
            mean_optical_snr_cb: 0,
            evaluated_comb_teeth: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize optical frequency comb fabric and calculate calibration Merkle root.
    pub fn initialize_comb_fabric_and_ephemeris(
        &mut self,
        profile_id: u16,
        entries: &[FcdrCombCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], FcdrDopplerRangingError> {
        if !(PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING
            ..=PROFILE_DEEP_SPACE_TRANSIT_OPTICAL_METROLOGY_MESH)
            .contains(&profile_id)
        {
            return Err(FcdrDopplerRangingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(FcdrDopplerRangingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_FCDR_COMB_TEETH_COUNT..=MAX_FCDR_COMB_TEETH_COUNT).contains(&count) {
            return Err(FcdrDopplerRangingError::CombTeethOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(FcdrDopplerRangingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_comb_teeth = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_linewidth: u64 = entries.iter().map(|e| e.comb_linewidth_khz as u64).sum();
        let avg_linewidth = (total_linewidth / count as u64) as u32;

        // Carrier-envelope offset stability inversely scales with laser linewidth
        let stability = (1_000 - avg_linewidth / 10).clamp(
            MIN_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE,
            MAX_FCDR_CARRIER_ENVELOPE_OFFSET_STABILITY_PERMILLE,
        );
        self.mean_carrier_envelope_offset_stability_permille = stability;

        let root = compute_fcdr_comb_merkle_root(entries);
        self.comb_fabric_merkle_root = root;
        self.lifecycle_flags |= FLAG_FCDR_COMB_FABRIC_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve dual-comb ranging and coherent Doppler velocity telemetry.
    pub fn resolve_dual_comb_ranging_and_doppler(
        &mut self,
        telemetry: &[FcdrRangingTelemetryEntry],
    ) -> Result<[u8; 32], FcdrDopplerRangingError> {
        if (self.lifecycle_flags & FLAG_FCDR_COMB_FABRIC_INITIALIZED) == 0 {
            return Err(FcdrDopplerRangingError::InvalidLifecycleOrder {
                required: FLAG_FCDR_COMB_FABRIC_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(FcdrDopplerRangingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_comb_teeth {
            return Err(FcdrDopplerRangingError::MismatchedEntryCount {
                calibration_count: self.evaluated_comb_teeth as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_range = 0u64;
        let mut sum_doppler = 0u64;
        let mut sum_snr = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.measured_range_ps.to_le_bytes());
            buf[8..12].copy_from_slice(&t.doppler_frequency_shift_hz.to_le_bytes());
            buf[12..16].copy_from_slice(&t.cross_correlation_snr_cb.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_range += t.measured_range_ps as u64;
            sum_doppler += t.doppler_frequency_shift_hz as u64;
            sum_snr += t.cross_correlation_snr_cb as u64;
        }

        let n = telemetry.len() as u64;
        let _avg_range = (sum_range / n) as u32;
        let avg_doppler = (sum_doppler / n) as u32;
        let avg_snr = (sum_snr / n) as u32;

        self.mean_optical_snr_cb = avg_snr.clamp(MIN_FCDR_OPTICAL_SNR_CB, MAX_FCDR_OPTICAL_SNR_CB);

        // Repetition rate nominal 1,000 MHz (1 GHz) microcomb
        self.mean_repetition_rate_mhz = 1_000;

        // Ranging precision scales inversely with cross-correlation SNR
        let precision = (100_000 / avg_snr.max(1))
            .clamp(MIN_FCDR_RANGING_PRECISION_FS, MAX_FCDR_RANGING_PRECISION_FS);
        self.mean_ranging_precision_fs = precision;

        // Doppler velocity resolution scales with Doppler shift and SNR
        let velocity_res = (avg_doppler / 10 + 50).clamp(
            MIN_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC,
            MAX_FCDR_DOPPLER_VELOCITY_RESOLUTION_UM_PER_SEC,
        );
        self.mean_doppler_velocity_resolution_um_per_sec = velocity_res;

        // Atmospheric dispersion residual fs
        let dispersion = (50_000 / (avg_snr / 10 + 1)).clamp(
            MIN_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS,
            MAX_FCDR_ATMOSPHERIC_DISPERSION_RESIDUAL_FS,
        );
        self.mean_atmospheric_dispersion_residual_fs = dispersion;

        let digest = blake3_hash(&telem_bytes);
        self.ranging_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_FCDR_DOPPLER_RANGING_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(FcdrDescriptor, [u8; FCDR_DOPPLER_RANGING_WIRE_LEN]), FcdrDopplerRangingError>
    {
        if self.lifecycle_flags & FLAG_FCDR_DOPPLER_RANGING_RESOLVED == 0 {
            return Err(FcdrDopplerRangingError::InvalidLifecycleOrder {
                required: FLAG_FCDR_DOPPLER_RANGING_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(FcdrDopplerRangingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_FCDR_LATENCY_NS {
            return Err(FcdrDopplerRangingError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_FCDR_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_FCDR_STATE_LATCHED | FLAG_FCDR_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.comb_fabric_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.ranging_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = FcdrDescriptor {
            magic: FCDR_DOPPLER_RANGING_MAGIC,
            version: FCDR_DOPPLER_RANGING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_comb_teeth_count: self.evaluated_comb_teeth,
            mean_repetition_rate_mhz: self.mean_repetition_rate_mhz,
            mean_ranging_precision_fs: self.mean_ranging_precision_fs,
            mean_doppler_velocity_resolution_um_per_sec: self
                .mean_doppler_velocity_resolution_um_per_sec,
            mean_carrier_envelope_offset_stability_permille: self
                .mean_carrier_envelope_offset_stability_permille,
            mean_atmospheric_dispersion_residual_fs: self.mean_atmospheric_dispersion_residual_fs,
            mean_optical_snr_cb: self.mean_optical_snr_cb,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            comb_fabric_merkle_root: self.comb_fabric_merkle_root,
            ranging_telemetry_digest: self.ranging_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        self.current_epoch = next_epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Executes full end-to-end 3-step lifecycle.
    pub fn execute_full_fcdr_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[FcdrCombCalibrationEntry],
        telemetry: &[FcdrRangingTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(FcdrDescriptor, [u8; FCDR_DOPPLER_RANGING_WIRE_LEN]), FcdrDopplerRangingError>
    {
        let t0 = Instant::now();
        self.initialize_comb_fabric_and_ephemeris(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_dual_comb_ranging_and_doppler(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 226 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage226_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<FcdrDescriptor>(),
            FCDR_DOPPLER_RANGING_WIRE_LEN,
            "FCDR wire descriptor must be strictly 240 bytes"
        );
    }

    #[test]
    fn test_stage226_merkle_root_single_and_odd() {
        let c1 = FcdrCombCalibrationEntry {
            comb_tooth_id: 1,
            center_freq_thz_scaled: 193_400,
            repetition_rate_offset_hz: 10,
            comb_linewidth_khz: 15,
        };
        let r1 = compute_fcdr_comb_merkle_root(&[c1]);
        assert_ne!(r1, [0u8; 32]);

        let c2 = FcdrCombCalibrationEntry {
            comb_tooth_id: 2,
            center_freq_thz_scaled: 193_500,
            repetition_rate_offset_hz: 20,
            comb_linewidth_khz: 16,
        };
        let c3 = FcdrCombCalibrationEntry {
            comb_tooth_id: 3,
            center_freq_thz_scaled: 193_600,
            repetition_rate_offset_hz: 30,
            comb_linewidth_khz: 17,
        };
        let r3 = compute_fcdr_comb_merkle_root(&[c1, c2, c3]);
        assert_ne!(r3, [0u8; 32]);
        assert_ne!(r1, r3);
    }

    #[test]
    fn test_stage226_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = FcdrDopplerRangingEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<FcdrCombCalibrationEntry> = (0..16)
            .map(|i| FcdrCombCalibrationEntry {
                comb_tooth_id: i as u32 + 1,
                center_freq_thz_scaled: 193_000 + (i as u32) * 100,
                repetition_rate_offset_hz: (i as u32) * 10,
                comb_linewidth_khz: 10 + (i as u32),
            })
            .collect();

        let telemetry: Vec<FcdrRangingTelemetryEntry> = (0..16)
            .map(|i| FcdrRangingTelemetryEntry {
                link_id: i as u32 + 1,
                measured_range_ps: 20_000_000 + (i as u32) * 100,
                doppler_frequency_shift_hz: 5_000 + (i as u32) * 50,
                cross_correlation_snr_cb: 320 + (i as u32) * 5,
            })
            .collect();

        let tx_master = make_test_fcdr_node(0x11);
        let rx_target = make_test_fcdr_node(0x22);

        let (desc, wire) = engine
            .execute_full_fcdr_lifecycle(
                PROFILE_LEO_TO_GROUND_DUAL_COMB_RANGING,
                &calibration,
                &telemetry,
                1,
                &tx_master,
                &rx_target,
            )
            .expect("Stage 226 full lifecycle must succeed");

        assert_eq!(wire.len(), FCDR_DOPPLER_RANGING_WIRE_LEN);
        assert_eq!(&wire[0..4], &FCDR_DOPPLER_RANGING_MAGIC);
        assert_eq!(wire[4], FCDR_DOPPLER_RANGING_VERSION);
        assert_eq!(wire[5], FLAG_ALL_FCDR_STAGES);

        let decoded =
            FcdrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}
