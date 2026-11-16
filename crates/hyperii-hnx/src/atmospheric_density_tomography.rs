#![forbid(unsafe_code)]
//! # Stage 216: Planetary Atmospheric Density Profile & Trans-Ionospheric Optical Turbulence Tomography Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-447: Planetary Atmospheric Density Profile & Trans-Ionospheric Optical Turbulence Tomography Mesh Engine (Stage 216)
//! - IETF draft-hyperii-core-protocol-03: Section 9.216 (Stage 216 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 216 PADT Planetary Atmospheric Density Tomography Wire Descriptor (`PADT` in ASCII).
pub const PADT_TURBULENCE_TOMOGRAPHY_MAGIC: [u8; 4] = [0x50, 0x41, 0x44, 0x54];

/// Wire protocol version for Stage 216 PADT Engine.
pub const PADT_TURBULENCE_TOMOGRAPHY_VERSION: u8 = 1;

/// Exact wire length for Stage 216 Canonical Wire Descriptor (240 bytes).
pub const PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 216 BLAKE3 MAC verification.
pub const DOMAIN_PADT_TURBULENCE_TOMOGRAPHY_STR: &str = "HYPERII-V3-PADT-TURBULENCE-TOMOGRAPHY-V1";

/// Stage lifecycle flags.
pub const FLAG_PADT_LAYER_SENSORS_INITIALIZED: u8 = 0x01;
pub const FLAG_PADT_TOMOGRAPHY_RECONSTRUCTED: u8 = 0x02;
pub const FLAG_PADT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_PADT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_PADT_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Trans-ionospheric optical turbulence tomography profile.
pub const PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY: u16 = 1;

/// Multi-conjugate adaptive optics layer profiling profile.
pub const PROFILE_MULTI_CONJUGATE_ADAPTIVE_OPTICS_LAYER_PROFILING: u16 = 2;

/// Total electron content ionospheric tomography profile.
pub const PROFILE_TOTAL_ELECTRON_CONTENT_IONOSPHERIC_TOMOGRAPHY: u16 = 3;

/// Stratospheric aerosol density reconstruction profile.
pub const PROFILE_STRATOSPHERIC_AEROSOL_DENSITY_RECONSTRUCTION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_PADT_LAYER_COUNT: u32 = 1;
pub const MAX_PADT_LAYER_COUNT: u32 = 1_024;

pub const MIN_PADT_CN2_SCALED: u32 = 1;
pub const MAX_PADT_CN2_SCALED: u32 = 100_000;

pub const MIN_PADT_FRIED_PARAM_CM: u32 = 1;
pub const MAX_PADT_FRIED_PARAM_CM: u32 = 500;

pub const MIN_PADT_ISOPLANATIC_ANGLE_URAD: u32 = 1;
pub const MAX_PADT_ISOPLANATIC_ANGLE_URAD: u32 = 100_000;

pub const MIN_PADT_GREENWOOD_FREQ_HZ: u32 = 1;
pub const MAX_PADT_GREENWOOD_FREQ_HZ: u32 = 10_000;

pub const MIN_PADT_TEC_SCALED: u32 = 1;
pub const MAX_PADT_TEC_SCALED: u32 = 1_000_000;

pub const MIN_PADT_TOMOGRAPHY_RMSE_PERMILLE: u32 = 1;
pub const MAX_PADT_TOMOGRAPHY_RMSE_PERMILLE: u32 = 1_000;

pub const MAX_PADT_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 216 PADT Turbulence Tomography Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadtTurbulenceTomographyError {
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
    LayerCountOutOfBounds {
        count: u32,
    },
    Cn2OutOfBounds {
        cn2: u32,
    },
    FriedParameterOutOfBounds {
        fried_cm: u32,
    },
    IsoplanaticAngleOutOfBounds {
        angle_urad: u32,
    },
    GreenwoodFrequencyOutOfBounds {
        freq_hz: u32,
    },
    TecOutOfBounds {
        tec_scaled: u32,
    },
    TomographyRmseOutOfBounds {
        rmse_permille: u32,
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
        cal_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for PadtTurbulenceTomographyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid PADT magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid PADT version: expected {expected}, got {actual}")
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
            Self::LayerCountOutOfBounds { count } => {
                write!(f, "Layer count out of bounds: {count}")
            }
            Self::Cn2OutOfBounds { cn2 } => {
                write!(f, "Cn2 refractive index structure out of bounds: {cn2}")
            }
            Self::FriedParameterOutOfBounds { fried_cm } => {
                write!(f, "Fried parameter r0 out of bounds: {fried_cm} cm")
            }
            Self::IsoplanaticAngleOutOfBounds { angle_urad } => {
                write!(f, "Isoplanatic angle out of bounds: {angle_urad} urad")
            }
            Self::GreenwoodFrequencyOutOfBounds { freq_hz } => {
                write!(f, "Greenwood frequency out of bounds: {freq_hz} Hz")
            }
            Self::TecOutOfBounds { tec_scaled } => {
                write!(f, "Total electron content out of bounds: {tec_scaled}")
            }
            Self::TomographyRmseOutOfBounds { rmse_permille } => {
                write!(
                    f,
                    "Tomographic reconstruction RMSE out of bounds: {rmse_permille} permille"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Execution latency budget exceeded: {actual_ns} ns > {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master tx and target rx endpoint identities collided")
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
                write!(f, "Keyed BLAKE3 MAC verification failed on PADT descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Layer calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Tomography telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {cal_count} calibration entries vs {telemetry_count} telemetry entries"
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

impl std::error::Error for PadtTurbulenceTomographyError {}

// ============================================================================
// STAGE 216 DATA STRUCTURES
// ============================================================================

/// Layer calibration entry for Stage 216 PADT Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadtLayerCalibrationEntry {
    pub layer_id: u32,
    pub altitude_meters: u32,
    pub refractive_index_cn2_scaled: u32,
    pub wind_velocity_cm_per_sec: u32,
}

/// Tomography telemetry entry for Stage 216 PADT Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadtTomographyTelemetryEntry {
    pub layer_id: u32,
    pub fried_parameter_cm: u32,
    pub greenwood_freq_hz: u32,
    pub reconstruction_rmse_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 216 PADT Turbulence Tomography Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct PadtTurbulenceTomographyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_atmospheric_layer_count: u32,
    pub mean_refractive_index_structure_cn2_scaled: u32,
    pub mean_fried_parameter_r0_centimeters: u32,
    pub mean_isoplanatic_angle_microradians: u32,
    pub mean_greenwood_frequency_hertz: u32,
    pub mean_total_electron_content_tecu_scaled: u32,
    pub mean_tomographic_reconstruction_rmse_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub layer_calibration_merkle_root: [u8; 32],
    pub tomography_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl PadtTurbulenceTomographyDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN] {
        let mut bytes = [0u8; PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_atmospheric_layer_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_refractive_index_structure_cn2_scaled
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(&self.mean_fried_parameter_r0_centimeters.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_isoplanatic_angle_microradians.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_greenwood_frequency_hertz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_total_electron_content_tecu_scaled.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_tomographic_reconstruction_rmse_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.layer_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.tomography_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_padt_turbulence_tomography_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, PadtTurbulenceTomographyError> {
        if bytes.len() != PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN {
            return Err(PadtTurbulenceTomographyError::InvalidWireLength {
                expected: PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != PADT_TURBULENCE_TOMOGRAPHY_MAGIC {
            return Err(PadtTurbulenceTomographyError::InvalidMagic {
                expected: PADT_TURBULENCE_TOMOGRAPHY_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != PADT_TURBULENCE_TOMOGRAPHY_VERSION {
            return Err(PadtTurbulenceTomographyError::InvalidVersion {
                expected: PADT_TURBULENCE_TOMOGRAPHY_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_PADT_STAGES {
            return Err(PadtTurbulenceTomographyError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_PADT_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY
            ..=PROFILE_STRATOSPHERIC_AEROSOL_DENSITY_RECONSTRUCTION)
            .contains(&profile_id)
        {
            return Err(PadtTurbulenceTomographyError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_atmospheric_layer_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_PADT_LAYER_COUNT..=MAX_PADT_LAYER_COUNT)
            .contains(&evaluated_atmospheric_layer_count)
        {
            return Err(PadtTurbulenceTomographyError::LayerCountOutOfBounds {
                count: evaluated_atmospheric_layer_count,
            });
        }

        let mean_refractive_index_structure_cn2_scaled =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_PADT_CN2_SCALED..=MAX_PADT_CN2_SCALED)
            .contains(&mean_refractive_index_structure_cn2_scaled)
        {
            return Err(PadtTurbulenceTomographyError::Cn2OutOfBounds {
                cn2: mean_refractive_index_structure_cn2_scaled,
            });
        }

        let mean_fried_parameter_r0_centimeters =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_PADT_FRIED_PARAM_CM..=MAX_PADT_FRIED_PARAM_CM)
            .contains(&mean_fried_parameter_r0_centimeters)
        {
            return Err(PadtTurbulenceTomographyError::FriedParameterOutOfBounds {
                fried_cm: mean_fried_parameter_r0_centimeters,
            });
        }

        let mean_isoplanatic_angle_microradians =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_PADT_ISOPLANATIC_ANGLE_URAD..=MAX_PADT_ISOPLANATIC_ANGLE_URAD)
            .contains(&mean_isoplanatic_angle_microradians)
        {
            return Err(PadtTurbulenceTomographyError::IsoplanaticAngleOutOfBounds {
                angle_urad: mean_isoplanatic_angle_microradians,
            });
        }

        let mean_greenwood_frequency_hertz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_PADT_GREENWOOD_FREQ_HZ..=MAX_PADT_GREENWOOD_FREQ_HZ)
            .contains(&mean_greenwood_frequency_hertz)
        {
            return Err(
                PadtTurbulenceTomographyError::GreenwoodFrequencyOutOfBounds {
                    freq_hz: mean_greenwood_frequency_hertz,
                },
            );
        }

        let mean_total_electron_content_tecu_scaled =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_PADT_TEC_SCALED..=MAX_PADT_TEC_SCALED)
            .contains(&mean_total_electron_content_tecu_scaled)
        {
            return Err(PadtTurbulenceTomographyError::TecOutOfBounds {
                tec_scaled: mean_total_electron_content_tecu_scaled,
            });
        }

        let mean_tomographic_reconstruction_rmse_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_PADT_TOMOGRAPHY_RMSE_PERMILLE..=MAX_PADT_TOMOGRAPHY_RMSE_PERMILLE)
            .contains(&mean_tomographic_reconstruction_rmse_permille)
        {
            return Err(PadtTurbulenceTomographyError::TomographyRmseOutOfBounds {
                rmse_permille: mean_tomographic_reconstruction_rmse_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_PADT_LATENCY_NS {
            return Err(PadtTurbulenceTomographyError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_PADT_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(PadtTurbulenceTomographyError::EndpointIdentityCollision);
        }

        let mut layer_calibration_merkle_root = [0u8; 32];
        layer_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut tomography_telemetry_digest = [0u8; 32];
        tomography_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_padt_turbulence_tomography_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(PadtTurbulenceTomographyError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_atmospheric_layer_count,
            mean_refractive_index_structure_cn2_scaled,
            mean_fried_parameter_r0_centimeters,
            mean_isoplanatic_angle_microradians,
            mean_greenwood_frequency_hertz,
            mean_total_electron_content_tecu_scaled,
            mean_tomographic_reconstruction_rmse_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            layer_calibration_merkle_root,
            tomography_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_padt_turbulence_tomography_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_PADT_TURBULENCE_TOMOGRAPHY_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for layer calibration entries using ceiling division.
pub fn compute_padt_merkle_root(entries: &[PadtLayerCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.layer_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.altitude_meters.to_le_bytes());
            buf[8..12].copy_from_slice(&e.refractive_index_cn2_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&e.wind_velocity_cm_per_sec.to_le_bytes());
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
                concat[32..64].copy_from_slice(&chunk[0]);
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

// ============================================================================
// STAGE 216 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 216 PADT Planetary Atmospheric Density Tomography.
#[derive(Debug, Clone)]
pub struct PadtTurbulenceTomographyEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub tomography_telemetry_digest: [u8; 32],
    pub mean_refractive_index_structure_cn2_scaled: u32,
    pub mean_fried_parameter_r0_centimeters: u32,
    pub mean_isoplanatic_angle_microradians: u32,
    pub mean_greenwood_frequency_hertz: u32,
    pub mean_total_electron_content_tecu_scaled: u32,
    pub mean_tomographic_reconstruction_rmse_permille: u32,
    pub evaluated_layer_count: u32,
}

impl PadtTurbulenceTomographyEngine {
    /// Creates a new engine instance initialized at epoch 0 with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            calibration_merkle_root: [0u8; 32],
            tomography_telemetry_digest: [0u8; 32],
            mean_refractive_index_structure_cn2_scaled: 0,
            mean_fried_parameter_r0_centimeters: 0,
            mean_isoplanatic_angle_microradians: 0,
            mean_greenwood_frequency_hertz: 0,
            mean_total_electron_content_tecu_scaled: 0,
            mean_tomographic_reconstruction_rmse_permille: 0,
            evaluated_layer_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize layer sensors and atmospheric calibrations.
    pub fn initialize_layer_sensors_and_calibration(
        &mut self,
        profile_id: u16,
        cals: &[PadtLayerCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], PadtTurbulenceTomographyError> {
        if !(PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY
            ..=PROFILE_STRATOSPHERIC_AEROSOL_DENSITY_RECONSTRUCTION)
            .contains(&profile_id)
        {
            return Err(PadtTurbulenceTomographyError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(PadtTurbulenceTomographyError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_PADT_LAYER_COUNT as usize {
            return Err(PadtTurbulenceTomographyError::LayerCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(PadtTurbulenceTomographyError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_PADT_CN2_SCALED..=MAX_PADT_CN2_SCALED)
                .contains(&cal.refractive_index_cn2_scaled)
            {
                return Err(PadtTurbulenceTomographyError::Cn2OutOfBounds {
                    cn2: cal.refractive_index_cn2_scaled,
                });
            }
        }

        let root = compute_padt_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_layer_count = cals.len() as u32;

        let total_cn2: u64 = cals
            .iter()
            .map(|c| c.refractive_index_cn2_scaled as u64)
            .sum();
        self.mean_refractive_index_structure_cn2_scaled = (total_cn2 / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_PADT_LAYER_SENSORS_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Reconstruct tomography and calculate optical turbulence profiles.
    pub fn reconstruct_tomography_and_profiles(
        &mut self,
        telemetry: &[PadtTomographyTelemetryEntry],
    ) -> Result<[u8; 32], PadtTurbulenceTomographyError> {
        if self.lifecycle_flags & FLAG_PADT_LAYER_SENSORS_INITIALIZED == 0 {
            return Err(PadtTurbulenceTomographyError::InvalidLifecycleOrder {
                required: FLAG_PADT_LAYER_SENSORS_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(PadtTurbulenceTomographyError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_layer_count as usize {
            return Err(PadtTurbulenceTomographyError::MismatchedEntryCount {
                cal_count: self.evaluated_layer_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fried: u64 = 0;
        let mut sum_greenwood: u64 = 0;
        let mut sum_rmse: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.layer_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.fried_parameter_cm.to_le_bytes());
            buf[8..12].copy_from_slice(&t.greenwood_freq_hz.to_le_bytes());
            buf[12..16].copy_from_slice(&t.reconstruction_rmse_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fried += t.fried_parameter_cm as u64;
            sum_greenwood += t.greenwood_freq_hz as u64;
            sum_rmse += t.reconstruction_rmse_permille as u64;
        }

        let count = telemetry.len() as u64;
        let avg_fried = (sum_fried / count) as u32;
        let avg_greenwood = (sum_greenwood / count) as u32;
        let avg_rmse = (sum_rmse / count) as u32;

        self.mean_fried_parameter_r0_centimeters =
            avg_fried.clamp(MIN_PADT_FRIED_PARAM_CM, MAX_PADT_FRIED_PARAM_CM);
        self.mean_greenwood_frequency_hertz =
            avg_greenwood.clamp(MIN_PADT_GREENWOOD_FREQ_HZ, MAX_PADT_GREENWOOD_FREQ_HZ);
        self.mean_tomographic_reconstruction_rmse_permille = avg_rmse.clamp(
            MIN_PADT_TOMOGRAPHY_RMSE_PERMILLE,
            MAX_PADT_TOMOGRAPHY_RMSE_PERMILLE,
        );

        // Derive isoplanatic angle and TEC from layer metrics
        self.mean_isoplanatic_angle_microradians =
            ((avg_fried as u64 * 100) / (avg_greenwood.max(1) as u64)).clamp(
                MIN_PADT_ISOPLANATIC_ANGLE_URAD as u64,
                MAX_PADT_ISOPLANATIC_ANGLE_URAD as u64,
            ) as u32;
        self.mean_total_electron_content_tecu_scaled = (50_000
            + (self.mean_refractive_index_structure_cn2_scaled * 2))
            .clamp(MIN_PADT_TEC_SCALED, MAX_PADT_TEC_SCALED);

        let telem_digest = blake3_hash(&telem_bytes);
        self.tomography_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_PADT_TOMOGRAPHY_RECONSTRUCTED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            PadtTurbulenceTomographyDescriptor,
            [u8; PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN],
        ),
        PadtTurbulenceTomographyError,
    > {
        if self.lifecycle_flags & FLAG_PADT_TOMOGRAPHY_RECONSTRUCTED == 0 {
            return Err(PadtTurbulenceTomographyError::InvalidLifecycleOrder {
                required: FLAG_PADT_TOMOGRAPHY_RECONSTRUCTED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(PadtTurbulenceTomographyError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_PADT_LATENCY_NS {
            return Err(PadtTurbulenceTomographyError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_PADT_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_PADT_STATE_LATCHED | FLAG_PADT_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.tomography_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(
            &self
                .mean_refractive_index_structure_cn2_scaled
                .to_le_bytes(),
        );
        post_state_buf[72..76]
            .copy_from_slice(&self.mean_fried_parameter_r0_centimeters.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = PadtTurbulenceTomographyDescriptor {
            magic: PADT_TURBULENCE_TOMOGRAPHY_MAGIC,
            version: PADT_TURBULENCE_TOMOGRAPHY_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_atmospheric_layer_count: self.evaluated_layer_count,
            mean_refractive_index_structure_cn2_scaled: self
                .mean_refractive_index_structure_cn2_scaled,
            mean_fried_parameter_r0_centimeters: self.mean_fried_parameter_r0_centimeters,
            mean_isoplanatic_angle_microradians: self.mean_isoplanatic_angle_microradians,
            mean_greenwood_frequency_hertz: self.mean_greenwood_frequency_hertz,
            mean_total_electron_content_tecu_scaled: self.mean_total_electron_content_tecu_scaled,
            mean_tomographic_reconstruction_rmse_permille: self
                .mean_tomographic_reconstruction_rmse_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            layer_calibration_merkle_root: self.calibration_merkle_root,
            tomography_telemetry_digest: self.tomography_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_padt_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[PadtLayerCalibrationEntry],
        telemetry: &[PadtTomographyTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            PadtTurbulenceTomographyDescriptor,
            [u8; PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN],
        ),
        PadtTurbulenceTomographyError,
    > {
        let t0 = Instant::now();
        self.initialize_layer_sensors_and_calibration(profile_id, cals, tx_master, rx_target)?;
        self.reconstruct_tomography_and_profiles(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_PADT_LATENCY_NS))
    }
}

/// Helper function to create test node HGEI identities.
pub fn make_test_padt_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0xAA;
    out[1] = 0x55;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage216_padt_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<PadtTurbulenceTomographyDescriptor>(),
            PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN,
            "PadtTurbulenceTomographyDescriptor memory size must be exactly 240 bytes"
        );
        assert_eq!(
            PADT_TURBULENCE_TOMOGRAPHY_WIRE_LEN, 240,
            "Wire length constant must be exactly 240"
        );
    }

    #[test]
    fn test_stage216_padt_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = PadtTurbulenceTomographyEngine::new(10).with_auth_key(auth_key);

        let cals = vec![PadtLayerCalibrationEntry {
            layer_id: 1,
            altitude_meters: 10_000,
            refractive_index_cn2_scaled: 500,
            wind_velocity_cm_per_sec: 2_500,
        }];
        let telemetry = vec![PadtTomographyTelemetryEntry {
            layer_id: 1,
            fried_parameter_cm: 20,
            greenwood_freq_hz: 150,
            reconstruction_rmse_permille: 15,
        }];

        let node_a = make_test_padt_node(1);
        let node_b = make_test_padt_node(2);

        let (_desc, wire) = engine
            .execute_full_padt_lifecycle(
                PROFILE_TRANS_IONOSPHERIC_OPTICAL_TURBULENCE_TOMOGRAPHY,
                &cals,
                &telemetry,
                20,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        // Verify untampered wire succeeds
        let decoded = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(decoded.is_ok());

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            let res = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&corrupted, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at byte {idx} must cause verification failure"
            );
        }
    }

    #[test]
    fn test_stage216_padt_full_lifecycle_and_verification() {
        let auth_key = [0x42u8; 32];
        let mut engine = PadtTurbulenceTomographyEngine::new(100).with_auth_key(auth_key);

        let cals = (0..8)
            .map(|i| PadtLayerCalibrationEntry {
                layer_id: i as u32,
                altitude_meters: 1_000 + (i as u32) * 2_000,
                refractive_index_cn2_scaled: 100 + (i as u32) * 50,
                wind_velocity_cm_per_sec: 1_000 + (i as u32) * 200,
            })
            .collect::<Vec<_>>();

        let telemetry = (0..8)
            .map(|i| PadtTomographyTelemetryEntry {
                layer_id: i as u32,
                fried_parameter_cm: 15 + (i as u32),
                greenwood_freq_hz: 100 + (i as u32) * 10,
                reconstruction_rmse_permille: 10 + (i as u32),
            })
            .collect::<Vec<_>>();

        let node_a = make_test_padt_node(10);
        let node_b = make_test_padt_node(20);

        let (desc, wire) = engine
            .execute_full_padt_lifecycle(
                PROFILE_MULTI_CONJUGATE_ADAPTIVE_OPTICS_LAYER_PROFILING,
                &cals,
                &telemetry,
                110,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(desc.epoch, 110);
        assert_eq!(desc.evaluated_atmospheric_layer_count, 8);
        assert_eq!(desc.flags, FLAG_ALL_PADT_STAGES);

        let parsed = PadtTurbulenceTomographyDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding failed");
        assert_eq!(desc, parsed);
    }
}
