#![forbid(unsafe_code)]
//! # Stage 242: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Altitude Optical Phased Array Mesh Fabric (`HACO`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Frame Processing & Ingress Offload Validation
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: Wire Layout, Byte Packing & Alignment Invariants
//! - ADR-360: High-Capacity Free-Space Optical Transmission & Spatial Multiplexing
//! - ADR-397: Trans-Atmospheric Spiral Wavefront Correction & Adaptive Optics
//! - ADR-473: Trans-Atmospheric Continuous-Variable High-Altitude Optical Phased Array Mesh Fabric (Stage 242)
//!
//! Conformance: CONF-224 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 242 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HACO" (0x48, 0x41, 0x43, 0x4F).
pub const HACO_CV_OPA_MESH_MAGIC: [u8; 4] = [0x48, 0x41, 0x43, 0x4F];

/// Current Protocol Version for Stage 242.
pub const HACO_CV_OPA_MESH_VERSION: u8 = 1;

/// Canonical wire length for Stage 242: strictly 240 bytes.
pub const HACO_CV_OPA_MESH_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HACO_CV_OPA_MESH_STR: &str = "HYPERII-V3-HACO-CV-OPA-MESH-FABRIC-V1";

// ============================================================================
// STAGE 242 PROFILES
// ============================================================================

/// Profile 1: LEO Satellite Synthetic Aperture Optical Phased Array Downlink.
pub const PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK: u16 = 1;

/// Profile 2: HAPS High-Altitude Adaptive Coherent Beam-Steering Array.
pub const PROFILE_HAPS_HIGH_ALTITUDE_COHERENT_BEAM_STEERING: u16 = 2;

/// Profile 3: GEO Synchronous Large-Scale Coherent Optical Emitter Array.
pub const PROFILE_GEO_SYNCHRONOUS_OPTICAL_EMITTER_ARRAY: u16 = 3;

/// Profile 4: Multi-Platform Distributed Synthetic Aperture Coherent Mesh.
pub const PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH: u16 = 4;

// ============================================================================
// STAGE 242 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HACO_EMITTER_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_HACO_PHASE_CALIBRATION_RESOLVED: u8 = 0x02;
pub const FLAG_HACO_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HACO_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HACO_STAGES: u8 = FLAG_HACO_EMITTER_ARRAY_INITIALIZED
    | FLAG_HACO_PHASE_CALIBRATION_RESOLVED
    | FLAG_HACO_STATE_LATCHED
    | FLAG_HACO_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 242 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HACO_EMITTERS: u32 = 1;
pub const MAX_HACO_EMITTERS: u32 = 1024;
pub const MIN_HACO_BEAM_STEERING_ACCURACY_URAD: u32 = 1;
pub const MAX_HACO_BEAM_STEERING_ACCURACY_URAD: u32 = 1000;
pub const MIN_HACO_PHASE_COHERENCE_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HACO_PHASE_COHERENCE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HACO_SIDELOBE_SUPPRESSION_DB_SCALED_100: u32 = 1000; // 10.00 dB
pub const MAX_HACO_SIDELOBE_SUPPRESSION_DB_SCALED_100: u32 = 5000; // 50.00 dB
pub const MIN_HACO_WAVEFRONT_PISTON_ERROR_NM: u32 = 1;
pub const MAX_HACO_WAVEFRONT_PISTON_ERROR_NM: u32 = 500;
pub const MIN_HACO_SYNTHETIC_APERTURE_GAIN_SCALED_100: u32 = 100; // 1.00x
pub const MAX_HACO_SYNTHETIC_APERTURE_GAIN_SCALED_100: u32 = 10000; // 100.00x
pub const MIN_HACO_TRACKING_AVAILABILITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HACO_TRACKING_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HACO_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single coherent optical phased array emitter element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacoEmitterCalibrationEntry {
    pub emitter_id: u32,
    pub optical_phase_offset_mrad: u32,
    pub emission_wavelength_nm: u32,
    pub thermal_phase_drift_mrad: u32,
}

/// Telemetry entry for beam steering accuracy, phase coherence, and wavefront piston error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacoPhaseCalibrationTelemetryEntry {
    pub emitter_id: u32,
    pub beam_steering_accuracy_urad: u32,
    pub phase_coherence_permille: u32,
    pub wavefront_piston_error_nm: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 242 HACO CV-OPA Mesh Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacoDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_emitters_count: u32,
    pub mean_beam_steering_accuracy_urad: u32,
    pub mean_phase_coherence_permille: u32,
    pub mean_sidelobe_suppression_db_scaled_100: u32,
    pub mean_wavefront_piston_error_nm: u32,
    pub mean_synthetic_aperture_gain_scaled_100: u32,
    pub mean_mesh_tracking_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub emitter_array_merkle_root: [u8; 32],
    pub phase_calibration_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HacoDescriptor>() == HACO_CV_OPA_MESH_WIRE_LEN);

impl HacoDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HACO_CV_OPA_MESH_WIRE_LEN] {
        let mut bytes = [0u8; HACO_CV_OPA_MESH_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_emitters_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_beam_steering_accuracy_urad.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_phase_coherence_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_sidelobe_suppression_db_scaled_100.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_wavefront_piston_error_nm.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_synthetic_aperture_gain_scaled_100.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_mesh_tracking_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.emitter_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.phase_calibration_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_haco_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HACO_CV_OPA_MESH_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HacoCvOpaMeshError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HACO_CV_OPA_MESH_MAGIC {
            return Err(HacoCvOpaMeshError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HACO_CV_OPA_MESH_VERSION {
            return Err(HacoCvOpaMeshError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HACO_STAGES {
            return Err(HacoCvOpaMeshError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK
            ..=PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH)
            .contains(&profile_id)
        {
            return Err(HacoCvOpaMeshError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_emitters_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HACO_EMITTERS..=MAX_HACO_EMITTERS).contains(&evaluated_emitters_count) {
            return Err(HacoCvOpaMeshError::EmittersOutOfBounds {
                count: evaluated_emitters_count,
            });
        }

        let mean_beam_steering_accuracy_urad =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HACO_BEAM_STEERING_ACCURACY_URAD..=MAX_HACO_BEAM_STEERING_ACCURACY_URAD)
            .contains(&mean_beam_steering_accuracy_urad)
        {
            return Err(HacoCvOpaMeshError::BeamSteeringAccuracyOutOfBounds {
                accuracy_urad: mean_beam_steering_accuracy_urad,
            });
        }

        let mean_phase_coherence_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HACO_PHASE_COHERENCE_PERMILLE..=MAX_HACO_PHASE_COHERENCE_PERMILLE)
            .contains(&mean_phase_coherence_permille)
        {
            return Err(HacoCvOpaMeshError::PhaseCoherenceOutOfBounds {
                coherence_permille: mean_phase_coherence_permille,
            });
        }

        let mean_sidelobe_suppression_db_scaled_100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HACO_SIDELOBE_SUPPRESSION_DB_SCALED_100
            ..=MAX_HACO_SIDELOBE_SUPPRESSION_DB_SCALED_100)
            .contains(&mean_sidelobe_suppression_db_scaled_100)
        {
            return Err(HacoCvOpaMeshError::SidelobeSuppressionOutOfBounds {
                suppression_scaled_100: mean_sidelobe_suppression_db_scaled_100,
            });
        }

        let mean_wavefront_piston_error_nm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HACO_WAVEFRONT_PISTON_ERROR_NM..=MAX_HACO_WAVEFRONT_PISTON_ERROR_NM)
            .contains(&mean_wavefront_piston_error_nm)
        {
            return Err(HacoCvOpaMeshError::WavefrontPistonErrorOutOfBounds {
                piston_error_nm: mean_wavefront_piston_error_nm,
            });
        }

        let mean_synthetic_aperture_gain_scaled_100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HACO_SYNTHETIC_APERTURE_GAIN_SCALED_100
            ..=MAX_HACO_SYNTHETIC_APERTURE_GAIN_SCALED_100)
            .contains(&mean_synthetic_aperture_gain_scaled_100)
        {
            return Err(HacoCvOpaMeshError::SyntheticApertureGainOutOfBounds {
                gain_scaled_100: mean_synthetic_aperture_gain_scaled_100,
            });
        }

        let mean_mesh_tracking_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HACO_TRACKING_AVAILABILITY_PERMILLE..=MAX_HACO_TRACKING_AVAILABILITY_PERMILLE)
            .contains(&mean_mesh_tracking_availability_permille)
        {
            return Err(HacoCvOpaMeshError::TrackingAvailabilityOutOfBounds {
                availability_permille: mean_mesh_tracking_availability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HACO_LATENCY_NS {
            return Err(HacoCvOpaMeshError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HacoCvOpaMeshError::EndpointIdentityCollision);
        }

        let mut emitter_array_merkle_root = [0u8; 32];
        emitter_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut phase_calibration_digest = [0u8; 32];
        phase_calibration_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_emitters_count,
            mean_beam_steering_accuracy_urad,
            mean_phase_coherence_permille,
            mean_sidelobe_suppression_db_scaled_100,
            mean_wavefront_piston_error_nm,
            mean_synthetic_aperture_gain_scaled_100,
            mean_mesh_tracking_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            emitter_array_merkle_root,
            phase_calibration_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HacoCvOpaMeshError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 242 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HacoCvOpaMeshError {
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
    EmittersOutOfBounds {
        count: u32,
    },
    BeamSteeringAccuracyOutOfBounds {
        accuracy_urad: u32,
    },
    PhaseCoherenceOutOfBounds {
        coherence_permille: u32,
    },
    SidelobeSuppressionOutOfBounds {
        suppression_scaled_100: u32,
    },
    WavefrontPistonErrorOutOfBounds {
        piston_error_nm: u32,
    },
    SyntheticApertureGainOutOfBounds {
        gain_scaled_100: u32,
    },
    TrackingAvailabilityOutOfBounds {
        availability_permille: u32,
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

impl fmt::Display for HacoCvOpaMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HACO magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HACO version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HACO flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HACO profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Emitter calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Phase calibration telemetry entries cannot be empty")
            }
            Self::EmittersOutOfBounds { count } => {
                write!(f, "Emitter count out of bounds: {}", count)
            }
            Self::BeamSteeringAccuracyOutOfBounds { accuracy_urad } => {
                write!(
                    f,
                    "Beam steering accuracy out of bounds: {} urad",
                    accuracy_urad
                )
            }
            Self::PhaseCoherenceOutOfBounds { coherence_permille } => {
                write!(
                    f,
                    "Phase coherence out of bounds: {} permille",
                    coherence_permille
                )
            }
            Self::SidelobeSuppressionOutOfBounds {
                suppression_scaled_100,
            } => {
                write!(
                    f,
                    "Sidelobe suppression out of bounds: {} (scaled x100 dB)",
                    suppression_scaled_100
                )
            }
            Self::WavefrontPistonErrorOutOfBounds { piston_error_nm } => {
                write!(
                    f,
                    "Wavefront piston error out of bounds: {} nm",
                    piston_error_nm
                )
            }
            Self::SyntheticApertureGainOutOfBounds { gain_scaled_100 } => {
                write!(
                    f,
                    "Synthetic aperture gain out of bounds: {} (scaled x100)",
                    gain_scaled_100
                )
            }
            Self::TrackingAvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Tracking availability out of bounds: {} permille",
                    availability_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Entry count mismatch: cal={}, telem={}",
                    calibration_count, telemetry_count
                )
            }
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
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for HacoCvOpaMeshError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_haco_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HACO_CV_OPA_MESH_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HACO_CV_OPA_MESH_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_haco_merkle_root(entries: &[HacoEmitterCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.emitter_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.optical_phase_offset_mrad.to_le_bytes());
            buf[8..12].copy_from_slice(&e.emission_wavelength_nm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.thermal_phase_drift_mrad.to_le_bytes());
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

pub fn make_test_haco_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xFB;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 242 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 242 HACO CV-OPA Mesh Fabric Engine.
pub struct HacoCvOpaMeshEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_emitters: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    emitter_array_merkle_root: [u8; 32],
    phase_calibration_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_beam_steering_accuracy_urad: u32,
    pub mean_phase_coherence_permille: u32,
    pub mean_sidelobe_suppression_db_scaled_100: u32,
    pub mean_wavefront_piston_error_nm: u32,
    pub mean_synthetic_aperture_gain_scaled_100: u32,
    pub mean_mesh_tracking_availability_permille: u32,
}

impl HacoCvOpaMeshEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_emitters: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            emitter_array_merkle_root: [0u8; 32],
            phase_calibration_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_beam_steering_accuracy_urad: 0,
            mean_phase_coherence_permille: 0,
            mean_sidelobe_suppression_db_scaled_100: 0,
            mean_wavefront_piston_error_nm: 0,
            mean_synthetic_aperture_gain_scaled_100: 0,
            mean_mesh_tracking_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize optical phased array emitter calibration, phase offsets, and wavelengths.
    pub fn initialize_emitter_array_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HacoEmitterCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HacoCvOpaMeshError> {
        if !(PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK
            ..=PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH)
            .contains(&profile_id)
        {
            return Err(HacoCvOpaMeshError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HacoCvOpaMeshError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HACO_EMITTERS..=MAX_HACO_EMITTERS).contains(&count) {
            return Err(HacoCvOpaMeshError::EmittersOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HacoCvOpaMeshError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_emitters = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set sidelobe suppression, synthetic aperture gain, and tracking availability based on profile
        match profile_id {
            PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK => {
                self.mean_sidelobe_suppression_db_scaled_100 = 2850; // 28.50 dB
                self.mean_synthetic_aperture_gain_scaled_100 = 1200; // 12.00x
                self.mean_mesh_tracking_availability_permille = 985; // 98.5%
            }
            PROFILE_HAPS_HIGH_ALTITUDE_COHERENT_BEAM_STEERING => {
                self.mean_sidelobe_suppression_db_scaled_100 = 3200; // 32.00 dB
                self.mean_synthetic_aperture_gain_scaled_100 = 1800; // 18.00x
                self.mean_mesh_tracking_availability_permille = 992; // 99.2%
            }
            PROFILE_GEO_SYNCHRONOUS_OPTICAL_EMITTER_ARRAY => {
                self.mean_sidelobe_suppression_db_scaled_100 = 3600; // 36.00 dB
                self.mean_synthetic_aperture_gain_scaled_100 = 3500; // 35.00x
                self.mean_mesh_tracking_availability_permille = 996; // 99.6%
            }
            PROFILE_MULTI_PLATFORM_DISTRIBUTED_SYNTHETIC_MESH => {
                self.mean_sidelobe_suppression_db_scaled_100 = 4200; // 42.00 dB
                self.mean_synthetic_aperture_gain_scaled_100 = 5000; // 50.00x
                self.mean_mesh_tracking_availability_permille = 999; // 99.9%
            }
            _ => {
                self.mean_sidelobe_suppression_db_scaled_100 = 2000;
                self.mean_synthetic_aperture_gain_scaled_100 = 500;
                self.mean_mesh_tracking_availability_permille = 950;
            }
        }

        let root = compute_haco_merkle_root(entries);
        self.emitter_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_HACO_EMITTER_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce phase calibration telemetry, beam steering accuracy, phase coherence, and piston error.
    pub fn resolve_phase_calibration_telemetry(
        &mut self,
        telemetry: &[HacoPhaseCalibrationTelemetryEntry],
    ) -> Result<[u8; 32], HacoCvOpaMeshError> {
        if (self.lifecycle_flags & FLAG_HACO_EMITTER_ARRAY_INITIALIZED) == 0 {
            return Err(HacoCvOpaMeshError::InvalidLifecycleOrder {
                required: FLAG_HACO_EMITTER_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HacoCvOpaMeshError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_emitters {
            return Err(HacoCvOpaMeshError::MismatchedEntryCount {
                calibration_count: self.evaluated_emitters as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_acc = 0u64;
        let mut sum_coh = 0u64;
        let mut sum_piston = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.emitter_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.beam_steering_accuracy_urad.to_le_bytes());
            buf[8..12].copy_from_slice(&t.phase_coherence_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.wavefront_piston_error_nm.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_acc += t.beam_steering_accuracy_urad as u64;
            sum_coh += t.phase_coherence_permille as u64;
            sum_piston += t.wavefront_piston_error_nm as u64;
        }

        let n = telemetry.len() as u64;
        let avg_acc = (sum_acc / n) as u32;
        let avg_coh = (sum_coh / n) as u32;
        let avg_piston = (sum_piston / n) as u32;

        self.mean_beam_steering_accuracy_urad = avg_acc.clamp(
            MIN_HACO_BEAM_STEERING_ACCURACY_URAD,
            MAX_HACO_BEAM_STEERING_ACCURACY_URAD,
        );
        self.mean_phase_coherence_permille = avg_coh.clamp(
            MIN_HACO_PHASE_COHERENCE_PERMILLE,
            MAX_HACO_PHASE_COHERENCE_PERMILLE,
        );
        self.mean_wavefront_piston_error_nm = avg_piston.clamp(
            MIN_HACO_WAVEFRONT_PISTON_ERROR_NM,
            MAX_HACO_WAVEFRONT_PISTON_ERROR_NM,
        );

        let digest = blake3_hash(&telem_bytes);
        self.phase_calibration_digest = digest;
        self.lifecycle_flags |= FLAG_HACO_PHASE_CALIBRATION_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HacoDescriptor, [u8; HACO_CV_OPA_MESH_WIRE_LEN]), HacoCvOpaMeshError> {
        if (self.lifecycle_flags & FLAG_HACO_PHASE_CALIBRATION_RESOLVED) == 0 {
            return Err(HacoCvOpaMeshError::InvalidLifecycleOrder {
                required: FLAG_HACO_PHASE_CALIBRATION_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HacoCvOpaMeshError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HACO_LATENCY_NS {
            return Err(HacoCvOpaMeshError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HACO_STATE_LATCHED | FLAG_HACO_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and phase coherence
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.emitter_array_merkle_root);
        state_buf[36..68].copy_from_slice(&self.phase_calibration_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_phase_coherence_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HacoDescriptor {
            magic: HACO_CV_OPA_MESH_MAGIC,
            version: HACO_CV_OPA_MESH_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_emitters_count: self.evaluated_emitters,
            mean_beam_steering_accuracy_urad: self.mean_beam_steering_accuracy_urad,
            mean_phase_coherence_permille: self.mean_phase_coherence_permille,
            mean_sidelobe_suppression_db_scaled_100: self.mean_sidelobe_suppression_db_scaled_100,
            mean_wavefront_piston_error_nm: self.mean_wavefront_piston_error_nm,
            mean_synthetic_aperture_gain_scaled_100: self.mean_synthetic_aperture_gain_scaled_100,
            mean_mesh_tracking_availability_permille: self.mean_mesh_tracking_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            emitter_array_merkle_root: self.emitter_array_merkle_root,
            phase_calibration_digest: self.phase_calibration_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_haco_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HacoEmitterCalibrationEntry],
        telemetry: &[HacoPhaseCalibrationTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HacoDescriptor, [u8; HACO_CV_OPA_MESH_WIRE_LEN]), HacoCvOpaMeshError> {
        let t0 = Instant::now();
        self.initialize_emitter_array_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_phase_calibration_telemetry(telemetry)?;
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
    fn test_stage242_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<HacoDescriptor>(),
            HACO_CV_OPA_MESH_WIRE_LEN,
            "HacoDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage242_merkle_root_single_and_odd() {
        let single = vec![HacoEmitterCalibrationEntry {
            emitter_id: 1,
            optical_phase_offset_mrad: 120,
            emission_wavelength_nm: 1550,
            thermal_phase_drift_mrad: 5,
        }];
        let r1 = compute_haco_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            HacoEmitterCalibrationEntry {
                emitter_id: 1,
                optical_phase_offset_mrad: 120,
                emission_wavelength_nm: 1550,
                thermal_phase_drift_mrad: 5,
            },
            HacoEmitterCalibrationEntry {
                emitter_id: 2,
                optical_phase_offset_mrad: 125,
                emission_wavelength_nm: 1551,
                thermal_phase_drift_mrad: 6,
            },
            HacoEmitterCalibrationEntry {
                emitter_id: 3,
                optical_phase_offset_mrad: 130,
                emission_wavelength_nm: 1552,
                thermal_phase_drift_mrad: 7,
            },
        ];
        let r_odd = compute_haco_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage242_lifecycle_and_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let tx = make_test_haco_node(0x11);
        let rx = make_test_haco_node(0x12);

        let cal = vec![
            HacoEmitterCalibrationEntry {
                emitter_id: 1,
                optical_phase_offset_mrad: 120,
                emission_wavelength_nm: 1550,
                thermal_phase_drift_mrad: 5,
            },
            HacoEmitterCalibrationEntry {
                emitter_id: 2,
                optical_phase_offset_mrad: 125,
                emission_wavelength_nm: 1551,
                thermal_phase_drift_mrad: 6,
            },
        ];

        let telem = vec![
            HacoPhaseCalibrationTelemetryEntry {
                emitter_id: 1,
                beam_steering_accuracy_urad: 15,
                phase_coherence_permille: 985,
                wavefront_piston_error_nm: 12,
            },
            HacoPhaseCalibrationTelemetryEntry {
                emitter_id: 2,
                beam_steering_accuracy_urad: 18,
                phase_coherence_permille: 980,
                wavefront_piston_error_nm: 14,
            },
        ];

        let mut engine = HacoCvOpaMeshEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_haco_lifecycle(
                PROFILE_LEO_SYNTHETIC_APERTURE_OPA_DOWNLINK,
                &cal,
                &telem,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle failed");

        assert_eq!(desc.magic, HACO_CV_OPA_MESH_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_emitters_count, 2);

        let parsed =
            HacoDescriptor::from_wire_bytes(&wire, &auth_key).expect("Parsing wire bytes failed");
        assert_eq!(parsed, desc);

        // Tamper test
        let mut tampered = wire;
        tampered[24] ^= 0xFF;
        let err = HacoDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(err.is_err());
    }
}
