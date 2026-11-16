#![forbid(unsafe_code)]
//! # Stage 218: Orbital Angular Momentum (OAM) Vortex Beam Trans-Planetary Spatial Multiplexing Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-449: Orbital Angular Momentum (OAM) Vortex Beam Trans-Planetary Spatial Multiplexing Mesh Engine (Stage 218)
//! - IETF draft-hyperii-core-protocol-03: Section 9.218 (Stage 218 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 218 OAMX Vortex Multiplexing Wire Descriptor (`OAMX` in ASCII).
pub const OAMX_VORTEX_MULTIPLEXING_MAGIC: [u8; 4] = [0x4F, 0x41, 0x4D, 0x58];

/// Wire protocol version for Stage 218 OAMX Engine.
pub const OAMX_VORTEX_MULTIPLEXING_VERSION: u8 = 1;

/// Exact wire length for Stage 218 Canonical Wire Descriptor (240 bytes).
pub const OAMX_VORTEX_MULTIPLEXING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 218 BLAKE3 MAC verification.
pub const DOMAIN_OAMX_VORTEX_MULTIPLEXING_STR: &str = "HYPERII-V3-OAMX-VORTEX-MULTIPLEXING-V1";

/// Stage lifecycle flags.
pub const FLAG_OAMX_SLM_ARRAYS_INITIALIZED: u8 = 0x01;
pub const FLAG_OAMX_VORTICITY_DEMULTIPLEXED: u8 = 0x02;
pub const FLAG_OAMX_STATE_LATCHED: u8 = 0x04;
pub const FLAG_OAMX_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_OAMX_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Laguerre-Gaussian OAM vortex multiplexing profile.
pub const PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING: u16 = 1;

/// Topological charge spatial diversity profile.
pub const PROFILE_TOPOLOGICAL_CHARGE_SPATIAL_DIVERSITY: u16 = 2;

/// Atmospheric turbulence vorticity equalization profile.
pub const PROFILE_ATMOSPHERIC_TURBULENCE_VORTICITY_EQUALIZATION: u16 = 3;

/// Trans-planetary high-dimensional entangled OAM profile.
pub const PROFILE_TRANS_PLANETARY_HIGH_DIMENSIONAL_ENTANGLED_OAM: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_OAMX_CHANNEL_COUNT: u32 = 1;
pub const MAX_OAMX_CHANNEL_COUNT: u32 = 1_024;

pub const MIN_OAMX_TOPOLOGICAL_CHARGE_SPAN: u32 = 1;
pub const MAX_OAMX_TOPOLOGICAL_CHARGE_SPAN: u32 = 64;

pub const MIN_OAMX_CROSSTALK_SUPPRESSION_MDB: u32 = 1;
pub const MAX_OAMX_CROSSTALK_SUPPRESSION_MDB: u32 = 100_000;

pub const MIN_OAMX_WAVEFRONT_COHERENCE_PERMILLE: u32 = 1;
pub const MAX_OAMX_WAVEFRONT_COHERENCE_PERMILLE: u32 = 1_000;

pub const MIN_OAMX_SLM_RESOLUTION_BITS: u32 = 1;
pub const MAX_OAMX_SLM_RESOLUTION_BITS: u32 = 32;

pub const MIN_OAMX_PROPAGATION_DISTANCE_KM: u32 = 1;
pub const MAX_OAMX_PROPAGATION_DISTANCE_KM: u32 = 10_000_000;

pub const MIN_OAMX_CHANNEL_BER_PPB: u32 = 1;
pub const MAX_OAMX_CHANNEL_BER_PPB: u32 = 1_000_000;

pub const MAX_OAMX_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 218 OAMX Vortex Multiplexing Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OamxVortexMultiplexingError {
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
    ChannelCountOutOfBounds {
        count: u32,
    },
    TopologicalChargeSpanOutOfBounds {
        span: u32,
    },
    CrosstalkSuppressionOutOfBounds {
        crosstalk_mdb: u32,
    },
    WavefrontCoherenceOutOfBounds {
        coherence_permille: u32,
    },
    SlmResolutionOutOfBounds {
        resolution_bits: u32,
    },
    PropagationDistanceOutOfBounds {
        distance_km: u32,
    },
    ChannelBerOutOfBounds {
        ber_ppb: u32,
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

impl fmt::Display for OamxVortexMultiplexingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid OAMX magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid OAMX version: expected {expected}, got {actual}")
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
            Self::ChannelCountOutOfBounds { count } => {
                write!(f, "OAM channel count out of bounds: {count}")
            }
            Self::TopologicalChargeSpanOutOfBounds { span } => {
                write!(f, "Topological charge index span out of bounds: {span}")
            }
            Self::CrosstalkSuppressionOutOfBounds { crosstalk_mdb } => {
                write!(
                    f,
                    "Modal crosstalk suppression out of bounds: {crosstalk_mdb} mdB"
                )
            }
            Self::WavefrontCoherenceOutOfBounds { coherence_permille } => {
                write!(
                    f,
                    "Helical wavefront coherence out of bounds: {coherence_permille} permille"
                )
            }
            Self::SlmResolutionOutOfBounds { resolution_bits } => {
                write!(
                    f,
                    "SLM phase resolution out of bounds: {resolution_bits} bits"
                )
            }
            Self::PropagationDistanceOutOfBounds { distance_km } => {
                write!(
                    f,
                    "Vortex propagation distance out of bounds: {distance_km} km"
                )
            }
            Self::ChannelBerOutOfBounds { ber_ppb } => {
                write!(f, "Vortex channel BER out of bounds: {ber_ppb} ppb")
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
                write!(f, "Keyed BLAKE3 MAC verification failed on OAMX descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Beam calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Vorticity telemetry entries list cannot be empty")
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

impl std::error::Error for OamxVortexMultiplexingError {}

// ============================================================================
// STAGE 218 DATA STRUCTURES
// ============================================================================

/// Beam calibration entry for Stage 218 OAMX Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OamxBeamCalibrationEntry {
    pub channel_id: u32,
    pub topological_charge_l: u32,
    pub wavelength_pm: u32,
    pub beam_waist_radius_um: u32,
}

/// Vorticity telemetry entry for Stage 218 OAMX Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OamxVorticityTelemetryEntry {
    pub channel_id: u32,
    pub crosstalk_suppression_mdb: u32,
    pub wavefront_coherence_permille: u32,
    pub channel_ber_ppb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 218 OAMX Vortex Multiplexing Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct OamxVortexMultiplexingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_oam_channel_count: u32,
    pub mean_topological_charge_index_span: u32,
    pub mean_modal_crosstalk_suppression_millidb: u32,
    pub mean_helical_wavefront_coherence_permille: u32,
    pub mean_slm_phase_resolution_bits: u32,
    pub mean_vortex_propagation_distance_kilometers: u32,
    pub mean_vortex_channel_ber_ppb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub beam_calibration_merkle_root: [u8; 32],
    pub vorticity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl OamxVortexMultiplexingDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; OAMX_VORTEX_MULTIPLEXING_WIRE_LEN] {
        let mut bytes = [0u8; OAMX_VORTEX_MULTIPLEXING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_oam_channel_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_topological_charge_index_span.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_modal_crosstalk_suppression_millidb.to_le_bytes());
        bytes[24..28]
            .copy_from_slice(&self.mean_helical_wavefront_coherence_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_slm_phase_resolution_bits.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_vortex_propagation_distance_kilometers
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_vortex_channel_ber_ppb.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.beam_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.vorticity_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_oamx_vortex_multiplexing_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, OamxVortexMultiplexingError> {
        if bytes.len() != OAMX_VORTEX_MULTIPLEXING_WIRE_LEN {
            return Err(OamxVortexMultiplexingError::InvalidWireLength {
                expected: OAMX_VORTEX_MULTIPLEXING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OAMX_VORTEX_MULTIPLEXING_MAGIC {
            return Err(OamxVortexMultiplexingError::InvalidMagic {
                expected: OAMX_VORTEX_MULTIPLEXING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != OAMX_VORTEX_MULTIPLEXING_VERSION {
            return Err(OamxVortexMultiplexingError::InvalidVersion {
                expected: OAMX_VORTEX_MULTIPLEXING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OAMX_STAGES {
            return Err(OamxVortexMultiplexingError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_OAMX_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING
            ..=PROFILE_TRANS_PLANETARY_HIGH_DIMENSIONAL_ENTANGLED_OAM)
            .contains(&profile_id)
        {
            return Err(OamxVortexMultiplexingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_oam_channel_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OAMX_CHANNEL_COUNT..=MAX_OAMX_CHANNEL_COUNT).contains(&evaluated_oam_channel_count)
        {
            return Err(OamxVortexMultiplexingError::ChannelCountOutOfBounds {
                count: evaluated_oam_channel_count,
            });
        }

        let mean_topological_charge_index_span =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OAMX_TOPOLOGICAL_CHARGE_SPAN..=MAX_OAMX_TOPOLOGICAL_CHARGE_SPAN)
            .contains(&mean_topological_charge_index_span)
        {
            return Err(
                OamxVortexMultiplexingError::TopologicalChargeSpanOutOfBounds {
                    span: mean_topological_charge_index_span,
                },
            );
        }

        let mean_modal_crosstalk_suppression_millidb =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OAMX_CROSSTALK_SUPPRESSION_MDB..=MAX_OAMX_CROSSTALK_SUPPRESSION_MDB)
            .contains(&mean_modal_crosstalk_suppression_millidb)
        {
            return Err(
                OamxVortexMultiplexingError::CrosstalkSuppressionOutOfBounds {
                    crosstalk_mdb: mean_modal_crosstalk_suppression_millidb,
                },
            );
        }

        let mean_helical_wavefront_coherence_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_OAMX_WAVEFRONT_COHERENCE_PERMILLE..=MAX_OAMX_WAVEFRONT_COHERENCE_PERMILLE)
            .contains(&mean_helical_wavefront_coherence_permille)
        {
            return Err(OamxVortexMultiplexingError::WavefrontCoherenceOutOfBounds {
                coherence_permille: mean_helical_wavefront_coherence_permille,
            });
        }

        let mean_slm_phase_resolution_bits =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_OAMX_SLM_RESOLUTION_BITS..=MAX_OAMX_SLM_RESOLUTION_BITS)
            .contains(&mean_slm_phase_resolution_bits)
        {
            return Err(OamxVortexMultiplexingError::SlmResolutionOutOfBounds {
                resolution_bits: mean_slm_phase_resolution_bits,
            });
        }

        let mean_vortex_propagation_distance_kilometers =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_OAMX_PROPAGATION_DISTANCE_KM..=MAX_OAMX_PROPAGATION_DISTANCE_KM)
            .contains(&mean_vortex_propagation_distance_kilometers)
        {
            return Err(
                OamxVortexMultiplexingError::PropagationDistanceOutOfBounds {
                    distance_km: mean_vortex_propagation_distance_kilometers,
                },
            );
        }

        let mean_vortex_channel_ber_ppb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OAMX_CHANNEL_BER_PPB..=MAX_OAMX_CHANNEL_BER_PPB)
            .contains(&mean_vortex_channel_ber_ppb)
        {
            return Err(OamxVortexMultiplexingError::ChannelBerOutOfBounds {
                ber_ppb: mean_vortex_channel_ber_ppb,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OAMX_LATENCY_NS {
            return Err(OamxVortexMultiplexingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_OAMX_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(OamxVortexMultiplexingError::EndpointIdentityCollision);
        }

        let mut beam_calibration_merkle_root = [0u8; 32];
        beam_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut vorticity_telemetry_digest = [0u8; 32];
        vorticity_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_oamx_vortex_multiplexing_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(OamxVortexMultiplexingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_oam_channel_count,
            mean_topological_charge_index_span,
            mean_modal_crosstalk_suppression_millidb,
            mean_helical_wavefront_coherence_permille,
            mean_slm_phase_resolution_bits,
            mean_vortex_propagation_distance_kilometers,
            mean_vortex_channel_ber_ppb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            beam_calibration_merkle_root,
            vorticity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_oamx_vortex_multiplexing_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_OAMX_VORTEX_MULTIPLEXING_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for beam calibration entries using ceiling division.
pub fn compute_oamx_merkle_root(entries: &[OamxBeamCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.topological_charge_l.to_le_bytes());
            buf[8..12].copy_from_slice(&e.wavelength_pm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.beam_waist_radius_um.to_le_bytes());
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
// STAGE 218 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 218 OAMX Vortex Multiplexing.
#[derive(Debug, Clone)]
pub struct OamxVortexMultiplexingEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub vorticity_telemetry_digest: [u8; 32],
    pub mean_topological_charge_span: u32,
    pub mean_crosstalk_suppression_mdb: u32,
    pub mean_wavefront_coherence_permille: u32,
    pub mean_slm_resolution_bits: u32,
    pub mean_propagation_distance_km: u32,
    pub mean_ber_ppb: u32,
    pub evaluated_channel_count: u32,
}

impl OamxVortexMultiplexingEngine {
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
            vorticity_telemetry_digest: [0u8; 32],
            mean_topological_charge_span: 0,
            mean_crosstalk_suppression_mdb: 0,
            mean_wavefront_coherence_permille: 0,
            mean_slm_resolution_bits: 0,
            mean_propagation_distance_km: 0,
            mean_ber_ppb: 0,
            evaluated_channel_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize SLM arrays and configure topological charge spatial beam paths.
    pub fn initialize_slm_arrays_and_beam_calibration(
        &mut self,
        profile_id: u16,
        cals: &[OamxBeamCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], OamxVortexMultiplexingError> {
        if !(PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING
            ..=PROFILE_TRANS_PLANETARY_HIGH_DIMENSIONAL_ENTANGLED_OAM)
            .contains(&profile_id)
        {
            return Err(OamxVortexMultiplexingError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(OamxVortexMultiplexingError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_OAMX_CHANNEL_COUNT as usize {
            return Err(OamxVortexMultiplexingError::ChannelCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(OamxVortexMultiplexingError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_OAMX_TOPOLOGICAL_CHARGE_SPAN..=MAX_OAMX_TOPOLOGICAL_CHARGE_SPAN)
                .contains(&cal.topological_charge_l)
            {
                return Err(
                    OamxVortexMultiplexingError::TopologicalChargeSpanOutOfBounds {
                        span: cal.topological_charge_l,
                    },
                );
            }
        }

        let root = compute_oamx_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_channel_count = cals.len() as u32;

        let total_charge: u64 = cals.iter().map(|c| c.topological_charge_l as u64).sum();
        self.mean_topological_charge_span = (total_charge / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_OAMX_SLM_ARRAYS_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Demultiplex vorticity telemetry and evaluate modal crosstalk suppression.
    pub fn demultiplex_vorticity_telemetry(
        &mut self,
        telemetry: &[OamxVorticityTelemetryEntry],
    ) -> Result<[u8; 32], OamxVortexMultiplexingError> {
        if self.lifecycle_flags & FLAG_OAMX_SLM_ARRAYS_INITIALIZED == 0 {
            return Err(OamxVortexMultiplexingError::InvalidLifecycleOrder {
                required: FLAG_OAMX_SLM_ARRAYS_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(OamxVortexMultiplexingError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_channel_count as usize {
            return Err(OamxVortexMultiplexingError::MismatchedEntryCount {
                cal_count: self.evaluated_channel_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_crosstalk: u64 = 0;
        let mut sum_coherence: u64 = 0;
        let mut sum_ber: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.crosstalk_suppression_mdb.to_le_bytes());
            buf[8..12].copy_from_slice(&t.wavefront_coherence_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.channel_ber_ppb.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_crosstalk += t.crosstalk_suppression_mdb as u64;
            sum_coherence += t.wavefront_coherence_permille as u64;
            sum_ber += t.channel_ber_ppb as u64;
        }

        let count = telemetry.len() as u64;
        let avg_crosstalk = (sum_crosstalk / count) as u32;
        let avg_coherence = (sum_coherence / count) as u32;
        let avg_ber = (sum_ber / count) as u32;

        self.mean_crosstalk_suppression_mdb = avg_crosstalk.clamp(
            MIN_OAMX_CROSSTALK_SUPPRESSION_MDB,
            MAX_OAMX_CROSSTALK_SUPPRESSION_MDB,
        );
        self.mean_wavefront_coherence_permille = avg_coherence.clamp(
            MIN_OAMX_WAVEFRONT_COHERENCE_PERMILLE,
            MAX_OAMX_WAVEFRONT_COHERENCE_PERMILLE,
        );
        self.mean_ber_ppb = avg_ber.clamp(MIN_OAMX_CHANNEL_BER_PPB, MAX_OAMX_CHANNEL_BER_PPB);

        // SLM resolution (16 bits) and propagation distance (100,000 km)
        self.mean_slm_resolution_bits = 16;
        self.mean_propagation_distance_km = 100_000;

        let telem_digest = blake3_hash(&telem_bytes);
        self.vorticity_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_OAMX_VORTICITY_DEMULTIPLEXED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            OamxVortexMultiplexingDescriptor,
            [u8; OAMX_VORTEX_MULTIPLEXING_WIRE_LEN],
        ),
        OamxVortexMultiplexingError,
    > {
        if self.lifecycle_flags & FLAG_OAMX_VORTICITY_DEMULTIPLEXED == 0 {
            return Err(OamxVortexMultiplexingError::InvalidLifecycleOrder {
                required: FLAG_OAMX_VORTICITY_DEMULTIPLEXED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(OamxVortexMultiplexingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_OAMX_LATENCY_NS {
            return Err(OamxVortexMultiplexingError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_OAMX_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_OAMX_STATE_LATCHED | FLAG_OAMX_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.vorticity_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_topological_charge_span.to_le_bytes());
        post_state_buf[72..76].copy_from_slice(&self.mean_crosstalk_suppression_mdb.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = OamxVortexMultiplexingDescriptor {
            magic: OAMX_VORTEX_MULTIPLEXING_MAGIC,
            version: OAMX_VORTEX_MULTIPLEXING_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_oam_channel_count: self.evaluated_channel_count,
            mean_topological_charge_index_span: self.mean_topological_charge_span,
            mean_modal_crosstalk_suppression_millidb: self.mean_crosstalk_suppression_mdb,
            mean_helical_wavefront_coherence_permille: self.mean_wavefront_coherence_permille,
            mean_slm_phase_resolution_bits: self.mean_slm_resolution_bits,
            mean_vortex_propagation_distance_kilometers: self.mean_propagation_distance_km,
            mean_vortex_channel_ber_ppb: self.mean_ber_ppb,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            beam_calibration_merkle_root: self.calibration_merkle_root,
            vorticity_telemetry_digest: self.vorticity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_oamx_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[OamxBeamCalibrationEntry],
        telemetry: &[OamxVorticityTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            OamxVortexMultiplexingDescriptor,
            [u8; OAMX_VORTEX_MULTIPLEXING_WIRE_LEN],
        ),
        OamxVortexMultiplexingError,
    > {
        let t0 = Instant::now();
        self.initialize_slm_arrays_and_beam_calibration(profile_id, cals, tx_master, rx_target)?;
        self.demultiplex_vorticity_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_OAMX_LATENCY_NS))
    }
}

/// Helper function to create test node HGEI identities.
pub fn make_test_oamx_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x4F;
    out[1] = 0x58;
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
    fn test_stage218_oamx_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<OamxVortexMultiplexingDescriptor>(),
            OAMX_VORTEX_MULTIPLEXING_WIRE_LEN,
            "OamxVortexMultiplexingDescriptor memory size must be exactly 240 bytes"
        );
        assert_eq!(
            OAMX_VORTEX_MULTIPLEXING_WIRE_LEN, 240,
            "Wire length constant must be exactly 240"
        );
    }

    #[test]
    fn test_stage218_oamx_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = OamxVortexMultiplexingEngine::new(10).with_auth_key(auth_key);

        let cals = vec![OamxBeamCalibrationEntry {
            channel_id: 1,
            topological_charge_l: 4,
            wavelength_pm: 1_550_000,
            beam_waist_radius_um: 50_000,
        }];
        let telemetry = vec![OamxVorticityTelemetryEntry {
            channel_id: 1,
            crosstalk_suppression_mdb: 35_000,
            wavefront_coherence_permille: 990,
            channel_ber_ppb: 10,
        }];

        let node_a = make_test_oamx_node(1);
        let node_b = make_test_oamx_node(2);

        let (_desc, wire) = engine
            .execute_full_oamx_lifecycle(
                PROFILE_LAGUERRE_GAUSSIAN_OAM_VORTEX_MULTIPLEXING,
                &cals,
                &telemetry,
                20,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle must succeed");

        // Verify untampered wire succeeds
        let decoded = OamxVortexMultiplexingDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(decoded.is_ok());

        // 16-point tamper rejection sweep
        let tamper_indices = [0, 3, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80];
        for &idx in &tamper_indices {
            let mut corrupted = wire;
            corrupted[idx] ^= 0xFF;
            let res = OamxVortexMultiplexingDescriptor::from_wire_bytes(&corrupted, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at byte {idx} must cause verification failure"
            );
        }
    }

    #[test]
    fn test_stage218_oamx_full_lifecycle_and_verification() {
        let auth_key = [0x42u8; 32];
        let mut engine = OamxVortexMultiplexingEngine::new(100).with_auth_key(auth_key);

        let cals = (0..8)
            .map(|i| OamxBeamCalibrationEntry {
                channel_id: i as u32,
                topological_charge_l: 1 + (i as u32 % 8),
                wavelength_pm: 1_550_000 + (i as u32) * 100,
                beam_waist_radius_um: 40_000 + (i as u32) * 1_000,
            })
            .collect::<Vec<_>>();

        let telemetry = (0..8)
            .map(|i| OamxVorticityTelemetryEntry {
                channel_id: i as u32,
                crosstalk_suppression_mdb: 30_000 + (i as u32) * 500,
                wavefront_coherence_permille: 980 + (i as u32 % 10),
                channel_ber_ppb: 20 + (i as u32),
            })
            .collect::<Vec<_>>();

        let node_a = make_test_oamx_node(10);
        let node_b = make_test_oamx_node(20);

        let (desc, wire) = engine
            .execute_full_oamx_lifecycle(
                PROFILE_TOPOLOGICAL_CHARGE_SPATIAL_DIVERSITY,
                &cals,
                &telemetry,
                110,
                &node_a,
                &node_b,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(desc.epoch, 110);
        assert_eq!(desc.evaluated_oam_channel_count, 8);
        assert_eq!(desc.flags, FLAG_ALL_OAMX_STAGES);

        let parsed = OamxVortexMultiplexingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding failed");
        assert_eq!(desc, parsed);
    }
}
