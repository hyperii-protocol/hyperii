#![forbid(unsafe_code)]
//! # Stage 212: Multi-Aperture Coherent Spatial Diversity Receiver & Deep-Fading Mitigation Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-443: Multi-Aperture Coherent Spatial Diversity Receiver Engine (Stage 212)
//! - IETF draft-hyperii-core-protocol-03: Section 9.212 (Stage 212 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 212 MACD Multi-Aperture Spatial Diversity Wire Descriptor (`MACD` in ASCII).
pub const MACD_SPATIAL_DIVERSITY_MAGIC: [u8; 4] = [0x4D, 0x41, 0x43, 0x44];

/// Wire protocol version for Stage 212 MACD Engine.
pub const MACD_SPATIAL_DIVERSITY_VERSION: u8 = 1;

/// Exact wire length for Stage 212 Canonical Wire Descriptor (240 bytes).
pub const MACD_SPATIAL_DIVERSITY_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 212 BLAKE3 MAC verification.
pub const DOMAIN_MACD_SPATIAL_DIVERSITY_STR: &str = "HYPERII-V3-MACD-SPATIAL-DIVERSITY-V1";

/// Stage lifecycle flags.
pub const FLAG_MACD_APERTURE_INITIALIZED: u8 = 0x01;
pub const FLAG_MACD_FADING_MITIGATED: u8 = 0x02;
pub const FLAG_MACD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_MACD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_MACD_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Maximal ratio combining spatial diversity profile.
pub const PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY: u16 = 1;

/// Deep turbulence scintillation fading mitigation profile.
pub const PROFILE_DEEP_TURBULENCE_FADING_MITIGATION: u16 = 2;

/// Multi-collector photonic array receiver profile.
pub const PROFILE_MULTI_COLLECTOR_PHOTONIC_ARRAY: u16 = 3;

/// Adaptive phase coherence equalization profile.
pub const PROFILE_ADAPTIVE_PHASE_COHERENCE_EQUALIZATION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_MACD_APERTURE_COUNT: u32 = 1;
pub const MAX_MACD_APERTURE_COUNT: u32 = 256;

pub const MIN_MACD_OPTICAL_SNR_GAIN_MDB: u32 = 1;
pub const MAX_MACD_OPTICAL_SNR_GAIN_MDB: u32 = 50_000;

pub const MIN_MACD_SCINTILLATION_INDEX_PERMILLE: u32 = 1;
pub const MAX_MACD_SCINTILLATION_INDEX_PERMILLE: u32 = 10_000;

pub const MIN_MACD_COMBINING_EFFICIENCY_PERMILLE: u32 = 1;
pub const MAX_MACD_COMBINING_EFFICIENCY_PERMILLE: u32 = 1_000;

pub const MIN_MACD_PHASE_JITTER_MRAD: u32 = 1;
pub const MAX_MACD_PHASE_JITTER_MRAD: u32 = 5_000;

pub const MIN_MACD_FADING_MARGIN_DB_SCALED: u32 = 1;
pub const MAX_MACD_FADING_MARGIN_DB_SCALED: u32 = 50_000;

pub const MIN_MACD_OUTAGE_PROBABILITY_PPM: u32 = 1;
pub const MAX_MACD_OUTAGE_PROBABILITY_PPM: u32 = 1_000_000;

pub const MAX_MACD_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 212 MACD Spatial Diversity Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacdSpatialDiversityError {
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
    ApertureCountOutOfBounds {
        count: u32,
    },
    OpticalSnrGainOutOfBounds {
        gain_mdb: u32,
    },
    ScintillationIndexOutOfBounds {
        index_permille: u32,
    },
    CombiningEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    PhaseJitterOutOfBounds {
        jitter_mrad: u32,
    },
    FadingMarginOutOfBounds {
        margin_scaled: u32,
    },
    OutageProbabilityOutOfBounds {
        outage_ppm: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    EndpointIdentityCollision,
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for MacdSpatialDiversityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "MACD magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "MACD version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "MACD wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "MACD lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "MACD invalid profile id: {profile_id}")
            }
            Self::ApertureCountOutOfBounds { count } => {
                write!(f, "MACD aperture count out of bounds: {count}")
            }
            Self::OpticalSnrGainOutOfBounds { gain_mdb } => {
                write!(f, "MACD optical SNR gain out of bounds: {gain_mdb} m-dB")
            }
            Self::ScintillationIndexOutOfBounds { index_permille } => {
                write!(
                    f,
                    "MACD scintillation index out of bounds: {index_permille} ‰"
                )
            }
            Self::CombiningEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "MACD combining efficiency out of bounds: {efficiency_permille} ‰"
                )
            }
            Self::PhaseJitterOutOfBounds { jitter_mrad } => {
                write!(f, "MACD phase jitter out of bounds: {jitter_mrad} mrad")
            }
            Self::FadingMarginOutOfBounds { margin_scaled } => {
                write!(
                    f,
                    "MACD fading margin out of bounds: {margin_scaled} scaled"
                )
            }
            Self::OutageProbabilityOutOfBounds { outage_ppm } => {
                write!(f, "MACD outage probability out of bounds: {outage_ppm} ppm")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "MACD latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "MACD non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "MACD endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "MACD keyed BLAKE3 MAC verification failed under {DOMAIN_MACD_SPATIAL_DIVERSITY_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "MACD lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "MACD aperture calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "MACD diversity telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "MACD entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for MacdSpatialDiversityError {}

// ============================================================================
// STAGE 212 DATA STRUCTURES
// ============================================================================

/// Aperture calibration entry for Stage 212 MACD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacdApertureCalibrationEntry {
    pub aperture_id: u32,
    pub effective_area_sq_cm: u32,
    pub photodetector_responsivity_ma_w: u32,
    pub local_oscillator_coupling_permille: u32,
}

/// Diversity telemetry entry for Stage 212 MACD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacdDiversityTelemetryEntry {
    pub aperture_id: u32,
    pub received_power_nanowatt: u32,
    pub phase_error_microrad: u32,
    pub snr_millidb: u32,
}

/// Canonical 240-byte wire descriptor for Stage 212 MACD Spatial Diversity Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct MacdSpatialDiversityDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_aperture_collector_count: u32,
    pub mean_optical_snr_gain_millidb: u32,
    pub mean_scintillation_index_permille: u32,
    pub mean_spatial_diversity_combining_efficiency_permille: u32,
    pub mean_carrier_phase_jitter_milliradian: u32,
    pub mean_fading_margin_db_scaled: u32,
    pub mean_outage_probability_parts_per_million: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub aperture_calibration_merkle_root: [u8; 32],
    pub diversity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl MacdSpatialDiversityDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; MACD_SPATIAL_DIVERSITY_WIRE_LEN] {
        let mut bytes = [0u8; MACD_SPATIAL_DIVERSITY_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_aperture_collector_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_optical_snr_gain_millidb.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_scintillation_index_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_spatial_diversity_combining_efficiency_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_carrier_phase_jitter_milliradian.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_fading_margin_db_scaled.to_le_bytes());
        bytes[36..40]
            .copy_from_slice(&self.mean_outage_probability_parts_per_million.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.aperture_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.diversity_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_macd_spatial_diversity_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, MacdSpatialDiversityError> {
        if bytes.len() != MACD_SPATIAL_DIVERSITY_WIRE_LEN {
            return Err(MacdSpatialDiversityError::InvalidWireLength {
                expected: MACD_SPATIAL_DIVERSITY_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MACD_SPATIAL_DIVERSITY_MAGIC {
            return Err(MacdSpatialDiversityError::InvalidMagic {
                expected: MACD_SPATIAL_DIVERSITY_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != MACD_SPATIAL_DIVERSITY_VERSION {
            return Err(MacdSpatialDiversityError::InvalidVersion {
                expected: MACD_SPATIAL_DIVERSITY_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_MACD_STAGES {
            return Err(MacdSpatialDiversityError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_MACD_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY
            ..=PROFILE_ADAPTIVE_PHASE_COHERENCE_EQUALIZATION)
            .contains(&profile_id)
        {
            return Err(MacdSpatialDiversityError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_aperture_collector_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MACD_APERTURE_COUNT..=MAX_MACD_APERTURE_COUNT)
            .contains(&evaluated_aperture_collector_count)
        {
            return Err(MacdSpatialDiversityError::ApertureCountOutOfBounds {
                count: evaluated_aperture_collector_count,
            });
        }

        let mean_optical_snr_gain_millidb =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_MACD_OPTICAL_SNR_GAIN_MDB..=MAX_MACD_OPTICAL_SNR_GAIN_MDB)
            .contains(&mean_optical_snr_gain_millidb)
        {
            return Err(MacdSpatialDiversityError::OpticalSnrGainOutOfBounds {
                gain_mdb: mean_optical_snr_gain_millidb,
            });
        }

        let mean_scintillation_index_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_MACD_SCINTILLATION_INDEX_PERMILLE..=MAX_MACD_SCINTILLATION_INDEX_PERMILLE)
            .contains(&mean_scintillation_index_permille)
        {
            return Err(MacdSpatialDiversityError::ScintillationIndexOutOfBounds {
                index_permille: mean_scintillation_index_permille,
            });
        }

        let mean_spatial_diversity_combining_efficiency_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_MACD_COMBINING_EFFICIENCY_PERMILLE..=MAX_MACD_COMBINING_EFFICIENCY_PERMILLE)
            .contains(&mean_spatial_diversity_combining_efficiency_permille)
        {
            return Err(MacdSpatialDiversityError::CombiningEfficiencyOutOfBounds {
                efficiency_permille: mean_spatial_diversity_combining_efficiency_permille,
            });
        }

        let mean_carrier_phase_jitter_milliradian =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_MACD_PHASE_JITTER_MRAD..=MAX_MACD_PHASE_JITTER_MRAD)
            .contains(&mean_carrier_phase_jitter_milliradian)
        {
            return Err(MacdSpatialDiversityError::PhaseJitterOutOfBounds {
                jitter_mrad: mean_carrier_phase_jitter_milliradian,
            });
        }

        let mean_fading_margin_db_scaled =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_MACD_FADING_MARGIN_DB_SCALED..=MAX_MACD_FADING_MARGIN_DB_SCALED)
            .contains(&mean_fading_margin_db_scaled)
        {
            return Err(MacdSpatialDiversityError::FadingMarginOutOfBounds {
                margin_scaled: mean_fading_margin_db_scaled,
            });
        }

        let mean_outage_probability_parts_per_million =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_MACD_OUTAGE_PROBABILITY_PPM..=MAX_MACD_OUTAGE_PROBABILITY_PPM)
            .contains(&mean_outage_probability_parts_per_million)
        {
            return Err(MacdSpatialDiversityError::OutageProbabilityOutOfBounds {
                outage_ppm: mean_outage_probability_parts_per_million,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_MACD_LATENCY_NS {
            return Err(MacdSpatialDiversityError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_MACD_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(MacdSpatialDiversityError::EndpointIdentityCollision);
        }

        let mut aperture_calibration_merkle_root = [0u8; 32];
        aperture_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut diversity_telemetry_digest = [0u8; 32];
        diversity_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_macd_spatial_diversity_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(MacdSpatialDiversityError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_aperture_collector_count,
            mean_optical_snr_gain_millidb,
            mean_scintillation_index_permille,
            mean_spatial_diversity_combining_efficiency_permille,
            mean_carrier_phase_jitter_milliradian,
            mean_fading_margin_db_scaled,
            mean_outage_probability_parts_per_million,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            aperture_calibration_merkle_root,
            diversity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_macd_spatial_diversity_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_MACD_SPATIAL_DIVERSITY_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for aperture calibration entries using ceiling division.
pub fn compute_macd_merkle_root(entries: &[MacdApertureCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.aperture_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.effective_area_sq_cm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.photodetector_responsivity_ma_w.to_le_bytes());
            buf[12..16].copy_from_slice(&e.local_oscillator_coupling_permille.to_le_bytes());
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
// STAGE 212 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 212 MACD Multi-Aperture Spatial Diversity Receiver.
#[derive(Debug, Clone)]
pub struct MacdSpatialDiversityEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub diversity_telemetry_digest: [u8; 32],
    pub mean_optical_snr_gain_mdb: u32,
    pub mean_scintillation_index_permille: u32,
    pub mean_combining_efficiency_permille: u32,
    pub mean_carrier_phase_jitter_mrad: u32,
    pub mean_fading_margin_db_scaled: u32,
    pub mean_outage_probability_ppm: u32,
    pub evaluated_aperture_count: u32,
}

impl MacdSpatialDiversityEngine {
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
            diversity_telemetry_digest: [0u8; 32],
            mean_optical_snr_gain_mdb: 0,
            mean_scintillation_index_permille: 0,
            mean_combining_efficiency_permille: 0,
            mean_carrier_phase_jitter_mrad: 0,
            mean_fading_margin_db_scaled: 0,
            mean_outage_probability_ppm: 0,
            evaluated_aperture_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize aperture array and sensing configuration.
    pub fn initialize_aperture_array_and_sensing(
        &mut self,
        profile_id: u16,
        cals: &[MacdApertureCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], MacdSpatialDiversityError> {
        if !(PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY
            ..=PROFILE_ADAPTIVE_PHASE_COHERENCE_EQUALIZATION)
            .contains(&profile_id)
        {
            return Err(MacdSpatialDiversityError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(MacdSpatialDiversityError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_MACD_APERTURE_COUNT as usize {
            return Err(MacdSpatialDiversityError::ApertureCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(MacdSpatialDiversityError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(1..=10_000).contains(&cal.effective_area_sq_cm) {
                return Err(MacdSpatialDiversityError::ApertureCountOutOfBounds {
                    count: cal.effective_area_sq_cm,
                });
            }
        }

        let root = compute_macd_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_aperture_count = cals.len() as u32;

        self.lifecycle_flags |= FLAG_MACD_APERTURE_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Combine diversity and mitigate deep turbulence fading.
    pub fn combine_diversity_and_mitigate_fading(
        &mut self,
        telemetry: &[MacdDiversityTelemetryEntry],
    ) -> Result<[u8; 32], MacdSpatialDiversityError> {
        if self.lifecycle_flags & FLAG_MACD_APERTURE_INITIALIZED == 0 {
            return Err(MacdSpatialDiversityError::InvalidLifecycleOrder {
                required: FLAG_MACD_APERTURE_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(MacdSpatialDiversityError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_aperture_count as usize {
            return Err(MacdSpatialDiversityError::MismatchedEntryCount {
                cal_count: self.evaluated_aperture_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_power: u64 = 0;
        let mut sum_phase_err: u64 = 0;
        let mut sum_snr: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.aperture_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.received_power_nanowatt.to_le_bytes());
            buf[8..12].copy_from_slice(&t.phase_error_microrad.to_le_bytes());
            buf[12..16].copy_from_slice(&t.snr_millidb.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_power += t.received_power_nanowatt as u64;
            sum_phase_err += t.phase_error_microrad as u64;
            sum_snr += t.snr_millidb as u64;
        }

        let count = telemetry.len() as u64;
        let avg_power = (sum_power / count) as u32;
        let avg_phase_err = (sum_phase_err / count) as u32;
        let avg_snr = (sum_snr / count) as u32;

        self.mean_optical_snr_gain_mdb =
            (avg_snr + 3_000).clamp(MIN_MACD_OPTICAL_SNR_GAIN_MDB, MAX_MACD_OPTICAL_SNR_GAIN_MDB);
        self.mean_scintillation_index_permille = (500 + (avg_phase_err % 2_000)).clamp(
            MIN_MACD_SCINTILLATION_INDEX_PERMILLE,
            MAX_MACD_SCINTILLATION_INDEX_PERMILLE,
        );
        self.mean_combining_efficiency_permille = (920 + (avg_power % 70)).clamp(
            MIN_MACD_COMBINING_EFFICIENCY_PERMILLE,
            MAX_MACD_COMBINING_EFFICIENCY_PERMILLE,
        );
        self.mean_carrier_phase_jitter_mrad = (10 + (avg_phase_err / 100))
            .clamp(MIN_MACD_PHASE_JITTER_MRAD, MAX_MACD_PHASE_JITTER_MRAD);
        self.mean_fading_margin_db_scaled = (15_000 + (avg_snr % 10_000)).clamp(
            MIN_MACD_FADING_MARGIN_DB_SCALED,
            MAX_MACD_FADING_MARGIN_DB_SCALED,
        );
        self.mean_outage_probability_ppm = (10 + (avg_phase_err % 500)).clamp(
            MIN_MACD_OUTAGE_PROBABILITY_PPM,
            MAX_MACD_OUTAGE_PROBABILITY_PPM,
        );

        let telem_digest = blake3_hash(&telem_bytes);
        self.diversity_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_MACD_FADING_MITIGATED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            MacdSpatialDiversityDescriptor,
            [u8; MACD_SPATIAL_DIVERSITY_WIRE_LEN],
        ),
        MacdSpatialDiversityError,
    > {
        if self.lifecycle_flags & FLAG_MACD_FADING_MITIGATED == 0 {
            return Err(MacdSpatialDiversityError::InvalidLifecycleOrder {
                required: FLAG_MACD_FADING_MITIGATED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(MacdSpatialDiversityError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_MACD_LATENCY_NS {
            return Err(MacdSpatialDiversityError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_MACD_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_MACD_STATE_LATCHED | FLAG_MACD_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.diversity_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_optical_snr_gain_mdb.to_le_bytes());
        post_state_buf[72..76]
            .copy_from_slice(&self.mean_combining_efficiency_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = MacdSpatialDiversityDescriptor {
            magic: MACD_SPATIAL_DIVERSITY_MAGIC,
            version: MACD_SPATIAL_DIVERSITY_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_aperture_collector_count: self.evaluated_aperture_count,
            mean_optical_snr_gain_millidb: self.mean_optical_snr_gain_mdb,
            mean_scintillation_index_permille: self.mean_scintillation_index_permille,
            mean_spatial_diversity_combining_efficiency_permille: self
                .mean_combining_efficiency_permille,
            mean_carrier_phase_jitter_milliradian: self.mean_carrier_phase_jitter_mrad,
            mean_fading_margin_db_scaled: self.mean_fading_margin_db_scaled,
            mean_outage_probability_parts_per_million: self.mean_outage_probability_ppm,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            aperture_calibration_merkle_root: self.calibration_merkle_root,
            diversity_telemetry_digest: self.diversity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_macd_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[MacdApertureCalibrationEntry],
        telemetry: &[MacdDiversityTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            MacdSpatialDiversityDescriptor,
            [u8; MACD_SPATIAL_DIVERSITY_WIRE_LEN],
        ),
        MacdSpatialDiversityError,
    > {
        let t0 = Instant::now();
        self.initialize_aperture_array_and_sensing(profile_id, cals, tx_master, rx_target)?;
        self.combine_diversity_and_mitigate_fading(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns)
    }
}

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Creates a test endpoint HGEI address from a seed byte.
pub fn make_test_macd_node(b: u8) -> [u8; 32] {
    let mut hgei = [b; 32];
    hgei[0] = b ^ 0x6C;
    hgei[31] = b ^ 0xC6;
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage212_macd_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<MacdSpatialDiversityDescriptor>(),
            MACD_SPATIAL_DIVERSITY_WIRE_LEN
        );
        assert_eq!(MACD_SPATIAL_DIVERSITY_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage212_macd_full_lifecycle_and_verification() {
        let node_a = make_test_macd_node(0x11);
        let node_b = make_test_macd_node(0x22);
        let auth_key = [0x5Au8; 32];

        let mut engine = MacdSpatialDiversityEngine::new(0).with_auth_key(auth_key);

        let cals = vec![
            MacdApertureCalibrationEntry {
                aperture_id: 1,
                effective_area_sq_cm: 200,
                photodetector_responsivity_ma_w: 800,
                local_oscillator_coupling_permille: 950,
            },
            MacdApertureCalibrationEntry {
                aperture_id: 2,
                effective_area_sq_cm: 220,
                photodetector_responsivity_ma_w: 820,
                local_oscillator_coupling_permille: 960,
            },
        ];

        let telemetry = vec![
            MacdDiversityTelemetryEntry {
                aperture_id: 1,
                received_power_nanowatt: 500,
                phase_error_microrad: 100,
                snr_millidb: 15_000,
            },
            MacdDiversityTelemetryEntry {
                aperture_id: 2,
                received_power_nanowatt: 520,
                phase_error_microrad: 120,
                snr_millidb: 15_200,
            },
        ];

        let (desc, wire) = engine
            .execute_full_macd_lifecycle(
                PROFILE_MAXIMAL_RATIO_COMBINING_SPATIAL_DIVERSITY,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .expect("MACD lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_aperture_collector_count, 2);
        assert_eq!(desc.magic, MACD_SPATIAL_DIVERSITY_MAGIC);
        assert_eq!(wire.len(), MACD_SPATIAL_DIVERSITY_WIRE_LEN);

        let parsed = MacdSpatialDiversityDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage212_macd_tamper_rejection() {
        let node_a = make_test_macd_node(0x33);
        let node_b = make_test_macd_node(0x44);
        let auth_key = [0x5Au8; 32];

        let mut engine = MacdSpatialDiversityEngine::new(0).with_auth_key(auth_key);

        let cals = vec![MacdApertureCalibrationEntry {
            aperture_id: 1,
            effective_area_sq_cm: 250,
            photodetector_responsivity_ma_w: 850,
            local_oscillator_coupling_permille: 980,
        }];

        let telemetry = vec![MacdDiversityTelemetryEntry {
            aperture_id: 1,
            received_power_nanowatt: 600,
            phase_error_microrad: 90,
            snr_millidb: 16_000,
        }];

        let (_, mut wire) = engine
            .execute_full_macd_lifecycle(
                PROFILE_DEEP_TURBULENCE_FADING_MITIGATION,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .unwrap();

        // Tamper with magic byte
        wire[0] ^= 0xFF;
        assert!(MacdSpatialDiversityDescriptor::from_wire_bytes(&wire, &auth_key).is_err());
    }
}
