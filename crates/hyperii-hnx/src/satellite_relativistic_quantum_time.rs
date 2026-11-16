#![forbid(unsafe_code)]
//! # Stage 222: Distributed Inter-Satellite Relativistic Quantum Time Transfer & Clock Synchronization Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-453: Distributed Inter-Satellite Relativistic Quantum Time Transfer & Clock Synchronization Mesh Engine (Stage 222)
//! - IETF draft-hyperii-core-protocol-03: Section 9.222 (Stage 222 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 222 SRQT Relativistic Time Wire Descriptor (`SRQT` in ASCII).
pub const SRQT_RELATIVISTIC_TIME_MAGIC: [u8; 4] = [0x53, 0x52, 0x51, 0x54];

/// Wire protocol version for Stage 222 SRQT Engine.
pub const SRQT_RELATIVISTIC_TIME_VERSION: u8 = 1;

/// Exact wire length for Stage 222 Canonical Wire Descriptor (240 bytes).
pub const SRQT_RELATIVISTIC_TIME_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 222 BLAKE3 MAC verification.
pub const DOMAIN_SRQT_RELATIVISTIC_TIME_STR: &str = "HYPERII-V3-SRQT-RELATIVISTIC-TIME-V1";

/// Stage lifecycle flags.
pub const FLAG_SRQT_CONSTELLATION_INITIALIZED: u8 = 0x01;
pub const FLAG_SRQT_TIME_TRANSFER_RESOLVED: u8 = 0x02;
pub const FLAG_SRQT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SRQT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SRQT_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Low Earth Orbit Inter-Satellite Optical Clock Mesh profile.
pub const PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH: u16 = 1;

/// Geostationary Relativistic Gravitational Redshift Calibration profile.
pub const PROFILE_GEO_GRAVITATIONAL_REDSHIFT_CALIBRATION: u16 = 2;

/// Deep Space Optical Quantum Time Transfer profile.
pub const PROFILE_DEEP_SPACE_QUANTUM_TIME_TRANSFER: u16 = 3;

/// Lunar-Earth Optical Comb Ephemeris Synchronization profile.
pub const PROFILE_LUNAR_EARTH_OPTICAL_COMB_SYNC: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_SRQT_SATELLITE_CLOCKS: u32 = 1;
pub const MAX_SRQT_SATELLITE_CLOCKS: u32 = 1_024;

pub const MIN_SRQT_REDSHIFT_CORRECTION_PS: u32 = 1;
pub const MAX_SRQT_REDSHIFT_CORRECTION_PS: u32 = 50_000;

pub const MIN_SRQT_SAGNAC_COMPENSATION_FS: u32 = 1;
pub const MAX_SRQT_SAGNAC_COMPENSATION_FS: u32 = 100_000;

pub const MIN_SRQT_COMB_STABILITY_E18: u32 = 1;
pub const MAX_SRQT_COMB_STABILITY_E18: u32 = 10_000;

pub const MIN_SRQT_TIME_TRANSFER_JITTER_FS: u32 = 1;
pub const MAX_SRQT_TIME_TRANSFER_JITTER_FS: u32 = 50_000;

pub const MIN_SRQT_LINK_COHERENCE_PERMILLE: u32 = 1;
pub const MAX_SRQT_LINK_COHERENCE_PERMILLE: u32 = 1_000;

pub const MIN_SRQT_SYNC_ACCURACY_ATTOSECONDS: u32 = 1;
pub const MAX_SRQT_SYNC_ACCURACY_ATTOSECONDS: u32 = 1_000_000;

pub const MAX_SRQT_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 222 SRQT Relativistic Time Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrqtRelativisticTimeError {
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
    SatelliteClocksOutOfBounds {
        count: u32,
    },
    RedshiftCorrectionOutOfBounds {
        redshift_ps: u32,
    },
    SagnacCompensationOutOfBounds {
        sagnac_fs: u32,
    },
    CombStabilityOutOfBounds {
        stability_e18: u32,
    },
    TimeTransferJitterOutOfBounds {
        jitter_fs: u32,
    },
    LinkCoherenceOutOfBounds {
        coherence_permille: u32,
    },
    SyncAccuracyOutOfBounds {
        accuracy_as: u32,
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
    EmptyEphemerisEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        ephemeris_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for SrqtRelativisticTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid SRQT magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid SRQT version: expected {expected}, got {actual}")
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
            Self::SatelliteClocksOutOfBounds { count } => {
                write!(f, "Satellite clocks count out of bounds: {count}")
            }
            Self::RedshiftCorrectionOutOfBounds { redshift_ps } => {
                write!(
                    f,
                    "Gravitational redshift correction out of bounds: {redshift_ps} ps"
                )
            }
            Self::SagnacCompensationOutOfBounds { sagnac_fs } => {
                write!(
                    f,
                    "Sagnac effect compensation out of bounds: {sagnac_fs} fs"
                )
            }
            Self::CombStabilityOutOfBounds { stability_e18 } => {
                write!(
                    f,
                    "Frequency comb stability out of bounds: {stability_e18} e-18"
                )
            }
            Self::TimeTransferJitterOutOfBounds { jitter_fs } => {
                write!(
                    f,
                    "Two-way quantum time transfer jitter out of bounds: {jitter_fs} fs"
                )
            }
            Self::LinkCoherenceOutOfBounds { coherence_permille } => {
                write!(
                    f,
                    "Link coherence out of bounds: {coherence_permille} permille"
                )
            }
            Self::SyncAccuracyOutOfBounds { accuracy_as } => {
                write!(
                    f,
                    "Mesh synchronization accuracy out of bounds: {accuracy_as} as"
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
                write!(f, "Keyed BLAKE3 MAC verification failed on SRQT descriptor")
            }
            Self::EmptyEphemerisEntries => {
                write!(f, "Orbital ephemeris entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Time transfer telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                ephemeris_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {ephemeris_count} ephemeris entries vs {telemetry_count} telemetry entries"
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

impl std::error::Error for SrqtRelativisticTimeError {}

// ============================================================================
// STAGE 222 DATA STRUCTURES
// ============================================================================

/// Orbital ephemeris calibration entry for Stage 222 SRQT Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrqtEphemerisCalibrationEntry {
    pub satellite_id: u32,
    pub semi_major_axis_km: u32,
    pub orbital_velocity_mps: u32,
    pub gravitational_potential_micro_c2: u32,
}

/// Time transfer telemetry entry for Stage 222 SRQT Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrqtTimeTransferTelemetryEntry {
    pub link_id: u32,
    pub comb_stability_e18: u32,
    pub transfer_jitter_fs: u32,
    pub link_coherence_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 222 SRQT Relativistic Time Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SrqtDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_satellite_clocks_count: u32,
    pub mean_gravitational_redshift_correction_picoseconds: u32,
    pub mean_sagnac_effect_compensation_femtoseconds: u32,
    pub mean_optical_frequency_comb_stability_e18: u32,
    pub mean_two_way_quantum_time_transfer_jitter_femtoseconds: u32,
    pub mean_inter_satellite_link_coherence_permille: u32,
    pub mean_mesh_synchronization_accuracy_attoseconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub synchronization_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SrqtDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; SRQT_RELATIVISTIC_TIME_WIRE_LEN] {
        let mut bytes = [0u8; SRQT_RELATIVISTIC_TIME_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_satellite_clocks_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_gravitational_redshift_correction_picoseconds
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_sagnac_effect_compensation_femtoseconds
                .to_le_bytes(),
        );
        bytes[24..28]
            .copy_from_slice(&self.mean_optical_frequency_comb_stability_e18.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_two_way_quantum_time_transfer_jitter_femtoseconds
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(
            &self
                .mean_inter_satellite_link_coherence_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(
            &self
                .mean_mesh_synchronization_accuracy_attoseconds
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.synchronization_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_srqt_relativistic_time_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SrqtRelativisticTimeError> {
        if bytes.len() != SRQT_RELATIVISTIC_TIME_WIRE_LEN {
            return Err(SrqtRelativisticTimeError::InvalidWireLength {
                expected: SRQT_RELATIVISTIC_TIME_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SRQT_RELATIVISTIC_TIME_MAGIC {
            return Err(SrqtRelativisticTimeError::InvalidMagic {
                expected: SRQT_RELATIVISTIC_TIME_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SRQT_RELATIVISTIC_TIME_VERSION {
            return Err(SrqtRelativisticTimeError::InvalidVersion {
                expected: SRQT_RELATIVISTIC_TIME_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(SrqtRelativisticTimeError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_satellite_clocks_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SRQT_SATELLITE_CLOCKS..=MAX_SRQT_SATELLITE_CLOCKS)
            .contains(&evaluated_satellite_clocks_count)
        {
            return Err(SrqtRelativisticTimeError::SatelliteClocksOutOfBounds {
                count: evaluated_satellite_clocks_count,
            });
        }

        let mean_gravitational_redshift_correction_picoseconds =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SRQT_REDSHIFT_CORRECTION_PS..=MAX_SRQT_REDSHIFT_CORRECTION_PS)
            .contains(&mean_gravitational_redshift_correction_picoseconds)
        {
            return Err(SrqtRelativisticTimeError::RedshiftCorrectionOutOfBounds {
                redshift_ps: mean_gravitational_redshift_correction_picoseconds,
            });
        }

        let mean_sagnac_effect_compensation_femtoseconds =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SRQT_SAGNAC_COMPENSATION_FS..=MAX_SRQT_SAGNAC_COMPENSATION_FS)
            .contains(&mean_sagnac_effect_compensation_femtoseconds)
        {
            return Err(SrqtRelativisticTimeError::SagnacCompensationOutOfBounds {
                sagnac_fs: mean_sagnac_effect_compensation_femtoseconds,
            });
        }

        let mean_optical_frequency_comb_stability_e18 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SRQT_COMB_STABILITY_E18..=MAX_SRQT_COMB_STABILITY_E18)
            .contains(&mean_optical_frequency_comb_stability_e18)
        {
            return Err(SrqtRelativisticTimeError::CombStabilityOutOfBounds {
                stability_e18: mean_optical_frequency_comb_stability_e18,
            });
        }

        let mean_two_way_quantum_time_transfer_jitter_femtoseconds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SRQT_TIME_TRANSFER_JITTER_FS..=MAX_SRQT_TIME_TRANSFER_JITTER_FS)
            .contains(&mean_two_way_quantum_time_transfer_jitter_femtoseconds)
        {
            return Err(SrqtRelativisticTimeError::TimeTransferJitterOutOfBounds {
                jitter_fs: mean_two_way_quantum_time_transfer_jitter_femtoseconds,
            });
        }

        let mean_inter_satellite_link_coherence_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SRQT_LINK_COHERENCE_PERMILLE..=MAX_SRQT_LINK_COHERENCE_PERMILLE)
            .contains(&mean_inter_satellite_link_coherence_permille)
        {
            return Err(SrqtRelativisticTimeError::LinkCoherenceOutOfBounds {
                coherence_permille: mean_inter_satellite_link_coherence_permille,
            });
        }

        let mean_mesh_synchronization_accuracy_attoseconds =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SRQT_SYNC_ACCURACY_ATTOSECONDS..=MAX_SRQT_SYNC_ACCURACY_ATTOSECONDS)
            .contains(&mean_mesh_synchronization_accuracy_attoseconds)
        {
            return Err(SrqtRelativisticTimeError::SyncAccuracyOutOfBounds {
                accuracy_as: mean_mesh_synchronization_accuracy_attoseconds,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SRQT_LATENCY_NS {
            return Err(SrqtRelativisticTimeError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_SRQT_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SrqtRelativisticTimeError::EndpointIdentityCollision);
        }

        let mut ephemeris_calibration_merkle_root = [0u8; 32];
        ephemeris_calibration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut synchronization_telemetry_digest = [0u8; 32];
        synchronization_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_srqt_relativistic_time_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(SrqtRelativisticTimeError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_satellite_clocks_count,
            mean_gravitational_redshift_correction_picoseconds,
            mean_sagnac_effect_compensation_femtoseconds,
            mean_optical_frequency_comb_stability_e18,
            mean_two_way_quantum_time_transfer_jitter_femtoseconds,
            mean_inter_satellite_link_coherence_permille,
            mean_mesh_synchronization_accuracy_attoseconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ephemeris_calibration_merkle_root,
            synchronization_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_srqt_relativistic_time_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_SRQT_RELATIVISTIC_TIME_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for ephemeris calibration entries using ceiling division.
pub fn compute_srqt_ephemeris_merkle_root(entries: &[SrqtEphemerisCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.satellite_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.semi_major_axis_km.to_le_bytes());
            buf[8..12].copy_from_slice(&e.orbital_velocity_mps.to_le_bytes());
            buf[12..16].copy_from_slice(&e.gravitational_potential_micro_c2.to_le_bytes());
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

/// Helper function to create test node HGEI identities.
pub fn make_test_srqt_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x53;
    out[1] = 0x52;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 222 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 222 SRQT Relativistic Time Engine.
#[derive(Debug, Clone)]
pub struct SrqtRelativisticTimeEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub synchronization_telemetry_digest: [u8; 32],
    pub mean_redshift_correction_ps: u32,
    pub mean_sagnac_compensation_fs: u32,
    pub mean_comb_stability_e18: u32,
    pub mean_transfer_jitter_fs: u32,
    pub mean_link_coherence_permille: u32,
    pub mean_sync_accuracy_as: u32,
    pub evaluated_satellite_clocks: u32,
}

impl SrqtRelativisticTimeEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            ephemeris_calibration_merkle_root: [0u8; 32],
            synchronization_telemetry_digest: [0u8; 32],
            mean_redshift_correction_ps: 0,
            mean_sagnac_compensation_fs: 0,
            mean_comb_stability_e18: 0,
            mean_transfer_jitter_fs: 0,
            mean_link_coherence_permille: 0,
            mean_sync_accuracy_as: 0,
            evaluated_satellite_clocks: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize satellite constellation and calculate ephemeris Merkle root.
    pub fn initialize_constellation_and_ephemeris(
        &mut self,
        profile_id: u16,
        entries: &[SrqtEphemerisCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SrqtRelativisticTimeError> {
        if !(PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH..=PROFILE_LUNAR_EARTH_OPTICAL_COMB_SYNC)
            .contains(&profile_id)
        {
            return Err(SrqtRelativisticTimeError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SrqtRelativisticTimeError::EmptyEphemerisEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SRQT_SATELLITE_CLOCKS..=MAX_SRQT_SATELLITE_CLOCKS).contains(&count) {
            return Err(SrqtRelativisticTimeError::SatelliteClocksOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SrqtRelativisticTimeError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_satellite_clocks = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_potential: u64 = entries
            .iter()
            .map(|e| e.gravitational_potential_micro_c2 as u64)
            .sum();
        let avg_potential = (total_potential / count as u64) as u32;

        let total_vel: u64 = entries.iter().map(|e| e.orbital_velocity_mps as u64).sum();
        let avg_vel = (total_vel / count as u64) as u32;

        // Relativistic corrections
        let redshift = (avg_potential * 10 + 500).clamp(
            MIN_SRQT_REDSHIFT_CORRECTION_PS,
            MAX_SRQT_REDSHIFT_CORRECTION_PS,
        );
        let sagnac = (avg_vel / 5 + 100).clamp(
            MIN_SRQT_SAGNAC_COMPENSATION_FS,
            MAX_SRQT_SAGNAC_COMPENSATION_FS,
        );

        self.mean_redshift_correction_ps = redshift;
        self.mean_sagnac_compensation_fs = sagnac;

        let root = compute_srqt_ephemeris_merkle_root(entries);
        self.ephemeris_calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_SRQT_CONSTELLATION_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Two-way quantum optical time transfer and redshift compensation.
    pub fn two_way_time_transfer_and_redshift_correction(
        &mut self,
        telemetry: &[SrqtTimeTransferTelemetryEntry],
    ) -> Result<[u8; 32], SrqtRelativisticTimeError> {
        if (self.lifecycle_flags & FLAG_SRQT_CONSTELLATION_INITIALIZED) == 0 {
            return Err(SrqtRelativisticTimeError::InvalidLifecycleOrder {
                required: FLAG_SRQT_CONSTELLATION_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SrqtRelativisticTimeError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_satellite_clocks {
            return Err(SrqtRelativisticTimeError::MismatchedEntryCount {
                ephemeris_count: self.evaluated_satellite_clocks as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_stability = 0u64;
        let mut sum_jitter = 0u64;
        let mut sum_coherence = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.comb_stability_e18.to_le_bytes());
            buf[8..12].copy_from_slice(&t.transfer_jitter_fs.to_le_bytes());
            buf[12..16].copy_from_slice(&t.link_coherence_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_stability += t.comb_stability_e18 as u64;
            sum_jitter += t.transfer_jitter_fs as u64;
            sum_coherence += t.link_coherence_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_stability = (sum_stability / n) as u32;
        let avg_jitter = (sum_jitter / n) as u32;
        let avg_coherence = (sum_coherence / n) as u32;

        self.mean_comb_stability_e18 =
            avg_stability.clamp(MIN_SRQT_COMB_STABILITY_E18, MAX_SRQT_COMB_STABILITY_E18);
        self.mean_transfer_jitter_fs = avg_jitter.clamp(
            MIN_SRQT_TIME_TRANSFER_JITTER_FS,
            MAX_SRQT_TIME_TRANSFER_JITTER_FS,
        );
        self.mean_link_coherence_permille = avg_coherence.clamp(
            MIN_SRQT_LINK_COHERENCE_PERMILLE,
            MAX_SRQT_LINK_COHERENCE_PERMILLE,
        );

        // Synchronization accuracy in attoseconds based on stability and jitter
        let accuracy = (avg_jitter * 10 + avg_stability * 5).clamp(
            MIN_SRQT_SYNC_ACCURACY_ATTOSECONDS,
            MAX_SRQT_SYNC_ACCURACY_ATTOSECONDS,
        );
        self.mean_sync_accuracy_as = accuracy;

        let digest = blake3_hash(&telem_bytes);
        self.synchronization_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SRQT_TIME_TRANSFER_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SrqtDescriptor, [u8; SRQT_RELATIVISTIC_TIME_WIRE_LEN]), SrqtRelativisticTimeError>
    {
        if self.lifecycle_flags & FLAG_SRQT_TIME_TRANSFER_RESOLVED == 0 {
            return Err(SrqtRelativisticTimeError::InvalidLifecycleOrder {
                required: FLAG_SRQT_TIME_TRANSFER_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SrqtRelativisticTimeError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_SRQT_LATENCY_NS {
            return Err(SrqtRelativisticTimeError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_SRQT_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_SRQT_STATE_LATCHED | FLAG_SRQT_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.synchronization_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = SrqtDescriptor {
            magic: SRQT_RELATIVISTIC_TIME_MAGIC,
            version: SRQT_RELATIVISTIC_TIME_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_satellite_clocks_count: self.evaluated_satellite_clocks,
            mean_gravitational_redshift_correction_picoseconds: self.mean_redshift_correction_ps,
            mean_sagnac_effect_compensation_femtoseconds: self.mean_sagnac_compensation_fs,
            mean_optical_frequency_comb_stability_e18: self.mean_comb_stability_e18,
            mean_two_way_quantum_time_transfer_jitter_femtoseconds: self.mean_transfer_jitter_fs,
            mean_inter_satellite_link_coherence_permille: self.mean_link_coherence_permille,
            mean_mesh_synchronization_accuracy_attoseconds: self.mean_sync_accuracy_as,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ephemeris_calibration_merkle_root: self.ephemeris_calibration_merkle_root,
            synchronization_telemetry_digest: self.synchronization_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_srqt_lifecycle(
        &mut self,
        profile_id: u16,
        ephemeris_entries: &[SrqtEphemerisCalibrationEntry],
        telemetry_entries: &[SrqtTimeTransferTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SrqtDescriptor, [u8; SRQT_RELATIVISTIC_TIME_WIRE_LEN]), SrqtRelativisticTimeError>
    {
        let t0 = Instant::now();
        self.initialize_constellation_and_ephemeris(
            profile_id,
            ephemeris_entries,
            tx_master,
            rx_target,
        )?;
        self.two_way_time_transfer_and_redshift_correction(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_SRQT_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage222_srqt_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<SrqtDescriptor>(),
            SRQT_RELATIVISTIC_TIME_WIRE_LEN,
            "SrqtDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_srqt_node(1);
        let target = make_test_srqt_node(2);

        let mut engine = SrqtRelativisticTimeEngine::new(0).with_auth_key(auth_key);
        let ephemeris: Vec<SrqtEphemerisCalibrationEntry> = (0..16)
            .map(|i| SrqtEphemerisCalibrationEntry {
                satellite_id: i as u32,
                semi_major_axis_km: 7_000 + ((i % 10) as u32) * 50,
                orbital_velocity_mps: 7_500 + ((i % 12) as u32) * 20,
                gravitational_potential_micro_c2: 100 + ((i % 8) as u32) * 5,
            })
            .collect();

        let telemetry: Vec<SrqtTimeTransferTelemetryEntry> = (0..16)
            .map(|i| SrqtTimeTransferTelemetryEntry {
                link_id: i as u32,
                comb_stability_e18: 25 + ((i % 10) as u32),
                transfer_jitter_fs: 80 + ((i % 15) as u32) * 5,
                link_coherence_permille: 985 + ((i % 12) as u32),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_srqt_lifecycle(
                PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
                &ephemeris,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), SRQT_RELATIVISTIC_TIME_WIRE_LEN);
        assert_eq!(&wire[0..4], &SRQT_RELATIVISTIC_TIME_MAGIC);
        assert_eq!(wire[4], SRQT_RELATIVISTIC_TIME_VERSION);
        assert_eq!(wire[5], FLAG_ALL_SRQT_STAGES);

        let decoded =
            SrqtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage222_srqt_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_srqt_node(10);
        let target = make_test_srqt_node(20);

        let mut engine = SrqtRelativisticTimeEngine::new(5).with_auth_key(auth_key);
        let ephemeris = vec![SrqtEphemerisCalibrationEntry {
            satellite_id: 1,
            semi_major_axis_km: 7_000,
            orbital_velocity_mps: 7_500,
            gravitational_potential_micro_c2: 100,
        }];
        let telemetry = vec![SrqtTimeTransferTelemetryEntry {
            link_id: 1,
            comb_stability_e18: 30,
            transfer_jitter_fs: 50,
            link_coherence_permille: 990,
        }];

        let (_desc, mut wire) = engine
            .execute_full_srqt_lifecycle(
                PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
                &ephemeris,
                &telemetry,
                6,
                &master,
                &target,
            )
            .unwrap();

        // Mutate single bit in payload
        wire[20] ^= 0x01;
        assert_eq!(
            SrqtDescriptor::from_wire_bytes(&wire, &auth_key),
            Err(SrqtRelativisticTimeError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage222_srqt_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_srqt_node(3);
        let target = make_test_srqt_node(4);

        let mut engine = SrqtRelativisticTimeEngine::new(100).with_auth_key(auth_key);
        let ephemeris = vec![SrqtEphemerisCalibrationEntry {
            satellite_id: 1,
            semi_major_axis_km: 7_000,
            orbital_velocity_mps: 7_500,
            gravitational_potential_micro_c2: 100,
        }];
        let telemetry = vec![SrqtTimeTransferTelemetryEntry {
            link_id: 1,
            comb_stability_e18: 30,
            transfer_jitter_fs: 50,
            link_coherence_permille: 990,
        }];

        let result = engine.execute_full_srqt_lifecycle(
            PROFILE_LEO_INTER_SATELLITE_OPTICAL_CLOCK_MESH,
            &ephemeris,
            &telemetry,
            100, // Non-monotonic epoch!
            &master,
            &target,
        );

        assert_eq!(
            result.err(),
            Some(SrqtRelativisticTimeError::NonMonotonicEpoch {
                current_epoch: 100,
                offered_epoch: 100,
            })
        );
    }
}
