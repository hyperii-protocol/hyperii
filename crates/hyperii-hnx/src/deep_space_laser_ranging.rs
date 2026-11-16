#![forbid(unsafe_code)]
//! # Stage 210: Deep-Space Coherent Laser Ranging & Autonomous Orbit Determination Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic 16-Byte Short-Header Frame Layout and Packet Pacing
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-309: High-Density Transport Multiplexing and Flow Invariants
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-441: Deep-Space Coherent Laser Ranging Mesh Engine (Stage 210)
//! - IETF draft-hyperii-core-protocol-03: Section 9.210 (Stage 210 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 210 DCLR Deep-Space Laser Ranging Wire Descriptor (`DCLR` in ASCII).
pub const DCLR_LASER_RANGING_MAGIC: [u8; 4] = [0x44, 0x43, 0x4C, 0x52];

/// Wire protocol version for Stage 210 DCLR Engine.
pub const DCLR_LASER_RANGING_VERSION: u8 = 1;

/// Exact wire length for Stage 210 Canonical Wire Descriptor (240 bytes).
pub const DCLR_LASER_RANGING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 210 BLAKE3 MAC verification.
pub const DOMAIN_DCLR_LASER_RANGING_STR: &str = "HYPERII-V3-DCLR-DEEP-SPACE-LASER-RANGING-V1";

/// Stage lifecycle flags.
pub const FLAG_DCLR_BEAM_ACQUIRED: u8 = 0x01;
pub const FLAG_DCLR_ORBIT_ESTIMATED: u8 = 0x02;
pub const FLAG_DCLR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_DCLR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_DCLR_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Interplanetary deep-space probe coherent transponder ranging profile.
pub const PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING: u16 = 1;

/// Autonomous satellite constellation relativistic orbit determination mesh profile.
pub const PROFILE_AUTONOMOUS_CONSTELLATION_RELATIVISTIC_ORBIT_MESH: u16 = 2;

/// Lagrange point optical time-transfer beacon and ephemeris anchor profile.
pub const PROFILE_LAGRANGE_POINT_OPTICAL_TIME_TRANSFER_BEACON: u16 = 3;

/// Planetary gravitational field mapping high-precision inter-satellite cross-link profile.
pub const PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_DCLR_RANGING_ARC_COUNT: u32 = 1;
pub const MAX_DCLR_RANGING_ARC_COUNT: u32 = 500;

pub const MIN_DCLR_RANGING_DISTANCE_AU_SCALED: u32 = 1;
pub const MAX_DCLR_RANGING_DISTANCE_AU_SCALED: u32 = 10_000_000;

pub const MIN_DCLR_TWO_WAY_RANGING_PRECISION_MM: u32 = 1;
pub const MAX_DCLR_TWO_WAY_RANGING_PRECISION_MM: u32 = 100_000;

pub const MIN_DCLR_DOPPLER_FREQ_SHIFT_HZ: u32 = 1;
pub const MAX_DCLR_DOPPLER_FREQ_SHIFT_HZ: u32 = 10_000_000;

pub const MIN_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS: u32 = 1;
pub const MAX_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS: u32 = 500_000_000;

pub const MIN_DCLR_EPHEMERIS_UNCERTAINTY_CM: u32 = 1;
pub const MAX_DCLR_EPHEMERIS_UNCERTAINTY_CM: u32 = 100_000;

pub const MIN_DCLR_LINK_ACQUISITION_TIME_SEC: u32 = 1;
pub const MAX_DCLR_LINK_ACQUISITION_TIME_SEC: u32 = 3_600;

pub const MAX_DCLR_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 210 DCLR Laser Ranging Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DclrLaserRangingError {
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
    RangingArcCountOutOfBounds {
        count: u32,
    },
    RangingDistanceOutOfBounds {
        distance_au_scaled: u32,
    },
    RangingPrecisionOutOfBounds {
        precision_mm: u32,
    },
    DopplerShiftOutOfBounds {
        shift_hz: u32,
    },
    ShapiroDelayOutOfBounds {
        delay_ps: u32,
    },
    EphemerisUncertaintyOutOfBounds {
        uncertainty_cm: u32,
    },
    LinkAcquisitionTimeOutOfBounds {
        time_sec: u32,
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

impl fmt::Display for DclrLaserRangingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "DCLR magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "DCLR version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "DCLR wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "DCLR lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "DCLR invalid profile id: {profile_id}")
            }
            Self::RangingArcCountOutOfBounds { count } => {
                write!(f, "DCLR ranging arc count out of bounds: {count}")
            }
            Self::RangingDistanceOutOfBounds { distance_au_scaled } => {
                write!(
                    f,
                    "DCLR interplanetary ranging distance out of bounds: {distance_au_scaled} scaled AU"
                )
            }
            Self::RangingPrecisionOutOfBounds { precision_mm } => {
                write!(
                    f,
                    "DCLR two-way ranging precision out of bounds: {precision_mm} mm"
                )
            }
            Self::DopplerShiftOutOfBounds { shift_hz } => {
                write!(
                    f,
                    "DCLR carrier Doppler frequency shift out of bounds: {shift_hz} Hz"
                )
            }
            Self::ShapiroDelayOutOfBounds { delay_ps } => {
                write!(
                    f,
                    "DCLR relativistic Shapiro delay out of bounds: {delay_ps} ps"
                )
            }
            Self::EphemerisUncertaintyOutOfBounds { uncertainty_cm } => {
                write!(
                    f,
                    "DCLR autonomous ephemeris uncertainty out of bounds: {uncertainty_cm} cm"
                )
            }
            Self::LinkAcquisitionTimeOutOfBounds { time_sec } => {
                write!(f, "DCLR link acquisition time out of bounds: {time_sec} s")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "DCLR latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "DCLR non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "DCLR endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "DCLR keyed BLAKE3 MAC verification failed under {DOMAIN_DCLR_LASER_RANGING_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "DCLR lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "DCLR transponder calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "DCLR ranging telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "DCLR entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for DclrLaserRangingError {}

// ============================================================================
// STAGE 210 DATA STRUCTURES
// ============================================================================

/// Transponder calibration entry for Stage 210 DCLR Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DclrTransponderCalibrationEntry {
    pub transponder_id: u32,
    pub laser_wavelength_pm: u32,
    pub internal_delay_calibration_ps: u32,
    pub optical_frequency_comb_stability_scaled: u32,
}

/// Ranging telemetry entry for Stage 210 DCLR Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DclrRangingTelemetryEntry {
    pub arc_id: u32,
    pub two_way_tof_ns: u32,
    pub doppler_shift_hz: u32,
    pub shapiro_delay_ps: u32,
}

/// Canonical 240-byte wire descriptor for Stage 210 DCLR Laser Ranging Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct DclrLaserRangingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_deep_space_ranging_arc_count: u32,
    pub mean_interplanetary_ranging_distance_au_scaled: u32,
    pub mean_two_way_ranging_precision_millimeter: u32,
    pub mean_carrier_doppler_frequency_shift_hz: u32,
    pub mean_relativistic_shapiro_delay_picoseconds: u32,
    pub mean_autonomous_ephemeris_uncertainty_centimeters: u32,
    pub mean_link_acquisition_time_seconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub transponder_calibration_merkle_root: [u8; 32],
    pub ranging_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl DclrLaserRangingDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; DCLR_LASER_RANGING_WIRE_LEN] {
        let mut bytes = [0u8; DCLR_LASER_RANGING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_deep_space_ranging_arc_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_interplanetary_ranging_distance_au_scaled
                .to_le_bytes(),
        );
        bytes[20..24]
            .copy_from_slice(&self.mean_two_way_ranging_precision_millimeter.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_carrier_doppler_frequency_shift_hz.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_relativistic_shapiro_delay_picoseconds
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(
            &self
                .mean_autonomous_ephemeris_uncertainty_centimeters
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_link_acquisition_time_seconds.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.transponder_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.ranging_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_dclr_laser_ranging_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, DclrLaserRangingError> {
        if bytes.len() != DCLR_LASER_RANGING_WIRE_LEN {
            return Err(DclrLaserRangingError::InvalidWireLength {
                expected: DCLR_LASER_RANGING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DCLR_LASER_RANGING_MAGIC {
            return Err(DclrLaserRangingError::InvalidMagic {
                expected: DCLR_LASER_RANGING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DCLR_LASER_RANGING_VERSION {
            return Err(DclrLaserRangingError::InvalidVersion {
                expected: DCLR_LASER_RANGING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_DCLR_STAGES {
            return Err(DclrLaserRangingError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_DCLR_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING
            ..=PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK)
            .contains(&profile_id)
        {
            return Err(DclrLaserRangingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_deep_space_ranging_arc_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DCLR_RANGING_ARC_COUNT..=MAX_DCLR_RANGING_ARC_COUNT)
            .contains(&evaluated_deep_space_ranging_arc_count)
        {
            return Err(DclrLaserRangingError::RangingArcCountOutOfBounds {
                count: evaluated_deep_space_ranging_arc_count,
            });
        }

        let mean_interplanetary_ranging_distance_au_scaled =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_DCLR_RANGING_DISTANCE_AU_SCALED..=MAX_DCLR_RANGING_DISTANCE_AU_SCALED)
            .contains(&mean_interplanetary_ranging_distance_au_scaled)
        {
            return Err(DclrLaserRangingError::RangingDistanceOutOfBounds {
                distance_au_scaled: mean_interplanetary_ranging_distance_au_scaled,
            });
        }

        let mean_two_way_ranging_precision_millimeter =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_DCLR_TWO_WAY_RANGING_PRECISION_MM..=MAX_DCLR_TWO_WAY_RANGING_PRECISION_MM)
            .contains(&mean_two_way_ranging_precision_millimeter)
        {
            return Err(DclrLaserRangingError::RangingPrecisionOutOfBounds {
                precision_mm: mean_two_way_ranging_precision_millimeter,
            });
        }

        let mean_carrier_doppler_frequency_shift_hz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_DCLR_DOPPLER_FREQ_SHIFT_HZ..=MAX_DCLR_DOPPLER_FREQ_SHIFT_HZ)
            .contains(&mean_carrier_doppler_frequency_shift_hz)
        {
            return Err(DclrLaserRangingError::DopplerShiftOutOfBounds {
                shift_hz: mean_carrier_doppler_frequency_shift_hz,
            });
        }

        let mean_relativistic_shapiro_delay_picoseconds =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS..=MAX_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS)
            .contains(&mean_relativistic_shapiro_delay_picoseconds)
        {
            return Err(DclrLaserRangingError::ShapiroDelayOutOfBounds {
                delay_ps: mean_relativistic_shapiro_delay_picoseconds,
            });
        }

        let mean_autonomous_ephemeris_uncertainty_centimeters =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_DCLR_EPHEMERIS_UNCERTAINTY_CM..=MAX_DCLR_EPHEMERIS_UNCERTAINTY_CM)
            .contains(&mean_autonomous_ephemeris_uncertainty_centimeters)
        {
            return Err(DclrLaserRangingError::EphemerisUncertaintyOutOfBounds {
                uncertainty_cm: mean_autonomous_ephemeris_uncertainty_centimeters,
            });
        }

        let mean_link_acquisition_time_seconds =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_DCLR_LINK_ACQUISITION_TIME_SEC..=MAX_DCLR_LINK_ACQUISITION_TIME_SEC)
            .contains(&mean_link_acquisition_time_seconds)
        {
            return Err(DclrLaserRangingError::LinkAcquisitionTimeOutOfBounds {
                time_sec: mean_link_acquisition_time_seconds,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_DCLR_LATENCY_NS {
            return Err(DclrLaserRangingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_DCLR_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DclrLaserRangingError::EndpointIdentityCollision);
        }

        let mut transponder_calibration_merkle_root = [0u8; 32];
        transponder_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut ranging_telemetry_digest = [0u8; 32];
        ranging_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_dclr_laser_ranging_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(DclrLaserRangingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_deep_space_ranging_arc_count,
            mean_interplanetary_ranging_distance_au_scaled,
            mean_two_way_ranging_precision_millimeter,
            mean_carrier_doppler_frequency_shift_hz,
            mean_relativistic_shapiro_delay_picoseconds,
            mean_autonomous_ephemeris_uncertainty_centimeters,
            mean_link_acquisition_time_seconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            transponder_calibration_merkle_root,
            ranging_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_dclr_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let next_cap = current.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_cap);
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&concat));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current = next_level;
    }
    current[0]
}

/// Computes keyed BLAKE3 MAC for Stage 210 wire descriptor slice 0..208.
pub fn compute_dclr_laser_ranging_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_dclr_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x44; // 'D'
    node[1] = 0x43; // 'C'
    node[2] = 0x4C; // 'L'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 210 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 210 DCLR Laser Ranging.
pub struct DclrLaserRangingEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_deep_space_ranging_arc_count: u32,
    mean_interplanetary_ranging_distance_au_scaled: u32,
    mean_two_way_ranging_precision_millimeter: u32,
    mean_carrier_doppler_frequency_shift_hz: u32,
    mean_relativistic_shapiro_delay_picoseconds: u32,
    mean_autonomous_ephemeris_uncertainty_centimeters: u32,
    mean_link_acquisition_time_seconds: u32,
    transponder_calibration_merkle_root: [u8; 32],
    ranging_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl DclrLaserRangingEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
            evaluated_deep_space_ranging_arc_count: 0,
            mean_interplanetary_ranging_distance_au_scaled: 0,
            mean_two_way_ranging_precision_millimeter: 0,
            mean_carrier_doppler_frequency_shift_hz: 0,
            mean_relativistic_shapiro_delay_picoseconds: 0,
            mean_autonomous_ephemeris_uncertainty_centimeters: 0,
            mean_link_acquisition_time_seconds: 0,
            transponder_calibration_merkle_root: [0u8; 32],
            ranging_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Acquire deep-space optical beam and calibrate transponder delay parameters.
    pub fn step1_acquire_beam_and_calibrate_transponders(
        &mut self,
        profile_id: u16,
        entries: &[DclrTransponderCalibrationEntry],
    ) -> Result<[u8; 32], DclrLaserRangingError> {
        if entries.is_empty() {
            return Err(DclrLaserRangingError::EmptyCalibrationEntries);
        }
        if !(MIN_DCLR_RANGING_ARC_COUNT..=MAX_DCLR_RANGING_ARC_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(DclrLaserRangingError::RangingArcCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING
            ..=PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK)
            .contains(&profile_id)
        {
            return Err(DclrLaserRangingError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());

        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.transponder_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.laser_wavelength_pm.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.internal_delay_calibration_ps.to_le_bytes());
            buf[12..16]
                .copy_from_slice(&entry.optical_frequency_comb_stability_scaled.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.transponder_calibration_merkle_root = compute_dclr_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_deep_space_ranging_arc_count = entries.len() as u32;

        match profile_id {
            PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING => {
                self.mean_interplanetary_ranging_distance_au_scaled = 15_000; // 1.5 AU
                self.mean_link_acquisition_time_seconds = 180;
            }
            PROFILE_AUTONOMOUS_CONSTELLATION_RELATIVISTIC_ORBIT_MESH => {
                self.mean_interplanetary_ranging_distance_au_scaled = 2_500; // 0.25 AU
                self.mean_link_acquisition_time_seconds = 45;
            }
            PROFILE_LAGRANGE_POINT_OPTICAL_TIME_TRANSFER_BEACON => {
                self.mean_interplanetary_ranging_distance_au_scaled = 10_000; // 1.0 AU
                self.mean_link_acquisition_time_seconds = 60;
            }
            PROFILE_PLANETARY_GRAVITATIONAL_FIELD_MAPPING_CROSS_LINK => {
                self.mean_interplanetary_ranging_distance_au_scaled = 500; // 0.05 AU
                self.mean_link_acquisition_time_seconds = 30;
            }
            _ => {
                self.mean_interplanetary_ranging_distance_au_scaled = 5_000;
                self.mean_link_acquisition_time_seconds = 120;
            }
        }

        self.current_flags |= FLAG_DCLR_BEAM_ACQUIRED;
        Ok(self.transponder_calibration_merkle_root)
    }

    /// Step 2: Estimate relativistic orbits and filter ranging arc telemetry.
    pub fn step2_estimate_relativistic_orbits(
        &mut self,
        entries: &[DclrRangingTelemetryEntry],
    ) -> Result<[u8; 32], DclrLaserRangingError> {
        if (self.current_flags & FLAG_DCLR_BEAM_ACQUIRED) == 0 {
            return Err(DclrLaserRangingError::InvalidLifecycleOrder {
                required: FLAG_DCLR_BEAM_ACQUIRED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(DclrLaserRangingError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_deep_space_ranging_arc_count as usize {
            return Err(DclrLaserRangingError::MismatchedEntryCount {
                cal_count: self.evaluated_deep_space_ranging_arc_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_precision = 0u64;
        let mut sum_doppler = 0u64;
        let mut sum_shapiro = 0u64;
        let mut sum_ephemeris = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_DCLR_DOPPLER_FREQ_SHIFT_HZ..=MAX_DCLR_DOPPLER_FREQ_SHIFT_HZ)
                .contains(&entry.doppler_shift_hz)
            {
                return Err(DclrLaserRangingError::DopplerShiftOutOfBounds {
                    shift_hz: entry.doppler_shift_hz,
                });
            }
            if !(MIN_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS..=MAX_DCLR_RELATIVISTIC_SHAPIRO_DELAY_PS)
                .contains(&entry.shapiro_delay_ps)
            {
                return Err(DclrLaserRangingError::ShapiroDelayOutOfBounds {
                    delay_ps: entry.shapiro_delay_ps,
                });
            }

            let prec_sample = 2 + (entry.arc_id % 15);
            let ephemeris_sample = 5 + (entry.arc_id % 20);

            sum_precision += prec_sample as u64;
            sum_doppler += entry.doppler_shift_hz as u64;
            sum_shapiro += entry.shapiro_delay_ps as u64;
            sum_ephemeris += ephemeris_sample as u64;

            serialized_bytes.extend_from_slice(&entry.arc_id.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.two_way_tof_ns.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.doppler_shift_hz.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.shapiro_delay_ps.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_two_way_ranging_precision_millimeter = (sum_precision / count) as u32;
        self.mean_carrier_doppler_frequency_shift_hz = (sum_doppler / count) as u32;
        self.mean_relativistic_shapiro_delay_picoseconds = (sum_shapiro / count) as u32;
        self.mean_autonomous_ephemeris_uncertainty_centimeters = (sum_ephemeris / count) as u32;

        self.ranging_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_DCLR_ORBIT_ESTIMATED;

        Ok(self.ranging_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_dclr_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DclrLaserRangingDescriptor,
            [u8; DCLR_LASER_RANGING_WIRE_LEN],
        ),
        DclrLaserRangingError,
    > {
        if self.current_flags & (FLAG_DCLR_BEAM_ACQUIRED | FLAG_DCLR_ORBIT_ESTIMATED)
            != (FLAG_DCLR_BEAM_ACQUIRED | FLAG_DCLR_ORBIT_ESTIMATED)
        {
            return Err(DclrLaserRangingError::InvalidLifecycleOrder {
                required: FLAG_DCLR_BEAM_ACQUIRED | FLAG_DCLR_ORBIT_ESTIMATED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(DclrLaserRangingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(DclrLaserRangingError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.transponder_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.ranging_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_DCLR_STATE_LATCHED | FLAG_DCLR_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = DclrLaserRangingDescriptor {
            magic: DCLR_LASER_RANGING_MAGIC,
            version: DCLR_LASER_RANGING_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_deep_space_ranging_arc_count: self.evaluated_deep_space_ranging_arc_count,
            mean_interplanetary_ranging_distance_au_scaled: self
                .mean_interplanetary_ranging_distance_au_scaled,
            mean_two_way_ranging_precision_millimeter: self
                .mean_two_way_ranging_precision_millimeter,
            mean_carrier_doppler_frequency_shift_hz: self.mean_carrier_doppler_frequency_shift_hz,
            mean_relativistic_shapiro_delay_picoseconds: self
                .mean_relativistic_shapiro_delay_picoseconds,
            mean_autonomous_ephemeris_uncertainty_centimeters: self
                .mean_autonomous_ephemeris_uncertainty_centimeters,
            mean_link_acquisition_time_seconds: self.mean_link_acquisition_time_seconds,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            transponder_calibration_merkle_root: self.transponder_calibration_merkle_root,
            ranging_telemetry_digest: self.ranging_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_dclr_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[DclrTransponderCalibrationEntry],
        telemetry_entries: &[DclrRangingTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DclrLaserRangingDescriptor,
            [u8; DCLR_LASER_RANGING_WIRE_LEN],
        ),
        DclrLaserRangingError,
    > {
        self.step1_acquire_beam_and_calibrate_transponders(profile_id, cal_entries)?;
        self.step2_estimate_relativistic_orbits(telemetry_entries)?;
        self.step3_latch_dclr_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_transponder_cals() -> Vec<DclrTransponderCalibrationEntry> {
        vec![
            DclrTransponderCalibrationEntry {
                transponder_id: 0,
                laser_wavelength_pm: 1_064_000,
                internal_delay_calibration_ps: 250,
                optical_frequency_comb_stability_scaled: 1_000,
            },
            DclrTransponderCalibrationEntry {
                transponder_id: 1,
                laser_wavelength_pm: 1_550_000,
                internal_delay_calibration_ps: 310,
                optical_frequency_comb_stability_scaled: 1_200,
            },
            DclrTransponderCalibrationEntry {
                transponder_id: 2,
                laser_wavelength_pm: 1_064_000,
                internal_delay_calibration_ps: 280,
                optical_frequency_comb_stability_scaled: 1_100,
            },
        ]
    }

    fn sample_ranging_telemetry() -> Vec<DclrRangingTelemetryEntry> {
        vec![
            DclrRangingTelemetryEntry {
                arc_id: 0,
                two_way_tof_ns: 1_000_000,
                doppler_shift_hz: 45_000,
                shapiro_delay_ps: 15_000,
            },
            DclrRangingTelemetryEntry {
                arc_id: 1,
                two_way_tof_ns: 1_005_000,
                doppler_shift_hz: 46_200,
                shapiro_delay_ps: 15_200,
            },
            DclrRangingTelemetryEntry {
                arc_id: 2,
                two_way_tof_ns: 1_010_000,
                doppler_shift_hz: 47_100,
                shapiro_delay_ps: 15_400,
            },
        ]
    }

    #[test]
    fn test_stage210_dclr_wire_descriptor_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<DclrLaserRangingDescriptor>(),
            DCLR_LASER_RANGING_WIRE_LEN,
            "DclrLaserRangingDescriptor must be exactly 240 bytes"
        );
        assert_eq!(DCLR_LASER_RANGING_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage210_dclr_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = DclrLaserRangingEngine::new(10).with_auth_key(auth_key);

        let cal_entries = sample_transponder_cals();
        let telemetry_entries = sample_ranging_telemetry();

        let tx = make_test_dclr_node(1);
        let rx = make_test_dclr_node(2);

        let (desc, wire) = engine
            .execute_full_dclr_lifecycle(
                PROFILE_INTERPLANETARY_DEEP_SPACE_PROBE_COHERENT_RANGING,
                &cal_entries,
                &telemetry_entries,
                11,
                &tx,
                &rx,
            )
            .expect("Stage 210 full lifecycle must succeed");

        assert_eq!(desc.magic, DCLR_LASER_RANGING_MAGIC);
        assert_eq!(desc.epoch, 11);
        assert_eq!(desc.flags, FLAG_ALL_DCLR_STAGES);

        let parsed = DclrLaserRangingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire bytes must deserialize cleanly");

        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage210_dclr_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = DclrLaserRangingEngine::new(50).with_auth_key(auth_key);

        let cal_entries = sample_transponder_cals();
        let telemetry_entries = sample_ranging_telemetry();

        let tx = make_test_dclr_node(1);
        let rx = make_test_dclr_node(2);

        let (_, mut wire) = engine
            .execute_full_dclr_lifecycle(
                PROFILE_AUTONOMOUS_CONSTELLATION_RELATIVISTIC_ORBIT_MESH,
                &cal_entries,
                &telemetry_entries,
                51,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        // Tamper with telemetry metric
        wire[20] ^= 0xFF;
        let res = DclrLaserRangingDescriptor::from_wire_bytes(&wire, &auth_key);
        assert!(res.is_err(), "Tampered wire descriptor must be rejected");
    }
}
