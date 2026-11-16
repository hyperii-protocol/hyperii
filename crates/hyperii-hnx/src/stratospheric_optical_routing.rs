#![forbid(unsafe_code)]
//! # Stage 208: High-Altitude Pseudo-Satellite (HAPS) Stratospheric Coherent Free-Space Optical Routing Fabric
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-396: High-Altitude Pseudo-Satellite (HAPS) Inter-Platform Laser Cross-Links and Dynamic Topology Routing
//! - ADR-439: High-Altitude Pseudo-Satellite (HAPS) Stratospheric Coherent Free-Space Optical Routing Fabric (Stage 208)
//! - IETF draft-hyperii-core-protocol-03: Section 9.208 (Stage 208 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 208 HAPS Stratospheric Routing Wire Descriptor (`HAPS` in ASCII).
pub const HAPS_STRATOSPHERIC_ROUTING_MAGIC: [u8; 4] = [0x48, 0x41, 0x50, 0x53];

/// Wire protocol version for Stage 208 HAPS Engine.
pub const HAPS_STRATOSPHERIC_ROUTING_VERSION: u8 = 1;

/// Exact wire length for Stage 208 Canonical Wire Descriptor (240 bytes).
pub const HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 208 BLAKE3 MAC verification.
pub const DOMAIN_HAPS_STRATOSPHERIC_ROUTING_STR: &str =
    "HYPERII-V3-HAPS-STRATOSPHERIC-OPTICAL-ROUTING-V1";

/// Stage lifecycle flags.
pub const FLAG_HAPS_GIMBAL_CALIBRATED: u8 = 0x01;
pub const FLAG_HAPS_LINK_MEASURED: u8 = 0x02;
pub const FLAG_HAPS_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAPS_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAPS_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Inter-HAPS platform-to-platform optical cross-link mesh profile.
pub const PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH: u16 = 1;

/// HAPS-to-LEO satellite high-capacity optical feeder uplink profile.
pub const PROFILE_HAPS_TO_LEO_SATELLITE_FEEDER_UPLINK: u16 = 2;

/// HAPS-to-ground optical gateway cloud-penetrating downlink profile.
pub const PROFILE_HAPS_TO_GROUND_OPTICAL_GATEWAY_DOWNLINK: u16 = 3;

/// Disaster recovery rapid deployment HAPS constellation mesh profile.
pub const PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_HAPS_OPTICAL_LINK_COUNT: u32 = 1;
pub const MAX_HAPS_OPTICAL_LINK_COUNT: u32 = 2_000;

pub const MIN_HAPS_INTER_PLATFORM_DISTANCE_KM: u32 = 1;
pub const MAX_HAPS_INTER_PLATFORM_DISTANCE_KM: u32 = 1_000;

pub const MIN_HAPS_POINTING_ACCURACY_MICRORAD: u32 = 1;
pub const MAX_HAPS_POINTING_ACCURACY_MICRORAD: u32 = 1_000;

pub const MIN_HAPS_LINK_MARGIN_CB: u32 = 1;
pub const MAX_HAPS_LINK_MARGIN_CB: u32 = 5_000;

pub const MIN_HAPS_OPTICAL_THROUGHPUT_GBPS: u32 = 1;
pub const MAX_HAPS_OPTICAL_THROUGHPUT_GBPS: u32 = 1_000;

pub const MIN_HAPS_PACKET_JITTER_US: u32 = 1;
pub const MAX_HAPS_PACKET_JITTER_US: u32 = 10_000;

pub const MIN_HAPS_HANDOVER_LATENCY_MS: u32 = 1;
pub const MAX_HAPS_HANDOVER_LATENCY_MS: u32 = 1_000;

pub const MAX_HAPS_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 208 HAPS Stratospheric Routing Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HapsStratosphericRoutingError {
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
    OpticalLinkCountOutOfBounds {
        count: u32,
    },
    InterPlatformDistanceOutOfBounds {
        distance_km: u32,
    },
    PointingAccuracyOutOfBounds {
        accuracy_microrad: u32,
    },
    LinkMarginOutOfBounds {
        margin_cb: u32,
    },
    OpticalThroughputOutOfBounds {
        throughput_gbps: u32,
    },
    PacketJitterOutOfBounds {
        jitter_us: u32,
    },
    HandoverLatencyOutOfBounds {
        latency_ms: u32,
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

impl fmt::Display for HapsStratosphericRoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "HAPS magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "HAPS version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HAPS wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "HAPS lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "HAPS invalid profile id: {profile_id}")
            }
            Self::OpticalLinkCountOutOfBounds { count } => {
                write!(f, "HAPS optical link count out of bounds: {count}")
            }
            Self::InterPlatformDistanceOutOfBounds { distance_km } => {
                write!(
                    f,
                    "HAPS inter-platform distance out of bounds: {distance_km} km"
                )
            }
            Self::PointingAccuracyOutOfBounds { accuracy_microrad } => {
                write!(
                    f,
                    "HAPS pointing accuracy out of bounds: {accuracy_microrad} µrad"
                )
            }
            Self::LinkMarginOutOfBounds { margin_cb } => {
                write!(f, "HAPS link margin out of bounds: {margin_cb} cB")
            }
            Self::OpticalThroughputOutOfBounds { throughput_gbps } => {
                write!(
                    f,
                    "HAPS optical throughput out of bounds: {throughput_gbps} Gbps"
                )
            }
            Self::PacketJitterOutOfBounds { jitter_us } => {
                write!(f, "HAPS packet jitter out of bounds: {jitter_us} µs")
            }
            Self::HandoverLatencyOutOfBounds { latency_ms } => {
                write!(f, "HAPS handover latency out of bounds: {latency_ms} ms")
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "HAPS latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "HAPS non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "HAPS endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "HAPS keyed BLAKE3 MAC verification failed under {DOMAIN_HAPS_STRATOSPHERIC_ROUTING_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "HAPS lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HAPS optical gimbal calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HAPS optical link telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "HAPS entry count mismatch: calibration count {cal_count} != telemetry count {telemetry_count}"
                )
            }
        }
    }
}

impl std::error::Error for HapsStratosphericRoutingError {}

// ============================================================================
// STAGE 208 DATA STRUCTURES
// ============================================================================

/// Optical gimbal calibration entry for Stage 208 HAPS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HapsGimbalCalibrationEntry {
    pub gimbal_index: u32,
    pub coarse_azimuth_millirad: u32,
    pub coarse_elevation_millirad: u32,
    pub piezo_fine_steering_range_microrad: u32,
}

/// Optical link telemetry entry for Stage 208 HAPS Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HapsLinkTelemetryEntry {
    pub channel_index: u32,
    pub link_distance_km: u32,
    pub received_optical_power_nanowatts: u32,
    pub bit_error_rate_log10_scaled: u32,
}

/// Canonical 240-byte wire descriptor for Stage 208 HAPS Stratospheric Routing Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct HapsStratosphericRoutingDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_optical_link_count: u32,
    pub mean_inter_platform_distance_kilometers: u32,
    pub mean_pointing_accuracy_microradians: u32,
    pub mean_link_margin_centibels: u32,
    pub mean_optical_throughput_gigabits_per_sec: u32,
    pub mean_packet_jitter_microseconds: u32,
    pub mean_handover_latency_milliseconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub gimbal_calibration_merkle_root: [u8; 32],
    pub link_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HapsStratosphericRoutingDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN] {
        let mut bytes = [0u8; HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_optical_link_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_inter_platform_distance_kilometers.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_pointing_accuracy_microradians.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_link_margin_centibels.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_optical_throughput_gigabits_per_sec.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_packet_jitter_microseconds.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_handover_latency_milliseconds.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.gimbal_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.link_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_haps_stratospheric_routing_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HapsStratosphericRoutingError> {
        if bytes.len() != HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN {
            return Err(HapsStratosphericRoutingError::InvalidWireLength {
                expected: HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAPS_STRATOSPHERIC_ROUTING_MAGIC {
            return Err(HapsStratosphericRoutingError::InvalidMagic {
                expected: HAPS_STRATOSPHERIC_ROUTING_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HAPS_STRATOSPHERIC_ROUTING_VERSION {
            return Err(HapsStratosphericRoutingError::InvalidVersion {
                expected: HAPS_STRATOSPHERIC_ROUTING_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAPS_STAGES {
            return Err(HapsStratosphericRoutingError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_HAPS_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH
            ..=PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION)
            .contains(&profile_id)
        {
            return Err(HapsStratosphericRoutingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_optical_link_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAPS_OPTICAL_LINK_COUNT..=MAX_HAPS_OPTICAL_LINK_COUNT)
            .contains(&evaluated_optical_link_count)
        {
            return Err(HapsStratosphericRoutingError::OpticalLinkCountOutOfBounds {
                count: evaluated_optical_link_count,
            });
        }

        let mean_inter_platform_distance_kilometers =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAPS_INTER_PLATFORM_DISTANCE_KM..=MAX_HAPS_INTER_PLATFORM_DISTANCE_KM)
            .contains(&mean_inter_platform_distance_kilometers)
        {
            return Err(
                HapsStratosphericRoutingError::InterPlatformDistanceOutOfBounds {
                    distance_km: mean_inter_platform_distance_kilometers,
                },
            );
        }

        let mean_pointing_accuracy_microradians =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAPS_POINTING_ACCURACY_MICRORAD..=MAX_HAPS_POINTING_ACCURACY_MICRORAD)
            .contains(&mean_pointing_accuracy_microradians)
        {
            return Err(HapsStratosphericRoutingError::PointingAccuracyOutOfBounds {
                accuracy_microrad: mean_pointing_accuracy_microradians,
            });
        }

        let mean_link_margin_centibels =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAPS_LINK_MARGIN_CB..=MAX_HAPS_LINK_MARGIN_CB)
            .contains(&mean_link_margin_centibels)
        {
            return Err(HapsStratosphericRoutingError::LinkMarginOutOfBounds {
                margin_cb: mean_link_margin_centibels,
            });
        }

        let mean_optical_throughput_gigabits_per_sec =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAPS_OPTICAL_THROUGHPUT_GBPS..=MAX_HAPS_OPTICAL_THROUGHPUT_GBPS)
            .contains(&mean_optical_throughput_gigabits_per_sec)
        {
            return Err(
                HapsStratosphericRoutingError::OpticalThroughputOutOfBounds {
                    throughput_gbps: mean_optical_throughput_gigabits_per_sec,
                },
            );
        }

        let mean_packet_jitter_microseconds =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HAPS_PACKET_JITTER_US..=MAX_HAPS_PACKET_JITTER_US)
            .contains(&mean_packet_jitter_microseconds)
        {
            return Err(HapsStratosphericRoutingError::PacketJitterOutOfBounds {
                jitter_us: mean_packet_jitter_microseconds,
            });
        }

        let mean_handover_latency_milliseconds =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HAPS_HANDOVER_LATENCY_MS..=MAX_HAPS_HANDOVER_LATENCY_MS)
            .contains(&mean_handover_latency_milliseconds)
        {
            return Err(HapsStratosphericRoutingError::HandoverLatencyOutOfBounds {
                latency_ms: mean_handover_latency_milliseconds,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAPS_LATENCY_NS {
            return Err(HapsStratosphericRoutingError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_HAPS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HapsStratosphericRoutingError::EndpointIdentityCollision);
        }

        let mut gimbal_calibration_merkle_root = [0u8; 32];
        gimbal_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut link_telemetry_digest = [0u8; 32];
        link_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_haps_stratospheric_routing_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HapsStratosphericRoutingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_optical_link_count,
            mean_inter_platform_distance_kilometers,
            mean_pointing_accuracy_microradians,
            mean_link_margin_centibels,
            mean_optical_throughput_gigabits_per_sec,
            mean_packet_jitter_microseconds,
            mean_handover_latency_milliseconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            gimbal_calibration_merkle_root,
            link_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// MERKLE TREE & MAC UTILITIES
// ============================================================================

/// Computes binary Merkle tree root over 32-byte leaves using div_ceil(2) for odd nodes.
pub fn compute_haps_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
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

/// Computes keyed BLAKE3 MAC for Stage 208 wire descriptor slice 0..208.
pub fn compute_haps_stratospheric_routing_mac(wire_prefix: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    blake3_keyed_hash(auth_key, wire_prefix)
}

/// Helper function to create test node identities.
pub fn make_test_haps_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0x48; // 'H'
    node[1] = 0x41; // 'A'
    node[2] = 0x50; // 'P'
    node[3] = seed;
    node
}

// ============================================================================
// STAGE 208 ENGINE & STATE MACHINE
// ============================================================================

/// State machine engine for Stage 208 HAPS Stratospheric Routing.
pub struct HapsStratosphericRoutingEngine {
    current_epoch: u32,
    current_flags: u8,
    profile_id: u16,
    evaluated_optical_link_count: u32,
    mean_inter_platform_distance_kilometers: u32,
    mean_pointing_accuracy_microradians: u32,
    mean_link_margin_centibels: u32,
    mean_optical_throughput_gigabits_per_sec: u32,
    mean_packet_jitter_microseconds: u32,
    mean_handover_latency_milliseconds: u32,
    gimbal_calibration_merkle_root: [u8; 32],
    link_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
}

impl HapsStratosphericRoutingEngine {
    /// Instantiates engine at initial epoch with default authentication key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            current_flags: 0,
            profile_id: PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
            evaluated_optical_link_count: 0,
            mean_inter_platform_distance_kilometers: 0,
            mean_pointing_accuracy_microradians: 0,
            mean_link_margin_centibels: 0,
            mean_optical_throughput_gigabits_per_sec: 0,
            mean_packet_jitter_microseconds: 0,
            mean_handover_latency_milliseconds: 0,
            gimbal_calibration_merkle_root: [0u8; 32],
            link_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibrate multi-axis stratospheric optical gimbals and fine-pointing range.
    pub fn step1_calibrate_gimbals(
        &mut self,
        profile_id: u16,
        entries: &[HapsGimbalCalibrationEntry],
    ) -> Result<[u8; 32], HapsStratosphericRoutingError> {
        if entries.is_empty() {
            return Err(HapsStratosphericRoutingError::EmptyCalibrationEntries);
        }
        if !(MIN_HAPS_OPTICAL_LINK_COUNT..=MAX_HAPS_OPTICAL_LINK_COUNT)
            .contains(&(entries.len() as u32))
        {
            return Err(HapsStratosphericRoutingError::OpticalLinkCountOutOfBounds {
                count: entries.len() as u32,
            });
        }
        if !(PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH
            ..=PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION)
            .contains(&profile_id)
        {
            return Err(HapsStratosphericRoutingError::InvalidProfileId { profile_id });
        }

        let mut leaf_hashes = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.gimbal_index.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.coarse_azimuth_millirad.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.coarse_elevation_millirad.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.piezo_fine_steering_range_microrad.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        self.gimbal_calibration_merkle_root = compute_haps_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_optical_link_count = entries.len() as u32;

        match profile_id {
            PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH => {
                self.mean_pointing_accuracy_microradians = 15;
                self.mean_link_margin_centibels = 180; // 18.0 dB
                self.mean_optical_throughput_gigabits_per_sec = 100;
                self.mean_packet_jitter_microseconds = 25;
                self.mean_handover_latency_milliseconds = 12;
            }
            PROFILE_HAPS_TO_LEO_SATELLITE_FEEDER_UPLINK => {
                self.mean_pointing_accuracy_microradians = 25;
                self.mean_link_margin_centibels = 140; // 14.0 dB
                self.mean_optical_throughput_gigabits_per_sec = 250;
                self.mean_packet_jitter_microseconds = 40;
                self.mean_handover_latency_milliseconds = 20;
            }
            PROFILE_HAPS_TO_GROUND_OPTICAL_GATEWAY_DOWNLINK => {
                self.mean_pointing_accuracy_microradians = 18;
                self.mean_link_margin_centibels = 220; // 22.0 dB
                self.mean_optical_throughput_gigabits_per_sec = 500;
                self.mean_packet_jitter_microseconds = 15;
                self.mean_handover_latency_milliseconds = 8;
            }
            PROFILE_DISASTER_RECOVERY_RAPID_DEPLOYMENT_HAPS_CONSTELLATION => {
                self.mean_pointing_accuracy_microradians = 35;
                self.mean_link_margin_centibels = 160; // 16.0 dB
                self.mean_optical_throughput_gigabits_per_sec = 50;
                self.mean_packet_jitter_microseconds = 60;
                self.mean_handover_latency_milliseconds = 35;
            }
            _ => {
                self.mean_pointing_accuracy_microradians = 20;
                self.mean_link_margin_centibels = 150;
                self.mean_optical_throughput_gigabits_per_sec = 100;
                self.mean_packet_jitter_microseconds = 30;
                self.mean_handover_latency_milliseconds = 15;
            }
        }

        self.current_flags |= FLAG_HAPS_GIMBAL_CALIBRATED;
        Ok(self.gimbal_calibration_merkle_root)
    }

    /// Step 2: Measure inter-platform distance, optical power, and channel telemetry.
    pub fn step2_measure_link_telemetry(
        &mut self,
        entries: &[HapsLinkTelemetryEntry],
    ) -> Result<[u8; 32], HapsStratosphericRoutingError> {
        if (self.current_flags & FLAG_HAPS_GIMBAL_CALIBRATED) == 0 {
            return Err(HapsStratosphericRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAPS_GIMBAL_CALIBRATED,
                current: self.current_flags,
            });
        }
        if entries.is_empty() {
            return Err(HapsStratosphericRoutingError::EmptyTelemetryEntries);
        }
        if entries.len() != self.evaluated_optical_link_count as usize {
            return Err(HapsStratosphericRoutingError::MismatchedEntryCount {
                cal_count: self.evaluated_optical_link_count as usize,
                telemetry_count: entries.len(),
            });
        }

        let mut sum_dist = 0u64;
        let mut serialized_bytes = Vec::with_capacity(entries.len() * 16);

        for entry in entries {
            if !(MIN_HAPS_INTER_PLATFORM_DISTANCE_KM..=MAX_HAPS_INTER_PLATFORM_DISTANCE_KM)
                .contains(&entry.link_distance_km)
            {
                return Err(
                    HapsStratosphericRoutingError::InterPlatformDistanceOutOfBounds {
                        distance_km: entry.link_distance_km,
                    },
                );
            }

            sum_dist += entry.link_distance_km as u64;

            serialized_bytes.extend_from_slice(&entry.channel_index.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.link_distance_km.to_le_bytes());
            serialized_bytes
                .extend_from_slice(&entry.received_optical_power_nanowatts.to_le_bytes());
            serialized_bytes.extend_from_slice(&entry.bit_error_rate_log10_scaled.to_le_bytes());
        }

        let count = entries.len() as u64;
        self.mean_inter_platform_distance_kilometers = (sum_dist / count) as u32;

        self.link_telemetry_digest = blake3_hash(&serialized_bytes);
        self.current_flags |= FLAG_HAPS_LINK_MEASURED;

        Ok(self.link_telemetry_digest)
    }

    /// Step 3: Latch post-state root, verify monotonic epoch, and seal canonical 240-byte wire descriptor.
    pub fn step3_latch_haps_state(
        &mut self,
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HapsStratosphericRoutingDescriptor,
            [u8; HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN],
        ),
        HapsStratosphericRoutingError,
    > {
        if self.current_flags & (FLAG_HAPS_GIMBAL_CALIBRATED | FLAG_HAPS_LINK_MEASURED)
            != (FLAG_HAPS_GIMBAL_CALIBRATED | FLAG_HAPS_LINK_MEASURED)
        {
            return Err(HapsStratosphericRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAPS_GIMBAL_CALIBRATED | FLAG_HAPS_LINK_MEASURED,
                current: self.current_flags,
            });
        }
        if offered_epoch <= self.current_epoch {
            return Err(HapsStratosphericRoutingError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HapsStratosphericRoutingError::EndpointIdentityCollision);
        }

        let t0 = Instant::now();

        let mut post_state_buf = [0u8; 128];
        post_state_buf[0..32].copy_from_slice(&self.gimbal_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.link_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(tx_master);
        post_state_buf[96..128].copy_from_slice(rx_target);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        self.current_epoch = offered_epoch;
        self.current_flags |= FLAG_HAPS_STATE_LATCHED | FLAG_HAPS_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        let mut desc = HapsStratosphericRoutingDescriptor {
            magic: HAPS_STRATOSPHERIC_ROUTING_MAGIC,
            version: HAPS_STRATOSPHERIC_ROUTING_VERSION,
            flags: self.current_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_optical_link_count: self.evaluated_optical_link_count,
            mean_inter_platform_distance_kilometers: self.mean_inter_platform_distance_kilometers,
            mean_pointing_accuracy_microradians: self.mean_pointing_accuracy_microradians,
            mean_link_margin_centibels: self.mean_link_margin_centibels,
            mean_optical_throughput_gigabits_per_sec: self.mean_optical_throughput_gigabits_per_sec,
            mean_packet_jitter_microseconds: self.mean_packet_jitter_microseconds,
            mean_handover_latency_milliseconds: self.mean_handover_latency_milliseconds,
            execution_latency_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            gimbal_calibration_merkle_root: self.gimbal_calibration_merkle_root,
            link_telemetry_digest: self.link_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let keyed_mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = keyed_mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience runner executing the entire 3-step lifecycle.
    pub fn execute_full_haps_lifecycle(
        &mut self,
        profile_id: u16,
        cal_entries: &[HapsGimbalCalibrationEntry],
        telemetry_entries: &[HapsLinkTelemetryEntry],
        offered_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            HapsStratosphericRoutingDescriptor,
            [u8; HAPS_STRATOSPHERIC_ROUTING_WIRE_LEN],
        ),
        HapsStratosphericRoutingError,
    > {
        self.step1_calibrate_gimbals(profile_id, cal_entries)?;
        self.step2_measure_link_telemetry(telemetry_entries)?;
        self.step3_latch_haps_state(offered_epoch, tx_master, rx_target)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_gimbal_cals() -> Vec<HapsGimbalCalibrationEntry> {
        vec![
            HapsGimbalCalibrationEntry {
                gimbal_index: 0,
                coarse_azimuth_millirad: 1_200,
                coarse_elevation_millirad: 450,
                piezo_fine_steering_range_microrad: 150,
            },
            HapsGimbalCalibrationEntry {
                gimbal_index: 1,
                coarse_azimuth_millirad: 2_400,
                coarse_elevation_millirad: 320,
                piezo_fine_steering_range_microrad: 180,
            },
            HapsGimbalCalibrationEntry {
                gimbal_index: 2,
                coarse_azimuth_millirad: 3_100,
                coarse_elevation_millirad: 580,
                piezo_fine_steering_range_microrad: 120,
            },
        ]
    }

    fn sample_link_telemetry() -> Vec<HapsLinkTelemetryEntry> {
        vec![
            HapsLinkTelemetryEntry {
                channel_index: 0,
                link_distance_km: 180,
                received_optical_power_nanowatts: 450,
                bit_error_rate_log10_scaled: 9,
            },
            HapsLinkTelemetryEntry {
                channel_index: 1,
                link_distance_km: 220,
                received_optical_power_nanowatts: 380,
                bit_error_rate_log10_scaled: 8,
            },
            HapsLinkTelemetryEntry {
                channel_index: 2,
                link_distance_km: 150,
                received_optical_power_nanowatts: 520,
                bit_error_rate_log10_scaled: 10,
            },
        ]
    }

    #[test]
    fn test_haps_stratospheric_routing_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HapsStratosphericRoutingEngine::new(100).with_auth_key(auth_key);

        let cals = sample_gimbal_cals();
        let telemetry = sample_link_telemetry();

        let tx_master = make_test_haps_node(0x01);
        let rx_target = make_test_haps_node(0x02);

        let (desc, wire) = engine
            .execute_full_haps_lifecycle(
                PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH,
                &cals,
                &telemetry,
                101,
                &tx_master,
                &rx_target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, HAPS_STRATOSPHERIC_ROUTING_MAGIC);
        assert_eq!(desc.version, HAPS_STRATOSPHERIC_ROUTING_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAPS_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_INTER_HAPS_INTER_PLATFORM_CROSS_LINK_MESH
        );
        assert_eq!(desc.epoch, 101);
        assert_eq!(desc.evaluated_optical_link_count, 3);
        assert_eq!(desc.mean_inter_platform_distance_kilometers, 183);
        assert_eq!(desc.mean_pointing_accuracy_microradians, 15);
        assert_eq!(desc.mean_link_margin_centibels, 180);
        assert_eq!(desc.mean_optical_throughput_gigabits_per_sec, 100);
        assert_eq!(desc.mean_packet_jitter_microseconds, 25);
        assert_eq!(desc.mean_handover_latency_milliseconds, 12);
        assert!(desc.execution_latency_ns <= MAX_HAPS_LATENCY_NS);

        let decoded = HapsStratosphericRoutingDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decoding must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_haps_stratospheric_routing_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HapsStratosphericRoutingEngine::new(200).with_auth_key(auth_key);

        let cals = sample_gimbal_cals();
        let telemetry = sample_link_telemetry();

        let tx = make_test_haps_node(0x10);
        let rx = make_test_haps_node(0x20);

        let (_, wire) = engine
            .execute_full_haps_lifecycle(
                PROFILE_HAPS_TO_LEO_SATELLITE_FEEDER_UPLINK,
                &cals,
                &telemetry,
                201,
                &tx,
                &rx,
            )
            .unwrap();

        // 16 distinct byte offsets across the 240-byte wire descriptor
        let offsets = [
            0,   // magic
            4,   // version
            5,   // flags
            6,   // profile_id
            8,   // epoch
            12,  // evaluated_optical_link_count
            16,  // mean_inter_platform_distance_kilometers
            20,  // mean_pointing_accuracy_microradians
            24,  // mean_link_margin_centibels
            28,  // mean_optical_throughput_gigabits_per_sec
            32,  // mean_packet_jitter_microseconds
            40,  // execution_latency_ns
            50,  // tx_master
            82,  // rx_target
            115, // cal merkle root
            210, // keyed MAC
        ];

        for &offset in &offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            let result = HapsStratosphericRoutingDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tampering at offset {offset} must be rejected"
            );
        }
    }

    #[test]
    fn test_haps_stratospheric_routing_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HapsStratosphericRoutingEngine::new(500).with_auth_key(auth_key);

        // 1. Invalid profile ID
        let cals = sample_gimbal_cals();
        let err = engine.step1_calibrate_gimbals(99, &cals);
        assert_eq!(
            err.unwrap_err(),
            HapsStratosphericRoutingError::InvalidProfileId { profile_id: 99 }
        );

        // 2. Out of order step 2
        let telemetry = sample_link_telemetry();
        let mut uncalibrated = HapsStratosphericRoutingEngine::new(500);
        let err = uncalibrated.step2_measure_link_telemetry(&telemetry);
        assert_eq!(
            err.unwrap_err(),
            HapsStratosphericRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAPS_GIMBAL_CALIBRATED,
                current: 0,
            }
        );

        // 3. Monotonic epoch violation
        let _ =
            engine.step1_calibrate_gimbals(PROFILE_HAPS_TO_GROUND_OPTICAL_GATEWAY_DOWNLINK, &cals);
        let _ = engine.step2_measure_link_telemetry(&telemetry);
        let tx = make_test_haps_node(0x01);
        let rx = make_test_haps_node(0x02);
        let err = engine.step3_latch_haps_state(500, &tx, &rx);
        assert_eq!(
            err.unwrap_err(),
            HapsStratosphericRoutingError::NonMonotonicEpoch {
                current_epoch: 500,
                offered_epoch: 500,
            }
        );

        // 4. Endpoint collision
        let err = engine.step3_latch_haps_state(501, &tx, &tx);
        assert_eq!(
            err.unwrap_err(),
            HapsStratosphericRoutingError::EndpointIdentityCollision
        );
    }
}
