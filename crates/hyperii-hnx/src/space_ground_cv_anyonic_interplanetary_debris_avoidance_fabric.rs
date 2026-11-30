#![forbid(unsafe_code)]

//! Stage 364 (`HAOD`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Orbital Debris & Micrometeoroid Avoidance
//! Optical Mesh Fabric (`ADR-595`, `CONF-346`, Chapter 348).
//!
//! Enforces conjunction collision-avoidance reliability, LiDAR debris tracking fidelity,
//! evasive slew optical link margins, keep-out handover continuity, miss-distance clearance
//! and slew-lead bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated with keyed BLAKE3 MACs under `HYPERII-V3-HAOD-DEBRIS-AVOIDANCE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 364 (`HAOD`).
pub const HAOD_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x44];
/// Wire protocol version for Stage 364 descriptors.
pub const HAOD_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaodDescriptor`].
pub const HAOD_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 364 descriptors.
pub const HAOD_FLAG_DEBRIS_TRACK_LOCKED: u8 = 0x01;
pub const HAOD_FLAG_CONJUNCTION_SLEW_READY: u8 = 0x02;
pub const HAOD_FLAG_OPTICAL_HANDOVER_ARMED: u8 = 0x04;
pub const HAOD_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOD_DEFAULT_FLAGS: u8 = HAOD_FLAG_DEBRIS_TRACK_LOCKED
    | HAOD_FLAG_CONJUNCTION_SLEW_READY
    | HAOD_FLAG_OPTICAL_HANDOVER_ARMED
    | HAOD_FLAG_PQ_AUTHENTICATED;

/// Supported orbital debris & micrometeoroid avoidance profiles.
pub const PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH: u16 = 0x0201;
pub const PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY: u16 = 0x0202;
pub const PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE: u16 = 0x0203;

/// Maximum permitted debris avoidance engine execution latency (10.00 ms).
pub const MAX_HAOD_LATENCY_NS: u64 = 10_000_000;
/// Minimum required conjunction collision-avoidance reliability (0.996000 = 996,000 ppm).
pub const MIN_HAOD_COLLISION_AVOIDANCE_PPM: u32 = 996_000;
/// Minimum required LiDAR debris trajectory tracking fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOD_LIDAR_DEBRIS_TRACK_PPM: u32 = 995_000;
/// Minimum required evasive optical handover link margin (24.50 dB = 2,450 x100).
pub const MIN_HAOD_EVASIVE_LINK_MARGIN_DB_X100: u32 = 2_450;
/// Minimum required optical keep-alive handover continuity (0.994000 = 994,000 ppm).
pub const MIN_HAOD_HANDOVER_CONTINUITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 364 keyed MACs.
pub const HAOD_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOD-DEBRIS-AVOIDANCE-V1";

/// Error variants surfaced by Stage 364 orbital debris & micrometeoroid avoidance engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaodError {
    InvalidLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidFlags(u8),
    UnknownProfile(u16),
    NonMonotonicEpoch {
        last_epoch: u32,
        provided_epoch: u32,
    },
    EmptyAvoidanceNodeSet,
    AvoidanceOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    ThresholdBelowMinimum {
        index: usize,
        field: &'static str,
        value: u32,
        minimum: u32,
    },
    LatencySloExceeded {
        latency_ns: u64,
        max_ns: u64,
    },
    InvalidMerkleRoot,
    InvalidTelemetryDigest,
    InvalidPostStateRoot,
    InvalidMac,
}

impl fmt::Display for HaodError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOD descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOD magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOD wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOD flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOD profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOD non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyAvoidanceNodeSet => write!(f, "HAOD avoidance node slice must not be empty"),
            Self::AvoidanceOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOD avoidance node {index} field `{field}` out of bounds: {value}"
                )
            }
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => {
                write!(
                    f,
                    "HAOD avoidance node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOD latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOD avoidance Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOD telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOD latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOD keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaodError {}

/// Single orbital debris & micrometeoroid avoidance optical corridor telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaodDebrisAvoidanceNode {
    pub corridor_node_id: u32,
    pub collision_avoidance_ppm: u32,
    pub lidar_debris_track_ppm: u32,
    pub evasive_link_margin_db_x100: u32,
    pub handover_continuity_ppm: u32,
    pub miss_distance_clearance_m: u32,
    pub slew_maneuver_lead_ms: u32,
    pub avoidance_telemetry_digest: [u8; 32],
}

impl HaodDebrisAvoidanceNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAODLEAF");
        buf[8..12].copy_from_slice(&self.corridor_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.collision_avoidance_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.lidar_debris_track_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.evasive_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.handover_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.miss_distance_clearance_m.to_le_bytes());
        buf[32..36].copy_from_slice(&self.slew_maneuver_lead_ms.to_le_bytes());
        buf[36..68].copy_from_slice(&self.avoidance_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 364 (`HAOD`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaodDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_collision_avoidance_ppm: u32,
    pub mean_lidar_debris_track_ppm: u32,
    pub mean_evasive_link_margin_db_x100: u32,
    pub mean_handover_continuity_ppm: u32,
    pub mean_miss_distance_clearance_m: u32,
    pub mean_slew_maneuver_lead_ms: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub avoidance_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaodDescriptor>() == HAOD_DESCRIPTOR_BYTES);

/// Validated debris avoidance optical mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaodValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_collision_avoidance_ppm: u32,
    pub mean_lidar_debris_track_ppm: u32,
    pub mean_evasive_link_margin_db_x100: u32,
    pub mean_handover_continuity_ppm: u32,
    pub mean_miss_distance_clearance_m: u32,
    pub mean_slew_maneuver_lead_ms: u32,
    pub avoidance_merkle_root: [u8; 32],
}

/// Validates whether a Stage 364 debris avoidance profile identifier is supported.
#[must_use]
pub const fn is_valid_haod_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH
            | PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY
            | PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over avoidance nodes.
#[must_use]
pub fn derive_merkle_root_haod(nodes: &[HaodDebrisAvoidanceNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOD-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaodDebrisAvoidanceNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOD");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over avoidance means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haod(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    avoidance_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOD-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(avoidance_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haod(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    avoidance_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOD-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(avoidance_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOD_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haod_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOD_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haod_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaodError> {
    if value > max_allowed {
        return Err(HaodError::AvoidanceOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaodError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaodDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOD_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOD_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_collision_avoidance_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_lidar_debris_track_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_evasive_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_handover_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_miss_distance_clearance_m.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_slew_maneuver_lead_ms.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.avoidance_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaodError> {
        if bytes.len() != HAOD_DESCRIPTOR_BYTES {
            return Err(HaodError::InvalidLength {
                expected: HAOD_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_collision_avoidance_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_lidar_debris_track_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_evasive_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_handover_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_miss_distance_clearance_m =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_slew_maneuver_lead_ms =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut avoidance_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        avoidance_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_collision_avoidance_ppm,
            mean_lidar_debris_track_ppm,
            mean_evasive_link_margin_db_x100,
            mean_handover_continuity_ppm,
            mean_miss_distance_clearance_m,
            mean_slew_maneuver_lead_ms,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            avoidance_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 364 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaodDebrisAvoidanceNode]>,
    ) -> Result<Self, HaodError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOD_MAGIC {
            return Err(HaodError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOD_WIRE_VERSION {
            return Err(HaodError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOD_DEFAULT_FLAGS {
            return Err(HaodError::InvalidFlags(desc.flags));
        }
        if !is_valid_haod_profile(desc.profile_id) {
            return Err(HaodError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaodError::EmptyAvoidanceNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOD_LATENCY_NS {
            return Err(HaodError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOD_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaodError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haod(nodes);
            if desc.avoidance_merkle_root != expected_merkle {
                return Err(HaodError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haod(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_collision_avoidance_ppm,
                desc.mean_lidar_debris_track_ppm,
                desc.mean_evasive_link_margin_db_x100,
                desc.mean_handover_continuity_ppm,
                desc.mean_miss_distance_clearance_m,
                desc.mean_slew_maneuver_lead_ms,
            ],
            desc.execution_latency_ns,
            &desc.avoidance_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaodError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haod(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.avoidance_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaodError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haod_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaodError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 364 Orbital Debris & Micrometeoroid Avoidance Mesh.
#[derive(Debug, Clone)]
pub struct HaodDebrisAvoidanceEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaodDebrisAvoidanceEngine {
    /// Initializes a new debris avoidance mesh engine with genesis root `HAOD-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOD-GENESIS-ROOT-V1"),
            total_latched_operations: 0,
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
        }
    }

    #[must_use]
    pub const fn last_epoch(&self) -> u32 {
        self.last_epoch
    }

    #[must_use]
    pub const fn last_state_root(&self) -> [u8; 32] {
        self.last_state_root
    }

    #[must_use]
    pub const fn total_latched_operations(&self) -> u64 {
        self.total_latched_operations
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, avoidance bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaodDebrisAvoidanceNode],
    ) -> Result<HaodValidatedBatch, HaodError> {
        if !is_valid_haod_profile(profile_id) {
            return Err(HaodError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaodError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaodError::EmptyAvoidanceNodeSet);
        }

        let mut sum_avoid: u64 = 0;
        let mut sum_track: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_cont: u64 = 0;
        let mut sum_miss: u64 = 0;
        let mut sum_slew: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haod_min_bound(
                index,
                "collision_avoidance_ppm",
                node.collision_avoidance_ppm,
                MIN_HAOD_COLLISION_AVOIDANCE_PPM,
                1_000_000,
            )?;
            check_haod_min_bound(
                index,
                "lidar_debris_track_ppm",
                node.lidar_debris_track_ppm,
                MIN_HAOD_LIDAR_DEBRIS_TRACK_PPM,
                1_000_000,
            )?;
            check_haod_min_bound(
                index,
                "evasive_link_margin_db_x100",
                node.evasive_link_margin_db_x100,
                MIN_HAOD_EVASIVE_LINK_MARGIN_DB_X100,
                6_200,
            )?;
            check_haod_min_bound(
                index,
                "handover_continuity_ppm",
                node.handover_continuity_ppm,
                MIN_HAOD_HANDOVER_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(50..=50_000).contains(&node.miss_distance_clearance_m) {
                return Err(HaodError::AvoidanceOutOfBounds {
                    index,
                    field: "miss_distance_clearance_m",
                    value: node.miss_distance_clearance_m,
                });
            }
            if !(15..=2_500).contains(&node.slew_maneuver_lead_ms) {
                return Err(HaodError::AvoidanceOutOfBounds {
                    index,
                    field: "slew_maneuver_lead_ms",
                    value: node.slew_maneuver_lead_ms,
                });
            }

            sum_avoid += u64::from(node.collision_avoidance_ppm);
            sum_track += u64::from(node.lidar_debris_track_ppm);
            sum_margin += u64::from(node.evasive_link_margin_db_x100);
            sum_cont += u64::from(node.handover_continuity_ppm);
            sum_miss += u64::from(node.miss_distance_clearance_m);
            sum_slew += u64::from(node.slew_maneuver_lead_ms);
        }

        let count = nodes.len() as u64;
        Ok(HaodValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_collision_avoidance_ppm: (sum_avoid / count) as u32,
            mean_lidar_debris_track_ppm: (sum_track / count) as u32,
            mean_evasive_link_margin_db_x100: (sum_margin / count) as u32,
            mean_handover_continuity_ppm: (sum_cont / count) as u32,
            mean_miss_distance_clearance_m: (sum_miss / count) as u32,
            mean_slew_maneuver_lead_ms: (sum_slew / count) as u32,
            avoidance_merkle_root: derive_merkle_root_haod(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaodDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaodValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaodDescriptor, HaodError> {
        if execution_latency_ns > MAX_HAOD_LATENCY_NS {
            return Err(HaodError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOD_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haod(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_collision_avoidance_ppm,
                batch.mean_lidar_debris_track_ppm,
                batch.mean_evasive_link_margin_db_x100,
                batch.mean_handover_continuity_ppm,
                batch.mean_miss_distance_clearance_m,
                batch.mean_slew_maneuver_lead_ms,
            ],
            execution_latency_ns,
            &batch.avoidance_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haod(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.avoidance_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaodDescriptor {
            magic: HAOD_MAGIC,
            version: HAOD_WIRE_VERSION,
            flags: HAOD_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_collision_avoidance_ppm: batch.mean_collision_avoidance_ppm,
            mean_lidar_debris_track_ppm: batch.mean_lidar_debris_track_ppm,
            mean_evasive_link_margin_db_x100: batch.mean_evasive_link_margin_db_x100,
            mean_handover_continuity_ppm: batch.mean_handover_continuity_ppm,
            mean_miss_distance_clearance_m: batch.mean_miss_distance_clearance_m,
            mean_slew_maneuver_lead_ms: batch.mean_slew_maneuver_lead_ms,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            avoidance_merkle_root: batch.avoidance_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haod_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaodDescriptor,
        nodes: &[HaodDebrisAvoidanceNode],
    ) -> Result<[u8; HAOD_DESCRIPTOR_BYTES], HaodError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaodError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaodDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaodDebrisAvoidanceNode],
        execution_latency_ns: u64,
    ) -> Result<(HaodDescriptor, [u8; HAOD_DESCRIPTOR_BYTES]), HaodError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a debris avoidance corridor node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haod_node(index: u32, epoch: u32) -> HaodDebrisAvoidanceNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAODNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaodDebrisAvoidanceNode {
        corridor_node_id: index + 1,
        collision_avoidance_ppm: 998_400 + (index * 17 + epoch * 7) % 1_450,
        lidar_debris_track_ppm: 997_750 + (index * 19 + epoch * 9) % 2_050,
        evasive_link_margin_db_x100: 3_340 + (index * 47 + epoch * 19) % 1_500,
        handover_continuity_ppm: 996_950 + (index * 23 + epoch * 11) % 2_800,
        miss_distance_clearance_m: 1_250 + (index * 320 + epoch * 140) % 12_000,
        slew_maneuver_lead_ms: 140 + (index * 25 + epoch * 15) % 900,
        avoidance_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaodDebrisAvoidanceEngine {
        HaodDebrisAvoidanceEngine::new(
            blake3_hash(b"HAOD-UNIT-MAC-KEY"),
            blake3_hash(b"HAOD-UNIT-TX-HGEI"),
            blake3_hash(b"HAOD-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haod_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaodDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH,
            PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY,
            PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaodDebrisAvoidanceNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haod_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOD_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 364 HAOD latch must succeed");
            assert_eq!(desc.magic, HAOD_MAGIC);
            assert_eq!(desc.version, HAOD_WIRE_VERSION);
            assert_eq!(desc.flags, HAOD_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaodDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haod_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haod_node(0, 1)]),
            Err(HaodError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[]),
            Err(HaodError::EmptyAvoidanceNodeSet)
        ));

        let mut low_avoid = vec![make_test_haod_node(0, 1), make_test_haod_node(1, 1)];
        low_avoid[1].collision_avoidance_ppm = MIN_HAOD_COLLISION_AVOIDANCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY,
                1,
                &low_avoid,
                140_000
            ),
            Err(HaodError::ThresholdBelowMinimum {
                index: 1,
                field: "collision_avoidance_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haod_node(0, 1)];
        low_margin[0].evasive_link_margin_db_x100 = MIN_HAOD_EVASIVE_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE,
                1,
                &low_margin,
                140_000
            ),
            Err(HaodError::ThresholdBelowMinimum {
                field: "evasive_link_margin_db_x100",
                ..
            })
        ));

        let mut high_slew = vec![make_test_haod_node(0, 1)];
        high_slew[0].slew_maneuver_lead_ms = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE,
                1,
                &high_slew,
                140_000
            ),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "slew_maneuver_lead_ms",
                ..
            })
        ));

        let good = vec![make_test_haod_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH,
                1,
                &good,
                MAX_HAOD_LATENCY_NS + 1
            ),
            Err(HaodError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaodDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaodError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haod_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haod_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haod(&single),
            derive_merkle_root_haod(&single)
        );
        let five: Vec<HaodDebrisAvoidanceNode> =
            (0..5).map(|idx| make_test_haod_node(idx, 3)).collect();
        let eight: Vec<HaodDebrisAvoidanceNode> =
            (0..8).map(|idx| make_test_haod_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haod(&five);
        let r8 = derive_merkle_root_haod(&eight);
        assert_ne!(r5, derive_merkle_root_haod(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haod(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haod(&[]),
            blake3_hash(b"HAOD-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haod_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haod_node(0, 1);
        n.collision_avoidance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "collision_avoidance_ppm",
                ..
            })
        ));

        let mut n = make_test_haod_node(0, 1);
        n.lidar_debris_track_ppm = MIN_HAOD_LIDAR_DEBRIS_TRACK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaodError::ThresholdBelowMinimum {
                field: "lidar_debris_track_ppm",
                ..
            })
        ));
        n.lidar_debris_track_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "lidar_debris_track_ppm",
                ..
            })
        ));

        let mut n = make_test_haod_node(0, 1);
        n.evasive_link_margin_db_x100 = 6_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "evasive_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haod_node(0, 1);
        n.handover_continuity_ppm = MIN_HAOD_HANDOVER_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaodError::ThresholdBelowMinimum {
                field: "handover_continuity_ppm",
                ..
            })
        ));
        n.handover_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "handover_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_haod_node(0, 1);
        n.miss_distance_clearance_m = 49;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "miss_distance_clearance_m",
                ..
            })
        ));
        n.miss_distance_clearance_m = 50_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "miss_distance_clearance_m",
                ..
            })
        ));

        let mut n = make_test_haod_node(0, 1);
        n.slew_maneuver_lead_ms = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LEO_CONJUNCTION_CORRIDOR_MESH, 1, &[n]),
            Err(HaodError::AvoidanceOutOfBounds {
                field: "slew_maneuver_lead_ms",
                ..
            })
        ));

        let nodes = vec![make_test_haod_node(0, 1), make_test_haod_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOD");
        assert_eq!(wire[4], HAOD_WIRE_VERSION);
        assert_eq!(wire[5], HAOD_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MICROMETEOROID_FLUX_DODGE_ARRAY
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            1
        );
        assert_eq!(
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]),
            2
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().unwrap()),
            250_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.avoidance_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaodDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haod_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaodDebrisAvoidanceNode {
            corridor_node_id: 1,
            collision_avoidance_ppm: MIN_HAOD_COLLISION_AVOIDANCE_PPM,
            lidar_debris_track_ppm: MIN_HAOD_LIDAR_DEBRIS_TRACK_PPM,
            evasive_link_margin_db_x100: MIN_HAOD_EVASIVE_LINK_MARGIN_DB_X100,
            handover_continuity_ppm: MIN_HAOD_HANDOVER_CONTINUITY_PPM,
            miss_distance_clearance_m: 50,
            slew_maneuver_lead_ms: 15,
            avoidance_telemetry_digest: blake3_hash(b"MIN-DEBRIS-AVOIDANCE"),
        };
        let max_node = HaodDebrisAvoidanceNode {
            corridor_node_id: 2,
            collision_avoidance_ppm: 1_000_000,
            lidar_debris_track_ppm: 1_000_000,
            evasive_link_margin_db_x100: 6_200,
            handover_continuity_ppm: 1_000_000,
            miss_distance_clearance_m: 50_000,
            slew_maneuver_lead_ms: 2_500,
            avoidance_telemetry_digest: blake3_hash(b"MAX-DEBRIS-AVOIDANCE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_LAGRANGE_HALO_KEEP_OUT_BRIDGE,
                1,
                &[min_node, max_node],
                MAX_HAOD_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_collision_avoidance_ppm, 998_000);
        assert_eq!(desc.mean_lidar_debris_track_ppm, 997_500);
        assert_eq!(desc.mean_evasive_link_margin_db_x100, 4_325);
        assert_eq!(desc.mean_handover_continuity_ppm, 997_000);
        assert_eq!(desc.mean_miss_distance_clearance_m, 25_025);
        assert_eq!(desc.mean_slew_maneuver_lead_ms, 1_257);
        assert_eq!(desc.execution_latency_ns, MAX_HAOD_LATENCY_NS);
    }
}
