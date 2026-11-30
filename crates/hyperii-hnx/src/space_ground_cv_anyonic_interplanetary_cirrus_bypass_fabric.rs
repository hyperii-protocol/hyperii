#![forbid(unsafe_code)]

//! Stage 380 (`HAOL`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Cirrus Ice-Crystal Forward-Scattering &
//! Sub-Visual Cloud Optical Bypass Mesh Fabric (`ADR-611`, `CONF-362`, Chapter 364).
//!
//! Enforces forward-scattering rejection, optical site-diversity handover locking,
//! cirrus link margins, Strehl wavefront coherence, cirrus optical depth and ice-crystal
//! aspect-ratio bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated with keyed BLAKE3 MACs under `HYPERII-V3-HAOL-CIRRUS-BYPASS-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 380 (`HAOL`).
pub const HAOL_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4C];
/// Wire protocol version for Stage 380 descriptors.
pub const HAOL_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaolDescriptor`].
pub const HAOL_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 380 descriptors.
pub const HAOL_FLAG_CIRRUS_SCATTER_REJECTED: u8 = 0x01;
pub const HAOL_FLAG_DIVERSITY_SITE_ROUTED: u8 = 0x02;
pub const HAOL_FLAG_LIDAR_CLOUD_MAPPED: u8 = 0x04;
pub const HAOL_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOL_DEFAULT_FLAGS: u8 = HAOL_FLAG_CIRRUS_SCATTER_REJECTED
    | HAOL_FLAG_DIVERSITY_SITE_ROUTED
    | HAOL_FLAG_LIDAR_CLOUD_MAPPED
    | HAOL_FLAG_PQ_AUTHENTICATED;

/// Supported cirrus ice-crystal forward-scattering & sub-visual cloud bypass profiles.
pub const PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS: u16 = 0x0201;
pub const PROFILE_ICE_PLATE_HALO_POLAR_FILTER: u16 = 0x0202;
pub const PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF: u16 = 0x0203;

/// Maximum permitted cirrus bypass fabric execution latency (10.00 ms).
pub const MAX_HAOL_LATENCY_NS: u64 = 10_000_000;
/// Minimum required forward-scattering rejection efficiency (0.995000 = 995,000 ppm).
pub const MIN_HAOL_FORWARD_SCATTER_REJECTION_PPM: u32 = 995_000;
/// Minimum required diversity site handover lock fidelity (0.996000 = 996,000 ppm).
pub const MIN_HAOL_DIVERSITY_HANDOVER_LOCK_PPM: u32 = 996_000;
/// Minimum required cirrus slant link margin (29.50 dB = 2,950 x100).
pub const MIN_HAOL_CIRRUS_LINK_MARGIN_DB_X100: u32 = 2_950;
/// Minimum required wavefront Strehl lock coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOL_WAVEFRONT_STREHL_LOCK_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 380 keyed MACs.
pub const HAOL_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOL-CIRRUS-BYPASS-V1";

/// Error variants surfaced by Stage 380 cirrus optical bypass engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaolError {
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
    EmptyCirrusNodeSet,
    CirrusOutOfBounds {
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

impl fmt::Display for HaolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOL descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOL magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOL wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOL flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOL profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOL non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyCirrusNodeSet => {
                write!(f, "HAOL cirrus bypass node slice must not be empty")
            }
            Self::CirrusOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOL cirrus node {index} field `{field}` out of bounds: {value}"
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
                    "HAOL cirrus node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOL latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOL cirrus bypass Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOL telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOL latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOL keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaolError {}

/// Single cirrus ice-crystal forward-scattering & optical bypass relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaolCirrusBypassNode {
    pub terminal_node_id: u32,
    pub forward_scatter_rejection_ppm: u32,
    pub diversity_handover_lock_ppm: u32,
    pub cirrus_link_margin_db_x100: u32,
    pub wavefront_strehl_lock_ppm: u32,
    pub cirrus_optical_depth_x1000: u32,
    pub ice_crystal_aspect_ratio_x100: u32,
    pub cirrus_telemetry_digest: [u8; 32],
}

impl HaolCirrusBypassNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOLLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.forward_scatter_rejection_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.diversity_handover_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cirrus_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.wavefront_strehl_lock_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cirrus_optical_depth_x1000.to_le_bytes());
        buf[32..36].copy_from_slice(&self.ice_crystal_aspect_ratio_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.cirrus_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 380 (`HAOL`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaolDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_forward_scatter_rejection_ppm: u32,
    pub mean_diversity_handover_lock_ppm: u32,
    pub mean_cirrus_link_margin_db_x100: u32,
    pub mean_wavefront_strehl_lock_ppm: u32,
    pub mean_cirrus_optical_depth_x1000: u32,
    pub mean_ice_crystal_aspect_ratio_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cirrus_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaolDescriptor>() == HAOL_DESCRIPTOR_BYTES);

/// Validated cirrus ice-crystal optical bypass batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaolValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_forward_scatter_rejection_ppm: u32,
    pub mean_diversity_handover_lock_ppm: u32,
    pub mean_cirrus_link_margin_db_x100: u32,
    pub mean_wavefront_strehl_lock_ppm: u32,
    pub mean_cirrus_optical_depth_x1000: u32,
    pub mean_ice_crystal_aspect_ratio_x100: u32,
    pub cirrus_merkle_root: [u8; 32],
}

/// Validates whether a Stage 380 cirrus optical bypass profile identifier is supported.
#[must_use]
pub const fn is_valid_haol_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS
            | PROFILE_ICE_PLATE_HALO_POLAR_FILTER
            | PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over cirrus bypass nodes.
#[must_use]
pub fn derive_merkle_root_haol(nodes: &[HaolCirrusBypassNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOL-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaolCirrusBypassNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOL");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over cirrus bypass means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haol(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    cirrus_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOL-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(cirrus_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haol(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    cirrus_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOL-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(cirrus_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOL_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haol_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOL_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haol_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaolError> {
    if value > max_allowed {
        return Err(HaolError::CirrusOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaolError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaolDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOL_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOL_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_forward_scatter_rejection_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_diversity_handover_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cirrus_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_wavefront_strehl_lock_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_cirrus_optical_depth_x1000.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_ice_crystal_aspect_ratio_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.cirrus_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaolError> {
        if bytes.len() != HAOL_DESCRIPTOR_BYTES {
            return Err(HaolError::InvalidLength {
                expected: HAOL_DESCRIPTOR_BYTES,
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
        let mean_forward_scatter_rejection_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_diversity_handover_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cirrus_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_wavefront_strehl_lock_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_cirrus_optical_depth_x1000 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_ice_crystal_aspect_ratio_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut cirrus_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        cirrus_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_forward_scatter_rejection_ppm,
            mean_diversity_handover_lock_ppm,
            mean_cirrus_link_margin_db_x100,
            mean_wavefront_strehl_lock_ppm,
            mean_cirrus_optical_depth_x1000,
            mean_ice_crystal_aspect_ratio_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cirrus_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 380 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaolCirrusBypassNode]>,
    ) -> Result<Self, HaolError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOL_MAGIC {
            return Err(HaolError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOL_WIRE_VERSION {
            return Err(HaolError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOL_DEFAULT_FLAGS {
            return Err(HaolError::InvalidFlags(desc.flags));
        }
        if !is_valid_haol_profile(desc.profile_id) {
            return Err(HaolError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaolError::EmptyCirrusNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOL_LATENCY_NS {
            return Err(HaolError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOL_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaolError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haol(nodes);
            if desc.cirrus_merkle_root != expected_merkle {
                return Err(HaolError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haol(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_forward_scatter_rejection_ppm,
                desc.mean_diversity_handover_lock_ppm,
                desc.mean_cirrus_link_margin_db_x100,
                desc.mean_wavefront_strehl_lock_ppm,
                desc.mean_cirrus_optical_depth_x1000,
                desc.mean_ice_crystal_aspect_ratio_x100,
            ],
            desc.execution_latency_ns,
            &desc.cirrus_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaolError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haol(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.cirrus_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaolError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haol_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaolError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 380 Cirrus Ice-Crystal Optical Bypass Fabric.
#[derive(Debug, Clone)]
pub struct HaolCirrusBypassEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaolCirrusBypassEngine {
    /// Initializes a new cirrus optical bypass engine with genesis root `HAOL-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOL-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, cirrus bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaolCirrusBypassNode],
    ) -> Result<HaolValidatedBatch, HaolError> {
        if !is_valid_haol_profile(profile_id) {
            return Err(HaolError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaolError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaolError::EmptyCirrusNodeSet);
        }

        let mut sum_rej: u64 = 0;
        let mut sum_div: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_strehl: u64 = 0;
        let mut sum_tau: u64 = 0;
        let mut sum_aspect: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haol_min_bound(
                index,
                "forward_scatter_rejection_ppm",
                node.forward_scatter_rejection_ppm,
                MIN_HAOL_FORWARD_SCATTER_REJECTION_PPM,
                1_000_000,
            )?;
            check_haol_min_bound(
                index,
                "diversity_handover_lock_ppm",
                node.diversity_handover_lock_ppm,
                MIN_HAOL_DIVERSITY_HANDOVER_LOCK_PPM,
                1_000_000,
            )?;
            check_haol_min_bound(
                index,
                "cirrus_link_margin_db_x100",
                node.cirrus_link_margin_db_x100,
                MIN_HAOL_CIRRUS_LINK_MARGIN_DB_X100,
                7_200,
            )?;
            check_haol_min_bound(
                index,
                "wavefront_strehl_lock_ppm",
                node.wavefront_strehl_lock_ppm,
                MIN_HAOL_WAVEFRONT_STREHL_LOCK_PPM,
                1_000_000,
            )?;
            if !(10..=1_850).contains(&node.cirrus_optical_depth_x1000) {
                return Err(HaolError::CirrusOutOfBounds {
                    index,
                    field: "cirrus_optical_depth_x1000",
                    value: node.cirrus_optical_depth_x1000,
                });
            }
            if !(30..=980).contains(&node.ice_crystal_aspect_ratio_x100) {
                return Err(HaolError::CirrusOutOfBounds {
                    index,
                    field: "ice_crystal_aspect_ratio_x100",
                    value: node.ice_crystal_aspect_ratio_x100,
                });
            }

            sum_rej += u64::from(node.forward_scatter_rejection_ppm);
            sum_div += u64::from(node.diversity_handover_lock_ppm);
            sum_margin += u64::from(node.cirrus_link_margin_db_x100);
            sum_strehl += u64::from(node.wavefront_strehl_lock_ppm);
            sum_tau += u64::from(node.cirrus_optical_depth_x1000);
            sum_aspect += u64::from(node.ice_crystal_aspect_ratio_x100);
        }

        let count = nodes.len() as u64;
        Ok(HaolValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_forward_scatter_rejection_ppm: (sum_rej / count) as u32,
            mean_diversity_handover_lock_ppm: (sum_div / count) as u32,
            mean_cirrus_link_margin_db_x100: (sum_margin / count) as u32,
            mean_wavefront_strehl_lock_ppm: (sum_strehl / count) as u32,
            mean_cirrus_optical_depth_x1000: (sum_tau / count) as u32,
            mean_ice_crystal_aspect_ratio_x100: (sum_aspect / count) as u32,
            cirrus_merkle_root: derive_merkle_root_haol(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaolDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaolValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaolDescriptor, HaolError> {
        if execution_latency_ns > MAX_HAOL_LATENCY_NS {
            return Err(HaolError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOL_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haol(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_forward_scatter_rejection_ppm,
                batch.mean_diversity_handover_lock_ppm,
                batch.mean_cirrus_link_margin_db_x100,
                batch.mean_wavefront_strehl_lock_ppm,
                batch.mean_cirrus_optical_depth_x1000,
                batch.mean_ice_crystal_aspect_ratio_x100,
            ],
            execution_latency_ns,
            &batch.cirrus_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haol(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.cirrus_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaolDescriptor {
            magic: HAOL_MAGIC,
            version: HAOL_WIRE_VERSION,
            flags: HAOL_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_forward_scatter_rejection_ppm: batch.mean_forward_scatter_rejection_ppm,
            mean_diversity_handover_lock_ppm: batch.mean_diversity_handover_lock_ppm,
            mean_cirrus_link_margin_db_x100: batch.mean_cirrus_link_margin_db_x100,
            mean_wavefront_strehl_lock_ppm: batch.mean_wavefront_strehl_lock_ppm,
            mean_cirrus_optical_depth_x1000: batch.mean_cirrus_optical_depth_x1000,
            mean_ice_crystal_aspect_ratio_x100: batch.mean_ice_crystal_aspect_ratio_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cirrus_merkle_root: batch.cirrus_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haol_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaolDescriptor,
        nodes: &[HaolCirrusBypassNode],
    ) -> Result<[u8; HAOL_DESCRIPTOR_BYTES], HaolError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaolError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaolDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaolCirrusBypassNode],
        execution_latency_ns: u64,
    ) -> Result<(HaolDescriptor, [u8; HAOL_DESCRIPTOR_BYTES]), HaolError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cirrus ice-crystal optical bypass node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haol_node(index: u32, epoch: u32) -> HaolCirrusBypassNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOLNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaolCirrusBypassNode {
        terminal_node_id: index + 1,
        forward_scatter_rejection_ppm: 997_790 + (index * 23 + epoch * 9) % 1_960,
        diversity_handover_lock_ppm: 998_430 + (index * 19 + epoch * 7) % 1_400,
        cirrus_link_margin_db_x100: 3_920 + (index * 53 + epoch * 17) % 1_880,
        wavefront_strehl_lock_ppm: 996_920 + (index * 21 + epoch * 11) % 2_780,
        cirrus_optical_depth_x1000: 45 + (index * 61 + epoch * 23) % 940,
        ice_crystal_aspect_ratio_x100: 85 + (index * 29 + epoch * 13) % 410,
        cirrus_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaolCirrusBypassEngine {
        HaolCirrusBypassEngine::new(
            blake3_hash(b"HAOL-UNIT-MAC-KEY"),
            blake3_hash(b"HAOL-UNIT-TX-HGEI"),
            blake3_hash(b"HAOL-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haol_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaolDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS,
            PROFILE_ICE_PLATE_HALO_POLAR_FILTER,
            PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaolCirrusBypassNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haol_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOL_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 380 HAOL latch must succeed");
            assert_eq!(desc.magic, HAOL_MAGIC);
            assert_eq!(desc.version, HAOL_WIRE_VERSION);
            assert_eq!(desc.flags, HAOL_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaolDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haol_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haol_node(0, 1)]),
            Err(HaolError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[]),
            Err(HaolError::EmptyCirrusNodeSet)
        ));

        let mut low_rej = vec![make_test_haol_node(0, 1), make_test_haol_node(1, 1)];
        low_rej[1].forward_scatter_rejection_ppm = MIN_HAOL_FORWARD_SCATTER_REJECTION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ICE_PLATE_HALO_POLAR_FILTER, 1, &low_rej, 150_000),
            Err(HaolError::ThresholdBelowMinimum {
                index: 1,
                field: "forward_scatter_rejection_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haol_node(0, 1)];
        low_margin[0].cirrus_link_margin_db_x100 = MIN_HAOL_CIRRUS_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF,
                1,
                &low_margin,
                150_000
            ),
            Err(HaolError::ThresholdBelowMinimum {
                field: "cirrus_link_margin_db_x100",
                ..
            })
        ));

        let mut high_tau = vec![make_test_haol_node(0, 1)];
        high_tau[0].cirrus_optical_depth_x1000 = 1_851;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF,
                1,
                &high_tau,
                150_000
            ),
            Err(HaolError::CirrusOutOfBounds {
                field: "cirrus_optical_depth_x1000",
                ..
            })
        ));

        let good = vec![make_test_haol_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS,
                1,
                &good,
                MAX_HAOL_LATENCY_NS + 1
            ),
            Err(HaolError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaolDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaolError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haol_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haol_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haol(&single),
            derive_merkle_root_haol(&single)
        );
        let five: Vec<HaolCirrusBypassNode> =
            (0..5).map(|idx| make_test_haol_node(idx, 3)).collect();
        let eight: Vec<HaolCirrusBypassNode> =
            (0..8).map(|idx| make_test_haol_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haol(&five);
        let r8 = derive_merkle_root_haol(&eight);
        assert_ne!(r5, derive_merkle_root_haol(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haol(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haol(&[]),
            blake3_hash(b"HAOL-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haol_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haol_node(0, 1);
        n.forward_scatter_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "forward_scatter_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_haol_node(0, 1);
        n.diversity_handover_lock_ppm = MIN_HAOL_DIVERSITY_HANDOVER_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaolError::ThresholdBelowMinimum {
                field: "diversity_handover_lock_ppm",
                ..
            })
        ));
        n.diversity_handover_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "diversity_handover_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haol_node(0, 1);
        n.cirrus_link_margin_db_x100 = 7_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "cirrus_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haol_node(0, 1);
        n.wavefront_strehl_lock_ppm = MIN_HAOL_WAVEFRONT_STREHL_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaolError::ThresholdBelowMinimum {
                field: "wavefront_strehl_lock_ppm",
                ..
            })
        ));
        n.wavefront_strehl_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "wavefront_strehl_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haol_node(0, 1);
        n.cirrus_optical_depth_x1000 = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "cirrus_optical_depth_x1000",
                ..
            })
        ));

        let mut n = make_test_haol_node(0, 1);
        n.ice_crystal_aspect_ratio_x100 = 29;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaolError::CirrusOutOfBounds {
                field: "ice_crystal_aspect_ratio_x100",
                ..
            })
        ));
        n.ice_crystal_aspect_ratio_x100 = 981;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBVISUAL_CIRRUS_COHERENT_BYPASS, 1, &[n]),
            Err(HaolError::CirrusOutOfBounds {
                field: "ice_crystal_aspect_ratio_x100",
                ..
            })
        ));

        let nodes = vec![make_test_haol_node(0, 1), make_test_haol_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ICE_PLATE_HALO_POLAR_FILTER, 1, &nodes, 215_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOL");
        assert_eq!(wire[4], HAOL_WIRE_VERSION);
        assert_eq!(wire[5], HAOL_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ICE_PLATE_HALO_POLAR_FILTER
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
            215_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.cirrus_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaolDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haol_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaolCirrusBypassNode {
            terminal_node_id: 1,
            forward_scatter_rejection_ppm: MIN_HAOL_FORWARD_SCATTER_REJECTION_PPM,
            diversity_handover_lock_ppm: MIN_HAOL_DIVERSITY_HANDOVER_LOCK_PPM,
            cirrus_link_margin_db_x100: MIN_HAOL_CIRRUS_LINK_MARGIN_DB_X100,
            wavefront_strehl_lock_ppm: MIN_HAOL_WAVEFRONT_STREHL_LOCK_PPM,
            cirrus_optical_depth_x1000: 10,
            ice_crystal_aspect_ratio_x100: 30,
            cirrus_telemetry_digest: blake3_hash(b"MIN-CIRRUS"),
        };
        let max_node = HaolCirrusBypassNode {
            terminal_node_id: 2,
            forward_scatter_rejection_ppm: 1_000_000,
            diversity_handover_lock_ppm: 1_000_000,
            cirrus_link_margin_db_x100: 7_200,
            wavefront_strehl_lock_ppm: 1_000_000,
            cirrus_optical_depth_x1000: 1_850,
            ice_crystal_aspect_ratio_x100: 980,
            cirrus_telemetry_digest: blake3_hash(b"MAX-CIRRUS"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_CLOUD_FREE_LINE_OF_SIGHT_HANDOFF,
                1,
                &[min_node, max_node],
                MAX_HAOL_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_forward_scatter_rejection_ppm, 997_500);
        assert_eq!(desc.mean_diversity_handover_lock_ppm, 998_000);
        assert_eq!(desc.mean_cirrus_link_margin_db_x100, 5_075);
        assert_eq!(desc.mean_wavefront_strehl_lock_ppm, 997_000);
        assert_eq!(desc.mean_cirrus_optical_depth_x1000, 930);
        assert_eq!(desc.mean_ice_crystal_aspect_ratio_x100, 505);
        assert_eq!(desc.execution_latency_ns, MAX_HAOL_LATENCY_NS);
    }
}
