#![forbid(unsafe_code)]

//! Stage 350 (`HANW`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Weather-Radar Cloud-Hole Diversity &
//! Multi-Site Ground-Station Optical Handover Mesh Fabric (`ADR-581`, `CONF-332`, Chapter 334).
//!
//! Enforces cloud-free optical path availability, multi-site phase-locked handover coherence,
//! diversity link margins, tropospheric seeing stability, baseline separations, radar lookahead
//! windows, and `< 10.00 ms` SLO gates over canonical 240-byte zero-padding wire frames
//! authenticated with keyed BLAKE3 MACs under `HYPERII-V3-HANW-SITE-DIVERSITY-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 350 (`HANW`).
pub const HANW_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x57];
/// Wire protocol version for Stage 350 descriptors.
pub const HANW_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanwDescriptor`].
pub const HANW_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 350 descriptors.
pub const HANW_FLAG_CLOUD_HOLE_ROUTED: u8 = 0x01;
pub const HANW_FLAG_MULTI_SITE_SYNCHRONIZED: u8 = 0x02;
pub const HANW_FLAG_HANDOVER_PHASE_LOCKED: u8 = 0x04;
pub const HANW_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANW_DEFAULT_FLAGS: u8 = HANW_FLAG_CLOUD_HOLE_ROUTED
    | HANW_FLAG_MULTI_SITE_SYNCHRONIZED
    | HANW_FLAG_HANDOVER_PHASE_LOCKED
    | HANW_FLAG_PQ_AUTHENTICATED;

/// Supported weather-radar cloud-hole site-diversity optical handover profiles.
pub const PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE: u16 = 0x0201;
pub const PROFILE_MULTI_SITE_PHASE_HANDOVER: u16 = 0x0202;
pub const PROFILE_ZERO_OUTAGE_DIVERSITY_MESH: u16 = 0x0203;

/// Maximum permitted site-diversity handover execution latency (10.00 ms).
pub const MAX_HANW_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cloud-free path availability (0.995000 = 995,000 ppm).
pub const MIN_HANW_CLOUD_FREE_PATH_PPM: u32 = 995_000;
/// Minimum required multi-site phase handover fidelity (0.996000 = 996,000 ppm).
pub const MIN_HANW_PHASE_HANDOVER_PPM: u32 = 996_000;
/// Minimum required diversity optical link margin (21.00 dB = 2,100 x100).
pub const MIN_HANW_DIVERSITY_MARGIN_DB_X100: u32 = 2_100;
/// Minimum required tropospheric seeing stability (0.994000 = 994,000 ppm).
pub const MIN_HANW_SEEING_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 350 keyed MACs.
pub const HANW_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANW-SITE-DIVERSITY-V1";

/// Error variants surfaced by Stage 350 weather-radar site-diversity handover engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanwError {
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
    EmptyDiversitySiteSet,
    SiteOutOfBounds {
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

impl fmt::Display for HanwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANW descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HANW magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANW wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANW flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HANW profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HANW non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyDiversitySiteSet => {
                write!(f, "HANW site-diversity node slice must not be empty")
            }
            Self::SiteOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HANW site node {index} field `{field}` out of bounds: {value}"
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
                    "HANW site node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANW latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANW site Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANW telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANW latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANW keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HanwError {}

/// Single ground-station site-diversity & cloud-hole optical handover telemetry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanwSiteDiversityNode {
    pub site_node_id: u32,
    pub cloud_free_path_availability_ppm: u32,
    pub multi_site_phase_handover_ppm: u32,
    pub diversity_link_margin_db_x100: u32,
    pub tropospheric_seeing_stability_ppm: u32,
    pub site_baseline_separation_km: u32,
    pub cloud_radar_lookahead_ms: u32,
    pub diversity_telemetry_digest: [u8; 32],
}

impl HanwSiteDiversityNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANWLEAF");
        buf[8..12].copy_from_slice(&self.site_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cloud_free_path_availability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.multi_site_phase_handover_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.diversity_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.tropospheric_seeing_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.site_baseline_separation_km.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cloud_radar_lookahead_ms.to_le_bytes());
        buf[36..68].copy_from_slice(&self.diversity_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 350 (`HANW`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanwDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sites_count: u32,
    pub mean_cloud_free_path_availability_ppm: u32,
    pub mean_multi_site_phase_handover_ppm: u32,
    pub mean_diversity_link_margin_db_x100: u32,
    pub mean_tropospheric_seeing_stability_ppm: u32,
    pub mean_site_baseline_separation_km: u32,
    pub mean_cloud_radar_lookahead_ms: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub site_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanwDescriptor>() == HANW_DESCRIPTOR_BYTES);

/// Validated multi-site cloud-hole diversity batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanwValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sites_count: u32,
    pub mean_cloud_free_path_availability_ppm: u32,
    pub mean_multi_site_phase_handover_ppm: u32,
    pub mean_diversity_link_margin_db_x100: u32,
    pub mean_tropospheric_seeing_stability_ppm: u32,
    pub mean_site_baseline_separation_km: u32,
    pub mean_cloud_radar_lookahead_ms: u32,
    pub site_merkle_root: [u8; 32],
}

/// Validates whether a Stage 350 site-diversity profile identifier is supported.
#[must_use]
pub const fn is_valid_hanw_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE
            | PROFILE_MULTI_SITE_PHASE_HANDOVER
            | PROFILE_ZERO_OUTAGE_DIVERSITY_MESH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over site-diversity nodes.
#[must_use]
pub fn derive_merkle_root_hanw(nodes: &[HanwSiteDiversityNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANW-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanwSiteDiversityNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANW");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over site-diversity means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanw(
    profile_id: u16,
    epoch: u32,
    evaluated_sites_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    site_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANW-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_sites_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(site_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanw(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    site_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANW-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(site_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANW_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanw_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANW_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanw_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanwError> {
    if value > max_allowed {
        return Err(HanwError::SiteOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanwError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanwDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANW_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANW_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_sites_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cloud_free_path_availability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_multi_site_phase_handover_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_diversity_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_tropospheric_seeing_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_site_baseline_separation_km.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cloud_radar_lookahead_ms.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.site_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanwError> {
        if bytes.len() != HANW_DESCRIPTOR_BYTES {
            return Err(HanwError::InvalidLength {
                expected: HANW_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_sites_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_cloud_free_path_availability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_multi_site_phase_handover_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_diversity_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_tropospheric_seeing_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_site_baseline_separation_km =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_cloud_radar_lookahead_ms =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut site_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        site_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_sites_count,
            mean_cloud_free_path_availability_ppm,
            mean_multi_site_phase_handover_ppm,
            mean_diversity_link_margin_db_x100,
            mean_tropospheric_seeing_stability_ppm,
            mean_site_baseline_separation_km,
            mean_cloud_radar_lookahead_ms,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            site_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 350 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanwSiteDiversityNode]>,
    ) -> Result<Self, HanwError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANW_MAGIC {
            return Err(HanwError::InvalidMagic(desc.magic));
        }
        if desc.version != HANW_WIRE_VERSION {
            return Err(HanwError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANW_DEFAULT_FLAGS {
            return Err(HanwError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanw_profile(desc.profile_id) {
            return Err(HanwError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_sites_count == 0 {
            return Err(HanwError::EmptyDiversitySiteSet);
        }
        if desc.execution_latency_ns > MAX_HANW_LATENCY_NS {
            return Err(HanwError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANW_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_sites_count as usize {
                return Err(HanwError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanw(nodes);
            if desc.site_merkle_root != expected_merkle {
                return Err(HanwError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanw(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_sites_count,
            [
                desc.mean_cloud_free_path_availability_ppm,
                desc.mean_multi_site_phase_handover_ppm,
                desc.mean_diversity_link_margin_db_x100,
                desc.mean_tropospheric_seeing_stability_ppm,
                desc.mean_site_baseline_separation_km,
                desc.mean_cloud_radar_lookahead_ms,
            ],
            desc.execution_latency_ns,
            &desc.site_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanwError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanw(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.site_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanwError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanw_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanwError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 350 Cloud-Hole Diversity & Optical Handover Fabric.
#[derive(Debug, Clone)]
pub struct HanwSiteDiversityEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanwSiteDiversityEngine {
    /// Initializes a new cloud-hole site-diversity engine with genesis root `HANW-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANW-GENESIS-ROOT-V1"),
            total_latched_frames: 0,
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
    pub const fn total_latched_frames(&self) -> u64 {
        self.total_latched_frames
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, site bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanwSiteDiversityNode],
    ) -> Result<HanwValidatedBatch, HanwError> {
        if !is_valid_hanw_profile(profile_id) {
            return Err(HanwError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanwError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanwError::EmptyDiversitySiteSet);
        }

        let mut sum_avail: u64 = 0;
        let mut sum_handover: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_seeing: u64 = 0;
        let mut sum_sep_km: u64 = 0;
        let mut sum_look_ms: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanw_threshold_bound(
                index,
                "cloud_free_path_availability_ppm",
                node.cloud_free_path_availability_ppm,
                MIN_HANW_CLOUD_FREE_PATH_PPM,
                1_000_000,
            )?;
            check_hanw_threshold_bound(
                index,
                "multi_site_phase_handover_ppm",
                node.multi_site_phase_handover_ppm,
                MIN_HANW_PHASE_HANDOVER_PPM,
                1_000_000,
            )?;
            check_hanw_threshold_bound(
                index,
                "diversity_link_margin_db_x100",
                node.diversity_link_margin_db_x100,
                MIN_HANW_DIVERSITY_MARGIN_DB_X100,
                6_200,
            )?;
            check_hanw_threshold_bound(
                index,
                "tropospheric_seeing_stability_ppm",
                node.tropospheric_seeing_stability_ppm,
                MIN_HANW_SEEING_STABILITY_PPM,
                1_000_000,
            )?;
            if !(50..=4_200).contains(&node.site_baseline_separation_km) {
                return Err(HanwError::SiteOutOfBounds {
                    index,
                    field: "site_baseline_separation_km",
                    value: node.site_baseline_separation_km,
                });
            }
            if !(20..=2_500).contains(&node.cloud_radar_lookahead_ms) {
                return Err(HanwError::SiteOutOfBounds {
                    index,
                    field: "cloud_radar_lookahead_ms",
                    value: node.cloud_radar_lookahead_ms,
                });
            }

            sum_avail += u64::from(node.cloud_free_path_availability_ppm);
            sum_handover += u64::from(node.multi_site_phase_handover_ppm);
            sum_margin += u64::from(node.diversity_link_margin_db_x100);
            sum_seeing += u64::from(node.tropospheric_seeing_stability_ppm);
            sum_sep_km += u64::from(node.site_baseline_separation_km);
            sum_look_ms += u64::from(node.cloud_radar_lookahead_ms);
        }

        let count = nodes.len() as u64;
        Ok(HanwValidatedBatch {
            profile_id,
            epoch,
            evaluated_sites_count: nodes.len() as u32,
            mean_cloud_free_path_availability_ppm: (sum_avail / count) as u32,
            mean_multi_site_phase_handover_ppm: (sum_handover / count) as u32,
            mean_diversity_link_margin_db_x100: (sum_margin / count) as u32,
            mean_tropospheric_seeing_stability_ppm: (sum_seeing / count) as u32,
            mean_site_baseline_separation_km: (sum_sep_km / count) as u32,
            mean_cloud_radar_lookahead_ms: (sum_look_ms / count) as u32,
            site_merkle_root: derive_merkle_root_hanw(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanwDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanwValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanwDescriptor, HanwError> {
        if execution_latency_ns > MAX_HANW_LATENCY_NS {
            return Err(HanwError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANW_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanw(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_sites_count,
            [
                batch.mean_cloud_free_path_availability_ppm,
                batch.mean_multi_site_phase_handover_ppm,
                batch.mean_diversity_link_margin_db_x100,
                batch.mean_tropospheric_seeing_stability_ppm,
                batch.mean_site_baseline_separation_km,
                batch.mean_cloud_radar_lookahead_ms,
            ],
            execution_latency_ns,
            &batch.site_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanw(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.site_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanwDescriptor {
            magic: HANW_MAGIC,
            version: HANW_WIRE_VERSION,
            flags: HANW_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_sites_count: batch.evaluated_sites_count,
            mean_cloud_free_path_availability_ppm: batch.mean_cloud_free_path_availability_ppm,
            mean_multi_site_phase_handover_ppm: batch.mean_multi_site_phase_handover_ppm,
            mean_diversity_link_margin_db_x100: batch.mean_diversity_link_margin_db_x100,
            mean_tropospheric_seeing_stability_ppm: batch.mean_tropospheric_seeing_stability_ppm,
            mean_site_baseline_separation_km: batch.mean_site_baseline_separation_km,
            mean_cloud_radar_lookahead_ms: batch.mean_cloud_radar_lookahead_ms,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            site_merkle_root: batch.site_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanw_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanwDescriptor,
        nodes: &[HanwSiteDiversityNode],
    ) -> Result<[u8; HANW_DESCRIPTOR_BYTES], HanwError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanwError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanwDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_frames += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanwSiteDiversityNode],
        execution_latency_ns: u64,
    ) -> Result<(HanwDescriptor, [u8; HANW_DESCRIPTOR_BYTES]), HanwError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a site-diversity handover node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanw_node(index: u32, epoch: u32) -> HanwSiteDiversityNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANWNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanwSiteDiversityNode {
        site_node_id: index + 1,
        cloud_free_path_availability_ppm: 997_500 + (index * 19 + epoch * 7) % 2_300,
        multi_site_phase_handover_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        diversity_link_margin_db_x100: 2_840 + (index * 63 + epoch * 27) % 1_550,
        tropospheric_seeing_stability_ppm: 996_700 + (index * 23 + epoch * 11) % 3_050,
        site_baseline_separation_km: 420 + (index * 125 + epoch * 45) % 1_900,
        cloud_radar_lookahead_ms: 180 + (index * 45 + epoch * 15) % 950,
        diversity_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanwSiteDiversityEngine {
        HanwSiteDiversityEngine::new(
            blake3_hash(b"HANW-UNIT-MAC-KEY"),
            blake3_hash(b"HANW-UNIT-TX-HGEI"),
            blake3_hash(b"HANW-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanw_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanwDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE,
            PROFILE_MULTI_SITE_PHASE_HANDOVER,
            PROFILE_ZERO_OUTAGE_DIVERSITY_MESH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanwSiteDiversityNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanw_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANW_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 350 HANW latch must succeed");
            assert_eq!(desc.magic, HANW_MAGIC);
            assert_eq!(desc.version, HANW_WIRE_VERSION);
            assert_eq!(desc.flags, HANW_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanwDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanw_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_hanw_node(0, 1)]),
            Err(HanwError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[]),
            Err(HanwError::EmptyDiversitySiteSet)
        ));

        let mut low_avail = vec![make_test_hanw_node(0, 1), make_test_hanw_node(1, 1)];
        low_avail[1].cloud_free_path_availability_ppm = MIN_HANW_CLOUD_FREE_PATH_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MULTI_SITE_PHASE_HANDOVER, 1, &low_avail, 150_000),
            Err(HanwError::ThresholdBelowMinimum {
                index: 1,
                field: "cloud_free_path_availability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanw_node(0, 1)];
        low_margin[0].diversity_link_margin_db_x100 = MIN_HANW_DIVERSITY_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ZERO_OUTAGE_DIVERSITY_MESH, 1, &low_margin, 150_000),
            Err(HanwError::ThresholdBelowMinimum {
                field: "diversity_link_margin_db_x100",
                ..
            })
        ));

        let mut high_lookahead = vec![make_test_hanw_node(0, 1)];
        high_lookahead[0].cloud_radar_lookahead_ms = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ZERO_OUTAGE_DIVERSITY_MESH,
                1,
                &high_lookahead,
                150_000
            ),
            Err(HanwError::SiteOutOfBounds {
                field: "cloud_radar_lookahead_ms",
                ..
            })
        ));

        let good = vec![make_test_hanw_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE,
                1,
                &good,
                MAX_HANW_LATENCY_NS + 1
            ),
            Err(HanwError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanwDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanwError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanw_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanw_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanw(&single),
            derive_merkle_root_hanw(&single)
        );
        let five: Vec<HanwSiteDiversityNode> =
            (0..5).map(|idx| make_test_hanw_node(idx, 3)).collect();
        let eight: Vec<HanwSiteDiversityNode> =
            (0..8).map(|idx| make_test_hanw_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanw(&five);
        let r8 = derive_merkle_root_hanw(&eight);
        assert_ne!(r5, derive_merkle_root_hanw(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanw(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanw(&[]),
            blake3_hash(b"HANW-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanw_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanw_node(0, 1);
        n.cloud_free_path_availability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "cloud_free_path_availability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanw_node(0, 1);
        n.multi_site_phase_handover_ppm = MIN_HANW_PHASE_HANDOVER_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanwError::ThresholdBelowMinimum {
                field: "multi_site_phase_handover_ppm",
                ..
            })
        ));
        n.multi_site_phase_handover_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "multi_site_phase_handover_ppm",
                ..
            })
        ));

        let mut n = make_test_hanw_node(0, 1);
        n.diversity_link_margin_db_x100 = 6_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "diversity_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanw_node(0, 1);
        n.tropospheric_seeing_stability_ppm = MIN_HANW_SEEING_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanwError::ThresholdBelowMinimum {
                field: "tropospheric_seeing_stability_ppm",
                ..
            })
        ));
        n.tropospheric_seeing_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "tropospheric_seeing_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanw_node(0, 1);
        n.site_baseline_separation_km = 49;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanwError::SiteOutOfBounds {
                field: "site_baseline_separation_km",
                ..
            })
        ));
        n.site_baseline_separation_km = 4_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "site_baseline_separation_km",
                ..
            })
        ));

        let mut n = make_test_hanw_node(0, 1);
        n.cloud_radar_lookahead_ms = 19;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KA_OPTICAL_CLOUD_AVOIDANCE, 1, &[n]),
            Err(HanwError::SiteOutOfBounds {
                field: "cloud_radar_lookahead_ms",
                ..
            })
        ));

        let nodes = vec![make_test_hanw_node(0, 1), make_test_hanw_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MULTI_SITE_PHASE_HANDOVER, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANW");
        assert_eq!(wire[4], HANW_WIRE_VERSION);
        assert_eq!(wire[5], HANW_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MULTI_SITE_PHASE_HANDOVER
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
        assert_eq!(&wire[112..144], &desc.site_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanwDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanw_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanwSiteDiversityNode {
            site_node_id: 1,
            cloud_free_path_availability_ppm: MIN_HANW_CLOUD_FREE_PATH_PPM,
            multi_site_phase_handover_ppm: MIN_HANW_PHASE_HANDOVER_PPM,
            diversity_link_margin_db_x100: MIN_HANW_DIVERSITY_MARGIN_DB_X100,
            tropospheric_seeing_stability_ppm: MIN_HANW_SEEING_STABILITY_PPM,
            site_baseline_separation_km: 50,
            cloud_radar_lookahead_ms: 20,
            diversity_telemetry_digest: blake3_hash(b"MIN-SITE-NODE"),
        };
        let max_node = HanwSiteDiversityNode {
            site_node_id: 2,
            cloud_free_path_availability_ppm: 1_000_000,
            multi_site_phase_handover_ppm: 1_000_000,
            diversity_link_margin_db_x100: 6_200,
            tropospheric_seeing_stability_ppm: 1_000_000,
            site_baseline_separation_km: 4_200,
            cloud_radar_lookahead_ms: 2_500,
            diversity_telemetry_digest: blake3_hash(b"MAX-SITE-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ZERO_OUTAGE_DIVERSITY_MESH,
                1,
                &[min_node, max_node],
                MAX_HANW_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_cloud_free_path_availability_ppm, 997_500);
        assert_eq!(desc.mean_multi_site_phase_handover_ppm, 998_000);
        assert_eq!(desc.mean_diversity_link_margin_db_x100, 4_150);
        assert_eq!(desc.mean_tropospheric_seeing_stability_ppm, 997_000);
        assert_eq!(desc.mean_site_baseline_separation_km, 2_125);
        assert_eq!(desc.mean_cloud_radar_lookahead_ms, 1_260);
        assert_eq!(desc.execution_latency_ns, MAX_HANW_LATENCY_NS);
    }
}
