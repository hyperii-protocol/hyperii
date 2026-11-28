#![forbid(unsafe_code)]

//! Stage 312 (`HANC` — ADR-543 / CONF-294 / Chapter 296):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Cloud-Avoidance & Multi-Site Weather-Diversity Optical
//! Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across ground-site diversity nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANC`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANC-CLOUD-DIVERSITY-ROUTING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 312 (`HANC`).
pub const HANC_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x43];
/// Wire protocol version for Stage 312 descriptors.
pub const HANC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HancDescriptor`].
pub const HANC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 312 descriptors.
pub const HANC_FLAG_CLOUD_MAP_VERIFIED: u8 = 0x01;
pub const HANC_FLAG_SITE_DIVERSITY_LOCKED: u8 = 0x02;
pub const HANC_FLAG_DTN_CUSTODY_ACTIVE: u8 = 0x04;
pub const HANC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANC_DEFAULT_FLAGS: u8 = HANC_FLAG_CLOUD_MAP_VERIFIED
    | HANC_FLAG_SITE_DIVERSITY_LOCKED
    | HANC_FLAG_DTN_CUSTODY_ACTIVE
    | HANC_FLAG_PQ_AUTHENTICATED;

/// Supported autonomous cloud-avoidance & multi-site optical diversity profiles.
pub const PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE: u16 = 0x0201;
pub const PROFILE_MULTI_SITE_APERTURE_DIVERSITY: u16 = 0x0202;
pub const PROFILE_ORBITAL_DTN_CUSTODY_REROUTE: u16 = 0x0203;

/// Maximum permitted cloud-diversity routing execution latency (10.00 ms).
pub const MAX_HANC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cloud-free line-of-sight availability (0.993000 = 993,000 ppm).
pub const MIN_HANC_LOS_AVAILABILITY_PPM: u32 = 993_000;
/// Minimum required atmospheric fade margin (8.00 dB = 800 x100).
pub const MIN_HANC_FADE_MARGIN_DB_X100: u32 = 800;
/// Minimum required site-diversity switching gain (6.00 dB = 600 x100).
pub const MIN_HANC_DIVERSITY_GAIN_DB_X100: u32 = 600;
/// Minimum required optical aperture transmittance (0.850000 = 850,000 ppm).
pub const MIN_HANC_TRANSMITTANCE_PPM: u32 = 850_000;
/// Minimum required orbital DTN custody continuity (0.995000 = 995,000 ppm).
pub const MIN_HANC_CUSTODY_CONTINUITY_PPM: u32 = 995_000;

/// Cryptographic domain separation string for Stage 312 keyed MACs.
pub const HANC_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANC-CLOUD-DIVERSITY-ROUTING-V1";

/// Error variants surfaced by Stage 312 cloud-diversity routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HancError {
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
    SiteNodeOutOfBounds {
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

impl fmt::Display for HancError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANC byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANC magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANC flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANC diversity profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANC epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyDiversitySiteSet => write!(f, "HANC site node set cannot be empty"),
            Self::SiteNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANC site[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANC site[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANC execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANC diversity Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANC keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HancError {}

/// Per-site cloud-avoidance & optical aperture diversity telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HancDiversitySiteNode {
    pub site_id: u32,
    pub cloud_free_line_of_sight_ppm: u32,
    pub atmospheric_fade_margin_db_x100: u32,
    pub site_diversity_switching_gain_db_x100: u32,
    pub optical_transmittance_ppm: u32,
    pub reroute_convergence_latency_us: u32,
    pub dtn_custody_continuity_ppm: u32,
    pub meteorological_ephemeris_digest: [u8; 32],
}

impl HancDiversitySiteNode {
    /// Deterministic BLAKE3 leaf hash representing this ground-diversity site node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANCLEAF");
        buf[8..12].copy_from_slice(&self.site_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cloud_free_line_of_sight_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.atmospheric_fade_margin_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.site_diversity_switching_gain_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.optical_transmittance_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.reroute_convergence_latency_us.to_le_bytes());
        buf[32..36].copy_from_slice(&self.dtn_custody_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.meteorological_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 312 (`HANC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HancDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sites_count: u32,
    pub mean_cloud_free_line_of_sight_ppm: u32,
    pub mean_atmospheric_fade_margin_db_x100: u32,
    pub mean_site_diversity_switching_gain_db_x100: u32,
    pub mean_optical_transmittance_ppm: u32,
    pub mean_reroute_convergence_latency_us: u32,
    pub mean_dtn_custody_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub diversity_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HancDescriptor>() == HANC_DESCRIPTOR_BYTES);

/// Validated site-diversity batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HancValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sites_count: u32,
    pub mean_cloud_free_line_of_sight_ppm: u32,
    pub mean_atmospheric_fade_margin_db_x100: u32,
    pub mean_site_diversity_switching_gain_db_x100: u32,
    pub mean_optical_transmittance_ppm: u32,
    pub mean_reroute_convergence_latency_us: u32,
    pub mean_dtn_custody_continuity_ppm: u32,
    pub diversity_merkle_root: [u8; 32],
}

/// Validates whether a Stage 312 cloud-diversity routing profile identifier is supported.
#[must_use]
pub const fn is_valid_hanc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE
            | PROFILE_MULTI_SITE_APERTURE_DIVERSITY
            | PROFILE_ORBITAL_DTN_CUSTODY_REROUTE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over diversity site leaves.
#[must_use]
pub fn derive_merkle_root_hanc(sites: &[HancDiversitySiteNode]) -> [u8; 32] {
    if sites.is_empty() {
        return blake3_hash(b"HANC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = sites.iter().map(HancDiversitySiteNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANC");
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
pub fn derive_telemetry_digest_hanc(
    profile_id: u16,
    epoch: u32,
    evaluated_sites_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    diversity_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_sites_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(diversity_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    diversity_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(diversity_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanc_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANC_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANC_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_site_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HancError> {
    if value > max_bound {
        return Err(HancError::SiteNodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HancError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HancDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_sites_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cloud_free_line_of_sight_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_atmospheric_fade_margin_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(
            &self
                .mean_site_diversity_switching_gain_db_x100
                .to_le_bytes(),
        );
        out[28..32].copy_from_slice(&self.mean_optical_transmittance_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_reroute_convergence_latency_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_dtn_custody_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.diversity_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HancError> {
        if bytes.len() != HANC_DESCRIPTOR_BYTES {
            return Err(HancError::InvalidLength {
                expected: HANC_DESCRIPTOR_BYTES,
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
        let mean_cloud_free_line_of_sight_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_atmospheric_fade_margin_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_site_diversity_switching_gain_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_optical_transmittance_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_reroute_convergence_latency_us =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_dtn_custody_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut diversity_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        diversity_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_cloud_free_line_of_sight_ppm,
            mean_atmospheric_fade_margin_db_x100,
            mean_site_diversity_switching_gain_db_x100,
            mean_optical_transmittance_ppm,
            mean_reroute_convergence_latency_us,
            mean_dtn_custody_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            diversity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 312 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_sites: Option<&[HancDiversitySiteNode]>,
    ) -> Result<Self, HancError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANC_MAGIC {
            return Err(HancError::InvalidMagic(desc.magic));
        }
        if desc.version != HANC_WIRE_VERSION {
            return Err(HancError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANC_DEFAULT_FLAGS {
            return Err(HancError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanc_profile(desc.profile_id) {
            return Err(HancError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_sites_count == 0 {
            return Err(HancError::EmptyDiversitySiteSet);
        }
        if desc.execution_latency_ns > MAX_HANC_LATENCY_NS {
            return Err(HancError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANC_LATENCY_NS,
            });
        }

        if let Some(sites) = expected_sites {
            if sites.len() != desc.evaluated_sites_count as usize {
                return Err(HancError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanc(sites);
            if desc.diversity_merkle_root != expected_merkle {
                return Err(HancError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_sites_count,
            [
                desc.mean_cloud_free_line_of_sight_ppm,
                desc.mean_atmospheric_fade_margin_db_x100,
                desc.mean_site_diversity_switching_gain_db_x100,
                desc.mean_optical_transmittance_ppm,
                desc.mean_reroute_convergence_latency_us,
                desc.mean_dtn_custody_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.diversity_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HancError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.diversity_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HancError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HancError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 312 Autonomous Cloud-Avoidance & Site-Diversity Routing.
#[derive(Debug, Clone)]
pub struct HancCloudDiversityEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HancCloudDiversityEngine {
    /// Initializes a new cloud-diversity routing engine with genesis root `HANC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, diversity thresholds, and aggregates means.
    pub fn step1_validate_sites(
        &self,
        profile_id: u16,
        epoch: u32,
        sites: &[HancDiversitySiteNode],
    ) -> Result<HancValidatedBatch, HancError> {
        if !is_valid_hanc_profile(profile_id) {
            return Err(HancError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HancError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if sites.is_empty() {
            return Err(HancError::EmptyDiversitySiteSet);
        }

        let mut sum_los: u64 = 0;
        let mut sum_fade: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_trans: u64 = 0;
        let mut sum_reroute: u64 = 0;
        let mut sum_custody: u64 = 0;

        for (index, site) in sites.iter().enumerate() {
            check_site_threshold_bound(
                index,
                "cloud_free_line_of_sight_ppm",
                site.cloud_free_line_of_sight_ppm,
                MIN_HANC_LOS_AVAILABILITY_PPM,
                1_000_000,
            )?;
            check_site_threshold_bound(
                index,
                "atmospheric_fade_margin_db_x100",
                site.atmospheric_fade_margin_db_x100,
                MIN_HANC_FADE_MARGIN_DB_X100,
                4_500,
            )?;
            check_site_threshold_bound(
                index,
                "site_diversity_switching_gain_db_x100",
                site.site_diversity_switching_gain_db_x100,
                MIN_HANC_DIVERSITY_GAIN_DB_X100,
                3_500,
            )?;
            check_site_threshold_bound(
                index,
                "optical_transmittance_ppm",
                site.optical_transmittance_ppm,
                MIN_HANC_TRANSMITTANCE_PPM,
                1_000_000,
            )?;
            if !(100..=25_000).contains(&site.reroute_convergence_latency_us) {
                return Err(HancError::SiteNodeOutOfBounds {
                    index,
                    field: "reroute_convergence_latency_us",
                    value: site.reroute_convergence_latency_us,
                });
            }
            check_site_threshold_bound(
                index,
                "dtn_custody_continuity_ppm",
                site.dtn_custody_continuity_ppm,
                MIN_HANC_CUSTODY_CONTINUITY_PPM,
                1_000_000,
            )?;

            sum_los += u64::from(site.cloud_free_line_of_sight_ppm);
            sum_fade += u64::from(site.atmospheric_fade_margin_db_x100);
            sum_gain += u64::from(site.site_diversity_switching_gain_db_x100);
            sum_trans += u64::from(site.optical_transmittance_ppm);
            sum_reroute += u64::from(site.reroute_convergence_latency_us);
            sum_custody += u64::from(site.dtn_custody_continuity_ppm);
        }

        let count = sites.len() as u64;
        Ok(HancValidatedBatch {
            profile_id,
            epoch,
            evaluated_sites_count: sites.len() as u32,
            mean_cloud_free_line_of_sight_ppm: (sum_los / count) as u32,
            mean_atmospheric_fade_margin_db_x100: (sum_fade / count) as u32,
            mean_site_diversity_switching_gain_db_x100: (sum_gain / count) as u32,
            mean_optical_transmittance_ppm: (sum_trans / count) as u32,
            mean_reroute_convergence_latency_us: (sum_reroute / count) as u32,
            mean_dtn_custody_continuity_ppm: (sum_custody / count) as u32,
            diversity_merkle_root: derive_merkle_root_hanc(sites),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HancDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HancValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HancDescriptor, HancError> {
        if execution_latency_ns > MAX_HANC_LATENCY_NS {
            return Err(HancError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_sites_count,
            [
                batch.mean_cloud_free_line_of_sight_ppm,
                batch.mean_atmospheric_fade_margin_db_x100,
                batch.mean_site_diversity_switching_gain_db_x100,
                batch.mean_optical_transmittance_ppm,
                batch.mean_reroute_convergence_latency_us,
                batch.mean_dtn_custody_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.diversity_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.diversity_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HancDescriptor {
            magic: HANC_MAGIC,
            version: HANC_WIRE_VERSION,
            flags: HANC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_sites_count: batch.evaluated_sites_count,
            mean_cloud_free_line_of_sight_ppm: batch.mean_cloud_free_line_of_sight_ppm,
            mean_atmospheric_fade_margin_db_x100: batch.mean_atmospheric_fade_margin_db_x100,
            mean_site_diversity_switching_gain_db_x100: batch
                .mean_site_diversity_switching_gain_db_x100,
            mean_optical_transmittance_ppm: batch.mean_optical_transmittance_ppm,
            mean_reroute_convergence_latency_us: batch.mean_reroute_convergence_latency_us,
            mean_dtn_custody_continuity_ppm: batch.mean_dtn_custody_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            diversity_merkle_root: batch.diversity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HancDescriptor,
        sites: &[HancDiversitySiteNode],
    ) -> Result<[u8; HANC_DESCRIPTOR_BYTES], HancError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HancError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HancDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(sites))?;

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
        sites: &[HancDiversitySiteNode],
        execution_latency_ns: u64,
    ) -> Result<(HancDescriptor, [u8; HANC_DESCRIPTOR_BYTES]), HancError> {
        let batch = self.step1_validate_sites(profile_id, epoch, sites)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, sites)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a ground-diversity site node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanc_node(index: u32, epoch: u32) -> HancDiversitySiteNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HancDiversitySiteNode {
        site_id: index + 1,
        cloud_free_line_of_sight_ppm: 997_400 + (index * 19 + epoch * 7) % 2_400,
        atmospheric_fade_margin_db_x100: 1_650 + (index * 47 + epoch * 19) % 850,
        site_diversity_switching_gain_db_x100: 1_150 + (index * 31 + epoch * 13) % 600,
        optical_transmittance_ppm: 932_000 + (index * 410 + epoch * 170) % 58_000,
        reroute_convergence_latency_us: 1_450 + (index * 89 + epoch * 37) % 1_900,
        dtn_custody_continuity_ppm: 998_300 + (index * 17 + epoch * 5) % 1_600,
        meteorological_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HancCloudDiversityEngine {
        HancCloudDiversityEngine::new(
            blake3_hash(b"HANC-UNIT-MAC-KEY"),
            blake3_hash(b"HANC-UNIT-TX-HGEI"),
            blake3_hash(b"HANC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HancDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE,
            PROFILE_MULTI_SITE_APERTURE_DIVERSITY,
            PROFILE_ORBITAL_DTN_CUSTODY_REROUTE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let sites: Vec<HancDiversitySiteNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANC_LATENCY_NS
            } else {
                390_000 + (step as u64) * 45_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &sites, latency)
                .expect("valid Stage 312 HANC latch must succeed");
            assert_eq!(desc.magic, HANC_MAGIC);
            assert_eq!(desc.version, HANC_WIRE_VERSION);
            assert_eq!(desc.flags, HANC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HancDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&sites))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_sites(0x5555, 1, &[make_test_hanc_node(0, 1)]),
            Err(HancError::UnknownProfile(0x5555))
        ));
        assert!(matches!(
            engine.step1_validate_sites(PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE, 1, &[]),
            Err(HancError::EmptyDiversitySiteSet)
        ));

        let mut low_fade = vec![make_test_hanc_node(0, 1), make_test_hanc_node(1, 1)];
        low_fade[1].atmospheric_fade_margin_db_x100 = MIN_HANC_FADE_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MULTI_SITE_APERTURE_DIVERSITY, 1, &low_fade, 160_000),
            Err(HancError::ThresholdBelowMinimum {
                index: 1,
                field: "atmospheric_fade_margin_db_x100",
                ..
            })
        ));

        let mut low_cont = vec![make_test_hanc_node(0, 1)];
        low_cont[0].dtn_custody_continuity_ppm = MIN_HANC_CUSTODY_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ORBITAL_DTN_CUSTODY_REROUTE, 1, &low_cont, 160_000),
            Err(HancError::ThresholdBelowMinimum {
                field: "dtn_custody_continuity_ppm",
                ..
            })
        ));

        let mut bad_reroute = vec![make_test_hanc_node(0, 1)];
        bad_reroute[0].reroute_convergence_latency_us = 25_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ORBITAL_DTN_CUSTODY_REROUTE,
                1,
                &bad_reroute,
                160_000
            ),
            Err(HancError::SiteNodeOutOfBounds {
                field: "reroute_convergence_latency_us",
                ..
            })
        ));

        let good = vec![make_test_hanc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_METEOROLOGICAL_CLOUD_AVOIDANCE,
                1,
                &good,
                MAX_HANC_LATENCY_NS + 1
            ),
            Err(HancError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HancDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HancError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanc(&single),
            derive_merkle_root_hanc(&single)
        );
        let five: Vec<HancDiversitySiteNode> =
            (0..5).map(|idx| make_test_hanc_node(idx, 3)).collect();
        let eight: Vec<HancDiversitySiteNode> =
            (0..8).map(|idx| make_test_hanc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanc(&five);
        let r8 = derive_merkle_root_hanc(&eight);
        assert_ne!(r5, derive_merkle_root_hanc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
