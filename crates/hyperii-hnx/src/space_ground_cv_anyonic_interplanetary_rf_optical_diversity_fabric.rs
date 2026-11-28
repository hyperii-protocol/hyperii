#![forbid(unsafe_code)]

//! Stage 326 (`HANJ` — ADR-557 / CONF-308 / Chapter 310):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Hybrid RF-Ka / Optical Diversity Switching & Rain-Fade Handover Mesh
//! Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across hybrid RF-Ka/optical diversity links, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANJ`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANJ-RF-OPTICAL-DIVERSITY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 326 (`HANJ`).
pub const HANJ_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4A];
/// Wire protocol version for Stage 326 descriptors.
pub const HANJ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanjDescriptor`].
pub const HANJ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 326 descriptors.
pub const HANJ_FLAG_DIVERSITY_MESH_LOCKED: u8 = 0x01;
pub const HANJ_FLAG_RAIN_FADE_FAILOVER_ARMED: u8 = 0x02;
pub const HANJ_FLAG_KA_OPTICAL_COHERENT_SYNC: u8 = 0x04;
pub const HANJ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANJ_DEFAULT_FLAGS: u8 = HANJ_FLAG_DIVERSITY_MESH_LOCKED
    | HANJ_FLAG_RAIN_FADE_FAILOVER_ARMED
    | HANJ_FLAG_KA_OPTICAL_COHERENT_SYNC
    | HANJ_FLAG_PQ_AUTHENTICATED;

/// Supported hybrid RF-Ka / optical diversity switching & rain-fade handover profiles.
pub const PROFILE_HYBRID_KA_OPTICAL_DIVERSITY: u16 = 0x0201;
pub const PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER: u16 = 0x0202;
pub const PROFILE_TROPOSPHERIC_DUAL_BAND_HANDOVER: u16 = 0x0203;

/// Maximum permitted RF/optical diversity switching execution latency (10.00 ms).
pub const MAX_HANJ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required hybrid RF-Ka/optical link availability (0.995000 = 995,000 ppm).
pub const MIN_HANJ_DIVERSITY_AVAILABILITY_PPM: u32 = 995_000;
/// Minimum required rain-fade link margin (22.00 dB = 2,200 x100).
pub const MIN_HANJ_RAIN_FADE_MARGIN_DB_X100: u32 = 2_200;
/// Minimum required hitless band switchover continuity (0.996000 = 996,000 ppm).
pub const MIN_HANJ_SWITCHOVER_CONTINUITY_PPM: u32 = 996_000;
/// Minimum required joint Ka/optical coherent SNR margin (18.00 dB = 1,800 x100).
pub const MIN_HANJ_KA_OPTICAL_SNR_DB_X100: u32 = 1_800;
/// Minimum required dual-band frame synchronization lock (0.994000 = 994,000 ppm).
pub const MIN_HANJ_HYBRID_FRAME_SYNC_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 326 keyed MACs.
pub const HANJ_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANJ-RF-OPTICAL-DIVERSITY-V1";

/// Error variants surfaced by Stage 326 RF-Ka/optical diversity switching and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanjError {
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
    EmptyDiversityLinkSet,
    LinkOutOfBounds {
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

impl fmt::Display for HanjError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANJ byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANJ magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANJ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANJ flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => {
                write!(f, "unknown HANJ RF-optical diversity profile: 0x{p:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANJ epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyDiversityLinkSet => {
                write!(f, "HANJ diversity link set cannot be empty")
            }
            Self::LinkOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANJ link[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANJ link[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANJ execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANJ diversity Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANJ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANJ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANJ keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanjError {}

/// Per-link hybrid RF-Ka / optical diversity switching & rain-fade handover telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanjDiversityLinkNode {
    pub diversity_link_id: u32,
    pub diversity_availability_ppm: u32,
    pub rain_fade_margin_db_x100: u32,
    pub switchover_continuity_ppm: u32,
    pub handover_switchover_us: u32,
    pub ka_optical_snr_db_x100: u32,
    pub hybrid_frame_sync_ppm: u32,
    pub diversity_route_digest: [u8; 32],
}

impl HanjDiversityLinkNode {
    /// Deterministic BLAKE3 leaf hash representing this hybrid RF-Ka/optical diversity link.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANJLEAF");
        buf[8..12].copy_from_slice(&self.diversity_link_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.diversity_availability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.rain_fade_margin_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.switchover_continuity_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.handover_switchover_us.to_le_bytes());
        buf[28..32].copy_from_slice(&self.ka_optical_snr_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.hybrid_frame_sync_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.diversity_route_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 326 (`HANJ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanjDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_diversity_availability_ppm: u32,
    pub mean_rain_fade_margin_db_x100: u32,
    pub mean_switchover_continuity_ppm: u32,
    pub mean_handover_switchover_us: u32,
    pub mean_ka_optical_snr_db_x100: u32,
    pub mean_hybrid_frame_sync_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub diversity_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanjDescriptor>() == HANJ_DESCRIPTOR_BYTES);

/// Validated hybrid RF-Ka/optical link batch summary produced by Step 1 before synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanjValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_diversity_availability_ppm: u32,
    pub mean_rain_fade_margin_db_x100: u32,
    pub mean_switchover_continuity_ppm: u32,
    pub mean_handover_switchover_us: u32,
    pub mean_ka_optical_snr_db_x100: u32,
    pub mean_hybrid_frame_sync_ppm: u32,
    pub diversity_merkle_root: [u8; 32],
}

/// Validates whether a Stage 326 RF-Ka/optical diversity profile identifier is supported.
#[must_use]
pub const fn is_valid_hanj_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_HYBRID_KA_OPTICAL_DIVERSITY
            | PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER
            | PROFILE_TROPOSPHERIC_DUAL_BAND_HANDOVER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over diversity links.
#[must_use]
pub fn derive_merkle_root_hanj(links: &[HanjDiversityLinkNode]) -> [u8; 32] {
    if links.is_empty() {
        return blake3_hash(b"HANJ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = links.iter().map(HanjDiversityLinkNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANJ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over hybrid RF-Ka/optical link means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanj(
    profile_id: u16,
    epoch: u32,
    evaluated_links_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    diversity_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANJ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_links_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(diversity_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanj(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    diversity_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANJ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(diversity_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANJ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanj_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANJ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanj_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanjError> {
    if value > max_allowed {
        return Err(HanjError::LinkOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanjError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanjDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANJ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANJ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_links_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_diversity_availability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_rain_fade_margin_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_switchover_continuity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_handover_switchover_us.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_ka_optical_snr_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_hybrid_frame_sync_ppm.to_le_bytes());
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
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanjError> {
        if bytes.len() != HANJ_DESCRIPTOR_BYTES {
            return Err(HanjError::InvalidLength {
                expected: HANJ_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_links_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_diversity_availability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_rain_fade_margin_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_switchover_continuity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_handover_switchover_us =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_ka_optical_snr_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_hybrid_frame_sync_ppm =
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
            evaluated_links_count,
            mean_diversity_availability_ppm,
            mean_rain_fade_margin_db_x100,
            mean_switchover_continuity_ppm,
            mean_handover_switchover_us,
            mean_ka_optical_snr_db_x100,
            mean_hybrid_frame_sync_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            diversity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 326 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_links: Option<&[HanjDiversityLinkNode]>,
    ) -> Result<Self, HanjError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANJ_MAGIC {
            return Err(HanjError::InvalidMagic(desc.magic));
        }
        if desc.version != HANJ_WIRE_VERSION {
            return Err(HanjError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANJ_DEFAULT_FLAGS {
            return Err(HanjError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanj_profile(desc.profile_id) {
            return Err(HanjError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_links_count == 0 {
            return Err(HanjError::EmptyDiversityLinkSet);
        }
        if desc.execution_latency_ns > MAX_HANJ_LATENCY_NS {
            return Err(HanjError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANJ_LATENCY_NS,
            });
        }

        if let Some(links) = expected_links {
            if links.len() != desc.evaluated_links_count as usize {
                return Err(HanjError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanj(links);
            if desc.diversity_merkle_root != expected_merkle {
                return Err(HanjError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanj(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_links_count,
            [
                desc.mean_diversity_availability_ppm,
                desc.mean_rain_fade_margin_db_x100,
                desc.mean_switchover_continuity_ppm,
                desc.mean_handover_switchover_us,
                desc.mean_ka_optical_snr_db_x100,
                desc.mean_hybrid_frame_sync_ppm,
            ],
            desc.execution_latency_ns,
            &desc.diversity_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanjError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanj(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.diversity_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanjError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanj_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanjError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 326 Hybrid RF-Ka / Optical Diversity Switching.
#[derive(Debug, Clone)]
pub struct HanjRfOpticalDiversityEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanjRfOpticalDiversityEngine {
    /// Initializes a new RF-Ka/optical diversity engine with genesis root `HANJ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANJ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, diversity link bounds, and aggregates means.
    pub fn step1_validate_links(
        &self,
        profile_id: u16,
        epoch: u32,
        links: &[HanjDiversityLinkNode],
    ) -> Result<HanjValidatedBatch, HanjError> {
        if !is_valid_hanj_profile(profile_id) {
            return Err(HanjError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanjError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if links.is_empty() {
            return Err(HanjError::EmptyDiversityLinkSet);
        }

        let mut sum_avail: u64 = 0;
        let mut sum_rain_fade: u64 = 0;
        let mut sum_continuity: u64 = 0;
        let mut sum_switchover_us: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_sync: u64 = 0;

        for (index, link) in links.iter().enumerate() {
            check_hanj_threshold_bound(
                index,
                "diversity_availability_ppm",
                link.diversity_availability_ppm,
                MIN_HANJ_DIVERSITY_AVAILABILITY_PPM,
                1_000_000,
            )?;
            check_hanj_threshold_bound(
                index,
                "rain_fade_margin_db_x100",
                link.rain_fade_margin_db_x100,
                MIN_HANJ_RAIN_FADE_MARGIN_DB_X100,
                6_000,
            )?;
            check_hanj_threshold_bound(
                index,
                "switchover_continuity_ppm",
                link.switchover_continuity_ppm,
                MIN_HANJ_SWITCHOVER_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(50..=5_000).contains(&link.handover_switchover_us) {
                return Err(HanjError::LinkOutOfBounds {
                    index,
                    field: "handover_switchover_us",
                    value: link.handover_switchover_us,
                });
            }
            check_hanj_threshold_bound(
                index,
                "ka_optical_snr_db_x100",
                link.ka_optical_snr_db_x100,
                MIN_HANJ_KA_OPTICAL_SNR_DB_X100,
                5_500,
            )?;
            check_hanj_threshold_bound(
                index,
                "hybrid_frame_sync_ppm",
                link.hybrid_frame_sync_ppm,
                MIN_HANJ_HYBRID_FRAME_SYNC_PPM,
                1_000_000,
            )?;

            sum_avail += u64::from(link.diversity_availability_ppm);
            sum_rain_fade += u64::from(link.rain_fade_margin_db_x100);
            sum_continuity += u64::from(link.switchover_continuity_ppm);
            sum_switchover_us += u64::from(link.handover_switchover_us);
            sum_snr += u64::from(link.ka_optical_snr_db_x100);
            sum_sync += u64::from(link.hybrid_frame_sync_ppm);
        }

        let count = links.len() as u64;
        Ok(HanjValidatedBatch {
            profile_id,
            epoch,
            evaluated_links_count: links.len() as u32,
            mean_diversity_availability_ppm: (sum_avail / count) as u32,
            mean_rain_fade_margin_db_x100: (sum_rain_fade / count) as u32,
            mean_switchover_continuity_ppm: (sum_continuity / count) as u32,
            mean_handover_switchover_us: (sum_switchover_us / count) as u32,
            mean_ka_optical_snr_db_x100: (sum_snr / count) as u32,
            mean_hybrid_frame_sync_ppm: (sum_sync / count) as u32,
            diversity_merkle_root: derive_merkle_root_hanj(links),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanjDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanjValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanjDescriptor, HanjError> {
        if execution_latency_ns > MAX_HANJ_LATENCY_NS {
            return Err(HanjError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANJ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanj(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_links_count,
            [
                batch.mean_diversity_availability_ppm,
                batch.mean_rain_fade_margin_db_x100,
                batch.mean_switchover_continuity_ppm,
                batch.mean_handover_switchover_us,
                batch.mean_ka_optical_snr_db_x100,
                batch.mean_hybrid_frame_sync_ppm,
            ],
            execution_latency_ns,
            &batch.diversity_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanj(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.diversity_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanjDescriptor {
            magic: HANJ_MAGIC,
            version: HANJ_WIRE_VERSION,
            flags: HANJ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_links_count: batch.evaluated_links_count,
            mean_diversity_availability_ppm: batch.mean_diversity_availability_ppm,
            mean_rain_fade_margin_db_x100: batch.mean_rain_fade_margin_db_x100,
            mean_switchover_continuity_ppm: batch.mean_switchover_continuity_ppm,
            mean_handover_switchover_us: batch.mean_handover_switchover_us,
            mean_ka_optical_snr_db_x100: batch.mean_ka_optical_snr_db_x100,
            mean_hybrid_frame_sync_ppm: batch.mean_hybrid_frame_sync_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            diversity_merkle_root: batch.diversity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanj_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanjDescriptor,
        links: &[HanjDiversityLinkNode],
    ) -> Result<[u8; HANJ_DESCRIPTOR_BYTES], HanjError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanjError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanjDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(links))?;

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
        links: &[HanjDiversityLinkNode],
        execution_latency_ns: u64,
    ) -> Result<(HanjDescriptor, [u8; HANJ_DESCRIPTOR_BYTES]), HanjError> {
        let batch = self.step1_validate_links(profile_id, epoch, links)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, links)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a hybrid RF-Ka/optical diversity link node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanj_node(index: u32, epoch: u32) -> HanjDiversityLinkNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANJNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanjDiversityLinkNode {
        diversity_link_id: index + 1,
        diversity_availability_ppm: 997_900 + (index * 17 + epoch * 7) % 1_900,
        rain_fade_margin_db_x100: 2_650 + (index * 47 + epoch * 23) % 950,
        switchover_continuity_ppm: 998_300 + (index * 13 + epoch * 5) % 1_600,
        handover_switchover_us: 185 + (index * 37 + epoch * 17) % 620,
        ka_optical_snr_db_x100: 2_420 + (index * 41 + epoch * 19) % 880,
        hybrid_frame_sync_ppm: 997_300 + (index * 23 + epoch * 11) % 2_400,
        diversity_route_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanjRfOpticalDiversityEngine {
        HanjRfOpticalDiversityEngine::new(
            blake3_hash(b"HANJ-UNIT-MAC-KEY"),
            blake3_hash(b"HANJ-UNIT-TX-HGEI"),
            blake3_hash(b"HANJ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanj_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanjDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
            PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER,
            PROFILE_TROPOSPHERIC_DUAL_BAND_HANDOVER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let links: Vec<HanjDiversityLinkNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanj_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANJ_LATENCY_NS
            } else {
                310_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &links, latency)
                .expect("valid Stage 326 HANJ latch must succeed");
            assert_eq!(desc.magic, HANJ_MAGIC);
            assert_eq!(desc.version, HANJ_WIRE_VERSION);
            assert_eq!(desc.flags, HANJ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanjDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&links))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanj_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_links(0xBBBB, 1, &[make_test_hanj_node(0, 1)]),
            Err(HanjError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HYBRID_KA_OPTICAL_DIVERSITY, 1, &[]),
            Err(HanjError::EmptyDiversityLinkSet)
        ));

        let mut low_av = vec![make_test_hanj_node(0, 1), make_test_hanj_node(1, 1)];
        low_av[1].diversity_availability_ppm = MIN_HANJ_DIVERSITY_AVAILABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER, 1, &low_av, 150_000),
            Err(HanjError::ThresholdBelowMinimum {
                index: 1,
                field: "diversity_availability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanj_node(0, 1)];
        low_margin[0].rain_fade_margin_db_x100 = MIN_HANJ_RAIN_FADE_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TROPOSPHERIC_DUAL_BAND_HANDOVER,
                1,
                &low_margin,
                150_000
            ),
            Err(HanjError::ThresholdBelowMinimum {
                field: "rain_fade_margin_db_x100",
                ..
            })
        ));

        let mut high_handover = vec![make_test_hanj_node(0, 1)];
        high_handover[0].handover_switchover_us = 5_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TROPOSPHERIC_DUAL_BAND_HANDOVER,
                1,
                &high_handover,
                150_000
            ),
            Err(HanjError::LinkOutOfBounds {
                field: "handover_switchover_us",
                ..
            })
        ));

        let good = vec![make_test_hanj_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                &good,
                MAX_HANJ_LATENCY_NS + 1
            ),
            Err(HanjError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanjDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanjError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanj_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanj_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanj(&single),
            derive_merkle_root_hanj(&single)
        );
        let five: Vec<HanjDiversityLinkNode> =
            (0..5).map(|idx| make_test_hanj_node(idx, 3)).collect();
        let eight: Vec<HanjDiversityLinkNode> =
            (0..8).map(|idx| make_test_hanj_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanj(&five);
        let r8 = derive_merkle_root_hanj(&eight);
        assert_ne!(r5, derive_merkle_root_hanj(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanj(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanj(&[]),
            blake3_hash(b"HANJ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanj_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanj_node(0, 1);
        n.diversity_availability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HYBRID_KA_OPTICAL_DIVERSITY, 1, &[n]),
            Err(HanjError::LinkOutOfBounds {
                field: "diversity_availability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanj_node(0, 1);
        n.rain_fade_margin_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HYBRID_KA_OPTICAL_DIVERSITY, 1, &[n]),
            Err(HanjError::LinkOutOfBounds {
                field: "rain_fade_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanj_node(0, 1);
        n.switchover_continuity_ppm = MIN_HANJ_SWITCHOVER_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::ThresholdBelowMinimum {
                field: "switchover_continuity_ppm",
                ..
            })
        ));
        n.switchover_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::LinkOutOfBounds {
                field: "switchover_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanj_node(0, 1);
        n.handover_switchover_us = 49;
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HYBRID_KA_OPTICAL_DIVERSITY, 1, &[n]),
            Err(HanjError::LinkOutOfBounds {
                field: "handover_switchover_us",
                ..
            })
        ));

        let mut n = make_test_hanj_node(0, 1);
        n.ka_optical_snr_db_x100 = MIN_HANJ_KA_OPTICAL_SNR_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::ThresholdBelowMinimum {
                field: "ka_optical_snr_db_x100",
                ..
            })
        ));
        n.ka_optical_snr_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::LinkOutOfBounds {
                field: "ka_optical_snr_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanj_node(0, 1);
        n.hybrid_frame_sync_ppm = MIN_HANJ_HYBRID_FRAME_SYNC_PPM - 1;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::ThresholdBelowMinimum {
                field: "hybrid_frame_sync_ppm",
                ..
            })
        ));
        n.hybrid_frame_sync_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_links(
                PROFILE_HYBRID_KA_OPTICAL_DIVERSITY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanjError::LinkOutOfBounds {
                field: "hybrid_frame_sync_ppm",
                ..
            })
        ));

        let links = vec![make_test_hanj_node(0, 1), make_test_hanj_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER, 1, &links, 305_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANJ");
        assert_eq!(wire[4], HANJ_WIRE_VERSION);
        assert_eq!(wire[5], HANJ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_RAIN_FADE_ADAPTIVE_FAILOVER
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
            305_000
        );
        assert_eq!(&wire[112..144], &desc.diversity_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanjDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_links must succeed"),
            desc
        );
    }
}
