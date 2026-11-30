#![forbid(unsafe_code)]

//! Stage 366 (`HAOE`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Earthshine & Planetary Albedo Glare Rejection
//! Optical Mesh Fabric (`ADR-597`, `CONF-348`, Chapter 350).
//!
//! Enforces planetary earthshine glare rejection, albedo Lyot coronagraph filter stability,
//! crescent-terminator optical link margins, spatial wavefront contrast preservation, limb
//! offset and spectral attenuation band bounds, and `< 10.00 ms` SLO gates over canonical
//! 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOE-EARTHSHINE-GLARE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 366 (`HAOE`).
pub const HAOE_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x45];
/// Wire protocol version for Stage 366 descriptors.
pub const HAOE_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaoeDescriptor`].
pub const HAOE_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 366 descriptors.
pub const HAOE_FLAG_LYOT_STOP_ALIGNED: u8 = 0x01;
pub const HAOE_FLAG_ALBEDO_CHOPPER_LOCKED: u8 = 0x02;
pub const HAOE_FLAG_SPATIAL_NOTCH_ACTIVE: u8 = 0x04;
pub const HAOE_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOE_DEFAULT_FLAGS: u8 = HAOE_FLAG_LYOT_STOP_ALIGNED
    | HAOE_FLAG_ALBEDO_CHOPPER_LOCKED
    | HAOE_FLAG_SPATIAL_NOTCH_ACTIVE
    | HAOE_FLAG_PQ_AUTHENTICATED;

/// Supported earthshine & planetary albedo glare rejection profiles.
pub const PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE: u16 = 0x0201;
pub const PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL: u16 = 0x0202;
pub const PROFILE_PHASE_LOCKED_TERMINATOR_TRACK: u16 = 0x0203;

/// Maximum permitted earthshine glare rejection engine execution latency (10.00 ms).
pub const MAX_HAOE_LATENCY_NS: u64 = 10_000_000;
/// Minimum required earthshine & albedo glare rejection (0.996000 = 996,000 ppm).
pub const MIN_HAOE_GLARE_REJECTION_PPM: u32 = 996_000;
/// Minimum required albedo coronagraph filter stability (0.995000 = 995,000 ppm).
pub const MIN_HAOE_ALBEDO_FILTER_STABILITY_PPM: u32 = 995_000;
/// Minimum required sunlit-terminator optical link margin (25.00 dB = 2,500 x100).
pub const MIN_HAOE_TERMINATOR_LINK_MARGIN_DB_X100: u32 = 2_500;
/// Minimum required spatial wavefront contrast preservation (0.994000 = 994,000 ppm).
pub const MIN_HAOE_WAVEFRONT_CONTRAST_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 366 keyed MACs.
pub const HAOE_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOE-EARTHSHINE-GLARE-V1";

/// Error variants surfaced by Stage 366 earthshine & planetary albedo glare rejection engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaoeError {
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
    EmptyGlareNodeSet,
    GlareOutOfBounds {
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

impl fmt::Display for HaoeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOE descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOE magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOE wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOE flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOE profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOE non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyGlareNodeSet => write!(f, "HAOE glare node slice must not be empty"),
            Self::GlareOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOE glare node {index} field `{field}` out of bounds: {value}"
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
                    "HAOE glare node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOE latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOE glare Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOE telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOE latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOE keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaoeError {}

/// Single earthshine & planetary albedo glare rejection optical terminal telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoeEarthshineGlareNode {
    pub baffle_node_id: u32,
    pub glare_rejection_ppm: u32,
    pub albedo_filter_stability_ppm: u32,
    pub terminator_link_margin_db_x100: u32,
    pub wavefront_contrast_ppm: u32,
    pub earth_limb_offset_deg_x10: u32,
    pub baffle_attenuation_band_nm: u32,
    pub glare_telemetry_digest: [u8; 32],
}

impl HaoeEarthshineGlareNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOELEAF");
        buf[8..12].copy_from_slice(&self.baffle_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.glare_rejection_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.albedo_filter_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.terminator_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.wavefront_contrast_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.earth_limb_offset_deg_x10.to_le_bytes());
        buf[32..36].copy_from_slice(&self.baffle_attenuation_band_nm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.glare_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 366 (`HAOE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoeDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_glare_rejection_ppm: u32,
    pub mean_albedo_filter_stability_ppm: u32,
    pub mean_terminator_link_margin_db_x100: u32,
    pub mean_wavefront_contrast_ppm: u32,
    pub mean_earth_limb_offset_deg_x10: u32,
    pub mean_baffle_attenuation_band_nm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub glare_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaoeDescriptor>() == HAOE_DESCRIPTOR_BYTES);

/// Validated earthshine glare rejection mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaoeValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_glare_rejection_ppm: u32,
    pub mean_albedo_filter_stability_ppm: u32,
    pub mean_terminator_link_margin_db_x100: u32,
    pub mean_wavefront_contrast_ppm: u32,
    pub mean_earth_limb_offset_deg_x10: u32,
    pub mean_baffle_attenuation_band_nm: u32,
    pub glare_merkle_root: [u8; 32],
}

/// Validates whether a Stage 366 earthshine glare profile identifier is supported.
#[must_use]
pub const fn is_valid_haoe_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE
            | PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL
            | PROFILE_PHASE_LOCKED_TERMINATOR_TRACK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over glare nodes.
#[must_use]
pub fn derive_merkle_root_haoe(nodes: &[HaoeEarthshineGlareNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOE-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaoeEarthshineGlareNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOE");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over glare means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoe(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    glare_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOE-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(glare_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoe(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    glare_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOE-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(glare_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOE_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoe_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOE_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoe_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaoeError> {
    if value > max_allowed {
        return Err(HaoeError::GlareOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaoeError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaoeDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOE_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOE_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_glare_rejection_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_albedo_filter_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_terminator_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_wavefront_contrast_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_earth_limb_offset_deg_x10.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_baffle_attenuation_band_nm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.glare_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaoeError> {
        if bytes.len() != HAOE_DESCRIPTOR_BYTES {
            return Err(HaoeError::InvalidLength {
                expected: HAOE_DESCRIPTOR_BYTES,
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
        let mean_glare_rejection_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_albedo_filter_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_terminator_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_wavefront_contrast_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_earth_limb_offset_deg_x10 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_baffle_attenuation_band_nm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut glare_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        glare_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_glare_rejection_ppm,
            mean_albedo_filter_stability_ppm,
            mean_terminator_link_margin_db_x100,
            mean_wavefront_contrast_ppm,
            mean_earth_limb_offset_deg_x10,
            mean_baffle_attenuation_band_nm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            glare_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 366 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaoeEarthshineGlareNode]>,
    ) -> Result<Self, HaoeError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOE_MAGIC {
            return Err(HaoeError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOE_WIRE_VERSION {
            return Err(HaoeError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOE_DEFAULT_FLAGS {
            return Err(HaoeError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoe_profile(desc.profile_id) {
            return Err(HaoeError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaoeError::EmptyGlareNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOE_LATENCY_NS {
            return Err(HaoeError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOE_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaoeError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoe(nodes);
            if desc.glare_merkle_root != expected_merkle {
                return Err(HaoeError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoe(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_glare_rejection_ppm,
                desc.mean_albedo_filter_stability_ppm,
                desc.mean_terminator_link_margin_db_x100,
                desc.mean_wavefront_contrast_ppm,
                desc.mean_earth_limb_offset_deg_x10,
                desc.mean_baffle_attenuation_band_nm,
            ],
            desc.execution_latency_ns,
            &desc.glare_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaoeError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoe(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.glare_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaoeError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoe_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaoeError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 366 Earthshine & Planetary Albedo Glare Rejection Mesh.
#[derive(Debug, Clone)]
pub struct HaoeEarthshineGlareEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaoeEarthshineGlareEngine {
    /// Initializes a new earthshine glare rejection engine with genesis root `HAOE-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOE-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, earthshine bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaoeEarthshineGlareNode],
    ) -> Result<HaoeValidatedBatch, HaoeError> {
        if !is_valid_haoe_profile(profile_id) {
            return Err(HaoeError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaoeError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaoeError::EmptyGlareNodeSet);
        }

        let mut sum_glare: u64 = 0;
        let mut sum_albedo: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_contrast: u64 = 0;
        let mut sum_limb: u64 = 0;
        let mut sum_band: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoe_min_bound(
                index,
                "glare_rejection_ppm",
                node.glare_rejection_ppm,
                MIN_HAOE_GLARE_REJECTION_PPM,
                1_000_000,
            )?;
            check_haoe_min_bound(
                index,
                "albedo_filter_stability_ppm",
                node.albedo_filter_stability_ppm,
                MIN_HAOE_ALBEDO_FILTER_STABILITY_PPM,
                1_000_000,
            )?;
            check_haoe_min_bound(
                index,
                "terminator_link_margin_db_x100",
                node.terminator_link_margin_db_x100,
                MIN_HAOE_TERMINATOR_LINK_MARGIN_DB_X100,
                6_300,
            )?;
            check_haoe_min_bound(
                index,
                "wavefront_contrast_ppm",
                node.wavefront_contrast_ppm,
                MIN_HAOE_WAVEFRONT_CONTRAST_PPM,
                1_000_000,
            )?;
            if !(5..=1_750).contains(&node.earth_limb_offset_deg_x10) {
                return Err(HaoeError::GlareOutOfBounds {
                    index,
                    field: "earth_limb_offset_deg_x10",
                    value: node.earth_limb_offset_deg_x10,
                });
            }
            if !(12..=1_600).contains(&node.baffle_attenuation_band_nm) {
                return Err(HaoeError::GlareOutOfBounds {
                    index,
                    field: "baffle_attenuation_band_nm",
                    value: node.baffle_attenuation_band_nm,
                });
            }

            sum_glare += u64::from(node.glare_rejection_ppm);
            sum_albedo += u64::from(node.albedo_filter_stability_ppm);
            sum_margin += u64::from(node.terminator_link_margin_db_x100);
            sum_contrast += u64::from(node.wavefront_contrast_ppm);
            sum_limb += u64::from(node.earth_limb_offset_deg_x10);
            sum_band += u64::from(node.baffle_attenuation_band_nm);
        }

        let count = nodes.len() as u64;
        Ok(HaoeValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_glare_rejection_ppm: (sum_glare / count) as u32,
            mean_albedo_filter_stability_ppm: (sum_albedo / count) as u32,
            mean_terminator_link_margin_db_x100: (sum_margin / count) as u32,
            mean_wavefront_contrast_ppm: (sum_contrast / count) as u32,
            mean_earth_limb_offset_deg_x10: (sum_limb / count) as u32,
            mean_baffle_attenuation_band_nm: (sum_band / count) as u32,
            glare_merkle_root: derive_merkle_root_haoe(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaoeDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaoeValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaoeDescriptor, HaoeError> {
        if execution_latency_ns > MAX_HAOE_LATENCY_NS {
            return Err(HaoeError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOE_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoe(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_glare_rejection_ppm,
                batch.mean_albedo_filter_stability_ppm,
                batch.mean_terminator_link_margin_db_x100,
                batch.mean_wavefront_contrast_ppm,
                batch.mean_earth_limb_offset_deg_x10,
                batch.mean_baffle_attenuation_band_nm,
            ],
            execution_latency_ns,
            &batch.glare_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoe(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.glare_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaoeDescriptor {
            magic: HAOE_MAGIC,
            version: HAOE_WIRE_VERSION,
            flags: HAOE_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_glare_rejection_ppm: batch.mean_glare_rejection_ppm,
            mean_albedo_filter_stability_ppm: batch.mean_albedo_filter_stability_ppm,
            mean_terminator_link_margin_db_x100: batch.mean_terminator_link_margin_db_x100,
            mean_wavefront_contrast_ppm: batch.mean_wavefront_contrast_ppm,
            mean_earth_limb_offset_deg_x10: batch.mean_earth_limb_offset_deg_x10,
            mean_baffle_attenuation_band_nm: batch.mean_baffle_attenuation_band_nm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            glare_merkle_root: batch.glare_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoe_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaoeDescriptor,
        nodes: &[HaoeEarthshineGlareNode],
    ) -> Result<[u8; HAOE_DESCRIPTOR_BYTES], HaoeError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaoeError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaoeDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaoeEarthshineGlareNode],
        execution_latency_ns: u64,
    ) -> Result<(HaoeDescriptor, [u8; HAOE_DESCRIPTOR_BYTES]), HaoeError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an earthshine glare baffle node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoe_node(index: u32, epoch: u32) -> HaoeEarthshineGlareNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOENODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaoeEarthshineGlareNode {
        baffle_node_id: index + 1,
        glare_rejection_ppm: 998_420 + (index * 17 + epoch * 7) % 1_400,
        albedo_filter_stability_ppm: 997_780 + (index * 19 + epoch * 9) % 2_000,
        terminator_link_margin_db_x100: 3_410 + (index * 49 + epoch * 19) % 1_500,
        wavefront_contrast_ppm: 996_980 + (index * 23 + epoch * 11) % 2_750,
        earth_limb_offset_deg_x10: 120 + (index * 35 + epoch * 15) % 900,
        baffle_attenuation_band_nm: 65 + (index * 22 + epoch * 11) % 450,
        glare_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaoeEarthshineGlareEngine {
        HaoeEarthshineGlareEngine::new(
            blake3_hash(b"HAOE-UNIT-MAC-KEY"),
            blake3_hash(b"HAOE-UNIT-TX-HGEI"),
            blake3_hash(b"HAOE-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoe_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaoeDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE,
            PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL,
            PROFILE_PHASE_LOCKED_TERMINATOR_TRACK,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaoeEarthshineGlareNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoe_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOE_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 366 HAOE latch must succeed");
            assert_eq!(desc.magic, HAOE_MAGIC);
            assert_eq!(desc.version, HAOE_WIRE_VERSION);
            assert_eq!(desc.flags, HAOE_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaoeDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoe_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoe_node(0, 1)]),
            Err(HaoeError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[]),
            Err(HaoeError::EmptyGlareNodeSet)
        ));

        let mut low_glare = vec![make_test_haoe_node(0, 1), make_test_haoe_node(1, 1)];
        low_glare[1].glare_rejection_ppm = MIN_HAOE_GLARE_REJECTION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL, 1, &low_glare, 140_000),
            Err(HaoeError::ThresholdBelowMinimum {
                index: 1,
                field: "glare_rejection_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoe_node(0, 1)];
        low_margin[0].terminator_link_margin_db_x100 = MIN_HAOE_TERMINATOR_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PHASE_LOCKED_TERMINATOR_TRACK,
                1,
                &low_margin,
                140_000
            ),
            Err(HaoeError::ThresholdBelowMinimum {
                field: "terminator_link_margin_db_x100",
                ..
            })
        ));

        let mut high_band = vec![make_test_haoe_node(0, 1)];
        high_band[0].baffle_attenuation_band_nm = 1_601;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PHASE_LOCKED_TERMINATOR_TRACK,
                1,
                &high_band,
                140_000
            ),
            Err(HaoeError::GlareOutOfBounds {
                field: "baffle_attenuation_band_nm",
                ..
            })
        ));

        let good = vec![make_test_haoe_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE,
                1,
                &good,
                MAX_HAOE_LATENCY_NS + 1
            ),
            Err(HaoeError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaoeDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaoeError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoe_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoe_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoe(&single),
            derive_merkle_root_haoe(&single)
        );
        let five: Vec<HaoeEarthshineGlareNode> =
            (0..5).map(|idx| make_test_haoe_node(idx, 3)).collect();
        let eight: Vec<HaoeEarthshineGlareNode> =
            (0..8).map(|idx| make_test_haoe_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoe(&five);
        let r8 = derive_merkle_root_haoe(&eight);
        assert_ne!(r5, derive_merkle_root_haoe(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoe(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoe(&[]),
            blake3_hash(b"HAOE-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoe_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoe_node(0, 1);
        n.glare_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "glare_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_haoe_node(0, 1);
        n.albedo_filter_stability_ppm = MIN_HAOE_ALBEDO_FILTER_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoeError::ThresholdBelowMinimum {
                field: "albedo_filter_stability_ppm",
                ..
            })
        ));
        n.albedo_filter_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "albedo_filter_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_haoe_node(0, 1);
        n.terminator_link_margin_db_x100 = 6_301;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "terminator_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoe_node(0, 1);
        n.wavefront_contrast_ppm = MIN_HAOE_WAVEFRONT_CONTRAST_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoeError::ThresholdBelowMinimum {
                field: "wavefront_contrast_ppm",
                ..
            })
        ));
        n.wavefront_contrast_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "wavefront_contrast_ppm",
                ..
            })
        ));

        let mut n = make_test_haoe_node(0, 1);
        n.earth_limb_offset_deg_x10 = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoeError::GlareOutOfBounds {
                field: "earth_limb_offset_deg_x10",
                ..
            })
        ));
        n.earth_limb_offset_deg_x10 = 1_751;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "earth_limb_offset_deg_x10",
                ..
            })
        ));

        let mut n = make_test_haoe_node(0, 1);
        n.baffle_attenuation_band_nm = 11;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUNLIT_CRESCENT_LIMB_BAFFLE, 1, &[n]),
            Err(HaoeError::GlareOutOfBounds {
                field: "baffle_attenuation_band_nm",
                ..
            })
        ));

        let nodes = vec![make_test_haoe_node(0, 1), make_test_haoe_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOE");
        assert_eq!(wire[4], HAOE_WIRE_VERSION);
        assert_eq!(wire[5], HAOE_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ALBEDO_LYOT_CORONAGRAPH_NULL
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
        assert_eq!(&wire[112..144], &desc.glare_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaoeDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoe_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaoeEarthshineGlareNode {
            baffle_node_id: 1,
            glare_rejection_ppm: MIN_HAOE_GLARE_REJECTION_PPM,
            albedo_filter_stability_ppm: MIN_HAOE_ALBEDO_FILTER_STABILITY_PPM,
            terminator_link_margin_db_x100: MIN_HAOE_TERMINATOR_LINK_MARGIN_DB_X100,
            wavefront_contrast_ppm: MIN_HAOE_WAVEFRONT_CONTRAST_PPM,
            earth_limb_offset_deg_x10: 5,
            baffle_attenuation_band_nm: 12,
            glare_telemetry_digest: blake3_hash(b"MIN-EARTHSHINE-GLARE"),
        };
        let max_node = HaoeEarthshineGlareNode {
            baffle_node_id: 2,
            glare_rejection_ppm: 1_000_000,
            albedo_filter_stability_ppm: 1_000_000,
            terminator_link_margin_db_x100: 6_300,
            wavefront_contrast_ppm: 1_000_000,
            earth_limb_offset_deg_x10: 1_750,
            baffle_attenuation_band_nm: 1_600,
            glare_telemetry_digest: blake3_hash(b"MAX-EARTHSHINE-GLARE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_PHASE_LOCKED_TERMINATOR_TRACK,
                1,
                &[min_node, max_node],
                MAX_HAOE_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_glare_rejection_ppm, 998_000);
        assert_eq!(desc.mean_albedo_filter_stability_ppm, 997_500);
        assert_eq!(desc.mean_terminator_link_margin_db_x100, 4_400);
        assert_eq!(desc.mean_wavefront_contrast_ppm, 997_000);
        assert_eq!(desc.mean_earth_limb_offset_deg_x10, 877);
        assert_eq!(desc.mean_baffle_attenuation_band_nm, 806);
        assert_eq!(desc.execution_latency_ns, MAX_HAOE_LATENCY_NS);
    }
}
