#![forbid(unsafe_code)]

//! Stage 356 (`HANZ`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Zodiacal Gegenschein Background Nulling
//! & Starlight-Exclusion Mesh Fabric (`ADR-587`, `CONF-338`, Chapter 340).
//!
//! Enforces zodiacal dust backscatter nulling, straylight baffle rejection stability,
//! coronagraphic optical link margins, spectral notch selectivity, solar elongation bounds,
//! and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated with
//! keyed BLAKE3 MACs under `HYPERII-V3-HANZ-ZODIACAL-NULLING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 356 (`HANZ`).
pub const HANZ_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x5A];
/// Wire protocol version for Stage 356 descriptors.
pub const HANZ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanzDescriptor`].
pub const HANZ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 356 descriptors.
pub const HANZ_FLAG_ZODIACAL_NULL_LOCKED: u8 = 0x01;
pub const HANZ_FLAG_STRAYLIGHT_BAFFLED: u8 = 0x02;
pub const HANZ_FLAG_CORONAGRAPH_MASKED: u8 = 0x04;
pub const HANZ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANZ_DEFAULT_FLAGS: u8 = HANZ_FLAG_ZODIACAL_NULL_LOCKED
    | HANZ_FLAG_STRAYLIGHT_BAFFLED
    | HANZ_FLAG_CORONAGRAPH_MASKED
    | HANZ_FLAG_PQ_AUTHENTICATED;

/// Supported zodiacal background nulling & starlight-exclusion mesh profiles.
pub const PROFILE_ECLIPTIC_ZODIACAL_NULLING: u16 = 0x0201;
pub const PROFILE_GEGENSCHEIN_SPATIAL_FILTER: u16 = 0x0202;
pub const PROFILE_SOLAR_GLINT_EXCLUSION_CONE: u16 = 0x0203;

/// Maximum permitted zodiacal nulling engine execution latency (10.00 ms).
pub const MAX_HANZ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required zodiacal background nulling ratio (0.995000 = 995,000 ppm).
pub const MIN_HANZ_ZODIACAL_NULL_PPM: u32 = 995_000;
/// Minimum required straylight rejection stability (0.996000 = 996,000 ppm).
pub const MIN_HANZ_STRAYLIGHT_REJECTION_PPM: u32 = 996_000;
/// Minimum required coronagraphic optical link margin (22.50 dB = 2,250 x100).
pub const MIN_HANZ_CORONAGRAPH_MARGIN_DB_X100: u32 = 2_250;
/// Minimum required spectral notch selectivity (0.994000 = 994,000 ppm).
pub const MIN_HANZ_SPECTRAL_NOTCH_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 356 keyed MACs.
pub const HANZ_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANZ-ZODIACAL-NULLING-V1";

/// Error variants surfaced by Stage 356 zodiacal background nulling engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanzError {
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
    EmptyNullingNodeSet,
    NullingOutOfBounds {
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

impl fmt::Display for HanzError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANZ descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HANZ magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANZ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANZ flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HANZ profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HANZ non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyNullingNodeSet => {
                write!(f, "HANZ zodiacal nulling node slice must not be empty")
            }
            Self::NullingOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HANZ nulling node {index} field `{field}` out of bounds: {value}"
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
                    "HANZ nulling node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANZ latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANZ nulling Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANZ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANZ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANZ keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HanzError {}

/// Single zodiacal gegenschein nulling & starlight-exclusion telemetry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanzZodiacalNullingNode {
    pub nulling_node_id: u32,
    pub zodiacal_background_null_ppm: u32,
    pub straylight_rejection_stability_ppm: u32,
    pub coronagraphic_link_margin_db_x100: u32,
    pub spectral_notch_selectivity_ppm: u32,
    pub solar_elongation_angle_deg: u32,
    pub spectral_filter_width_pm: u32,
    pub nulling_telemetry_digest: [u8; 32],
}

impl HanzZodiacalNullingNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANZLEAF");
        buf[8..12].copy_from_slice(&self.nulling_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.zodiacal_background_null_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.straylight_rejection_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.coronagraphic_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.spectral_notch_selectivity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.solar_elongation_angle_deg.to_le_bytes());
        buf[32..36].copy_from_slice(&self.spectral_filter_width_pm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.nulling_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 356 (`HANZ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanzDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_zodiacal_background_null_ppm: u32,
    pub mean_straylight_rejection_stability_ppm: u32,
    pub mean_coronagraphic_link_margin_db_x100: u32,
    pub mean_spectral_notch_selectivity_ppm: u32,
    pub mean_solar_elongation_angle_deg: u32,
    pub mean_spectral_filter_width_pm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub nulling_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanzDescriptor>() == HANZ_DESCRIPTOR_BYTES);

/// Validated zodiacal background nulling batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanzValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_zodiacal_background_null_ppm: u32,
    pub mean_straylight_rejection_stability_ppm: u32,
    pub mean_coronagraphic_link_margin_db_x100: u32,
    pub mean_spectral_notch_selectivity_ppm: u32,
    pub mean_solar_elongation_angle_deg: u32,
    pub mean_spectral_filter_width_pm: u32,
    pub nulling_merkle_root: [u8; 32],
}

/// Validates whether a Stage 356 zodiacal nulling profile identifier is supported.
#[must_use]
pub const fn is_valid_hanz_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ECLIPTIC_ZODIACAL_NULLING
            | PROFILE_GEGENSCHEIN_SPATIAL_FILTER
            | PROFILE_SOLAR_GLINT_EXCLUSION_CONE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over nulling nodes.
#[must_use]
pub fn derive_merkle_root_hanz(nodes: &[HanzZodiacalNullingNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANZ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HanzZodiacalNullingNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANZ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over zodiacal nulling means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanz(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    nulling_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANZ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(nulling_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanz(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    nulling_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANZ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(nulling_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANZ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanz_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANZ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanz_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanzError> {
    if value > max_allowed {
        return Err(HanzError::NullingOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanzError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanzDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANZ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANZ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_zodiacal_background_null_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_straylight_rejection_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_coronagraphic_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_spectral_notch_selectivity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_solar_elongation_angle_deg.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_spectral_filter_width_pm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.nulling_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanzError> {
        if bytes.len() != HANZ_DESCRIPTOR_BYTES {
            return Err(HanzError::InvalidLength {
                expected: HANZ_DESCRIPTOR_BYTES,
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
        let mean_zodiacal_background_null_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_straylight_rejection_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_coronagraphic_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_spectral_notch_selectivity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_solar_elongation_angle_deg =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_spectral_filter_width_pm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut nulling_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        nulling_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_zodiacal_background_null_ppm,
            mean_straylight_rejection_stability_ppm,
            mean_coronagraphic_link_margin_db_x100,
            mean_spectral_notch_selectivity_ppm,
            mean_solar_elongation_angle_deg,
            mean_spectral_filter_width_pm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            nulling_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 356 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanzZodiacalNullingNode]>,
    ) -> Result<Self, HanzError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANZ_MAGIC {
            return Err(HanzError::InvalidMagic(desc.magic));
        }
        if desc.version != HANZ_WIRE_VERSION {
            return Err(HanzError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANZ_DEFAULT_FLAGS {
            return Err(HanzError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanz_profile(desc.profile_id) {
            return Err(HanzError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HanzError::EmptyNullingNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANZ_LATENCY_NS {
            return Err(HanzError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANZ_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HanzError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanz(nodes);
            if desc.nulling_merkle_root != expected_merkle {
                return Err(HanzError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanz(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_zodiacal_background_null_ppm,
                desc.mean_straylight_rejection_stability_ppm,
                desc.mean_coronagraphic_link_margin_db_x100,
                desc.mean_spectral_notch_selectivity_ppm,
                desc.mean_solar_elongation_angle_deg,
                desc.mean_spectral_filter_width_pm,
            ],
            desc.execution_latency_ns,
            &desc.nulling_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanzError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanz(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.nulling_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanzError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanz_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanzError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 356 Zodiacal Nulling & Starlight-Exclusion Fabric.
#[derive(Debug, Clone)]
pub struct HanzZodiacalNullingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanzZodiacalNullingEngine {
    /// Initializes a new zodiacal nulling engine with genesis root `HANZ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANZ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, nulling bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanzZodiacalNullingNode],
    ) -> Result<HanzValidatedBatch, HanzError> {
        if !is_valid_hanz_profile(profile_id) {
            return Err(HanzError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanzError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanzError::EmptyNullingNodeSet);
        }

        let mut sum_null: u64 = 0;
        let mut sum_stray: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_notch: u64 = 0;
        let mut sum_deg: u64 = 0;
        let mut sum_pm: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanz_threshold_bound(
                index,
                "zodiacal_background_null_ppm",
                node.zodiacal_background_null_ppm,
                MIN_HANZ_ZODIACAL_NULL_PPM,
                1_000_000,
            )?;
            check_hanz_threshold_bound(
                index,
                "straylight_rejection_stability_ppm",
                node.straylight_rejection_stability_ppm,
                MIN_HANZ_STRAYLIGHT_REJECTION_PPM,
                1_000_000,
            )?;
            check_hanz_threshold_bound(
                index,
                "coronagraphic_link_margin_db_x100",
                node.coronagraphic_link_margin_db_x100,
                MIN_HANZ_CORONAGRAPH_MARGIN_DB_X100,
                6_500,
            )?;
            check_hanz_threshold_bound(
                index,
                "spectral_notch_selectivity_ppm",
                node.spectral_notch_selectivity_ppm,
                MIN_HANZ_SPECTRAL_NOTCH_PPM,
                1_000_000,
            )?;
            if !(5..=178).contains(&node.solar_elongation_angle_deg) {
                return Err(HanzError::NullingOutOfBounds {
                    index,
                    field: "solar_elongation_angle_deg",
                    value: node.solar_elongation_angle_deg,
                });
            }
            if !(10..=1_600).contains(&node.spectral_filter_width_pm) {
                return Err(HanzError::NullingOutOfBounds {
                    index,
                    field: "spectral_filter_width_pm",
                    value: node.spectral_filter_width_pm,
                });
            }

            sum_null += u64::from(node.zodiacal_background_null_ppm);
            sum_stray += u64::from(node.straylight_rejection_stability_ppm);
            sum_margin += u64::from(node.coronagraphic_link_margin_db_x100);
            sum_notch += u64::from(node.spectral_notch_selectivity_ppm);
            sum_deg += u64::from(node.solar_elongation_angle_deg);
            sum_pm += u64::from(node.spectral_filter_width_pm);
        }

        let count = nodes.len() as u64;
        Ok(HanzValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_zodiacal_background_null_ppm: (sum_null / count) as u32,
            mean_straylight_rejection_stability_ppm: (sum_stray / count) as u32,
            mean_coronagraphic_link_margin_db_x100: (sum_margin / count) as u32,
            mean_spectral_notch_selectivity_ppm: (sum_notch / count) as u32,
            mean_solar_elongation_angle_deg: (sum_deg / count) as u32,
            mean_spectral_filter_width_pm: (sum_pm / count) as u32,
            nulling_merkle_root: derive_merkle_root_hanz(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanzDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanzValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanzDescriptor, HanzError> {
        if execution_latency_ns > MAX_HANZ_LATENCY_NS {
            return Err(HanzError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANZ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanz(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_zodiacal_background_null_ppm,
                batch.mean_straylight_rejection_stability_ppm,
                batch.mean_coronagraphic_link_margin_db_x100,
                batch.mean_spectral_notch_selectivity_ppm,
                batch.mean_solar_elongation_angle_deg,
                batch.mean_spectral_filter_width_pm,
            ],
            execution_latency_ns,
            &batch.nulling_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanz(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.nulling_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanzDescriptor {
            magic: HANZ_MAGIC,
            version: HANZ_WIRE_VERSION,
            flags: HANZ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_zodiacal_background_null_ppm: batch.mean_zodiacal_background_null_ppm,
            mean_straylight_rejection_stability_ppm: batch.mean_straylight_rejection_stability_ppm,
            mean_coronagraphic_link_margin_db_x100: batch.mean_coronagraphic_link_margin_db_x100,
            mean_spectral_notch_selectivity_ppm: batch.mean_spectral_notch_selectivity_ppm,
            mean_solar_elongation_angle_deg: batch.mean_solar_elongation_angle_deg,
            mean_spectral_filter_width_pm: batch.mean_spectral_filter_width_pm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            nulling_merkle_root: batch.nulling_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanz_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanzDescriptor,
        nodes: &[HanzZodiacalNullingNode],
    ) -> Result<[u8; HANZ_DESCRIPTOR_BYTES], HanzError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanzError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanzDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanzZodiacalNullingNode],
        execution_latency_ns: u64,
    ) -> Result<(HanzDescriptor, [u8; HANZ_DESCRIPTOR_BYTES]), HanzError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a zodiacal nulling node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanz_node(index: u32, epoch: u32) -> HanzZodiacalNullingNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANZNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanzZodiacalNullingNode {
        nulling_node_id: index + 1,
        zodiacal_background_null_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        straylight_rejection_stability_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        coronagraphic_link_margin_db_x100: 2_980 + (index * 61 + epoch * 25) % 1_650,
        spectral_notch_selectivity_ppm: 996_800 + (index * 23 + epoch * 11) % 2_950,
        solar_elongation_angle_deg: 24 + (index * 13 + epoch * 5) % 130,
        spectral_filter_width_pm: 80 + (index * 45 + epoch * 15) % 720,
        nulling_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanzZodiacalNullingEngine {
        HanzZodiacalNullingEngine::new(
            blake3_hash(b"HANZ-UNIT-MAC-KEY"),
            blake3_hash(b"HANZ-UNIT-TX-HGEI"),
            blake3_hash(b"HANZ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanz_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanzDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ECLIPTIC_ZODIACAL_NULLING,
            PROFILE_GEGENSCHEIN_SPATIAL_FILTER,
            PROFILE_SOLAR_GLINT_EXCLUSION_CONE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanzZodiacalNullingNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanz_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANZ_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 356 HANZ latch must succeed");
            assert_eq!(desc.magic, HANZ_MAGIC);
            assert_eq!(desc.version, HANZ_WIRE_VERSION);
            assert_eq!(desc.flags, HANZ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanzDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanz_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_hanz_node(0, 1)]),
            Err(HanzError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[]),
            Err(HanzError::EmptyNullingNodeSet)
        ));

        let mut low_null = vec![make_test_hanz_node(0, 1), make_test_hanz_node(1, 1)];
        low_null[1].zodiacal_background_null_ppm = MIN_HANZ_ZODIACAL_NULL_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_GEGENSCHEIN_SPATIAL_FILTER, 1, &low_null, 150_000),
            Err(HanzError::ThresholdBelowMinimum {
                index: 1,
                field: "zodiacal_background_null_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanz_node(0, 1)];
        low_margin[0].coronagraphic_link_margin_db_x100 = MIN_HANZ_CORONAGRAPH_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SOLAR_GLINT_EXCLUSION_CONE, 1, &low_margin, 150_000),
            Err(HanzError::ThresholdBelowMinimum {
                field: "coronagraphic_link_margin_db_x100",
                ..
            })
        ));

        let mut high_pm = vec![make_test_hanz_node(0, 1)];
        high_pm[0].spectral_filter_width_pm = 1_601;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SOLAR_GLINT_EXCLUSION_CONE, 1, &high_pm, 150_000),
            Err(HanzError::NullingOutOfBounds {
                field: "spectral_filter_width_pm",
                ..
            })
        ));

        let good = vec![make_test_hanz_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ECLIPTIC_ZODIACAL_NULLING,
                1,
                &good,
                MAX_HANZ_LATENCY_NS + 1
            ),
            Err(HanzError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanzDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanzError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanz_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanz_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanz(&single),
            derive_merkle_root_hanz(&single)
        );
        let five: Vec<HanzZodiacalNullingNode> =
            (0..5).map(|idx| make_test_hanz_node(idx, 3)).collect();
        let eight: Vec<HanzZodiacalNullingNode> =
            (0..8).map(|idx| make_test_hanz_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanz(&five);
        let r8 = derive_merkle_root_hanz(&eight);
        assert_ne!(r5, derive_merkle_root_hanz(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanz(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanz(&[]),
            blake3_hash(b"HANZ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanz_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanz_node(0, 1);
        n.zodiacal_background_null_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "zodiacal_background_null_ppm",
                ..
            })
        ));

        let mut n = make_test_hanz_node(0, 1);
        n.straylight_rejection_stability_ppm = MIN_HANZ_STRAYLIGHT_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ECLIPTIC_ZODIACAL_NULLING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanzError::ThresholdBelowMinimum {
                field: "straylight_rejection_stability_ppm",
                ..
            })
        ));
        n.straylight_rejection_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "straylight_rejection_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanz_node(0, 1);
        n.coronagraphic_link_margin_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "coronagraphic_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanz_node(0, 1);
        n.spectral_notch_selectivity_ppm = MIN_HANZ_SPECTRAL_NOTCH_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ECLIPTIC_ZODIACAL_NULLING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanzError::ThresholdBelowMinimum {
                field: "spectral_notch_selectivity_ppm",
                ..
            })
        ));
        n.spectral_notch_selectivity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "spectral_notch_selectivity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanz_node(0, 1);
        n.solar_elongation_angle_deg = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ECLIPTIC_ZODIACAL_NULLING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanzError::NullingOutOfBounds {
                field: "solar_elongation_angle_deg",
                ..
            })
        ));
        n.solar_elongation_angle_deg = 179;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "solar_elongation_angle_deg",
                ..
            })
        ));

        let mut n = make_test_hanz_node(0, 1);
        n.spectral_filter_width_pm = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ECLIPTIC_ZODIACAL_NULLING, 1, &[n]),
            Err(HanzError::NullingOutOfBounds {
                field: "spectral_filter_width_pm",
                ..
            })
        ));

        let nodes = vec![make_test_hanz_node(0, 1), make_test_hanz_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_GEGENSCHEIN_SPATIAL_FILTER, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANZ");
        assert_eq!(wire[4], HANZ_WIRE_VERSION);
        assert_eq!(wire[5], HANZ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_GEGENSCHEIN_SPATIAL_FILTER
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
        assert_eq!(&wire[112..144], &desc.nulling_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanzDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanz_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanzZodiacalNullingNode {
            nulling_node_id: 1,
            zodiacal_background_null_ppm: MIN_HANZ_ZODIACAL_NULL_PPM,
            straylight_rejection_stability_ppm: MIN_HANZ_STRAYLIGHT_REJECTION_PPM,
            coronagraphic_link_margin_db_x100: MIN_HANZ_CORONAGRAPH_MARGIN_DB_X100,
            spectral_notch_selectivity_ppm: MIN_HANZ_SPECTRAL_NOTCH_PPM,
            solar_elongation_angle_deg: 5,
            spectral_filter_width_pm: 10,
            nulling_telemetry_digest: blake3_hash(b"MIN-ZODIACAL-NULL"),
        };
        let max_node = HanzZodiacalNullingNode {
            nulling_node_id: 2,
            zodiacal_background_null_ppm: 1_000_000,
            straylight_rejection_stability_ppm: 1_000_000,
            coronagraphic_link_margin_db_x100: 6_500,
            spectral_notch_selectivity_ppm: 1_000_000,
            solar_elongation_angle_deg: 178,
            spectral_filter_width_pm: 1_600,
            nulling_telemetry_digest: blake3_hash(b"MAX-ZODIACAL-NULL"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SOLAR_GLINT_EXCLUSION_CONE,
                1,
                &[min_node, max_node],
                MAX_HANZ_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_zodiacal_background_null_ppm, 997_500);
        assert_eq!(desc.mean_straylight_rejection_stability_ppm, 998_000);
        assert_eq!(desc.mean_coronagraphic_link_margin_db_x100, 4_375);
        assert_eq!(desc.mean_spectral_notch_selectivity_ppm, 997_000);
        assert_eq!(desc.mean_solar_elongation_angle_deg, 91);
        assert_eq!(desc.mean_spectral_filter_width_pm, 805);
        assert_eq!(desc.execution_latency_ns, MAX_HANZ_LATENCY_NS);
    }
}
