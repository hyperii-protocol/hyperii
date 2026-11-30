#![forbid(unsafe_code)]

//! Stage 362 (`HAOC`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Solar-Corona Plasma Ranging &
//! Relativistic Shapiro-Delay Ephemeris Mesh Fabric (`ADR-593`, `CONF-344`, Chapter 346).
//!
//! Enforces superior-conjunction Shapiro gravitational delay compensation, coronal plasma
//! phase coherence, conjunction optical link margins, ephemeris ranging precision, solar
//! limb impact radius bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire
//! frames authenticated with keyed BLAKE3 MACs under `HYPERII-V3-HAOC-CORONA-SHAPIRO-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 362 (`HAOC`).
pub const HAOC_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x43];
/// Wire protocol version for Stage 362 descriptors.
pub const HAOC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaocDescriptor`].
pub const HAOC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 362 descriptors.
pub const HAOC_FLAG_SHAPIRO_DELAY_LOCKED: u8 = 0x01;
pub const HAOC_FLAG_CORONA_DISPERSION_NULL: u8 = 0x02;
pub const HAOC_FLAG_DUAL_FREQ_RANGING_ACTIVE: u8 = 0x04;
pub const HAOC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOC_DEFAULT_FLAGS: u8 = HAOC_FLAG_SHAPIRO_DELAY_LOCKED
    | HAOC_FLAG_CORONA_DISPERSION_NULL
    | HAOC_FLAG_DUAL_FREQ_RANGING_ACTIVE
    | HAOC_FLAG_PQ_AUTHENTICATED;

/// Supported solar-corona ranging & relativistic Shapiro-delay profiles.
pub const PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO: u16 = 0x0201;
pub const PROFILE_CORONAL_STREAMER_GROUP_DELAY: u16 = 0x0202;
pub const PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP: u16 = 0x0203;

/// Maximum permitted corona Shapiro engine execution latency (10.00 ms).
pub const MAX_HAOC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required Shapiro gravitational delay compensation (0.995000 = 995,000 ppm).
pub const MIN_HAOC_SHAPIRO_COMPENSATION_PPM: u32 = 995_000;
/// Minimum required coronal plasma carrier coherence (0.996000 = 996,000 ppm).
pub const MIN_HAOC_PLASMA_COHERENCE_PPM: u32 = 996_000;
/// Minimum required solar-conjunction optical link margin (24.00 dB = 2,400 x100).
pub const MIN_HAOC_CONJUNCTION_LINK_MARGIN_DB_X100: u32 = 2_400;
/// Minimum required ephemeris ranging precision (0.994000 = 994,000 ppm).
pub const MIN_HAOC_EPHEMERIS_RANGING_PRECISION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 362 keyed MACs.
pub const HAOC_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOC-CORONA-SHAPIRO-V1";

/// Error variants surfaced by Stage 362 solar-corona Shapiro ephemeris engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaocError {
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
    EmptyCoronaNodeSet,
    CoronaOutOfBounds {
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

impl fmt::Display for HaocError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOC descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOC magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOC flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOC profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOC non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyCoronaNodeSet => write!(f, "HAOC corona node slice must not be empty"),
            Self::CoronaOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOC corona node {index} field `{field}` out of bounds: {value}"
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
                    "HAOC corona node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOC latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOC ephemeris Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOC keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaocError {}

/// Single solar-corona plasma ranging & Shapiro-delay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaocCoronaShapiroNode {
    pub corona_node_id: u32,
    pub shapiro_compensation_ppm: u32,
    pub plasma_coherence_ppm: u32,
    pub conjunction_link_margin_db_x100: u32,
    pub ephemeris_ranging_precision_ppm: u32,
    pub solar_limb_impact_radius_rsun_x10: u32,
    pub shapiro_gravitational_delay_us: u32,
    pub ephemeris_telemetry_digest: [u8; 32],
}

impl HaocCoronaShapiroNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOCLEAF");
        buf[8..12].copy_from_slice(&self.corona_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.shapiro_compensation_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.plasma_coherence_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.conjunction_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ephemeris_ranging_precision_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.solar_limb_impact_radius_rsun_x10.to_le_bytes());
        buf[32..36].copy_from_slice(&self.shapiro_gravitational_delay_us.to_le_bytes());
        buf[36..68].copy_from_slice(&self.ephemeris_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 362 (`HAOC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaocDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_shapiro_compensation_ppm: u32,
    pub mean_plasma_coherence_ppm: u32,
    pub mean_conjunction_link_margin_db_x100: u32,
    pub mean_ephemeris_ranging_precision_ppm: u32,
    pub mean_solar_limb_impact_radius_rsun_x10: u32,
    pub mean_shapiro_gravitational_delay_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaocDescriptor>() == HAOC_DESCRIPTOR_BYTES);

/// Validated solar-corona Shapiro ephemeris batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaocValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_shapiro_compensation_ppm: u32,
    pub mean_plasma_coherence_ppm: u32,
    pub mean_conjunction_link_margin_db_x100: u32,
    pub mean_ephemeris_ranging_precision_ppm: u32,
    pub mean_solar_limb_impact_radius_rsun_x10: u32,
    pub mean_shapiro_gravitational_delay_us: u32,
    pub ephemeris_merkle_root: [u8; 32],
}

/// Validates whether a Stage 362 corona Shapiro profile identifier is supported.
#[must_use]
pub const fn is_valid_haoc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO
            | PROFILE_CORONAL_STREAMER_GROUP_DELAY
            | PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over corona nodes.
#[must_use]
pub fn derive_merkle_root_haoc(nodes: &[HaocCoronaShapiroNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaocCoronaShapiroNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over corona Shapiro means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoc(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    ephemeris_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(ephemeris_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    ephemeris_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(ephemeris_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoc_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOC_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoc_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaocError> {
    if value > max_allowed {
        return Err(HaocError::CoronaOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaocError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaocDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_shapiro_compensation_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_plasma_coherence_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_conjunction_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ephemeris_ranging_precision_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_solar_limb_impact_radius_rsun_x10.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_shapiro_gravitational_delay_us.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ephemeris_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaocError> {
        if bytes.len() != HAOC_DESCRIPTOR_BYTES {
            return Err(HaocError::InvalidLength {
                expected: HAOC_DESCRIPTOR_BYTES,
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
        let mean_shapiro_compensation_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_plasma_coherence_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_conjunction_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ephemeris_ranging_precision_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_solar_limb_impact_radius_rsun_x10 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_shapiro_gravitational_delay_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut ephemeris_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        ephemeris_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_shapiro_compensation_ppm,
            mean_plasma_coherence_ppm,
            mean_conjunction_link_margin_db_x100,
            mean_ephemeris_ranging_precision_ppm,
            mean_solar_limb_impact_radius_rsun_x10,
            mean_shapiro_gravitational_delay_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ephemeris_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 362 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaocCoronaShapiroNode]>,
    ) -> Result<Self, HaocError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOC_MAGIC {
            return Err(HaocError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOC_WIRE_VERSION {
            return Err(HaocError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOC_DEFAULT_FLAGS {
            return Err(HaocError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoc_profile(desc.profile_id) {
            return Err(HaocError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaocError::EmptyCoronaNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOC_LATENCY_NS {
            return Err(HaocError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOC_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaocError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoc(nodes);
            if desc.ephemeris_merkle_root != expected_merkle {
                return Err(HaocError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_shapiro_compensation_ppm,
                desc.mean_plasma_coherence_ppm,
                desc.mean_conjunction_link_margin_db_x100,
                desc.mean_ephemeris_ranging_precision_ppm,
                desc.mean_solar_limb_impact_radius_rsun_x10,
                desc.mean_shapiro_gravitational_delay_us,
            ],
            desc.execution_latency_ns,
            &desc.ephemeris_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaocError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.ephemeris_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaocError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaocError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 362 Solar-Corona Ranging & Shapiro-Delay Fabric.
#[derive(Debug, Clone)]
pub struct HaocCoronaShapiroEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaocCoronaShapiroEngine {
    /// Initializes a new corona Shapiro engine with genesis root `HAOC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, corona bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaocCoronaShapiroNode],
    ) -> Result<HaocValidatedBatch, HaocError> {
        if !is_valid_haoc_profile(profile_id) {
            return Err(HaocError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaocError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaocError::EmptyCoronaNodeSet);
        }

        let mut sum_shap: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_prec: u64 = 0;
        let mut sum_rad: u64 = 0;
        let mut sum_del: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoc_threshold_bound(
                index,
                "shapiro_compensation_ppm",
                node.shapiro_compensation_ppm,
                MIN_HAOC_SHAPIRO_COMPENSATION_PPM,
                1_000_000,
            )?;
            check_haoc_threshold_bound(
                index,
                "plasma_coherence_ppm",
                node.plasma_coherence_ppm,
                MIN_HAOC_PLASMA_COHERENCE_PPM,
                1_000_000,
            )?;
            check_haoc_threshold_bound(
                index,
                "conjunction_link_margin_db_x100",
                node.conjunction_link_margin_db_x100,
                MIN_HAOC_CONJUNCTION_LINK_MARGIN_DB_X100,
                6_800,
            )?;
            check_haoc_threshold_bound(
                index,
                "ephemeris_ranging_precision_ppm",
                node.ephemeris_ranging_precision_ppm,
                MIN_HAOC_EPHEMERIS_RANGING_PRECISION_PPM,
                1_000_000,
            )?;
            if !(15..=450).contains(&node.solar_limb_impact_radius_rsun_x10) {
                return Err(HaocError::CoronaOutOfBounds {
                    index,
                    field: "solar_limb_impact_radius_rsun_x10",
                    value: node.solar_limb_impact_radius_rsun_x10,
                });
            }
            if !(5..=1_200).contains(&node.shapiro_gravitational_delay_us) {
                return Err(HaocError::CoronaOutOfBounds {
                    index,
                    field: "shapiro_gravitational_delay_us",
                    value: node.shapiro_gravitational_delay_us,
                });
            }

            sum_shap += u64::from(node.shapiro_compensation_ppm);
            sum_coh += u64::from(node.plasma_coherence_ppm);
            sum_margin += u64::from(node.conjunction_link_margin_db_x100);
            sum_prec += u64::from(node.ephemeris_ranging_precision_ppm);
            sum_rad += u64::from(node.solar_limb_impact_radius_rsun_x10);
            sum_del += u64::from(node.shapiro_gravitational_delay_us);
        }

        let count = nodes.len() as u64;
        Ok(HaocValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_shapiro_compensation_ppm: (sum_shap / count) as u32,
            mean_plasma_coherence_ppm: (sum_coh / count) as u32,
            mean_conjunction_link_margin_db_x100: (sum_margin / count) as u32,
            mean_ephemeris_ranging_precision_ppm: (sum_prec / count) as u32,
            mean_solar_limb_impact_radius_rsun_x10: (sum_rad / count) as u32,
            mean_shapiro_gravitational_delay_us: (sum_del / count) as u32,
            ephemeris_merkle_root: derive_merkle_root_haoc(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaocDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaocValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaocDescriptor, HaocError> {
        if execution_latency_ns > MAX_HAOC_LATENCY_NS {
            return Err(HaocError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_shapiro_compensation_ppm,
                batch.mean_plasma_coherence_ppm,
                batch.mean_conjunction_link_margin_db_x100,
                batch.mean_ephemeris_ranging_precision_ppm,
                batch.mean_solar_limb_impact_radius_rsun_x10,
                batch.mean_shapiro_gravitational_delay_us,
            ],
            execution_latency_ns,
            &batch.ephemeris_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.ephemeris_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaocDescriptor {
            magic: HAOC_MAGIC,
            version: HAOC_WIRE_VERSION,
            flags: HAOC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_shapiro_compensation_ppm: batch.mean_shapiro_compensation_ppm,
            mean_plasma_coherence_ppm: batch.mean_plasma_coherence_ppm,
            mean_conjunction_link_margin_db_x100: batch.mean_conjunction_link_margin_db_x100,
            mean_ephemeris_ranging_precision_ppm: batch.mean_ephemeris_ranging_precision_ppm,
            mean_solar_limb_impact_radius_rsun_x10: batch.mean_solar_limb_impact_radius_rsun_x10,
            mean_shapiro_gravitational_delay_us: batch.mean_shapiro_gravitational_delay_us,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ephemeris_merkle_root: batch.ephemeris_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaocDescriptor,
        nodes: &[HaocCoronaShapiroNode],
    ) -> Result<[u8; HAOC_DESCRIPTOR_BYTES], HaocError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaocError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaocDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaocCoronaShapiroNode],
        execution_latency_ns: u64,
    ) -> Result<(HaocDescriptor, [u8; HAOC_DESCRIPTOR_BYTES]), HaocError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a corona Shapiro node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoc_node(index: u32, epoch: u32) -> HaocCoronaShapiroNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaocCoronaShapiroNode {
        corona_node_id: index + 1,
        shapiro_compensation_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        plasma_coherence_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        conjunction_link_margin_db_x100: 3_180 + (index * 61 + epoch * 25) % 1_650,
        ephemeris_ranging_precision_ppm: 996_850 + (index * 23 + epoch * 11) % 2_900,
        solar_limb_impact_radius_rsun_x10: 36 + (index * 17 + epoch * 7) % 220,
        shapiro_gravitational_delay_us: 64 + (index * 33 + epoch * 15) % 620,
        ephemeris_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaocCoronaShapiroEngine {
        HaocCoronaShapiroEngine::new(
            blake3_hash(b"HAOC-UNIT-MAC-KEY"),
            blake3_hash(b"HAOC-UNIT-TX-HGEI"),
            blake3_hash(b"HAOC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaocDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO,
            PROFILE_CORONAL_STREAMER_GROUP_DELAY,
            PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaocCoronaShapiroNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOC_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 362 HAOC latch must succeed");
            assert_eq!(desc.magic, HAOC_MAGIC);
            assert_eq!(desc.version, HAOC_WIRE_VERSION);
            assert_eq!(desc.flags, HAOC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaocDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoc_node(0, 1)]),
            Err(HaocError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[]),
            Err(HaocError::EmptyCoronaNodeSet)
        ));

        let mut low_shap = vec![make_test_haoc_node(0, 1), make_test_haoc_node(1, 1)];
        low_shap[1].shapiro_compensation_ppm = MIN_HAOC_SHAPIRO_COMPENSATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CORONAL_STREAMER_GROUP_DELAY, 1, &low_shap, 150_000),
            Err(HaocError::ThresholdBelowMinimum {
                index: 1,
                field: "shapiro_compensation_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoc_node(0, 1)];
        low_margin[0].conjunction_link_margin_db_x100 =
            MIN_HAOC_CONJUNCTION_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP,
                1,
                &low_margin,
                150_000
            ),
            Err(HaocError::ThresholdBelowMinimum {
                field: "conjunction_link_margin_db_x100",
                ..
            })
        ));

        let mut high_del = vec![make_test_haoc_node(0, 1)];
        high_del[0].shapiro_gravitational_delay_us = 1_201;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP,
                1,
                &high_del,
                150_000
            ),
            Err(HaocError::CoronaOutOfBounds {
                field: "shapiro_gravitational_delay_us",
                ..
            })
        ));

        let good = vec![make_test_haoc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO,
                1,
                &good,
                MAX_HAOC_LATENCY_NS + 1
            ),
            Err(HaocError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaocDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaocError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoc(&single),
            derive_merkle_root_haoc(&single)
        );
        let five: Vec<HaocCoronaShapiroNode> =
            (0..5).map(|idx| make_test_haoc_node(idx, 3)).collect();
        let eight: Vec<HaocCoronaShapiroNode> =
            (0..8).map(|idx| make_test_haoc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoc(&five);
        let r8 = derive_merkle_root_haoc(&eight);
        assert_ne!(r5, derive_merkle_root_haoc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoc(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoc(&[]),
            blake3_hash(b"HAOC-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoc_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoc_node(0, 1);
        n.shapiro_compensation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "shapiro_compensation_ppm",
                ..
            })
        ));

        let mut n = make_test_haoc_node(0, 1);
        n.plasma_coherence_ppm = MIN_HAOC_PLASMA_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaocError::ThresholdBelowMinimum {
                field: "plasma_coherence_ppm",
                ..
            })
        ));
        n.plasma_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "plasma_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haoc_node(0, 1);
        n.conjunction_link_margin_db_x100 = 6_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "conjunction_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoc_node(0, 1);
        n.ephemeris_ranging_precision_ppm = MIN_HAOC_EPHEMERIS_RANGING_PRECISION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaocError::ThresholdBelowMinimum {
                field: "ephemeris_ranging_precision_ppm",
                ..
            })
        ));
        n.ephemeris_ranging_precision_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "ephemeris_ranging_precision_ppm",
                ..
            })
        ));

        let mut n = make_test_haoc_node(0, 1);
        n.solar_limb_impact_radius_rsun_x10 = 14;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaocError::CoronaOutOfBounds {
                field: "solar_limb_impact_radius_rsun_x10",
                ..
            })
        ));
        n.solar_limb_impact_radius_rsun_x10 = 451;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "solar_limb_impact_radius_rsun_x10",
                ..
            })
        ));

        let mut n = make_test_haoc_node(0, 1);
        n.shapiro_gravitational_delay_us = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUPERIOR_CONJUNCTION_SHAPIRO, 1, &[n]),
            Err(HaocError::CoronaOutOfBounds {
                field: "shapiro_gravitational_delay_us",
                ..
            })
        ));

        let nodes = vec![make_test_haoc_node(0, 1), make_test_haoc_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CORONAL_STREAMER_GROUP_DELAY, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOC");
        assert_eq!(wire[4], HAOC_WIRE_VERSION);
        assert_eq!(wire[5], HAOC_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CORONAL_STREAMER_GROUP_DELAY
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
        assert_eq!(&wire[112..144], &desc.ephemeris_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaocDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoc_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaocCoronaShapiroNode {
            corona_node_id: 1,
            shapiro_compensation_ppm: MIN_HAOC_SHAPIRO_COMPENSATION_PPM,
            plasma_coherence_ppm: MIN_HAOC_PLASMA_COHERENCE_PPM,
            conjunction_link_margin_db_x100: MIN_HAOC_CONJUNCTION_LINK_MARGIN_DB_X100,
            ephemeris_ranging_precision_ppm: MIN_HAOC_EPHEMERIS_RANGING_PRECISION_PPM,
            solar_limb_impact_radius_rsun_x10: 15,
            shapiro_gravitational_delay_us: 5,
            ephemeris_telemetry_digest: blake3_hash(b"MIN-CORONA-SHAPIRO"),
        };
        let max_node = HaocCoronaShapiroNode {
            corona_node_id: 2,
            shapiro_compensation_ppm: 1_000_000,
            plasma_coherence_ppm: 1_000_000,
            conjunction_link_margin_db_x100: 6_800,
            ephemeris_ranging_precision_ppm: 1_000_000,
            solar_limb_impact_radius_rsun_x10: 450,
            shapiro_gravitational_delay_us: 1_200,
            ephemeris_telemetry_digest: blake3_hash(b"MAX-CORONA-SHAPIRO"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DUAL_FREQUENCY_PLASMA_CAL_LOOP,
                1,
                &[min_node, max_node],
                MAX_HAOC_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_shapiro_compensation_ppm, 997_500);
        assert_eq!(desc.mean_plasma_coherence_ppm, 998_000);
        assert_eq!(desc.mean_conjunction_link_margin_db_x100, 4_600);
        assert_eq!(desc.mean_ephemeris_ranging_precision_ppm, 997_000);
        assert_eq!(desc.mean_solar_limb_impact_radius_rsun_x10, 232);
        assert_eq!(desc.mean_shapiro_gravitational_delay_us, 602);
        assert_eq!(desc.execution_latency_ns, MAX_HAOC_LATENCY_NS);
    }
}
