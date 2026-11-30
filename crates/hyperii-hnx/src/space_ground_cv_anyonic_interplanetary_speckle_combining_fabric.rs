#![forbid(unsafe_code)]

//! Stage 370 (`HAOG`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Spatial Speckle-Interferometry &
//! Multi-Aperture Coherent Optical Combining Mesh Fabric (`ADR-601`, `CONF-352`, Chapter 354).
//!
//! Enforces multi-aperture coherent combining efficiency, speckle-interferometric
//! visibility purity, combined SNR margins, inter-aperture piston phase coherence,
//! atmospheric speckle correlation and sub-aperture baseline bounds, and `< 10.00 ms` SLO gates
//! over canonical 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOG-SPECKLE-COMBINING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 370 (`HAOG`).
pub const HAOG_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x47];
/// Wire protocol version for Stage 370 descriptors.
pub const HAOG_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaogDescriptor`].
pub const HAOG_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 370 descriptors.
pub const HAOG_FLAG_SPECKLE_PHASE_LOCKED: u8 = 0x01;
pub const HAOG_FLAG_APERTURE_COHERENT_SUM: u8 = 0x02;
pub const HAOG_FLAG_PISTON_SERVO_ACTIVE: u8 = 0x04;
pub const HAOG_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOG_DEFAULT_FLAGS: u8 = HAOG_FLAG_SPECKLE_PHASE_LOCKED
    | HAOG_FLAG_APERTURE_COHERENT_SUM
    | HAOG_FLAG_PISTON_SERVO_ACTIVE
    | HAOG_FLAG_PQ_AUTHENTICATED;

/// Supported spatial speckle-interferometry & multi-aperture combining profiles.
pub const PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT: u16 = 0x0201;
pub const PROFILE_HEX_MULTI_APERTURE_PISTON: u16 = 0x0202;
pub const PROFILE_DIVERSITY_LUCKY_IMAGING_SUM: u16 = 0x0203;

/// Maximum permitted speckle-combining engine execution latency (10.00 ms).
pub const MAX_HAOG_LATENCY_NS: u64 = 10_000_000;
/// Minimum required multi-aperture coherent combining efficiency (0.996000 = 996,000 ppm).
pub const MIN_HAOG_APERTURE_COMBINING_PPM: u32 = 996_000;
/// Minimum required speckle-interferometric fringe visibility (0.995000 = 995,000 ppm).
pub const MIN_HAOG_SPECKLE_VISIBILITY_PPM: u32 = 995_000;
/// Minimum required combined optical array SNR margin (26.00 dB = 2,600 x100).
pub const MIN_HAOG_COMBINED_SNR_MARGIN_DB_X100: u32 = 2_600;
/// Minimum required sub-aperture piston phase coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOG_PISTON_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 370 keyed MACs.
pub const HAOG_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOG-SPECKLE-COMBINING-V1";

/// Error variants surfaced by Stage 370 speckle-interferometry & aperture-combining engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaogError {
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
    EmptySpeckleNodeSet,
    SpeckleOutOfBounds {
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

impl fmt::Display for HaogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOG descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOG magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOG wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOG flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOG profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOG non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptySpeckleNodeSet => {
                write!(f, "HAOG speckle-combining node slice must not be empty")
            }
            Self::SpeckleOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOG speckle node {index} field `{field}` out of bounds: {value}"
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
                    "HAOG speckle node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOG latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOG speckle Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOG telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOG latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOG keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaogError {}

/// Single optical speckle-interferometry & multi-aperture combining telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaogSpeckleCombiningNode {
    pub terminal_node_id: u32,
    pub aperture_combining_ppm: u32,
    pub speckle_visibility_ppm: u32,
    pub combined_snr_margin_db_x100: u32,
    pub piston_coherence_ppm: u32,
    pub speckle_correlation_ms: u32,
    pub subaperture_baseline_cm: u32,
    pub speckle_telemetry_digest: [u8; 32],
}

impl HaogSpeckleCombiningNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOGLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.aperture_combining_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.speckle_visibility_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.combined_snr_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.piston_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.speckle_correlation_ms.to_le_bytes());
        buf[32..36].copy_from_slice(&self.subaperture_baseline_cm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.speckle_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 370 (`HAOG`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaogDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_aperture_combining_ppm: u32,
    pub mean_speckle_visibility_ppm: u32,
    pub mean_combined_snr_margin_db_x100: u32,
    pub mean_piston_coherence_ppm: u32,
    pub mean_speckle_correlation_ms: u32,
    pub mean_subaperture_baseline_cm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub speckle_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaogDescriptor>() == HAOG_DESCRIPTOR_BYTES);

/// Validated speckle-combining mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaogValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_aperture_combining_ppm: u32,
    pub mean_speckle_visibility_ppm: u32,
    pub mean_combined_snr_margin_db_x100: u32,
    pub mean_piston_coherence_ppm: u32,
    pub mean_speckle_correlation_ms: u32,
    pub mean_subaperture_baseline_cm: u32,
    pub speckle_merkle_root: [u8; 32],
}

/// Validates whether a Stage 370 speckle-combining profile identifier is supported.
#[must_use]
pub const fn is_valid_haog_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT
            | PROFILE_HEX_MULTI_APERTURE_PISTON
            | PROFILE_DIVERSITY_LUCKY_IMAGING_SUM
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over speckle-combining nodes.
#[must_use]
pub fn derive_merkle_root_haog(nodes: &[HaogSpeckleCombiningNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOG-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaogSpeckleCombiningNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOG");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over speckle-combining means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haog(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    speckle_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOG-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(speckle_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haog(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    speckle_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOG-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(speckle_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOG_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haog_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOG_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haog_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaogError> {
    if value > max_allowed {
        return Err(HaogError::SpeckleOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaogError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaogDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOG_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOG_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_aperture_combining_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_speckle_visibility_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_combined_snr_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_piston_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_speckle_correlation_ms.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_subaperture_baseline_cm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.speckle_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaogError> {
        if bytes.len() != HAOG_DESCRIPTOR_BYTES {
            return Err(HaogError::InvalidLength {
                expected: HAOG_DESCRIPTOR_BYTES,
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
        let mean_aperture_combining_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_speckle_visibility_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_combined_snr_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_piston_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_speckle_correlation_ms =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_subaperture_baseline_cm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut speckle_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        speckle_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_aperture_combining_ppm,
            mean_speckle_visibility_ppm,
            mean_combined_snr_margin_db_x100,
            mean_piston_coherence_ppm,
            mean_speckle_correlation_ms,
            mean_subaperture_baseline_cm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            speckle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 370 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaogSpeckleCombiningNode]>,
    ) -> Result<Self, HaogError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOG_MAGIC {
            return Err(HaogError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOG_WIRE_VERSION {
            return Err(HaogError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOG_DEFAULT_FLAGS {
            return Err(HaogError::InvalidFlags(desc.flags));
        }
        if !is_valid_haog_profile(desc.profile_id) {
            return Err(HaogError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaogError::EmptySpeckleNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOG_LATENCY_NS {
            return Err(HaogError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOG_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaogError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haog(nodes);
            if desc.speckle_merkle_root != expected_merkle {
                return Err(HaogError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haog(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_aperture_combining_ppm,
                desc.mean_speckle_visibility_ppm,
                desc.mean_combined_snr_margin_db_x100,
                desc.mean_piston_coherence_ppm,
                desc.mean_speckle_correlation_ms,
                desc.mean_subaperture_baseline_cm,
            ],
            desc.execution_latency_ns,
            &desc.speckle_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaogError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haog(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.speckle_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaogError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haog_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaogError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 370 Speckle-Interferometry & Aperture Combining Mesh.
#[derive(Debug, Clone)]
pub struct HaogSpeckleCombiningEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaogSpeckleCombiningEngine {
    /// Initializes a new speckle-combining engine with genesis root `HAOG-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOG-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, speckle-combining bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaogSpeckleCombiningNode],
    ) -> Result<HaogValidatedBatch, HaogError> {
        if !is_valid_haog_profile(profile_id) {
            return Err(HaogError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaogError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaogError::EmptySpeckleNodeSet);
        }

        let mut sum_comb: u64 = 0;
        let mut sum_vis: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_pist: u64 = 0;
        let mut sum_corr: u64 = 0;
        let mut sum_base: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haog_min_bound(
                index,
                "aperture_combining_ppm",
                node.aperture_combining_ppm,
                MIN_HAOG_APERTURE_COMBINING_PPM,
                1_000_000,
            )?;
            check_haog_min_bound(
                index,
                "speckle_visibility_ppm",
                node.speckle_visibility_ppm,
                MIN_HAOG_SPECKLE_VISIBILITY_PPM,
                1_000_000,
            )?;
            check_haog_min_bound(
                index,
                "combined_snr_margin_db_x100",
                node.combined_snr_margin_db_x100,
                MIN_HAOG_COMBINED_SNR_MARGIN_DB_X100,
                6_600,
            )?;
            check_haog_min_bound(
                index,
                "piston_coherence_ppm",
                node.piston_coherence_ppm,
                MIN_HAOG_PISTON_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(2..=600).contains(&node.speckle_correlation_ms) {
                return Err(HaogError::SpeckleOutOfBounds {
                    index,
                    field: "speckle_correlation_ms",
                    value: node.speckle_correlation_ms,
                });
            }
            if !(15..=4_200).contains(&node.subaperture_baseline_cm) {
                return Err(HaogError::SpeckleOutOfBounds {
                    index,
                    field: "subaperture_baseline_cm",
                    value: node.subaperture_baseline_cm,
                });
            }

            sum_comb += u64::from(node.aperture_combining_ppm);
            sum_vis += u64::from(node.speckle_visibility_ppm);
            sum_snr += u64::from(node.combined_snr_margin_db_x100);
            sum_pist += u64::from(node.piston_coherence_ppm);
            sum_corr += u64::from(node.speckle_correlation_ms);
            sum_base += u64::from(node.subaperture_baseline_cm);
        }

        let count = nodes.len() as u64;
        Ok(HaogValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_aperture_combining_ppm: (sum_comb / count) as u32,
            mean_speckle_visibility_ppm: (sum_vis / count) as u32,
            mean_combined_snr_margin_db_x100: (sum_snr / count) as u32,
            mean_piston_coherence_ppm: (sum_pist / count) as u32,
            mean_speckle_correlation_ms: (sum_corr / count) as u32,
            mean_subaperture_baseline_cm: (sum_base / count) as u32,
            speckle_merkle_root: derive_merkle_root_haog(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaogDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaogValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaogDescriptor, HaogError> {
        if execution_latency_ns > MAX_HAOG_LATENCY_NS {
            return Err(HaogError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOG_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haog(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_aperture_combining_ppm,
                batch.mean_speckle_visibility_ppm,
                batch.mean_combined_snr_margin_db_x100,
                batch.mean_piston_coherence_ppm,
                batch.mean_speckle_correlation_ms,
                batch.mean_subaperture_baseline_cm,
            ],
            execution_latency_ns,
            &batch.speckle_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haog(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.speckle_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaogDescriptor {
            magic: HAOG_MAGIC,
            version: HAOG_WIRE_VERSION,
            flags: HAOG_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_aperture_combining_ppm: batch.mean_aperture_combining_ppm,
            mean_speckle_visibility_ppm: batch.mean_speckle_visibility_ppm,
            mean_combined_snr_margin_db_x100: batch.mean_combined_snr_margin_db_x100,
            mean_piston_coherence_ppm: batch.mean_piston_coherence_ppm,
            mean_speckle_correlation_ms: batch.mean_speckle_correlation_ms,
            mean_subaperture_baseline_cm: batch.mean_subaperture_baseline_cm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            speckle_merkle_root: batch.speckle_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haog_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaogDescriptor,
        nodes: &[HaogSpeckleCombiningNode],
    ) -> Result<[u8; HAOG_DESCRIPTOR_BYTES], HaogError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaogError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaogDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaogSpeckleCombiningNode],
        execution_latency_ns: u64,
    ) -> Result<(HaogDescriptor, [u8; HAOG_DESCRIPTOR_BYTES]), HaogError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a speckle-combining optical terminal node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haog_node(index: u32, epoch: u32) -> HaogSpeckleCombiningNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOGNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaogSpeckleCombiningNode {
        terminal_node_id: index + 1,
        aperture_combining_ppm: 998_440 + (index * 19 + epoch * 7) % 1_410,
        speckle_visibility_ppm: 997_690 + (index * 23 + epoch * 9) % 2_030,
        combined_snr_margin_db_x100: 3_520 + (index * 53 + epoch * 17) % 1_700,
        piston_coherence_ppm: 996_930 + (index * 21 + epoch * 11) % 2_810,
        speckle_correlation_ms: 28 + (index * 17 + epoch * 7) % 240,
        subaperture_baseline_cm: 120 + (index * 85 + epoch * 35) % 1_850,
        speckle_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaogSpeckleCombiningEngine {
        HaogSpeckleCombiningEngine::new(
            blake3_hash(b"HAOG-UNIT-MAC-KEY"),
            blake3_hash(b"HAOG-UNIT-TX-HGEI"),
            blake3_hash(b"HAOG-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haog_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaogDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
            PROFILE_HEX_MULTI_APERTURE_PISTON,
            PROFILE_DIVERSITY_LUCKY_IMAGING_SUM,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaogSpeckleCombiningNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haog_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOG_LATENCY_NS
            } else {
                215_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 370 HAOG latch must succeed");
            assert_eq!(desc.magic, HAOG_MAGIC);
            assert_eq!(desc.version, HAOG_WIRE_VERSION);
            assert_eq!(desc.flags, HAOG_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaogDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haog_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haog_node(0, 1)]),
            Err(HaogError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[]),
            Err(HaogError::EmptySpeckleNodeSet)
        ));

        let mut low_comb = vec![make_test_haog_node(0, 1), make_test_haog_node(1, 1)];
        low_comb[1].aperture_combining_ppm = MIN_HAOG_APERTURE_COMBINING_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_HEX_MULTI_APERTURE_PISTON, 1, &low_comb, 150_000),
            Err(HaogError::ThresholdBelowMinimum {
                index: 1,
                field: "aperture_combining_ppm",
                ..
            })
        ));

        let mut low_snr = vec![make_test_haog_node(0, 1)];
        low_snr[0].combined_snr_margin_db_x100 = MIN_HAOG_COMBINED_SNR_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, 1, &low_snr, 150_000),
            Err(HaogError::ThresholdBelowMinimum {
                field: "combined_snr_margin_db_x100",
                ..
            })
        ));

        let mut high_corr = vec![make_test_haog_node(0, 1)];
        high_corr[0].speckle_correlation_ms = 601;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DIVERSITY_LUCKY_IMAGING_SUM, 1, &high_corr, 150_000),
            Err(HaogError::SpeckleOutOfBounds {
                field: "speckle_correlation_ms",
                ..
            })
        ));

        let good = vec![make_test_haog_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
                1,
                &good,
                MAX_HAOG_LATENCY_NS + 1
            ),
            Err(HaogError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaogDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaogError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haog_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haog_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haog(&single),
            derive_merkle_root_haog(&single)
        );
        let five: Vec<HaogSpeckleCombiningNode> =
            (0..5).map(|idx| make_test_haog_node(idx, 3)).collect();
        let eight: Vec<HaogSpeckleCombiningNode> =
            (0..8).map(|idx| make_test_haog_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haog(&five);
        let r8 = derive_merkle_root_haog(&eight);
        assert_ne!(r5, derive_merkle_root_haog(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haog(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haog(&[]),
            blake3_hash(b"HAOG-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haog_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haog_node(0, 1);
        n.aperture_combining_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "aperture_combining_ppm",
                ..
            })
        ));

        let mut n = make_test_haog_node(0, 1);
        n.speckle_visibility_ppm = MIN_HAOG_SPECKLE_VISIBILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaogError::ThresholdBelowMinimum {
                field: "speckle_visibility_ppm",
                ..
            })
        ));
        n.speckle_visibility_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "speckle_visibility_ppm",
                ..
            })
        ));

        let mut n = make_test_haog_node(0, 1);
        n.combined_snr_margin_db_x100 = 6_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "combined_snr_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haog_node(0, 1);
        n.piston_coherence_ppm = MIN_HAOG_PISTON_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaogError::ThresholdBelowMinimum {
                field: "piston_coherence_ppm",
                ..
            })
        ));
        n.piston_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "piston_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haog_node(0, 1);
        n.speckle_correlation_ms = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "speckle_correlation_ms",
                ..
            })
        ));

        let mut n = make_test_haog_node(0, 1);
        n.subaperture_baseline_cm = 14;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaogError::SpeckleOutOfBounds {
                field: "subaperture_baseline_cm",
                ..
            })
        ));
        n.subaperture_baseline_cm = 4_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SPECKLE_BISPECTRUM_RECONSTRUCT, 1, &[n]),
            Err(HaogError::SpeckleOutOfBounds {
                field: "subaperture_baseline_cm",
                ..
            })
        ));

        let nodes = vec![make_test_haog_node(0, 1), make_test_haog_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_HEX_MULTI_APERTURE_PISTON, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOG");
        assert_eq!(wire[4], HAOG_WIRE_VERSION);
        assert_eq!(wire[5], HAOG_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_HEX_MULTI_APERTURE_PISTON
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
            225_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.speckle_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaogDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haog_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaogSpeckleCombiningNode {
            terminal_node_id: 1,
            aperture_combining_ppm: MIN_HAOG_APERTURE_COMBINING_PPM,
            speckle_visibility_ppm: MIN_HAOG_SPECKLE_VISIBILITY_PPM,
            combined_snr_margin_db_x100: MIN_HAOG_COMBINED_SNR_MARGIN_DB_X100,
            piston_coherence_ppm: MIN_HAOG_PISTON_COHERENCE_PPM,
            speckle_correlation_ms: 2,
            subaperture_baseline_cm: 15,
            speckle_telemetry_digest: blake3_hash(b"MIN-SPECKLE"),
        };
        let max_node = HaogSpeckleCombiningNode {
            terminal_node_id: 2,
            aperture_combining_ppm: 1_000_000,
            speckle_visibility_ppm: 1_000_000,
            combined_snr_margin_db_x100: 6_600,
            piston_coherence_ppm: 1_000_000,
            speckle_correlation_ms: 600,
            subaperture_baseline_cm: 4_200,
            speckle_telemetry_digest: blake3_hash(b"MAX-SPECKLE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DIVERSITY_LUCKY_IMAGING_SUM,
                1,
                &[min_node, max_node],
                MAX_HAOG_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_aperture_combining_ppm, 998_000);
        assert_eq!(desc.mean_speckle_visibility_ppm, 997_500);
        assert_eq!(desc.mean_combined_snr_margin_db_x100, 4_600);
        assert_eq!(desc.mean_piston_coherence_ppm, 997_000);
        assert_eq!(desc.mean_speckle_correlation_ms, 301);
        assert_eq!(desc.mean_subaperture_baseline_cm, 2_107);
        assert_eq!(desc.execution_latency_ns, MAX_HAOG_LATENCY_NS);
    }
}
