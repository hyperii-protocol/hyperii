#![forbid(unsafe_code)]

//! Stage 374 (`HAOI`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Thermal-Blooming & Nonlinear Self-Focusing
//! Compensation Mesh Fabric (`ADR-605`, `CONF-356`, Chapter 358).
//!
//! Enforces thermal-blooming Strehl recovery, nonlinear self-focusing suppression,
//! uplink thermal link margins, beam-centroid drift stability, Bradley-Herrmann phase
//! distortion and crosswind advection clearing bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOI-THERMAL-BLOOMING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 374 (`HAOI`).
pub const HAOI_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x49];
/// Wire protocol version for Stage 374 descriptors.
pub const HAOI_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaoiDescriptor`].
pub const HAOI_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 374 descriptors.
pub const HAOI_FLAG_THERMAL_BLOOM_LOCKED: u8 = 0x01;
pub const HAOI_FLAG_KERR_SELF_FOCUS_NULLED: u8 = 0x02;
pub const HAOI_FLAG_CROSSWIND_SLEW_ACTIVE: u8 = 0x04;
pub const HAOI_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOI_DEFAULT_FLAGS: u8 = HAOI_FLAG_THERMAL_BLOOM_LOCKED
    | HAOI_FLAG_KERR_SELF_FOCUS_NULLED
    | HAOI_FLAG_CROSSWIND_SLEW_ACTIVE
    | HAOI_FLAG_PQ_AUTHENTICATED;

/// Supported thermal-blooming & nonlinear self-focusing compensation profiles.
pub const PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL: u16 = 0x0201;
pub const PROFILE_PULSED_DUTY_THERMAL_CLEARING: u16 = 0x0202;
pub const PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS: u16 = 0x0203;

/// Maximum permitted thermal-blooming fabric execution latency (10.00 ms).
pub const MAX_HAOI_LATENCY_NS: u64 = 10_000_000;
/// Minimum required thermal-blooming Strehl ratio recovery (0.995000 = 995,000 ppm).
pub const MIN_HAOI_STREHL_RECOVERY_PPM: u32 = 995_000;
/// Minimum required nonlinear self-focusing suppression efficiency (0.996000 = 996,000 ppm).
pub const MIN_HAOI_SELF_FOCUSING_SUPPRESSION_PPM: u32 = 996_000;
/// Minimum required uplink thermal link margin (27.50 dB = 2,750 x100).
pub const MIN_HAOI_THERMAL_LINK_MARGIN_DB_X100: u32 = 2_750;
/// Minimum required beam-centroid drift stability (0.994000 = 994,000 ppm).
pub const MIN_HAOI_CENTROID_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 374 keyed MACs.
pub const HAOI_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOI-THERMAL-BLOOMING-V1";

/// Error variants surfaced by Stage 374 thermal-blooming compensation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaoiError {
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
    EmptyBloomingNodeSet,
    BloomingOutOfBounds {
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

impl fmt::Display for HaoiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOI descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOI magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOI wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOI flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOI profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOI non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyBloomingNodeSet => {
                write!(f, "HAOI thermal-blooming node slice must not be empty")
            }
            Self::BloomingOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOI thermal-blooming node {index} field `{field}` out of bounds: {value}"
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
                    "HAOI thermal-blooming node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOI latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOI thermal-blooming Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOI telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOI latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOI keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaoiError {}

/// Single optical thermal-blooming & self-focusing relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoiThermalBloomingNode {
    pub terminal_node_id: u32,
    pub blooming_strehl_recovery_ppm: u32,
    pub self_focusing_suppression_ppm: u32,
    pub uplink_thermal_link_margin_db_x100: u32,
    pub centroid_drift_stability_ppm: u32,
    pub distortion_phase_mrad: u32,
    pub crosswind_clearing_dms: u32,
    pub blooming_telemetry_digest: [u8; 32],
}

impl HaoiThermalBloomingNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOILEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.blooming_strehl_recovery_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.self_focusing_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.uplink_thermal_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.centroid_drift_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.distortion_phase_mrad.to_le_bytes());
        buf[32..36].copy_from_slice(&self.crosswind_clearing_dms.to_le_bytes());
        buf[36..68].copy_from_slice(&self.blooming_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 374 (`HAOI`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoiDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_blooming_strehl_recovery_ppm: u32,
    pub mean_self_focusing_suppression_ppm: u32,
    pub mean_uplink_thermal_link_margin_db_x100: u32,
    pub mean_centroid_drift_stability_ppm: u32,
    pub mean_distortion_phase_mrad: u32,
    pub mean_crosswind_clearing_dms: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub blooming_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaoiDescriptor>() == HAOI_DESCRIPTOR_BYTES);

/// Validated thermal-blooming mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaoiValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_blooming_strehl_recovery_ppm: u32,
    pub mean_self_focusing_suppression_ppm: u32,
    pub mean_uplink_thermal_link_margin_db_x100: u32,
    pub mean_centroid_drift_stability_ppm: u32,
    pub mean_distortion_phase_mrad: u32,
    pub mean_crosswind_clearing_dms: u32,
    pub blooming_merkle_root: [u8; 32],
}

/// Validates whether a Stage 374 thermal-blooming profile identifier is supported.
#[must_use]
pub const fn is_valid_haoi_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL
            | PROFILE_PULSED_DUTY_THERMAL_CLEARING
            | PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over thermal-blooming nodes.
#[must_use]
pub fn derive_merkle_root_haoi(nodes: &[HaoiThermalBloomingNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOI-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaoiThermalBloomingNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOI");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over thermal-blooming means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoi(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    blooming_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOI-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(blooming_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoi(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    blooming_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOI-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(blooming_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOI_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoi_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOI_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoi_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaoiError> {
    if value > max_allowed {
        return Err(HaoiError::BloomingOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaoiError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaoiDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOI_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOI_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_blooming_strehl_recovery_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_self_focusing_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_uplink_thermal_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_centroid_drift_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_distortion_phase_mrad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_crosswind_clearing_dms.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.blooming_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaoiError> {
        if bytes.len() != HAOI_DESCRIPTOR_BYTES {
            return Err(HaoiError::InvalidLength {
                expected: HAOI_DESCRIPTOR_BYTES,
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
        let mean_blooming_strehl_recovery_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_self_focusing_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_uplink_thermal_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_centroid_drift_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_distortion_phase_mrad =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_crosswind_clearing_dms =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut blooming_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        blooming_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_blooming_strehl_recovery_ppm,
            mean_self_focusing_suppression_ppm,
            mean_uplink_thermal_link_margin_db_x100,
            mean_centroid_drift_stability_ppm,
            mean_distortion_phase_mrad,
            mean_crosswind_clearing_dms,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            blooming_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 374 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaoiThermalBloomingNode]>,
    ) -> Result<Self, HaoiError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOI_MAGIC {
            return Err(HaoiError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOI_WIRE_VERSION {
            return Err(HaoiError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOI_DEFAULT_FLAGS {
            return Err(HaoiError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoi_profile(desc.profile_id) {
            return Err(HaoiError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaoiError::EmptyBloomingNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOI_LATENCY_NS {
            return Err(HaoiError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOI_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaoiError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoi(nodes);
            if desc.blooming_merkle_root != expected_merkle {
                return Err(HaoiError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoi(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_blooming_strehl_recovery_ppm,
                desc.mean_self_focusing_suppression_ppm,
                desc.mean_uplink_thermal_link_margin_db_x100,
                desc.mean_centroid_drift_stability_ppm,
                desc.mean_distortion_phase_mrad,
                desc.mean_crosswind_clearing_dms,
            ],
            desc.execution_latency_ns,
            &desc.blooming_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaoiError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoi(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.blooming_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaoiError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoi_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaoiError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 374 Thermal-Blooming & Self-Focusing Mesh.
#[derive(Debug, Clone)]
pub struct HaoiThermalBloomingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaoiThermalBloomingEngine {
    /// Initializes a new thermal-blooming engine with genesis root `HAOI-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOI-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, thermal-blooming bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaoiThermalBloomingNode],
    ) -> Result<HaoiValidatedBatch, HaoiError> {
        if !is_valid_haoi_profile(profile_id) {
            return Err(HaoiError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaoiError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaoiError::EmptyBloomingNodeSet);
        }

        let mut sum_strehl: u64 = 0;
        let mut sum_focus: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_cent: u64 = 0;
        let mut sum_phase: u64 = 0;
        let mut sum_wind: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoi_min_bound(
                index,
                "blooming_strehl_recovery_ppm",
                node.blooming_strehl_recovery_ppm,
                MIN_HAOI_STREHL_RECOVERY_PPM,
                1_000_000,
            )?;
            check_haoi_min_bound(
                index,
                "self_focusing_suppression_ppm",
                node.self_focusing_suppression_ppm,
                MIN_HAOI_SELF_FOCUSING_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_haoi_min_bound(
                index,
                "uplink_thermal_link_margin_db_x100",
                node.uplink_thermal_link_margin_db_x100,
                MIN_HAOI_THERMAL_LINK_MARGIN_DB_X100,
                6_900,
            )?;
            check_haoi_min_bound(
                index,
                "centroid_drift_stability_ppm",
                node.centroid_drift_stability_ppm,
                MIN_HAOI_CENTROID_STABILITY_PPM,
                1_000_000,
            )?;
            if !(2..=1_800).contains(&node.distortion_phase_mrad) {
                return Err(HaoiError::BloomingOutOfBounds {
                    index,
                    field: "distortion_phase_mrad",
                    value: node.distortion_phase_mrad,
                });
            }
            if !(10..=1_500).contains(&node.crosswind_clearing_dms) {
                return Err(HaoiError::BloomingOutOfBounds {
                    index,
                    field: "crosswind_clearing_dms",
                    value: node.crosswind_clearing_dms,
                });
            }

            sum_strehl += u64::from(node.blooming_strehl_recovery_ppm);
            sum_focus += u64::from(node.self_focusing_suppression_ppm);
            sum_margin += u64::from(node.uplink_thermal_link_margin_db_x100);
            sum_cent += u64::from(node.centroid_drift_stability_ppm);
            sum_phase += u64::from(node.distortion_phase_mrad);
            sum_wind += u64::from(node.crosswind_clearing_dms);
        }

        let count = nodes.len() as u64;
        Ok(HaoiValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_blooming_strehl_recovery_ppm: (sum_strehl / count) as u32,
            mean_self_focusing_suppression_ppm: (sum_focus / count) as u32,
            mean_uplink_thermal_link_margin_db_x100: (sum_margin / count) as u32,
            mean_centroid_drift_stability_ppm: (sum_cent / count) as u32,
            mean_distortion_phase_mrad: (sum_phase / count) as u32,
            mean_crosswind_clearing_dms: (sum_wind / count) as u32,
            blooming_merkle_root: derive_merkle_root_haoi(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaoiDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaoiValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaoiDescriptor, HaoiError> {
        if execution_latency_ns > MAX_HAOI_LATENCY_NS {
            return Err(HaoiError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOI_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoi(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_blooming_strehl_recovery_ppm,
                batch.mean_self_focusing_suppression_ppm,
                batch.mean_uplink_thermal_link_margin_db_x100,
                batch.mean_centroid_drift_stability_ppm,
                batch.mean_distortion_phase_mrad,
                batch.mean_crosswind_clearing_dms,
            ],
            execution_latency_ns,
            &batch.blooming_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoi(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.blooming_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaoiDescriptor {
            magic: HAOI_MAGIC,
            version: HAOI_WIRE_VERSION,
            flags: HAOI_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_blooming_strehl_recovery_ppm: batch.mean_blooming_strehl_recovery_ppm,
            mean_self_focusing_suppression_ppm: batch.mean_self_focusing_suppression_ppm,
            mean_uplink_thermal_link_margin_db_x100: batch.mean_uplink_thermal_link_margin_db_x100,
            mean_centroid_drift_stability_ppm: batch.mean_centroid_drift_stability_ppm,
            mean_distortion_phase_mrad: batch.mean_distortion_phase_mrad,
            mean_crosswind_clearing_dms: batch.mean_crosswind_clearing_dms,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            blooming_merkle_root: batch.blooming_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoi_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaoiDescriptor,
        nodes: &[HaoiThermalBloomingNode],
    ) -> Result<[u8; HAOI_DESCRIPTOR_BYTES], HaoiError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaoiError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaoiDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaoiThermalBloomingNode],
        execution_latency_ns: u64,
    ) -> Result<(HaoiDescriptor, [u8; HAOI_DESCRIPTOR_BYTES]), HaoiError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a thermal-blooming optical terminal node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoi_node(index: u32, epoch: u32) -> HaoiThermalBloomingNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOINODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaoiThermalBloomingNode {
        terminal_node_id: index + 1,
        blooming_strehl_recovery_ppm: 997_820 + (index * 23 + epoch * 9) % 1_940,
        self_focusing_suppression_ppm: 998_420 + (index * 19 + epoch * 7) % 1_410,
        uplink_thermal_link_margin_db_x100: 3_740 + (index * 53 + epoch * 17) % 1_820,
        centroid_drift_stability_ppm: 996_920 + (index * 21 + epoch * 11) % 2_780,
        distortion_phase_mrad: 42 + (index * 31 + epoch * 13) % 720,
        crosswind_clearing_dms: 85 + (index * 29 + epoch * 17) % 640,
        blooming_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaoiThermalBloomingEngine {
        HaoiThermalBloomingEngine::new(
            blake3_hash(b"HAOI-UNIT-MAC-KEY"),
            blake3_hash(b"HAOI-UNIT-TX-HGEI"),
            blake3_hash(b"HAOI-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoi_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaoiDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL,
            PROFILE_PULSED_DUTY_THERMAL_CLEARING,
            PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaoiThermalBloomingNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoi_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOI_LATENCY_NS
            } else {
                215_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 374 HAOI latch must succeed");
            assert_eq!(desc.magic, HAOI_MAGIC);
            assert_eq!(desc.version, HAOI_WIRE_VERSION);
            assert_eq!(desc.flags, HAOI_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaoiDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoi_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoi_node(0, 1)]),
            Err(HaoiError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[]),
            Err(HaoiError::EmptyBloomingNodeSet)
        ));

        let mut low_strehl = vec![make_test_haoi_node(0, 1), make_test_haoi_node(1, 1)];
        low_strehl[1].blooming_strehl_recovery_ppm = MIN_HAOI_STREHL_RECOVERY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PULSED_DUTY_THERMAL_CLEARING,
                1,
                &low_strehl,
                150_000
            ),
            Err(HaoiError::ThresholdBelowMinimum {
                index: 1,
                field: "blooming_strehl_recovery_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoi_node(0, 1)];
        low_margin[0].uplink_thermal_link_margin_db_x100 = MIN_HAOI_THERMAL_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS, 1, &low_margin, 150_000),
            Err(HaoiError::ThresholdBelowMinimum {
                field: "uplink_thermal_link_margin_db_x100",
                ..
            })
        ));

        let mut high_phase = vec![make_test_haoi_node(0, 1)];
        high_phase[0].distortion_phase_mrad = 1_801;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS, 1, &high_phase, 150_000),
            Err(HaoiError::BloomingOutOfBounds {
                field: "distortion_phase_mrad",
                ..
            })
        ));

        let good = vec![make_test_haoi_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL,
                1,
                &good,
                MAX_HAOI_LATENCY_NS + 1
            ),
            Err(HaoiError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaoiDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaoiError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoi_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoi_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoi(&single),
            derive_merkle_root_haoi(&single)
        );
        let five: Vec<HaoiThermalBloomingNode> =
            (0..5).map(|idx| make_test_haoi_node(idx, 3)).collect();
        let eight: Vec<HaoiThermalBloomingNode> =
            (0..8).map(|idx| make_test_haoi_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoi(&five);
        let r8 = derive_merkle_root_haoi(&eight);
        assert_ne!(r5, derive_merkle_root_haoi(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoi(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoi(&[]),
            blake3_hash(b"HAOI-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoi_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoi_node(0, 1);
        n.blooming_strehl_recovery_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "blooming_strehl_recovery_ppm",
                ..
            })
        ));

        let mut n = make_test_haoi_node(0, 1);
        n.self_focusing_suppression_ppm = MIN_HAOI_SELF_FOCUSING_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoiError::ThresholdBelowMinimum {
                field: "self_focusing_suppression_ppm",
                ..
            })
        ));
        n.self_focusing_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "self_focusing_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_haoi_node(0, 1);
        n.uplink_thermal_link_margin_db_x100 = 6_901;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "uplink_thermal_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoi_node(0, 1);
        n.centroid_drift_stability_ppm = MIN_HAOI_CENTROID_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoiError::ThresholdBelowMinimum {
                field: "centroid_drift_stability_ppm",
                ..
            })
        ));
        n.centroid_drift_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "centroid_drift_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_haoi_node(0, 1);
        n.distortion_phase_mrad = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "distortion_phase_mrad",
                ..
            })
        ));

        let mut n = make_test_haoi_node(0, 1);
        n.crosswind_clearing_dms = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoiError::BloomingOutOfBounds {
                field: "crosswind_clearing_dms",
                ..
            })
        ));
        n.crosswind_clearing_dms = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_PREDISTORT_BLOOM_NULL, 1, &[n]),
            Err(HaoiError::BloomingOutOfBounds {
                field: "crosswind_clearing_dms",
                ..
            })
        ));

        let nodes = vec![make_test_haoi_node(0, 1), make_test_haoi_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_PULSED_DUTY_THERMAL_CLEARING, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOI");
        assert_eq!(wire[4], HAOI_WIRE_VERSION);
        assert_eq!(wire[5], HAOI_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_PULSED_DUTY_THERMAL_CLEARING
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
        assert_eq!(&wire[112..144], &desc.blooming_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaoiDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoi_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaoiThermalBloomingNode {
            terminal_node_id: 1,
            blooming_strehl_recovery_ppm: MIN_HAOI_STREHL_RECOVERY_PPM,
            self_focusing_suppression_ppm: MIN_HAOI_SELF_FOCUSING_SUPPRESSION_PPM,
            uplink_thermal_link_margin_db_x100: MIN_HAOI_THERMAL_LINK_MARGIN_DB_X100,
            centroid_drift_stability_ppm: MIN_HAOI_CENTROID_STABILITY_PPM,
            distortion_phase_mrad: 2,
            crosswind_clearing_dms: 10,
            blooming_telemetry_digest: blake3_hash(b"MIN-BLOOMING"),
        };
        let max_node = HaoiThermalBloomingNode {
            terminal_node_id: 2,
            blooming_strehl_recovery_ppm: 1_000_000,
            self_focusing_suppression_ppm: 1_000_000,
            uplink_thermal_link_margin_db_x100: 6_900,
            centroid_drift_stability_ppm: 1_000_000,
            distortion_phase_mrad: 1_800,
            crosswind_clearing_dms: 1_500,
            blooming_telemetry_digest: blake3_hash(b"MAX-BLOOMING"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ANNULAR_VORTEX_SELF_DEFOCUS,
                1,
                &[min_node, max_node],
                MAX_HAOI_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_blooming_strehl_recovery_ppm, 997_500);
        assert_eq!(desc.mean_self_focusing_suppression_ppm, 998_000);
        assert_eq!(desc.mean_uplink_thermal_link_margin_db_x100, 4_825);
        assert_eq!(desc.mean_centroid_drift_stability_ppm, 997_000);
        assert_eq!(desc.mean_distortion_phase_mrad, 901);
        assert_eq!(desc.mean_crosswind_clearing_dms, 755);
        assert_eq!(desc.execution_latency_ns, MAX_HAOI_LATENCY_NS);
    }
}
