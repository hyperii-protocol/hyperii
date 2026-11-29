#![forbid(unsafe_code)]

//! Stage 354 (`HANY`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Atmospheric Aerosol Lidar Backscatter
//! & Adaptive Tip-Tilt Optical Mesh Fabric (`ADR-585`, `CONF-336`, Chapter 338).
//!
//! Enforces fast piezo tip-tilt residual lock stability, aerosol forward-scatter suppression,
//! lidar-calibrated link margin, Strehl tip-tilt correction, optical depth bounds, and
//! `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated with keyed
//! BLAKE3 MACs under `HYPERII-V3-HANY-AEROSOL-TIP-TILT-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 354 (`HANY`).
pub const HANY_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x59];
/// Wire protocol version for Stage 354 descriptors.
pub const HANY_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanyDescriptor`].
pub const HANY_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 354 descriptors.
pub const HANY_FLAG_AEROSOL_COMPENSATED: u8 = 0x01;
pub const HANY_FLAG_TIP_TILT_LOCKED: u8 = 0x02;
pub const HANY_FLAG_LIDAR_SOUNDING_ACTIVE: u8 = 0x04;
pub const HANY_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANY_DEFAULT_FLAGS: u8 = HANY_FLAG_AEROSOL_COMPENSATED
    | HANY_FLAG_TIP_TILT_LOCKED
    | HANY_FLAG_LIDAR_SOUNDING_ACTIVE
    | HANY_FLAG_PQ_AUTHENTICATED;

/// Supported aerosol lidar backscatter & adaptive tip-tilt optical mesh profiles.
pub const PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION: u16 = 0x0201;
pub const PROFILE_FAST_PIEZO_TIP_TILT_LOOP: u16 = 0x0202;
pub const PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS: u16 = 0x0203;

/// Maximum permitted aerosol tip-tilt engine execution latency (10.00 ms).
pub const MAX_HANY_LATENCY_NS: u64 = 10_000_000;
/// Minimum required tip-tilt residual lock fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANY_TIP_TILT_LOCK_PPM: u32 = 995_000;
/// Minimum required aerosol forward-scatter suppression (0.996000 = 996,000 ppm).
pub const MIN_HANY_AEROSOL_SUPPRESSION_PPM: u32 = 996_000;
/// Minimum required lidar-calibrated optical link margin (21.50 dB = 2,150 x100).
pub const MIN_HANY_LIDAR_MARGIN_DB_X100: u32 = 2_150;
/// Minimum required Strehl tip-tilt correction ratio (0.994000 = 994,000 ppm).
pub const MIN_HANY_STREHL_CORRECTION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 354 keyed MACs.
pub const HANY_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANY-AEROSOL-TIP-TILT-V1";

/// Error variants surfaced by Stage 354 aerosol lidar & adaptive tip-tilt engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanyError {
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
    EmptyLidarNodeSet,
    LidarOutOfBounds {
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

impl fmt::Display for HanyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANY descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HANY magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANY wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANY flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HANY profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HANY non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyLidarNodeSet => {
                write!(f, "HANY lidar tip-tilt node slice must not be empty")
            }
            Self::LidarOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HANY lidar node {index} field `{field}` out of bounds: {value}"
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
                    "HANY lidar node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANY latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANY lidar Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANY telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANY latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANY keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HanyError {}

/// Single atmospheric aerosol lidar backscatter & adaptive tip-tilt telemetry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanyAerosolTipTiltNode {
    pub lidar_node_id: u32,
    pub tip_tilt_residual_lock_ppm: u32,
    pub aerosol_forward_scatter_suppression_ppm: u32,
    pub lidar_calibrated_link_margin_db_x100: u32,
    pub strehl_tip_tilt_correction_ppm: u32,
    pub aerosol_optical_depth_x1000: u32,
    pub tip_tilt_actuator_rate_hz: u32,
    pub lidar_telemetry_digest: [u8; 32],
}

impl HanyAerosolTipTiltNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANYLEAF");
        buf[8..12].copy_from_slice(&self.lidar_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tip_tilt_residual_lock_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.aerosol_forward_scatter_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.lidar_calibrated_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.strehl_tip_tilt_correction_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.aerosol_optical_depth_x1000.to_le_bytes());
        buf[32..36].copy_from_slice(&self.tip_tilt_actuator_rate_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.lidar_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 354 (`HANY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_tip_tilt_residual_lock_ppm: u32,
    pub mean_aerosol_forward_scatter_suppression_ppm: u32,
    pub mean_lidar_calibrated_link_margin_db_x100: u32,
    pub mean_strehl_tip_tilt_correction_ppm: u32,
    pub mean_aerosol_optical_depth_x1000: u32,
    pub mean_tip_tilt_actuator_rate_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub lidar_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanyDescriptor>() == HANY_DESCRIPTOR_BYTES);

/// Validated aerosol lidar & adaptive tip-tilt batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanyValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_tip_tilt_residual_lock_ppm: u32,
    pub mean_aerosol_forward_scatter_suppression_ppm: u32,
    pub mean_lidar_calibrated_link_margin_db_x100: u32,
    pub mean_strehl_tip_tilt_correction_ppm: u32,
    pub mean_aerosol_optical_depth_x1000: u32,
    pub mean_tip_tilt_actuator_rate_hz: u32,
    pub lidar_merkle_root: [u8; 32],
}

/// Validates whether a Stage 354 aerosol tip-tilt profile identifier is supported.
#[must_use]
pub const fn is_valid_hany_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION
            | PROFILE_FAST_PIEZO_TIP_TILT_LOOP
            | PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over lidar nodes.
#[must_use]
pub fn derive_merkle_root_hany(nodes: &[HanyAerosolTipTiltNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANY-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HanyAerosolTipTiltNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANY");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over aerosol tip-tilt means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hany(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    lidar_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANY-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(lidar_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hany(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    lidar_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANY-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(lidar_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANY_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hany_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANY_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hany_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanyError> {
    if value > max_allowed {
        return Err(HanyError::LidarOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanyError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanyDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANY_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANY_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_tip_tilt_residual_lock_ppm.to_le_bytes());
        out[20..24].copy_from_slice(
            &self
                .mean_aerosol_forward_scatter_suppression_ppm
                .to_le_bytes(),
        );
        out[24..28].copy_from_slice(&self.mean_lidar_calibrated_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_strehl_tip_tilt_correction_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_aerosol_optical_depth_x1000.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tip_tilt_actuator_rate_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.lidar_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanyError> {
        if bytes.len() != HANY_DESCRIPTOR_BYTES {
            return Err(HanyError::InvalidLength {
                expected: HANY_DESCRIPTOR_BYTES,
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
        let mean_tip_tilt_residual_lock_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_aerosol_forward_scatter_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_lidar_calibrated_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_strehl_tip_tilt_correction_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_aerosol_optical_depth_x1000 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tip_tilt_actuator_rate_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut lidar_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        lidar_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_tip_tilt_residual_lock_ppm,
            mean_aerosol_forward_scatter_suppression_ppm,
            mean_lidar_calibrated_link_margin_db_x100,
            mean_strehl_tip_tilt_correction_ppm,
            mean_aerosol_optical_depth_x1000,
            mean_tip_tilt_actuator_rate_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lidar_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 354 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanyAerosolTipTiltNode]>,
    ) -> Result<Self, HanyError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANY_MAGIC {
            return Err(HanyError::InvalidMagic(desc.magic));
        }
        if desc.version != HANY_WIRE_VERSION {
            return Err(HanyError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANY_DEFAULT_FLAGS {
            return Err(HanyError::InvalidFlags(desc.flags));
        }
        if !is_valid_hany_profile(desc.profile_id) {
            return Err(HanyError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HanyError::EmptyLidarNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANY_LATENCY_NS {
            return Err(HanyError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANY_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HanyError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hany(nodes);
            if desc.lidar_merkle_root != expected_merkle {
                return Err(HanyError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hany(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_tip_tilt_residual_lock_ppm,
                desc.mean_aerosol_forward_scatter_suppression_ppm,
                desc.mean_lidar_calibrated_link_margin_db_x100,
                desc.mean_strehl_tip_tilt_correction_ppm,
                desc.mean_aerosol_optical_depth_x1000,
                desc.mean_tip_tilt_actuator_rate_hz,
            ],
            desc.execution_latency_ns,
            &desc.lidar_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanyError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hany(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.lidar_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanyError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hany_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanyError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 354 Aerosol Lidar & Adaptive Tip-Tilt Fabric.
#[derive(Debug, Clone)]
pub struct HanyAerosolTipTiltEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanyAerosolTipTiltEngine {
    /// Initializes a new aerosol tip-tilt engine with genesis root `HANY-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANY-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, lidar bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanyAerosolTipTiltNode],
    ) -> Result<HanyValidatedBatch, HanyError> {
        if !is_valid_hany_profile(profile_id) {
            return Err(HanyError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanyError::EmptyLidarNodeSet);
        }

        let mut sum_lock: u64 = 0;
        let mut sum_supp: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_strehl: u64 = 0;
        let mut sum_aod: u64 = 0;
        let mut sum_rate: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hany_threshold_bound(
                index,
                "tip_tilt_residual_lock_ppm",
                node.tip_tilt_residual_lock_ppm,
                MIN_HANY_TIP_TILT_LOCK_PPM,
                1_000_000,
            )?;
            check_hany_threshold_bound(
                index,
                "aerosol_forward_scatter_suppression_ppm",
                node.aerosol_forward_scatter_suppression_ppm,
                MIN_HANY_AEROSOL_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_hany_threshold_bound(
                index,
                "lidar_calibrated_link_margin_db_x100",
                node.lidar_calibrated_link_margin_db_x100,
                MIN_HANY_LIDAR_MARGIN_DB_X100,
                6_300,
            )?;
            check_hany_threshold_bound(
                index,
                "strehl_tip_tilt_correction_ppm",
                node.strehl_tip_tilt_correction_ppm,
                MIN_HANY_STREHL_CORRECTION_PPM,
                1_000_000,
            )?;
            if !(10..=2_400).contains(&node.aerosol_optical_depth_x1000) {
                return Err(HanyError::LidarOutOfBounds {
                    index,
                    field: "aerosol_optical_depth_x1000",
                    value: node.aerosol_optical_depth_x1000,
                });
            }
            if !(200..=6_500).contains(&node.tip_tilt_actuator_rate_hz) {
                return Err(HanyError::LidarOutOfBounds {
                    index,
                    field: "tip_tilt_actuator_rate_hz",
                    value: node.tip_tilt_actuator_rate_hz,
                });
            }

            sum_lock += u64::from(node.tip_tilt_residual_lock_ppm);
            sum_supp += u64::from(node.aerosol_forward_scatter_suppression_ppm);
            sum_margin += u64::from(node.lidar_calibrated_link_margin_db_x100);
            sum_strehl += u64::from(node.strehl_tip_tilt_correction_ppm);
            sum_aod += u64::from(node.aerosol_optical_depth_x1000);
            sum_rate += u64::from(node.tip_tilt_actuator_rate_hz);
        }

        let count = nodes.len() as u64;
        Ok(HanyValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_tip_tilt_residual_lock_ppm: (sum_lock / count) as u32,
            mean_aerosol_forward_scatter_suppression_ppm: (sum_supp / count) as u32,
            mean_lidar_calibrated_link_margin_db_x100: (sum_margin / count) as u32,
            mean_strehl_tip_tilt_correction_ppm: (sum_strehl / count) as u32,
            mean_aerosol_optical_depth_x1000: (sum_aod / count) as u32,
            mean_tip_tilt_actuator_rate_hz: (sum_rate / count) as u32,
            lidar_merkle_root: derive_merkle_root_hany(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanyDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanyValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanyDescriptor, HanyError> {
        if execution_latency_ns > MAX_HANY_LATENCY_NS {
            return Err(HanyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANY_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hany(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_tip_tilt_residual_lock_ppm,
                batch.mean_aerosol_forward_scatter_suppression_ppm,
                batch.mean_lidar_calibrated_link_margin_db_x100,
                batch.mean_strehl_tip_tilt_correction_ppm,
                batch.mean_aerosol_optical_depth_x1000,
                batch.mean_tip_tilt_actuator_rate_hz,
            ],
            execution_latency_ns,
            &batch.lidar_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hany(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.lidar_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanyDescriptor {
            magic: HANY_MAGIC,
            version: HANY_WIRE_VERSION,
            flags: HANY_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_tip_tilt_residual_lock_ppm: batch.mean_tip_tilt_residual_lock_ppm,
            mean_aerosol_forward_scatter_suppression_ppm: batch
                .mean_aerosol_forward_scatter_suppression_ppm,
            mean_lidar_calibrated_link_margin_db_x100: batch
                .mean_lidar_calibrated_link_margin_db_x100,
            mean_strehl_tip_tilt_correction_ppm: batch.mean_strehl_tip_tilt_correction_ppm,
            mean_aerosol_optical_depth_x1000: batch.mean_aerosol_optical_depth_x1000,
            mean_tip_tilt_actuator_rate_hz: batch.mean_tip_tilt_actuator_rate_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            lidar_merkle_root: batch.lidar_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hany_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanyDescriptor,
        nodes: &[HanyAerosolTipTiltNode],
    ) -> Result<[u8; HANY_DESCRIPTOR_BYTES], HanyError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanyDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanyAerosolTipTiltNode],
        execution_latency_ns: u64,
    ) -> Result<(HanyDescriptor, [u8; HANY_DESCRIPTOR_BYTES]), HanyError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an aerosol lidar tip-tilt node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hany_node(index: u32, epoch: u32) -> HanyAerosolTipTiltNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANYNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanyAerosolTipTiltNode {
        lidar_node_id: index + 1,
        tip_tilt_residual_lock_ppm: 997_550 + (index * 19 + epoch * 7) % 2_250,
        aerosol_forward_scatter_suppression_ppm: 998_150 + (index * 17 + epoch * 5) % 1_700,
        lidar_calibrated_link_margin_db_x100: 2_890 + (index * 59 + epoch * 23) % 1_550,
        strehl_tip_tilt_correction_ppm: 996_750 + (index * 23 + epoch * 11) % 3_000,
        aerosol_optical_depth_x1000: 140 + (index * 65 + epoch * 25) % 980,
        tip_tilt_actuator_rate_hz: 1_250 + (index * 145 + epoch * 55) % 2_850,
        lidar_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanyAerosolTipTiltEngine {
        HanyAerosolTipTiltEngine::new(
            blake3_hash(b"HANY-UNIT-MAC-KEY"),
            blake3_hash(b"HANY-UNIT-TX-HGEI"),
            blake3_hash(b"HANY-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hany_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanyDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION,
            PROFILE_FAST_PIEZO_TIP_TILT_LOOP,
            PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanyAerosolTipTiltNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hany_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANY_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 354 HANY latch must succeed");
            assert_eq!(desc.magic, HANY_MAGIC);
            assert_eq!(desc.version, HANY_WIRE_VERSION);
            assert_eq!(desc.flags, HANY_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanyDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hany_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_hany_node(0, 1)]),
            Err(HanyError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[]),
            Err(HanyError::EmptyLidarNodeSet)
        ));

        let mut low_lock = vec![make_test_hany_node(0, 1), make_test_hany_node(1, 1)];
        low_lock[1].tip_tilt_residual_lock_ppm = MIN_HANY_TIP_TILT_LOCK_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FAST_PIEZO_TIP_TILT_LOOP, 1, &low_lock, 150_000),
            Err(HanyError::ThresholdBelowMinimum {
                index: 1,
                field: "tip_tilt_residual_lock_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hany_node(0, 1)];
        low_margin[0].lidar_calibrated_link_margin_db_x100 = MIN_HANY_LIDAR_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS,
                1,
                &low_margin,
                150_000
            ),
            Err(HanyError::ThresholdBelowMinimum {
                field: "lidar_calibrated_link_margin_db_x100",
                ..
            })
        ));

        let mut high_rate = vec![make_test_hany_node(0, 1)];
        high_rate[0].tip_tilt_actuator_rate_hz = 6_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS,
                1,
                &high_rate,
                150_000
            ),
            Err(HanyError::LidarOutOfBounds {
                field: "tip_tilt_actuator_rate_hz",
                ..
            })
        ));

        let good = vec![make_test_hany_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION,
                1,
                &good,
                MAX_HANY_LATENCY_NS + 1
            ),
            Err(HanyError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanyDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanyError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hany_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hany_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hany(&single),
            derive_merkle_root_hany(&single)
        );
        let five: Vec<HanyAerosolTipTiltNode> =
            (0..5).map(|idx| make_test_hany_node(idx, 3)).collect();
        let eight: Vec<HanyAerosolTipTiltNode> =
            (0..8).map(|idx| make_test_hany_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hany(&five);
        let r8 = derive_merkle_root_hany(&eight);
        assert_ne!(r5, derive_merkle_root_hany(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hany(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hany(&[]),
            blake3_hash(b"HANY-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hany_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hany_node(0, 1);
        n.tip_tilt_residual_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "tip_tilt_residual_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_hany_node(0, 1);
        n.aerosol_forward_scatter_suppression_ppm = MIN_HANY_AEROSOL_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanyError::ThresholdBelowMinimum {
                field: "aerosol_forward_scatter_suppression_ppm",
                ..
            })
        ));
        n.aerosol_forward_scatter_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "aerosol_forward_scatter_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_hany_node(0, 1);
        n.lidar_calibrated_link_margin_db_x100 = 6_301;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "lidar_calibrated_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hany_node(0, 1);
        n.strehl_tip_tilt_correction_ppm = MIN_HANY_STREHL_CORRECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanyError::ThresholdBelowMinimum {
                field: "strehl_tip_tilt_correction_ppm",
                ..
            })
        ));
        n.strehl_tip_tilt_correction_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "strehl_tip_tilt_correction_ppm",
                ..
            })
        ));

        let mut n = make_test_hany_node(0, 1);
        n.aerosol_optical_depth_x1000 = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanyError::LidarOutOfBounds {
                field: "aerosol_optical_depth_x1000",
                ..
            })
        ));
        n.aerosol_optical_depth_x1000 = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "aerosol_optical_depth_x1000",
                ..
            })
        ));

        let mut n = make_test_hany_node(0, 1);
        n.tip_tilt_actuator_rate_hz = 199;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TROPOSPHERIC_AEROSOL_MITIGATION, 1, &[n]),
            Err(HanyError::LidarOutOfBounds {
                field: "tip_tilt_actuator_rate_hz",
                ..
            })
        ));

        let nodes = vec![make_test_hany_node(0, 1), make_test_hany_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_FAST_PIEZO_TIP_TILT_LOOP, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANY");
        assert_eq!(wire[4], HANY_WIRE_VERSION);
        assert_eq!(wire[5], HANY_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_FAST_PIEZO_TIP_TILT_LOOP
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
        assert_eq!(&wire[112..144], &desc.lidar_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanyDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hany_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanyAerosolTipTiltNode {
            lidar_node_id: 1,
            tip_tilt_residual_lock_ppm: MIN_HANY_TIP_TILT_LOCK_PPM,
            aerosol_forward_scatter_suppression_ppm: MIN_HANY_AEROSOL_SUPPRESSION_PPM,
            lidar_calibrated_link_margin_db_x100: MIN_HANY_LIDAR_MARGIN_DB_X100,
            strehl_tip_tilt_correction_ppm: MIN_HANY_STREHL_CORRECTION_PPM,
            aerosol_optical_depth_x1000: 10,
            tip_tilt_actuator_rate_hz: 200,
            lidar_telemetry_digest: blake3_hash(b"MIN-LIDAR-TIP-TILT"),
        };
        let max_node = HanyAerosolTipTiltNode {
            lidar_node_id: 2,
            tip_tilt_residual_lock_ppm: 1_000_000,
            aerosol_forward_scatter_suppression_ppm: 1_000_000,
            lidar_calibrated_link_margin_db_x100: 6_300,
            strehl_tip_tilt_correction_ppm: 1_000_000,
            aerosol_optical_depth_x1000: 2_400,
            tip_tilt_actuator_rate_hz: 6_500,
            lidar_telemetry_digest: blake3_hash(b"MAX-LIDAR-TIP-TILT"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_STRATOSPHERIC_VOLCANIC_PLUME_BYPASS,
                1,
                &[min_node, max_node],
                MAX_HANY_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_tip_tilt_residual_lock_ppm, 997_500);
        assert_eq!(desc.mean_aerosol_forward_scatter_suppression_ppm, 998_000);
        assert_eq!(desc.mean_lidar_calibrated_link_margin_db_x100, 4_225);
        assert_eq!(desc.mean_strehl_tip_tilt_correction_ppm, 997_000);
        assert_eq!(desc.mean_aerosol_optical_depth_x1000, 1_205);
        assert_eq!(desc.mean_tip_tilt_actuator_rate_hz, 3_350);
        assert_eq!(desc.execution_latency_ns, MAX_HANY_LATENCY_NS);
    }
}
