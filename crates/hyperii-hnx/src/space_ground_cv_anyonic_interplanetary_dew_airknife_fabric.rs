#![forbid(unsafe_code)]

//! Stage 396 (`HAOT`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Ground-Terminal Nocturnal Dew-Point
//! Mirror Condensation & Dry-N2 Laminar Air-Knife Purge Optical Mesh Fabric (`ADR-627`,
//! `CONF-378`, Chapter 380).
//!
//! Enforces nocturnal dew suppression fidelity, air-knife laminar uniformity, purge optical
//! link margin, mirror surface Strehl cleanliness, dew-point superheat margin and air-knife
//! wavefront shear bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-HAOT-DEW-AIRKNIFE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 396 (`HAOT`).
pub const HAOT_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x54];
/// Wire protocol version for Stage 396 descriptors.
pub const HAOT_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaotDescriptor`].
pub const HAOT_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 396 descriptors.
pub const HAOT_FLAG_AIRKNIFE_LAMINAR: u8 = 0x01;
pub const HAOT_FLAG_MIRROR_DEW_MARGIN: u8 = 0x02;
pub const HAOT_FLAG_N2_PURGE_ACTIVE: u8 = 0x04;
pub const HAOT_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOT_DEFAULT_FLAGS: u8 = HAOT_FLAG_AIRKNIFE_LAMINAR
    | HAOT_FLAG_MIRROR_DEW_MARGIN
    | HAOT_FLAG_N2_PURGE_ACTIVE
    | HAOT_FLAG_PQ_AUTHENTICATED;

/// Supported nocturnal dew-point mirror condensation & dry-N2 air-knife purge profiles.
pub const PROFILE_DRY_N2_AIR_KNIFE_CURTAIN: u16 = 0x0201;
pub const PROFILE_CLOSED_LOOP_MIRROR_HEATER: u16 = 0x0202;
pub const PROFILE_CAPACITIVE_DEW_CELL_PREEMPT: u16 = 0x0203;

/// Maximum permitted dew-point purge fabric execution latency (10.00 ms).
pub const MAX_HAOT_LATENCY_NS: u64 = 10_000_000;
/// Minimum required dew suppression fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM: u32 = 995_000;
/// Minimum required dry-N2 air-knife laminar uniformity (0.996000 = 996,000 ppm).
pub const MIN_HAOT_AIRKNIFE_LAMINAR_UNIFORMITY_PPM: u32 = 996_000;
/// Minimum required purge optical link margin (33.50 dB = 3,350 x100).
pub const MIN_HAOT_PURGE_LINK_MARGIN_DB_X100: u32 = 3_350;
/// Minimum required mirror surface Strehl cleanliness (0.994000 = 994,000 ppm).
pub const MIN_HAOT_STREHL_SURFACE_CLEANLINESS_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 396 keyed MACs.
pub const HAOT_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOT-DEW-AIRKNIFE-V1";

/// Error variants surfaced by Stage 396 dew-point & air-knife purge engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaotError {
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
    EmptyDewNodeSet,
    DewOutOfBounds {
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

impl fmt::Display for HaotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOT descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOT magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOT wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid HAOT descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => {
                write!(f, "unknown HAOT air-knife purge profile: 0x{id:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAOT epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyDewNodeSet => {
                write!(f, "HAOT dew-point air-knife node batch cannot be empty")
            }
            Self::DewOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAOT node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAOT node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOT latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOT air-knife purge Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOT telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOT latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOT keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HaotError {}

/// Ground-terminal nocturnal dew-point & dry-N2 air-knife purge telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaotDewAirknifeNode {
    pub terminal_node_id: u32,
    pub dew_suppression_fidelity_ppm: u32,
    pub airknife_laminar_uniformity_ppm: u32,
    pub purge_link_margin_db_x100: u32,
    pub strehl_surface_cleanliness_ppm: u32,
    pub dew_point_margin_mk: u32,
    pub airknife_shear_turbulence_urad: u32,
    pub dew_telemetry_digest: [u8; 32],
}

impl HaotDewAirknifeNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf hash.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOTLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.dew_suppression_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.airknife_laminar_uniformity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.purge_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.strehl_surface_cleanliness_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.dew_point_margin_mk.to_le_bytes());
        buf[32..36].copy_from_slice(&self.airknife_shear_turbulence_urad.to_le_bytes());
        buf[36..68].copy_from_slice(&self.dew_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 396 (`HAOT`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaotDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dew_suppression_fidelity_ppm: u32,
    pub mean_airknife_laminar_uniformity_ppm: u32,
    pub mean_purge_link_margin_db_x100: u32,
    pub mean_strehl_surface_cleanliness_ppm: u32,
    pub mean_dew_point_margin_mk: u32,
    pub mean_airknife_shear_turbulence_urad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub dew_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaotDescriptor>() == HAOT_DESCRIPTOR_BYTES);

/// Validated dew-point & air-knife purge batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaotValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dew_suppression_fidelity_ppm: u32,
    pub mean_airknife_laminar_uniformity_ppm: u32,
    pub mean_purge_link_margin_db_x100: u32,
    pub mean_strehl_surface_cleanliness_ppm: u32,
    pub mean_dew_point_margin_mk: u32,
    pub mean_airknife_shear_turbulence_urad: u32,
    pub dew_merkle_root: [u8; 32],
}

/// Validates whether a Stage 396 dew-point air-knife purge profile identifier is supported.
#[must_use]
pub const fn is_valid_haot_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DRY_N2_AIR_KNIFE_CURTAIN
            | PROFILE_CLOSED_LOOP_MIRROR_HEATER
            | PROFILE_CAPACITIVE_DEW_CELL_PREEMPT
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over dew-purge nodes.
#[must_use]
pub fn derive_merkle_root_haot(nodes: &[HaotDewAirknifeNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOT-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaotDewAirknifeNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOT");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over dew-purge means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haot(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    dew_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOT-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(dew_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haot(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    dew_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOT-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(dew_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOT_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haot_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOT_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haot_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaotError> {
    if value > max_allowed {
        return Err(HaotError::DewOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaotError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_haot_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), HaotError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(HaotError::DewOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl HaotDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOT_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOT_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_dew_suppression_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_airknife_laminar_uniformity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_purge_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_strehl_surface_cleanliness_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_dew_point_margin_mk.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_airknife_shear_turbulence_urad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.dew_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 396 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaotDewAirknifeNode]>,
    ) -> Result<Self, HaotError> {
        if bytes.len() != HAOT_DESCRIPTOR_BYTES {
            return Err(HaotError::InvalidLength {
                expected: HAOT_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAOT_MAGIC {
            return Err(HaotError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != HAOT_WIRE_VERSION {
            return Err(HaotError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != HAOT_DEFAULT_FLAGS {
            return Err(HaotError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_haot_profile(profile_id) {
            return Err(HaotError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_nodes_count == 0 {
            return Err(HaotError::EmptyDewNodeSet);
        }

        let mean_dew_suppression_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_airknife_laminar_uniformity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_purge_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_strehl_surface_cleanliness_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_dew_point_margin_mk =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_airknife_shear_turbulence_urad =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAOT_LATENCY_NS {
            return Err(HaotError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOT_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut dew_merkle_root = [0u8; 32];
        dew_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_dew_suppression_fidelity_ppm,
            mean_airknife_laminar_uniformity_ppm,
            mean_purge_link_margin_db_x100,
            mean_strehl_surface_cleanliness_ppm,
            mean_dew_point_margin_mk,
            mean_airknife_shear_turbulence_urad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            dew_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_nodes_count as usize {
                return Err(HaotError::InvalidMerkleRoot);
            }
            if derive_merkle_root_haot(nodes) != desc.dew_merkle_root {
                return Err(HaotError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haot(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_dew_suppression_fidelity_ppm,
                desc.mean_airknife_laminar_uniformity_ppm,
                desc.mean_purge_link_margin_db_x100,
                desc.mean_strehl_surface_cleanliness_ppm,
                desc.mean_dew_point_margin_mk,
                desc.mean_airknife_shear_turbulence_urad,
            ],
            desc.execution_latency_ns,
            &desc.dew_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaotError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haot(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.dew_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaotError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haot_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaotError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 396 Ground-Terminal Dew-Point & Air-Knife Purge Fabric.
#[derive(Debug, Clone)]
pub struct HaotDewAirknifeEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaotDewAirknifeEngine {
    /// Initializes a new dew-point air-knife engine with genesis root `HAOT-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOT-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, dew-purge bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaotDewAirknifeNode],
    ) -> Result<HaotValidatedBatch, HaotError> {
        if !is_valid_haot_profile(profile_id) {
            return Err(HaotError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaotError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaotError::EmptyDewNodeSet);
        }

        let mut sum_dew: u64 = 0;
        let mut sum_laminar: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_strehl: u64 = 0;
        let mut sum_superheat: u64 = 0;
        let mut sum_shear: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haot_min_bound(
                index,
                "dew_suppression_fidelity_ppm",
                node.dew_suppression_fidelity_ppm,
                MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM,
                1_000_000,
            )?;
            check_haot_min_bound(
                index,
                "airknife_laminar_uniformity_ppm",
                node.airknife_laminar_uniformity_ppm,
                MIN_HAOT_AIRKNIFE_LAMINAR_UNIFORMITY_PPM,
                1_000_000,
            )?;
            check_haot_min_bound(
                index,
                "purge_link_margin_db_x100",
                node.purge_link_margin_db_x100,
                MIN_HAOT_PURGE_LINK_MARGIN_DB_X100,
                7_950,
            )?;
            check_haot_min_bound(
                index,
                "strehl_surface_cleanliness_ppm",
                node.strehl_surface_cleanliness_ppm,
                MIN_HAOT_STREHL_SURFACE_CLEANLINESS_PPM,
                1_000_000,
            )?;
            check_haot_range_bound(
                index,
                "dew_point_margin_mk",
                node.dew_point_margin_mk,
                800,
                12_500,
            )?;
            check_haot_range_bound(
                index,
                "airknife_shear_turbulence_urad",
                node.airknife_shear_turbulence_urad,
                4,
                380,
            )?;

            sum_dew += u64::from(node.dew_suppression_fidelity_ppm);
            sum_laminar += u64::from(node.airknife_laminar_uniformity_ppm);
            sum_margin += u64::from(node.purge_link_margin_db_x100);
            sum_strehl += u64::from(node.strehl_surface_cleanliness_ppm);
            sum_superheat += u64::from(node.dew_point_margin_mk);
            sum_shear += u64::from(node.airknife_shear_turbulence_urad);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_nodes_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let dew_merkle_root = derive_merkle_root_haot(nodes);

        Ok(HaotValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_dew_suppression_fidelity_ppm: (sum_dew / count_u64) as u32,
            mean_airknife_laminar_uniformity_ppm: (sum_laminar / count_u64) as u32,
            mean_purge_link_margin_db_x100: (sum_margin / count_u64) as u32,
            mean_strehl_surface_cleanliness_ppm: (sum_strehl / count_u64) as u32,
            mean_dew_point_margin_mk: (sum_superheat / count_u64) as u32,
            mean_airknife_shear_turbulence_urad: (sum_shear / count_u64) as u32,
            dew_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaotValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaotDescriptor, HaotError> {
        if execution_latency_ns > MAX_HAOT_LATENCY_NS {
            return Err(HaotError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOT_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haot(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_dew_suppression_fidelity_ppm,
                batch.mean_airknife_laminar_uniformity_ppm,
                batch.mean_purge_link_margin_db_x100,
                batch.mean_strehl_surface_cleanliness_ppm,
                batch.mean_dew_point_margin_mk,
                batch.mean_airknife_shear_turbulence_urad,
            ],
            execution_latency_ns,
            &batch.dew_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haot(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.dew_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaotDescriptor {
            magic: HAOT_MAGIC,
            version: HAOT_WIRE_VERSION,
            flags: HAOT_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_dew_suppression_fidelity_ppm: batch.mean_dew_suppression_fidelity_ppm,
            mean_airknife_laminar_uniformity_ppm: batch.mean_airknife_laminar_uniformity_ppm,
            mean_purge_link_margin_db_x100: batch.mean_purge_link_margin_db_x100,
            mean_strehl_surface_cleanliness_ppm: batch.mean_strehl_surface_cleanliness_ppm,
            mean_dew_point_margin_mk: batch.mean_dew_point_margin_mk,
            mean_airknife_shear_turbulence_urad: batch.mean_airknife_shear_turbulence_urad,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            dew_merkle_root: batch.dew_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haot_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &HaotDescriptor,
        nodes: &[HaotDewAirknifeNode],
    ) -> Result<[u8; HAOT_DESCRIPTOR_BYTES], HaotError> {
        if desc.epoch <= self.last_epoch {
            return Err(HaotError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(HaotError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            HaotDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically and returns the descriptor and wire frame.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaotDewAirknifeNode],
        execution_latency_ns: u64,
    ) -> Result<(HaotDescriptor, [u8; HAOT_DESCRIPTOR_BYTES]), HaotError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`HaotDewAirknifeNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_haot_node(index: u32, epoch: u32) -> HaotDewAirknifeNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"HAOT-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    HaotDewAirknifeNode {
        terminal_node_id: 39_600 + i,
        dew_suppression_fidelity_ppm: 997_520 + (i * 19 + e * 7) % 2_280,
        airknife_laminar_uniformity_ppm: 998_140 + (i * 17 + e * 5) % 1_660,
        purge_link_margin_db_x100: 4_410 + (i * 49 + e * 23) % 1_920,
        strehl_surface_cleanliness_ppm: 996_720 + (i * 23 + e * 11) % 2_980,
        dew_point_margin_mk: 1_450 + (i * 61 + e * 29) % 4_800,
        airknife_shear_turbulence_urad: 16 + (i * 31 + e * 17) % 190,
        dew_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaotDewAirknifeEngine {
        HaotDewAirknifeEngine::new(
            blake3_hash(b"HAOT-UNIT-MAC-KEY"),
            blake3_hash(b"HAOT-UNIT-TX-HGEI"),
            blake3_hash(b"HAOT-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haot_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<HaotDescriptor>(), 240);
        assert!(is_valid_haot_profile(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN));
        assert!(is_valid_haot_profile(PROFILE_CLOSED_LOOP_MIRROR_HEATER));
        assert!(is_valid_haot_profile(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT));
        assert!(!is_valid_haot_profile(0x0299));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_DRY_N2_AIR_KNIFE_CURTAIN,
            PROFILE_CLOSED_LOOP_MIRROR_HEATER,
            PROFILE_CAPACITIVE_DEW_CELL_PREEMPT,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaotDewAirknifeNode> =
                (0..6).map(|i| make_test_haot_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 230_000 + (idx as u64 * 10_000))
                .expect("valid profile latch must succeed");
            assert_eq!(wire.len(), HAOT_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, HAOT_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                HaotDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized HAOT descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn haot_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<HaotDewAirknifeNode> =
            (0..4).map(|i| make_test_haot_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x02FF, 1, &valid_nodes, 160_000),
            Err(HaotError::UnknownProfile(0x02FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &[], 160_000),
            Err(HaotError::EmptyDewNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_DRY_N2_AIR_KNIFE_CURTAIN,
                1,
                &valid_nodes,
                MAX_HAOT_LATENCY_NS + 1,
            ),
            Err(HaotError::LatencySloExceeded {
                latency_ns: MAX_HAOT_LATENCY_NS + 1,
                max_ns: MAX_HAOT_LATENCY_NS,
            })
        );

        let mut low_dew = valid_nodes.clone();
        low_dew[1].dew_suppression_fidelity_ppm = MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &low_dew, 160_000),
            Err(HaotError::ThresholdBelowMinimum {
                index: 1,
                field: "dew_suppression_fidelity_ppm",
                value: MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM - 1,
                minimum: MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM,
            })
        );

        let mut high_margin = valid_nodes.clone();
        high_margin[2].dew_point_margin_mk = 12_501;
        assert_eq!(
            engine.execute_and_latch(PROFILE_CLOSED_LOOP_MIRROR_HEATER, 1, &high_margin, 160_000),
            Err(HaotError::DewOutOfBounds {
                index: 2,
                field: "dew_point_margin_mk",
                value: 12_501,
            })
        );

        let mut low_shear = valid_nodes;
        low_shear[0].airknife_shear_turbulence_urad = 3;
        assert_eq!(
            engine.execute_and_latch(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, 1, &low_shear, 160_000),
            Err(HaotError::DewOutOfBounds {
                index: 0,
                field: "airknife_shear_turbulence_urad",
                value: 3,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn haot_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_haot(&[]);
        assert_eq!(empty_root, blake3_hash(b"HAOT-EMPTY-MERKLE"));

        let single: Vec<HaotDewAirknifeNode> = vec![make_test_haot_node(0, 1)];
        let single_root = derive_merkle_root_haot(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<HaotDewAirknifeNode> = (0..5).map(|i| make_test_haot_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_haot(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_haot(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_haot(&odd5_rev));

        let even8: Vec<HaotDewAirknifeNode> = (0..8).map(|i| make_test_haot_node(i, 3)).collect();
        let even8_root = derive_merkle_root_haot(&even8);
        assert_eq!(even8_root, derive_merkle_root_haot(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn haot_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<HaotDewAirknifeNode> = (0..3).map(|i| make_test_haot_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].dew_suppression_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "dew_suppression_fidelity_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].airknife_laminar_uniformity_ppm = MIN_HAOT_AIRKNIFE_LAMINAR_UNIFORMITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::ThresholdBelowMinimum {
                field: "airknife_laminar_uniformity_ppm",
                ..
            })
        ));
        bad[0].airknife_laminar_uniformity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "airknife_laminar_uniformity_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].purge_link_margin_db_x100 = MIN_HAOT_PURGE_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::ThresholdBelowMinimum {
                field: "purge_link_margin_db_x100",
                ..
            })
        ));
        bad[0].purge_link_margin_db_x100 = 7_951;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "purge_link_margin_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].strehl_surface_cleanliness_ppm = MIN_HAOT_STREHL_SURFACE_CLEANLINESS_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::ThresholdBelowMinimum {
                field: "strehl_surface_cleanliness_ppm",
                ..
            })
        ));
        bad[0].strehl_surface_cleanliness_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "strehl_surface_cleanliness_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].dew_point_margin_mk = 799;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "dew_point_margin_mk",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].airknife_shear_turbulence_urad = 381;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DRY_N2_AIR_KNIFE_CURTAIN, 1, &bad),
            Err(HaotError::DewOutOfBounds {
                field: "airknife_shear_turbulence_urad",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CAPACITIVE_DEW_CELL_PREEMPT, 4, &valid, 250_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &HAOT_MAGIC);
        assert_eq!(wire[4], HAOT_WIRE_VERSION);
        assert_eq!(wire[5], HAOT_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CAPACITIVE_DEW_CELL_PREEMPT
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            4
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().expect("8-byte latency")),
            desc.execution_latency_ns
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.dew_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            HaotDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn haot_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = HaotDewAirknifeNode {
            terminal_node_id: 1,
            dew_suppression_fidelity_ppm: MIN_HAOT_DEW_SUPPRESSION_FIDELITY_PPM,
            airknife_laminar_uniformity_ppm: MIN_HAOT_AIRKNIFE_LAMINAR_UNIFORMITY_PPM,
            purge_link_margin_db_x100: MIN_HAOT_PURGE_LINK_MARGIN_DB_X100,
            strehl_surface_cleanliness_ppm: MIN_HAOT_STREHL_SURFACE_CLEANLINESS_PPM,
            dew_point_margin_mk: 800,
            airknife_shear_turbulence_urad: 4,
            dew_telemetry_digest: blake3_hash(b"HAOT-MIN-BOUNDARY"),
        };
        let max_node = HaotDewAirknifeNode {
            terminal_node_id: 2,
            dew_suppression_fidelity_ppm: 1_000_000,
            airknife_laminar_uniformity_ppm: 1_000_000,
            purge_link_margin_db_x100: 7_950,
            strehl_surface_cleanliness_ppm: 1_000_000,
            dew_point_margin_mk: 12_500,
            airknife_shear_turbulence_urad: 380,
            dew_telemetry_digest: blake3_hash(b"HAOT-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_CLOSED_LOOP_MIRROR_HEATER,
                1,
                &nodes,
                MAX_HAOT_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_dew_suppression_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_airknife_laminar_uniformity_ppm, 998_000);
        assert_eq!(desc.mean_purge_link_margin_db_x100, 5_650);
        assert_eq!(desc.mean_strehl_surface_cleanliness_ppm, 997_000);
        assert_eq!(desc.mean_dew_point_margin_mk, 6_650);
        assert_eq!(desc.mean_airknife_shear_turbulence_urad, 192);
        assert_eq!(desc.execution_latency_ns, MAX_HAOT_LATENCY_NS);

        assert_eq!(
            HaotDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
