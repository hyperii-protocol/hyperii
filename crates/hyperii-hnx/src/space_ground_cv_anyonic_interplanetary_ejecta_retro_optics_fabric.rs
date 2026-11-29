#![forbid(unsafe_code)]

//! Stage 352 (`HANX`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Lunar-Ejecta Dust Plume Optical Extinction
//! & Retro-Reflector Calibration Mesh Fabric (`ADR-583`, `CONF-334`, Chapter 336).
//!
//! Enforces lunar-lander ejecta optical transmittance stability, corner-cube retro-reflector
//! calibration precision, scatter link margins, electrostatic dust repulsion, plume column
//! bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated with
//! keyed BLAKE3 MACs under `HYPERII-V3-HANX-EJECTA-RETRO-OPTICS-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 352 (`HANX`).
pub const HANX_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x58];
/// Wire protocol version for Stage 352 descriptors.
pub const HANX_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanxDescriptor`].
pub const HANX_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 352 descriptors.
pub const HANX_FLAG_EJECTA_EXTINCTION_GUARDED: u8 = 0x01;
pub const HANX_FLAG_RETRO_ARRAY_CALIBRATED: u8 = 0x02;
pub const HANX_FLAG_SCATTER_COMPENSATED: u8 = 0x04;
pub const HANX_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANX_DEFAULT_FLAGS: u8 = HANX_FLAG_EJECTA_EXTINCTION_GUARDED
    | HANX_FLAG_RETRO_ARRAY_CALIBRATED
    | HANX_FLAG_SCATTER_COMPENSATED
    | HANX_FLAG_PQ_AUTHENTICATED;

/// Supported lunar-ejecta plume extinction & retro-reflector calibration profiles.
pub const PROFILE_LUNAR_LANDER_EJECTA_MITIGATION: u16 = 0x0201;
pub const PROFILE_CORNER_CUBE_RETRO_CALIBRATION: u16 = 0x0202;
pub const PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL: u16 = 0x0203;

/// Maximum permitted ejecta retro-optics engine execution latency (10.00 ms).
pub const MAX_HANX_LATENCY_NS: u64 = 10_000_000;
/// Minimum required plume optical transmittance stability (0.995000 = 995,000 ppm).
pub const MIN_HANX_PLUME_TRANSMITTANCE_PPM: u32 = 995_000;
/// Minimum required retro-reflector pointing calibration fidelity (0.996000 = 996,000 ppm).
pub const MIN_HANX_RETRO_CALIBRATION_PPM: u32 = 996_000;
/// Minimum required ejecta scatter optical link margin (20.50 dB = 2,050 x100).
pub const MIN_HANX_SCATTER_MARGIN_DB_X100: u32 = 2_050;
/// Minimum required electrostatic dust-repulsion efficiency (0.994000 = 994,000 ppm).
pub const MIN_HANX_DUST_REPULSION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 352 keyed MACs.
pub const HANX_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANX-EJECTA-RETRO-OPTICS-V1";

/// Error variants surfaced by Stage 352 lunar-ejecta & retro-reflector optical engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanxError {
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
    EmptyEjectaNodeSet,
    RetroOutOfBounds {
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

impl fmt::Display for HanxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANX descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HANX magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANX wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANX flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HANX profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HANX non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyEjectaNodeSet => {
                write!(f, "HANX ejecta retro-node slice must not be empty")
            }
            Self::RetroOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HANX retro node {index} field `{field}` out of bounds: {value}"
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
                    "HANX retro node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANX latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANX retro Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANX telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANX latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANX keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HanxError {}

/// Single lunar-ejecta plume extinction & retro-reflector telemetry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanxEjectaRetroNode {
    pub retro_node_id: u32,
    pub plume_transmittance_stability_ppm: u32,
    pub retro_pointing_calibration_ppm: u32,
    pub ejecta_scatter_margin_db_x100: u32,
    pub dust_electrostatic_repulsion_ppm: u32,
    pub plume_column_density_ug_m2: u32,
    pub retro_return_delay_ps: u32,
    pub ejecta_telemetry_digest: [u8; 32],
}

impl HanxEjectaRetroNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANXLEAF");
        buf[8..12].copy_from_slice(&self.retro_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.plume_transmittance_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.retro_pointing_calibration_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.ejecta_scatter_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dust_electrostatic_repulsion_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.plume_column_density_ug_m2.to_le_bytes());
        buf[32..36].copy_from_slice(&self.retro_return_delay_ps.to_le_bytes());
        buf[36..68].copy_from_slice(&self.ejecta_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 352 (`HANX`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanxDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plume_transmittance_stability_ppm: u32,
    pub mean_retro_pointing_calibration_ppm: u32,
    pub mean_ejecta_scatter_margin_db_x100: u32,
    pub mean_dust_electrostatic_repulsion_ppm: u32,
    pub mean_plume_column_density_ug_m2: u32,
    pub mean_retro_return_delay_ps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub retro_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanxDescriptor>() == HANX_DESCRIPTOR_BYTES);

/// Validated lunar-ejecta & retro-reflector batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanxValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plume_transmittance_stability_ppm: u32,
    pub mean_retro_pointing_calibration_ppm: u32,
    pub mean_ejecta_scatter_margin_db_x100: u32,
    pub mean_dust_electrostatic_repulsion_ppm: u32,
    pub mean_plume_column_density_ug_m2: u32,
    pub mean_retro_return_delay_ps: u32,
    pub retro_merkle_root: [u8; 32],
}

/// Validates whether a Stage 352 ejecta retro-optics profile identifier is supported.
#[must_use]
pub const fn is_valid_hanx_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_LUNAR_LANDER_EJECTA_MITIGATION
            | PROFILE_CORNER_CUBE_RETRO_CALIBRATION
            | PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over retro-optics nodes.
#[must_use]
pub fn derive_merkle_root_hanx(nodes: &[HanxEjectaRetroNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANX-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanxEjectaRetroNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANX");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over ejecta retro-optics means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanx(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    retro_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANX-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(retro_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanx(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    retro_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANX-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(retro_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANX_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanx_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANX_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanx_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanxError> {
    if value > max_allowed {
        return Err(HanxError::RetroOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanxError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanxDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANX_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANX_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_plume_transmittance_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_retro_pointing_calibration_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_ejecta_scatter_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dust_electrostatic_repulsion_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_plume_column_density_ug_m2.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_retro_return_delay_ps.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.retro_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanxError> {
        if bytes.len() != HANX_DESCRIPTOR_BYTES {
            return Err(HanxError::InvalidLength {
                expected: HANX_DESCRIPTOR_BYTES,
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
        let mean_plume_transmittance_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_retro_pointing_calibration_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_ejecta_scatter_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dust_electrostatic_repulsion_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_plume_column_density_ug_m2 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_retro_return_delay_ps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut retro_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        retro_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_plume_transmittance_stability_ppm,
            mean_retro_pointing_calibration_ppm,
            mean_ejecta_scatter_margin_db_x100,
            mean_dust_electrostatic_repulsion_ppm,
            mean_plume_column_density_ug_m2,
            mean_retro_return_delay_ps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            retro_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 352 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanxEjectaRetroNode]>,
    ) -> Result<Self, HanxError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANX_MAGIC {
            return Err(HanxError::InvalidMagic(desc.magic));
        }
        if desc.version != HANX_WIRE_VERSION {
            return Err(HanxError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANX_DEFAULT_FLAGS {
            return Err(HanxError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanx_profile(desc.profile_id) {
            return Err(HanxError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HanxError::EmptyEjectaNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANX_LATENCY_NS {
            return Err(HanxError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANX_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HanxError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanx(nodes);
            if desc.retro_merkle_root != expected_merkle {
                return Err(HanxError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanx(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_plume_transmittance_stability_ppm,
                desc.mean_retro_pointing_calibration_ppm,
                desc.mean_ejecta_scatter_margin_db_x100,
                desc.mean_dust_electrostatic_repulsion_ppm,
                desc.mean_plume_column_density_ug_m2,
                desc.mean_retro_return_delay_ps,
            ],
            desc.execution_latency_ns,
            &desc.retro_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanxError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanx(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.retro_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanxError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanx_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanxError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 352 Ejecta Dust Plume & Retro-Reflector Fabric.
#[derive(Debug, Clone)]
pub struct HanxEjectaRetroEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanxEjectaRetroEngine {
    /// Initializes a new lunar-ejecta & retro-reflector engine with genesis root `HANX-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANX-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, ejecta bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanxEjectaRetroNode],
    ) -> Result<HanxValidatedBatch, HanxError> {
        if !is_valid_hanx_profile(profile_id) {
            return Err(HanxError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanxError::EmptyEjectaNodeSet);
        }

        let mut sum_trans: u64 = 0;
        let mut sum_calib: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_repul: u64 = 0;
        let mut sum_plume: u64 = 0;
        let mut sum_delay: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanx_threshold_bound(
                index,
                "plume_transmittance_stability_ppm",
                node.plume_transmittance_stability_ppm,
                MIN_HANX_PLUME_TRANSMITTANCE_PPM,
                1_000_000,
            )?;
            check_hanx_threshold_bound(
                index,
                "retro_pointing_calibration_ppm",
                node.retro_pointing_calibration_ppm,
                MIN_HANX_RETRO_CALIBRATION_PPM,
                1_000_000,
            )?;
            check_hanx_threshold_bound(
                index,
                "ejecta_scatter_margin_db_x100",
                node.ejecta_scatter_margin_db_x100,
                MIN_HANX_SCATTER_MARGIN_DB_X100,
                6_000,
            )?;
            check_hanx_threshold_bound(
                index,
                "dust_electrostatic_repulsion_ppm",
                node.dust_electrostatic_repulsion_ppm,
                MIN_HANX_DUST_REPULSION_PPM,
                1_000_000,
            )?;
            if !(5..=3_600).contains(&node.plume_column_density_ug_m2) {
                return Err(HanxError::RetroOutOfBounds {
                    index,
                    field: "plume_column_density_ug_m2",
                    value: node.plume_column_density_ug_m2,
                });
            }
            if !(40..=2_800).contains(&node.retro_return_delay_ps) {
                return Err(HanxError::RetroOutOfBounds {
                    index,
                    field: "retro_return_delay_ps",
                    value: node.retro_return_delay_ps,
                });
            }

            sum_trans += u64::from(node.plume_transmittance_stability_ppm);
            sum_calib += u64::from(node.retro_pointing_calibration_ppm);
            sum_margin += u64::from(node.ejecta_scatter_margin_db_x100);
            sum_repul += u64::from(node.dust_electrostatic_repulsion_ppm);
            sum_plume += u64::from(node.plume_column_density_ug_m2);
            sum_delay += u64::from(node.retro_return_delay_ps);
        }

        let count = nodes.len() as u64;
        Ok(HanxValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_plume_transmittance_stability_ppm: (sum_trans / count) as u32,
            mean_retro_pointing_calibration_ppm: (sum_calib / count) as u32,
            mean_ejecta_scatter_margin_db_x100: (sum_margin / count) as u32,
            mean_dust_electrostatic_repulsion_ppm: (sum_repul / count) as u32,
            mean_plume_column_density_ug_m2: (sum_plume / count) as u32,
            mean_retro_return_delay_ps: (sum_delay / count) as u32,
            retro_merkle_root: derive_merkle_root_hanx(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanxDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanxValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanxDescriptor, HanxError> {
        if execution_latency_ns > MAX_HANX_LATENCY_NS {
            return Err(HanxError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANX_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanx(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_plume_transmittance_stability_ppm,
                batch.mean_retro_pointing_calibration_ppm,
                batch.mean_ejecta_scatter_margin_db_x100,
                batch.mean_dust_electrostatic_repulsion_ppm,
                batch.mean_plume_column_density_ug_m2,
                batch.mean_retro_return_delay_ps,
            ],
            execution_latency_ns,
            &batch.retro_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanx(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.retro_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanxDescriptor {
            magic: HANX_MAGIC,
            version: HANX_WIRE_VERSION,
            flags: HANX_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_plume_transmittance_stability_ppm: batch.mean_plume_transmittance_stability_ppm,
            mean_retro_pointing_calibration_ppm: batch.mean_retro_pointing_calibration_ppm,
            mean_ejecta_scatter_margin_db_x100: batch.mean_ejecta_scatter_margin_db_x100,
            mean_dust_electrostatic_repulsion_ppm: batch.mean_dust_electrostatic_repulsion_ppm,
            mean_plume_column_density_ug_m2: batch.mean_plume_column_density_ug_m2,
            mean_retro_return_delay_ps: batch.mean_retro_return_delay_ps,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            retro_merkle_root: batch.retro_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanx_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanxDescriptor,
        nodes: &[HanxEjectaRetroNode],
    ) -> Result<[u8; HANX_DESCRIPTOR_BYTES], HanxError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanxDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanxEjectaRetroNode],
        execution_latency_ns: u64,
    ) -> Result<(HanxDescriptor, [u8; HANX_DESCRIPTOR_BYTES]), HanxError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an ejecta retro-optics node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanx_node(index: u32, epoch: u32) -> HanxEjectaRetroNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANXNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanxEjectaRetroNode {
        retro_node_id: index + 1,
        plume_transmittance_stability_ppm: 997_450 + (index * 19 + epoch * 7) % 2_350,
        retro_pointing_calibration_ppm: 998_150 + (index * 17 + epoch * 5) % 1_700,
        ejecta_scatter_margin_db_x100: 2_760 + (index * 57 + epoch * 23) % 1_500,
        dust_electrostatic_repulsion_ppm: 996_800 + (index * 23 + epoch * 11) % 2_950,
        plume_column_density_ug_m2: 240 + (index * 85 + epoch * 35) % 1_650,
        retro_return_delay_ps: 310 + (index * 75 + epoch * 25) % 1_150,
        ejecta_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanxEjectaRetroEngine {
        HanxEjectaRetroEngine::new(
            blake3_hash(b"HANX-UNIT-MAC-KEY"),
            blake3_hash(b"HANX-UNIT-TX-HGEI"),
            blake3_hash(b"HANX-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanx_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanxDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_LUNAR_LANDER_EJECTA_MITIGATION,
            PROFILE_CORNER_CUBE_RETRO_CALIBRATION,
            PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanxEjectaRetroNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanx_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANX_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 352 HANX latch must succeed");
            assert_eq!(desc.magic, HANX_MAGIC);
            assert_eq!(desc.version, HANX_WIRE_VERSION);
            assert_eq!(desc.flags, HANX_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanxDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanx_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_hanx_node(0, 1)]),
            Err(HanxError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[]),
            Err(HanxError::EmptyEjectaNodeSet)
        ));

        let mut low_trans = vec![make_test_hanx_node(0, 1), make_test_hanx_node(1, 1)];
        low_trans[1].plume_transmittance_stability_ppm = MIN_HANX_PLUME_TRANSMITTANCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CORNER_CUBE_RETRO_CALIBRATION,
                1,
                &low_trans,
                150_000
            ),
            Err(HanxError::ThresholdBelowMinimum {
                index: 1,
                field: "plume_transmittance_stability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanx_node(0, 1)];
        low_margin[0].ejecta_scatter_margin_db_x100 = MIN_HANX_SCATTER_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL,
                1,
                &low_margin,
                150_000
            ),
            Err(HanxError::ThresholdBelowMinimum {
                field: "ejecta_scatter_margin_db_x100",
                ..
            })
        ));

        let mut high_delay = vec![make_test_hanx_node(0, 1)];
        high_delay[0].retro_return_delay_ps = 2_801;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL,
                1,
                &high_delay,
                150_000
            ),
            Err(HanxError::RetroOutOfBounds {
                field: "retro_return_delay_ps",
                ..
            })
        ));

        let good = vec![make_test_hanx_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LUNAR_LANDER_EJECTA_MITIGATION,
                1,
                &good,
                MAX_HANX_LATENCY_NS + 1
            ),
            Err(HanxError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanxDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanxError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanx_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanx_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanx(&single),
            derive_merkle_root_hanx(&single)
        );
        let five: Vec<HanxEjectaRetroNode> =
            (0..5).map(|idx| make_test_hanx_node(idx, 3)).collect();
        let eight: Vec<HanxEjectaRetroNode> =
            (0..8).map(|idx| make_test_hanx_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanx(&five);
        let r8 = derive_merkle_root_hanx(&eight);
        assert_ne!(r5, derive_merkle_root_hanx(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanx(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanx(&[]),
            blake3_hash(b"HANX-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanx_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanx_node(0, 1);
        n.plume_transmittance_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "plume_transmittance_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanx_node(0, 1);
        n.retro_pointing_calibration_ppm = MIN_HANX_RETRO_CALIBRATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LUNAR_LANDER_EJECTA_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanxError::ThresholdBelowMinimum {
                field: "retro_pointing_calibration_ppm",
                ..
            })
        ));
        n.retro_pointing_calibration_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "retro_pointing_calibration_ppm",
                ..
            })
        ));

        let mut n = make_test_hanx_node(0, 1);
        n.ejecta_scatter_margin_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "ejecta_scatter_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanx_node(0, 1);
        n.dust_electrostatic_repulsion_ppm = MIN_HANX_DUST_REPULSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LUNAR_LANDER_EJECTA_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanxError::ThresholdBelowMinimum {
                field: "dust_electrostatic_repulsion_ppm",
                ..
            })
        ));
        n.dust_electrostatic_repulsion_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "dust_electrostatic_repulsion_ppm",
                ..
            })
        ));

        let mut n = make_test_hanx_node(0, 1);
        n.plume_column_density_ug_m2 = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LUNAR_LANDER_EJECTA_MITIGATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanxError::RetroOutOfBounds {
                field: "plume_column_density_ug_m2",
                ..
            })
        ));
        n.plume_column_density_ug_m2 = 3_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "plume_column_density_ug_m2",
                ..
            })
        ));

        let mut n = make_test_hanx_node(0, 1);
        n.retro_return_delay_ps = 39;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LUNAR_LANDER_EJECTA_MITIGATION, 1, &[n]),
            Err(HanxError::RetroOutOfBounds {
                field: "retro_return_delay_ps",
                ..
            })
        ));

        let nodes = vec![make_test_hanx_node(0, 1), make_test_hanx_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CORNER_CUBE_RETRO_CALIBRATION, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANX");
        assert_eq!(wire[4], HANX_WIRE_VERSION);
        assert_eq!(wire[5], HANX_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CORNER_CUBE_RETRO_CALIBRATION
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
        assert_eq!(&wire[112..144], &desc.retro_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanxDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanx_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanxEjectaRetroNode {
            retro_node_id: 1,
            plume_transmittance_stability_ppm: MIN_HANX_PLUME_TRANSMITTANCE_PPM,
            retro_pointing_calibration_ppm: MIN_HANX_RETRO_CALIBRATION_PPM,
            ejecta_scatter_margin_db_x100: MIN_HANX_SCATTER_MARGIN_DB_X100,
            dust_electrostatic_repulsion_ppm: MIN_HANX_DUST_REPULSION_PPM,
            plume_column_density_ug_m2: 5,
            retro_return_delay_ps: 40,
            ejecta_telemetry_digest: blake3_hash(b"MIN-EJECTA-RETRO"),
        };
        let max_node = HanxEjectaRetroNode {
            retro_node_id: 2,
            plume_transmittance_stability_ppm: 1_000_000,
            retro_pointing_calibration_ppm: 1_000_000,
            ejecta_scatter_margin_db_x100: 6_000,
            dust_electrostatic_repulsion_ppm: 1_000_000,
            plume_column_density_ug_m2: 3_600,
            retro_return_delay_ps: 2_800,
            ejecta_telemetry_digest: blake3_hash(b"MAX-EJECTA-RETRO"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_REGOLITH_PLUME_BACKSCATTER_NULL,
                1,
                &[min_node, max_node],
                MAX_HANX_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_plume_transmittance_stability_ppm, 997_500);
        assert_eq!(desc.mean_retro_pointing_calibration_ppm, 998_000);
        assert_eq!(desc.mean_ejecta_scatter_margin_db_x100, 4_025);
        assert_eq!(desc.mean_dust_electrostatic_repulsion_ppm, 997_000);
        assert_eq!(desc.mean_plume_column_density_ug_m2, 1_802);
        assert_eq!(desc.mean_retro_return_delay_ps, 1_420);
        assert_eq!(desc.execution_latency_ns, MAX_HANX_LATENCY_NS);
    }
}
