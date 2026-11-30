#![forbid(unsafe_code)]

//! Stage 360 (`HAOB`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Planetary Dust-Storm LWIR Dual-Band
//! Optical Bridge Fabric (`ADR-591`, `CONF-342`, Chapter 344).
//!
//! Enforces dust-storm LWIR penetration ratio, dual-band phase coherence, LWIR optical
//! link margin, forward-scatter suppression, dust optical depth bounds, and `< 10.00 ms`
//! SLO gates over canonical 240-byte wire frames authenticated with keyed BLAKE3 MACs
//! under `HYPERII-V3-HAOB-DUST-LWIR-BRIDGE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 360 (`HAOB`).
pub const HAOB_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x42];
/// Wire protocol version for Stage 360 descriptors.
pub const HAOB_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaobDescriptor`].
pub const HAOB_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 360 descriptors.
pub const HAOB_FLAG_LWIR_CARRIER_LOCKED: u8 = 0x01;
pub const HAOB_FLAG_DUST_SCATTER_COMPENSATED: u8 = 0x02;
pub const HAOB_FLAG_DUAL_BAND_BRIDGED: u8 = 0x04;
pub const HAOB_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOB_DEFAULT_FLAGS: u8 = HAOB_FLAG_LWIR_CARRIER_LOCKED
    | HAOB_FLAG_DUST_SCATTER_COMPENSATED
    | HAOB_FLAG_DUAL_BAND_BRIDGED
    | HAOB_FLAG_PQ_AUTHENTICATED;

/// Supported planetary dust-storm LWIR dual-band optical bridge profiles.
pub const PROFILE_QUANTUM_CASCADE_LWIR_10_6UM: u16 = 0x0201;
pub const PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP: u16 = 0x0202;
pub const PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER: u16 = 0x0203;

/// Maximum permitted dust-storm LWIR bridge engine execution latency (10.00 ms).
pub const MAX_HAOB_LATENCY_NS: u64 = 10_000_000;
/// Minimum required dust-storm LWIR penetration ratio (0.995000 = 995,000 ppm).
pub const MIN_HAOB_DUST_PENETRATION_PPM: u32 = 995_000;
/// Minimum required dual-band coherent phase lock (0.996000 = 996,000 ppm).
pub const MIN_HAOB_DUAL_BAND_COHERENCE_PPM: u32 = 996_000;
/// Minimum required LWIR optical link margin (23.50 dB = 2,350 x100).
pub const MIN_HAOB_LWIR_LINK_MARGIN_DB_X100: u32 = 2_350;
/// Minimum required regolith forward-scatter suppression (0.994000 = 994,000 ppm).
pub const MIN_HAOB_FORWARD_SCATTER_SUPPRESSION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 360 keyed MACs.
pub const HAOB_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOB-DUST-LWIR-BRIDGE-V1";

/// Error variants surfaced by Stage 360 planetary dust-storm LWIR bridge engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaobError {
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
    EmptyDustBridgeNodeSet,
    DustBridgeOutOfBounds {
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

impl fmt::Display for HaobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOB descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOB magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOB wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOB flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOB profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOB non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyDustBridgeNodeSet => {
                write!(f, "HAOB dust-bridge node slice must not be empty")
            }
            Self::DustBridgeOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOB dust-bridge node {index} field `{field}` out of bounds: {value}"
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
                    "HAOB dust-bridge node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOB latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOB bridge Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOB telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOB latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOB keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaobError {}

/// Single planetary dust-storm LWIR dual-band bridge telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaobDustLwirBridgeNode {
    pub bridge_node_id: u32,
    pub dust_penetration_ppm: u32,
    pub dual_band_coherence_ppm: u32,
    pub lwir_link_margin_db_x100: u32,
    pub forward_scatter_suppression_ppm: u32,
    pub dust_optical_tau_x100: u32,
    pub lwir_wavelength_nm: u32,
    pub bridge_telemetry_digest: [u8; 32],
}

impl HaobDustLwirBridgeNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOBLEAF");
        buf[8..12].copy_from_slice(&self.bridge_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.dust_penetration_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.dual_band_coherence_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.lwir_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.forward_scatter_suppression_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.dust_optical_tau_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.lwir_wavelength_nm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.bridge_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 360 (`HAOB`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaobDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dust_penetration_ppm: u32,
    pub mean_dual_band_coherence_ppm: u32,
    pub mean_lwir_link_margin_db_x100: u32,
    pub mean_forward_scatter_suppression_ppm: u32,
    pub mean_dust_optical_tau_x100: u32,
    pub mean_lwir_wavelength_nm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub bridge_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaobDescriptor>() == HAOB_DESCRIPTOR_BYTES);

/// Validated dust-storm LWIR dual-band bridge batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaobValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dust_penetration_ppm: u32,
    pub mean_dual_band_coherence_ppm: u32,
    pub mean_lwir_link_margin_db_x100: u32,
    pub mean_forward_scatter_suppression_ppm: u32,
    pub mean_dust_optical_tau_x100: u32,
    pub mean_lwir_wavelength_nm: u32,
    pub bridge_merkle_root: [u8; 32],
}

/// Validates whether a Stage 360 dust-storm LWIR bridge profile identifier is supported.
#[must_use]
pub const fn is_valid_haob_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_QUANTUM_CASCADE_LWIR_10_6UM
            | PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP
            | PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over bridge nodes.
#[must_use]
pub fn derive_merkle_root_haob(nodes: &[HaobDustLwirBridgeNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOB-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaobDustLwirBridgeNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOB");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over dust-bridge means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haob(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    bridge_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOB-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(bridge_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haob(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    bridge_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOB-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(bridge_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOB_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haob_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOB_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haob_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaobError> {
    if value > max_allowed {
        return Err(HaobError::DustBridgeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaobError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaobDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOB_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOB_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_dust_penetration_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_dual_band_coherence_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_lwir_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_forward_scatter_suppression_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_dust_optical_tau_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_lwir_wavelength_nm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.bridge_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaobError> {
        if bytes.len() != HAOB_DESCRIPTOR_BYTES {
            return Err(HaobError::InvalidLength {
                expected: HAOB_DESCRIPTOR_BYTES,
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
        let mean_dust_penetration_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_dual_band_coherence_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_lwir_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_forward_scatter_suppression_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_dust_optical_tau_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_lwir_wavelength_nm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut bridge_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        bridge_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_dust_penetration_ppm,
            mean_dual_band_coherence_ppm,
            mean_lwir_link_margin_db_x100,
            mean_forward_scatter_suppression_ppm,
            mean_dust_optical_tau_x100,
            mean_lwir_wavelength_nm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            bridge_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 360 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaobDustLwirBridgeNode]>,
    ) -> Result<Self, HaobError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOB_MAGIC {
            return Err(HaobError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOB_WIRE_VERSION {
            return Err(HaobError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOB_DEFAULT_FLAGS {
            return Err(HaobError::InvalidFlags(desc.flags));
        }
        if !is_valid_haob_profile(desc.profile_id) {
            return Err(HaobError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaobError::EmptyDustBridgeNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOB_LATENCY_NS {
            return Err(HaobError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOB_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaobError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haob(nodes);
            if desc.bridge_merkle_root != expected_merkle {
                return Err(HaobError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haob(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_dust_penetration_ppm,
                desc.mean_dual_band_coherence_ppm,
                desc.mean_lwir_link_margin_db_x100,
                desc.mean_forward_scatter_suppression_ppm,
                desc.mean_dust_optical_tau_x100,
                desc.mean_lwir_wavelength_nm,
            ],
            desc.execution_latency_ns,
            &desc.bridge_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaobError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haob(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.bridge_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaobError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haob_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaobError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 360 Dust-Storm LWIR Dual-Band Optical Bridge Fabric.
#[derive(Debug, Clone)]
pub struct HaobDustLwirBridgeEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaobDustLwirBridgeEngine {
    /// Initializes a new dust-storm LWIR bridge engine with genesis root `HAOB-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOB-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, dust-bridge bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaobDustLwirBridgeNode],
    ) -> Result<HaobValidatedBatch, HaobError> {
        if !is_valid_haob_profile(profile_id) {
            return Err(HaobError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaobError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaobError::EmptyDustBridgeNodeSet);
        }

        let mut sum_pen: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_sup: u64 = 0;
        let mut sum_tau: u64 = 0;
        let mut sum_wl: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haob_threshold_bound(
                index,
                "dust_penetration_ppm",
                node.dust_penetration_ppm,
                MIN_HAOB_DUST_PENETRATION_PPM,
                1_000_000,
            )?;
            check_haob_threshold_bound(
                index,
                "dual_band_coherence_ppm",
                node.dual_band_coherence_ppm,
                MIN_HAOB_DUAL_BAND_COHERENCE_PPM,
                1_000_000,
            )?;
            check_haob_threshold_bound(
                index,
                "lwir_link_margin_db_x100",
                node.lwir_link_margin_db_x100,
                MIN_HAOB_LWIR_LINK_MARGIN_DB_X100,
                6_700,
            )?;
            check_haob_threshold_bound(
                index,
                "forward_scatter_suppression_ppm",
                node.forward_scatter_suppression_ppm,
                MIN_HAOB_FORWARD_SCATTER_SUPPRESSION_PPM,
                1_000_000,
            )?;
            if !(10..=1_800).contains(&node.dust_optical_tau_x100) {
                return Err(HaobError::DustBridgeOutOfBounds {
                    index,
                    field: "dust_optical_tau_x100",
                    value: node.dust_optical_tau_x100,
                });
            }
            if !(8_000..=12_500).contains(&node.lwir_wavelength_nm) {
                return Err(HaobError::DustBridgeOutOfBounds {
                    index,
                    field: "lwir_wavelength_nm",
                    value: node.lwir_wavelength_nm,
                });
            }

            sum_pen += u64::from(node.dust_penetration_ppm);
            sum_coh += u64::from(node.dual_band_coherence_ppm);
            sum_margin += u64::from(node.lwir_link_margin_db_x100);
            sum_sup += u64::from(node.forward_scatter_suppression_ppm);
            sum_tau += u64::from(node.dust_optical_tau_x100);
            sum_wl += u64::from(node.lwir_wavelength_nm);
        }

        let count = nodes.len() as u64;
        Ok(HaobValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_dust_penetration_ppm: (sum_pen / count) as u32,
            mean_dual_band_coherence_ppm: (sum_coh / count) as u32,
            mean_lwir_link_margin_db_x100: (sum_margin / count) as u32,
            mean_forward_scatter_suppression_ppm: (sum_sup / count) as u32,
            mean_dust_optical_tau_x100: (sum_tau / count) as u32,
            mean_lwir_wavelength_nm: (sum_wl / count) as u32,
            bridge_merkle_root: derive_merkle_root_haob(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaobDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaobValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaobDescriptor, HaobError> {
        if execution_latency_ns > MAX_HAOB_LATENCY_NS {
            return Err(HaobError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOB_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haob(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_dust_penetration_ppm,
                batch.mean_dual_band_coherence_ppm,
                batch.mean_lwir_link_margin_db_x100,
                batch.mean_forward_scatter_suppression_ppm,
                batch.mean_dust_optical_tau_x100,
                batch.mean_lwir_wavelength_nm,
            ],
            execution_latency_ns,
            &batch.bridge_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haob(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.bridge_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaobDescriptor {
            magic: HAOB_MAGIC,
            version: HAOB_WIRE_VERSION,
            flags: HAOB_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_dust_penetration_ppm: batch.mean_dust_penetration_ppm,
            mean_dual_band_coherence_ppm: batch.mean_dual_band_coherence_ppm,
            mean_lwir_link_margin_db_x100: batch.mean_lwir_link_margin_db_x100,
            mean_forward_scatter_suppression_ppm: batch.mean_forward_scatter_suppression_ppm,
            mean_dust_optical_tau_x100: batch.mean_dust_optical_tau_x100,
            mean_lwir_wavelength_nm: batch.mean_lwir_wavelength_nm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            bridge_merkle_root: batch.bridge_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haob_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaobDescriptor,
        nodes: &[HaobDustLwirBridgeNode],
    ) -> Result<[u8; HAOB_DESCRIPTOR_BYTES], HaobError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaobError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaobDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaobDustLwirBridgeNode],
        execution_latency_ns: u64,
    ) -> Result<(HaobDescriptor, [u8; HAOB_DESCRIPTOR_BYTES]), HaobError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a dust-storm LWIR bridge node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haob_node(index: u32, epoch: u32) -> HaobDustLwirBridgeNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOBNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaobDustLwirBridgeNode {
        bridge_node_id: index + 1,
        dust_penetration_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        dual_band_coherence_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        lwir_link_margin_db_x100: 3_120 + (index * 61 + epoch * 25) % 1_650,
        forward_scatter_suppression_ppm: 996_850 + (index * 23 + epoch * 11) % 2_900,
        dust_optical_tau_x100: 65 + (index * 39 + epoch * 17) % 720,
        lwir_wavelength_nm: 9_800 + (index * 110 + epoch * 45) % 1_400,
        bridge_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaobDustLwirBridgeEngine {
        HaobDustLwirBridgeEngine::new(
            blake3_hash(b"HAOB-UNIT-MAC-KEY"),
            blake3_hash(b"HAOB-UNIT-TX-HGEI"),
            blake3_hash(b"HAOB-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haob_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaobDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_QUANTUM_CASCADE_LWIR_10_6UM,
            PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP,
            PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaobDustLwirBridgeNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haob_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOB_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 360 HAOB latch must succeed");
            assert_eq!(desc.magic, HAOB_MAGIC);
            assert_eq!(desc.version, HAOB_WIRE_VERSION);
            assert_eq!(desc.flags, HAOB_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaobDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haob_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haob_node(0, 1)]),
            Err(HaobError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[]),
            Err(HaobError::EmptyDustBridgeNodeSet)
        ));

        let mut low_pen = vec![make_test_haob_node(0, 1), make_test_haob_node(1, 1)];
        low_pen[1].dust_penetration_ppm = MIN_HAOB_DUST_PENETRATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP,
                1,
                &low_pen,
                150_000
            ),
            Err(HaobError::ThresholdBelowMinimum {
                index: 1,
                field: "dust_penetration_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haob_node(0, 1)];
        low_margin[0].lwir_link_margin_db_x100 = MIN_HAOB_LWIR_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER,
                1,
                &low_margin,
                150_000
            ),
            Err(HaobError::ThresholdBelowMinimum {
                field: "lwir_link_margin_db_x100",
                ..
            })
        ));

        let mut high_wl = vec![make_test_haob_node(0, 1)];
        high_wl[0].lwir_wavelength_nm = 12_501;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER, 1, &high_wl, 150_000),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "lwir_wavelength_nm",
                ..
            })
        ));

        let good = vec![make_test_haob_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_QUANTUM_CASCADE_LWIR_10_6UM,
                1,
                &good,
                MAX_HAOB_LATENCY_NS + 1
            ),
            Err(HaobError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaobDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaobError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haob_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haob_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haob(&single),
            derive_merkle_root_haob(&single)
        );
        let five: Vec<HaobDustLwirBridgeNode> =
            (0..5).map(|idx| make_test_haob_node(idx, 3)).collect();
        let eight: Vec<HaobDustLwirBridgeNode> =
            (0..8).map(|idx| make_test_haob_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haob(&five);
        let r8 = derive_merkle_root_haob(&eight);
        assert_ne!(r5, derive_merkle_root_haob(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haob(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haob(&[]),
            blake3_hash(b"HAOB-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haob_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haob_node(0, 1);
        n.dust_penetration_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "dust_penetration_ppm",
                ..
            })
        ));

        let mut n = make_test_haob_node(0, 1);
        n.dual_band_coherence_ppm = MIN_HAOB_DUAL_BAND_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUANTUM_CASCADE_LWIR_10_6UM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaobError::ThresholdBelowMinimum {
                field: "dual_band_coherence_ppm",
                ..
            })
        ));
        n.dual_band_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "dual_band_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haob_node(0, 1);
        n.lwir_link_margin_db_x100 = 6_701;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "lwir_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haob_node(0, 1);
        n.forward_scatter_suppression_ppm = MIN_HAOB_FORWARD_SCATTER_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUANTUM_CASCADE_LWIR_10_6UM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaobError::ThresholdBelowMinimum {
                field: "forward_scatter_suppression_ppm",
                ..
            })
        ));
        n.forward_scatter_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "forward_scatter_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_haob_node(0, 1);
        n.dust_optical_tau_x100 = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUANTUM_CASCADE_LWIR_10_6UM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "dust_optical_tau_x100",
                ..
            })
        ));
        n.dust_optical_tau_x100 = 1_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "dust_optical_tau_x100",
                ..
            })
        ));

        let mut n = make_test_haob_node(0, 1);
        n.lwir_wavelength_nm = 7_999;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUANTUM_CASCADE_LWIR_10_6UM, 1, &[n]),
            Err(HaobError::DustBridgeOutOfBounds {
                field: "lwir_wavelength_nm",
                ..
            })
        ));

        let nodes = vec![make_test_haob_node(0, 1), make_test_haob_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOB");
        assert_eq!(wire[4], HAOB_WIRE_VERSION);
        assert_eq!(wire[5], HAOB_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_REGOLITH_SCATTER_ADAPTIVE_CHIRP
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
        assert_eq!(&wire[112..144], &desc.bridge_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaobDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haob_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaobDustLwirBridgeNode {
            bridge_node_id: 1,
            dust_penetration_ppm: MIN_HAOB_DUST_PENETRATION_PPM,
            dual_band_coherence_ppm: MIN_HAOB_DUAL_BAND_COHERENCE_PPM,
            lwir_link_margin_db_x100: MIN_HAOB_LWIR_LINK_MARGIN_DB_X100,
            forward_scatter_suppression_ppm: MIN_HAOB_FORWARD_SCATTER_SUPPRESSION_PPM,
            dust_optical_tau_x100: 10,
            lwir_wavelength_nm: 8_000,
            bridge_telemetry_digest: blake3_hash(b"MIN-DUST-LWIR-NODE"),
        };
        let max_node = HaobDustLwirBridgeNode {
            bridge_node_id: 2,
            dust_penetration_ppm: 1_000_000,
            dual_band_coherence_ppm: 1_000_000,
            lwir_link_margin_db_x100: 6_700,
            forward_scatter_suppression_ppm: 1_000_000,
            dust_optical_tau_x100: 1_800,
            lwir_wavelength_nm: 12_500,
            bridge_telemetry_digest: blake3_hash(b"MAX-DUST-LWIR-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_MARTIAN_GLOBAL_DUST_HANDOVER,
                1,
                &[min_node, max_node],
                MAX_HAOB_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_dust_penetration_ppm, 997_500);
        assert_eq!(desc.mean_dual_band_coherence_ppm, 998_000);
        assert_eq!(desc.mean_lwir_link_margin_db_x100, 4_525);
        assert_eq!(desc.mean_forward_scatter_suppression_ppm, 997_000);
        assert_eq!(desc.mean_dust_optical_tau_x100, 905);
        assert_eq!(desc.mean_lwir_wavelength_nm, 10_250);
        assert_eq!(desc.execution_latency_ns, MAX_HAOB_LATENCY_NS);
    }
}
