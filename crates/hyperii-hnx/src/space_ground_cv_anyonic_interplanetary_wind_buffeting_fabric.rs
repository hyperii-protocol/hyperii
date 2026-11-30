#![forbid(unsafe_code)]

//! Stage 398 (`HAOU`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Ground-Terminal Observatory Dome-Slit
//! Wind-Buffeting, Louver-Curtain Turbulence & Mirror-Edge Piston Damper Mesh Fabric
//! (`ADR-629`, `CONF-380`, Chapter 382).
//!
//! Enforces buffeting damping fidelity, louver flow stability, acoustic wind-suppression
//! link margin, mirror-edge piston phase lock, slit shear wind speed and mirror-edge
//! deflection bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-HAOU-WIND-BUFFETING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 398 (`HAOU`).
pub const HAOU_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x55];
/// Wire protocol version for Stage 398 descriptors.
pub const HAOU_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaouDescriptor`].
pub const HAOU_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 398 descriptors.
pub const HAOU_FLAG_LOUVER_VORTEX_DAMPED: u8 = 0x01;
pub const HAOU_FLAG_DOME_SLIT_FLUSHED: u8 = 0x02;
pub const HAOU_FLAG_PISTON_EDGE_LOCKED: u8 = 0x04;
pub const HAOU_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOU_DEFAULT_FLAGS: u8 = HAOU_FLAG_LOUVER_VORTEX_DAMPED
    | HAOU_FLAG_DOME_SLIT_FLUSHED
    | HAOU_FLAG_PISTON_EDGE_LOCKED
    | HAOU_FLAG_PQ_AUTHENTICATED;

/// Supported observatory dome-slit wind-buffeting & mirror-edge piston damper profiles.
pub const PROFILE_DOME_LOUVER_FLUSH_CONTROL: u16 = 0x0201;
pub const PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER: u16 = 0x0202;
pub const PROFILE_LIDAR_GUST_SLIT_ORIENTATION: u16 = 0x0203;

/// Maximum permitted dome-slit wind-buffeting fabric execution latency (10.00 ms).
pub const MAX_HAOU_LATENCY_NS: u64 = 10_000_000;
/// Minimum required buffeting damping fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOU_BUFFETING_DAMPING_PPM: u32 = 995_000;
/// Minimum required louver flow stability (0.996000 = 996,000 ppm).
pub const MIN_HAOU_LOUVER_FLOW_STABILITY_PPM: u32 = 996_000;
/// Minimum required acoustic wind-suppression link margin (34.00 dB = 3,400 x100).
pub const MIN_HAOU_ACOUSTIC_LINK_MARGIN_DB_X100: u32 = 3_400;
/// Minimum required mirror-edge piston phase lock (0.994000 = 994,000 ppm).
pub const MIN_HAOU_PISTON_PHASE_LOCK_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 398 keyed MACs.
pub const HAOU_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOU-WIND-BUFFETING-V1";

/// Error variants surfaced by Stage 398 dome-slit wind-buffeting & piston damper engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaouError {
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
    EmptyBuffetingNodeSet,
    BuffetingOutOfBounds {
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

impl fmt::Display for HaouError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOU descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOU magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOU wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid HAOU descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => {
                write!(f, "unknown HAOU wind-buffeting profile: 0x{id:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAOU epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyBuffetingNodeSet => {
                write!(f, "HAOU wind-buffeting damper node batch cannot be empty")
            }
            Self::BuffetingOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAOU node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAOU node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOU latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOU wind-buffeting Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOU telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOU latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOU keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HaouError {}

/// Ground-terminal observatory dome-slit wind-buffeting & piston damper telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaouWindBuffetingNode {
    pub terminal_node_id: u32,
    pub buffeting_damping_ppm: u32,
    pub louver_flow_stability_ppm: u32,
    pub acoustic_link_margin_db_x100: u32,
    pub piston_phase_lock_ppm: u32,
    pub slit_shear_wind_mps_x100: u32,
    pub mirror_edge_deflection_nm: u32,
    pub buffeting_telemetry_digest: [u8; 32],
}

impl HaouWindBuffetingNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf hash.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOULEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.buffeting_damping_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.louver_flow_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.acoustic_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.piston_phase_lock_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.slit_shear_wind_mps_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mirror_edge_deflection_nm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.buffeting_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 398 (`HAOU`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaouDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_buffeting_damping_ppm: u32,
    pub mean_louver_flow_stability_ppm: u32,
    pub mean_acoustic_link_margin_db_x100: u32,
    pub mean_piston_phase_lock_ppm: u32,
    pub mean_slit_shear_wind_mps_x100: u32,
    pub mean_mirror_edge_deflection_nm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub buffeting_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaouDescriptor>() == HAOU_DESCRIPTOR_BYTES);

/// Validated dome-slit wind-buffeting & piston damper batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaouValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_buffeting_damping_ppm: u32,
    pub mean_louver_flow_stability_ppm: u32,
    pub mean_acoustic_link_margin_db_x100: u32,
    pub mean_piston_phase_lock_ppm: u32,
    pub mean_slit_shear_wind_mps_x100: u32,
    pub mean_mirror_edge_deflection_nm: u32,
    pub buffeting_merkle_root: [u8; 32],
}

/// Validates whether a Stage 398 wind-buffeting damper profile identifier is supported.
#[must_use]
pub const fn is_valid_haou_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DOME_LOUVER_FLUSH_CONTROL
            | PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER
            | PROFILE_LIDAR_GUST_SLIT_ORIENTATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over wind-buffeting nodes.
#[must_use]
pub fn derive_merkle_root_haou(nodes: &[HaouWindBuffetingNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOU-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaouWindBuffetingNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOU");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over wind-buffeting means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haou(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    buffeting_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOU-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(buffeting_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haou(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    buffeting_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOU-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(buffeting_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOU_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haou_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOU_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haou_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaouError> {
    if value > max_allowed {
        return Err(HaouError::BuffetingOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaouError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_haou_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), HaouError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(HaouError::BuffetingOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl HaouDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOU_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOU_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_buffeting_damping_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_louver_flow_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_acoustic_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_piston_phase_lock_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_slit_shear_wind_mps_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_mirror_edge_deflection_nm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.buffeting_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 398 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaouWindBuffetingNode]>,
    ) -> Result<Self, HaouError> {
        if bytes.len() != HAOU_DESCRIPTOR_BYTES {
            return Err(HaouError::InvalidLength {
                expected: HAOU_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAOU_MAGIC {
            return Err(HaouError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != HAOU_WIRE_VERSION {
            return Err(HaouError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != HAOU_DEFAULT_FLAGS {
            return Err(HaouError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_haou_profile(profile_id) {
            return Err(HaouError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_nodes_count == 0 {
            return Err(HaouError::EmptyBuffetingNodeSet);
        }

        let mean_buffeting_damping_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_louver_flow_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_acoustic_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_piston_phase_lock_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_slit_shear_wind_mps_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mirror_edge_deflection_nm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAOU_LATENCY_NS {
            return Err(HaouError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOU_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut buffeting_merkle_root = [0u8; 32];
        buffeting_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_buffeting_damping_ppm,
            mean_louver_flow_stability_ppm,
            mean_acoustic_link_margin_db_x100,
            mean_piston_phase_lock_ppm,
            mean_slit_shear_wind_mps_x100,
            mean_mirror_edge_deflection_nm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            buffeting_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_nodes_count as usize {
                return Err(HaouError::InvalidMerkleRoot);
            }
            if derive_merkle_root_haou(nodes) != desc.buffeting_merkle_root {
                return Err(HaouError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haou(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_buffeting_damping_ppm,
                desc.mean_louver_flow_stability_ppm,
                desc.mean_acoustic_link_margin_db_x100,
                desc.mean_piston_phase_lock_ppm,
                desc.mean_slit_shear_wind_mps_x100,
                desc.mean_mirror_edge_deflection_nm,
            ],
            desc.execution_latency_ns,
            &desc.buffeting_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaouError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haou(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.buffeting_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaouError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haou_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaouError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 398 Dome-Slit Wind-Buffeting & Damper Fabric.
#[derive(Debug, Clone)]
pub struct HaouWindBuffetingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaouWindBuffetingEngine {
    /// Initializes a new wind-buffeting fabric engine with genesis root `HAOU-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOU-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, wind-buffeting bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaouWindBuffetingNode],
    ) -> Result<HaouValidatedBatch, HaouError> {
        if !is_valid_haou_profile(profile_id) {
            return Err(HaouError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaouError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaouError::EmptyBuffetingNodeSet);
        }

        let mut sum_damp: u64 = 0;
        let mut sum_louver: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_piston: u64 = 0;
        let mut sum_wind: u64 = 0;
        let mut sum_edge: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haou_min_bound(
                index,
                "buffeting_damping_ppm",
                node.buffeting_damping_ppm,
                MIN_HAOU_BUFFETING_DAMPING_PPM,
                1_000_000,
            )?;
            check_haou_min_bound(
                index,
                "louver_flow_stability_ppm",
                node.louver_flow_stability_ppm,
                MIN_HAOU_LOUVER_FLOW_STABILITY_PPM,
                1_000_000,
            )?;
            check_haou_min_bound(
                index,
                "acoustic_link_margin_db_x100",
                node.acoustic_link_margin_db_x100,
                MIN_HAOU_ACOUSTIC_LINK_MARGIN_DB_X100,
                8_000,
            )?;
            check_haou_min_bound(
                index,
                "piston_phase_lock_ppm",
                node.piston_phase_lock_ppm,
                MIN_HAOU_PISTON_PHASE_LOCK_PPM,
                1_000_000,
            )?;
            check_haou_range_bound(
                index,
                "slit_shear_wind_mps_x100",
                node.slit_shear_wind_mps_x100,
                40,
                3_200,
            )?;
            check_haou_range_bound(
                index,
                "mirror_edge_deflection_nm",
                node.mirror_edge_deflection_nm,
                3,
                460,
            )?;

            sum_damp += u64::from(node.buffeting_damping_ppm);
            sum_louver += u64::from(node.louver_flow_stability_ppm);
            sum_margin += u64::from(node.acoustic_link_margin_db_x100);
            sum_piston += u64::from(node.piston_phase_lock_ppm);
            sum_wind += u64::from(node.slit_shear_wind_mps_x100);
            sum_edge += u64::from(node.mirror_edge_deflection_nm);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_nodes_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let buffeting_merkle_root = derive_merkle_root_haou(nodes);

        Ok(HaouValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_buffeting_damping_ppm: (sum_damp / count_u64) as u32,
            mean_louver_flow_stability_ppm: (sum_louver / count_u64) as u32,
            mean_acoustic_link_margin_db_x100: (sum_margin / count_u64) as u32,
            mean_piston_phase_lock_ppm: (sum_piston / count_u64) as u32,
            mean_slit_shear_wind_mps_x100: (sum_wind / count_u64) as u32,
            mean_mirror_edge_deflection_nm: (sum_edge / count_u64) as u32,
            buffeting_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaouValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaouDescriptor, HaouError> {
        if execution_latency_ns > MAX_HAOU_LATENCY_NS {
            return Err(HaouError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOU_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haou(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_buffeting_damping_ppm,
                batch.mean_louver_flow_stability_ppm,
                batch.mean_acoustic_link_margin_db_x100,
                batch.mean_piston_phase_lock_ppm,
                batch.mean_slit_shear_wind_mps_x100,
                batch.mean_mirror_edge_deflection_nm,
            ],
            execution_latency_ns,
            &batch.buffeting_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haou(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.buffeting_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaouDescriptor {
            magic: HAOU_MAGIC,
            version: HAOU_WIRE_VERSION,
            flags: HAOU_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_buffeting_damping_ppm: batch.mean_buffeting_damping_ppm,
            mean_louver_flow_stability_ppm: batch.mean_louver_flow_stability_ppm,
            mean_acoustic_link_margin_db_x100: batch.mean_acoustic_link_margin_db_x100,
            mean_piston_phase_lock_ppm: batch.mean_piston_phase_lock_ppm,
            mean_slit_shear_wind_mps_x100: batch.mean_slit_shear_wind_mps_x100,
            mean_mirror_edge_deflection_nm: batch.mean_mirror_edge_deflection_nm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            buffeting_merkle_root: batch.buffeting_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haou_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &HaouDescriptor,
        nodes: &[HaouWindBuffetingNode],
    ) -> Result<[u8; HAOU_DESCRIPTOR_BYTES], HaouError> {
        if desc.epoch <= self.last_epoch {
            return Err(HaouError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(HaouError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            HaouDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaouWindBuffetingNode],
        execution_latency_ns: u64,
    ) -> Result<(HaouDescriptor, [u8; HAOU_DESCRIPTOR_BYTES]), HaouError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`HaouWindBuffetingNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_haou_node(index: u32, epoch: u32) -> HaouWindBuffetingNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"HAOU-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    HaouWindBuffetingNode {
        terminal_node_id: 39_800 + i,
        buffeting_damping_ppm: 997_580 + (i * 19 + e * 7) % 2_220,
        louver_flow_stability_ppm: 998_190 + (i * 17 + e * 5) % 1_610,
        acoustic_link_margin_db_x100: 4_480 + (i * 49 + e * 23) % 1_960,
        piston_phase_lock_ppm: 996_790 + (i * 23 + e * 11) % 2_910,
        slit_shear_wind_mps_x100: 180 + (i * 53 + e * 19) % 1_600,
        mirror_edge_deflection_nm: 14 + (i * 31 + e * 17) % 220,
        buffeting_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaouWindBuffetingEngine {
        HaouWindBuffetingEngine::new(
            blake3_hash(b"HAOU-UNIT-MAC-KEY"),
            blake3_hash(b"HAOU-UNIT-TX-HGEI"),
            blake3_hash(b"HAOU-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haou_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<HaouDescriptor>(), 240);
        assert!(is_valid_haou_profile(PROFILE_DOME_LOUVER_FLUSH_CONTROL));
        assert!(is_valid_haou_profile(PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER));
        assert!(is_valid_haou_profile(PROFILE_LIDAR_GUST_SLIT_ORIENTATION));
        assert!(!is_valid_haou_profile(0x0299));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_DOME_LOUVER_FLUSH_CONTROL,
            PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER,
            PROFILE_LIDAR_GUST_SLIT_ORIENTATION,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaouWindBuffetingNode> =
                (0..6).map(|i| make_test_haou_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 235_000 + (idx as u64 * 10_000))
                .expect("valid profile latch must succeed");
            assert_eq!(wire.len(), HAOU_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, HAOU_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                HaouDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized HAOU descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn haou_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<HaouWindBuffetingNode> =
            (0..4).map(|i| make_test_haou_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x02FF, 1, &valid_nodes, 160_000),
            Err(HaouError::UnknownProfile(0x02FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &[], 160_000),
            Err(HaouError::EmptyBuffetingNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_DOME_LOUVER_FLUSH_CONTROL,
                1,
                &valid_nodes,
                MAX_HAOU_LATENCY_NS + 1,
            ),
            Err(HaouError::LatencySloExceeded {
                latency_ns: MAX_HAOU_LATENCY_NS + 1,
                max_ns: MAX_HAOU_LATENCY_NS,
            })
        );

        let mut low_damp = valid_nodes.clone();
        low_damp[1].buffeting_damping_ppm = MIN_HAOU_BUFFETING_DAMPING_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &low_damp, 160_000),
            Err(HaouError::ThresholdBelowMinimum {
                index: 1,
                field: "buffeting_damping_ppm",
                value: MIN_HAOU_BUFFETING_DAMPING_PPM - 1,
                minimum: MIN_HAOU_BUFFETING_DAMPING_PPM,
            })
        );

        let mut high_wind = valid_nodes.clone();
        high_wind[2].slit_shear_wind_mps_x100 = 3_201;
        assert_eq!(
            engine.execute_and_latch(PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER, 1, &high_wind, 160_000),
            Err(HaouError::BuffetingOutOfBounds {
                index: 2,
                field: "slit_shear_wind_mps_x100",
                value: 3_201,
            })
        );

        let mut low_edge = valid_nodes;
        low_edge[0].mirror_edge_deflection_nm = 2;
        assert_eq!(
            engine.execute_and_latch(PROFILE_LIDAR_GUST_SLIT_ORIENTATION, 1, &low_edge, 160_000),
            Err(HaouError::BuffetingOutOfBounds {
                index: 0,
                field: "mirror_edge_deflection_nm",
                value: 2,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn haou_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_haou(&[]);
        assert_eq!(empty_root, blake3_hash(b"HAOU-EMPTY-MERKLE"));

        let single: Vec<HaouWindBuffetingNode> = vec![make_test_haou_node(0, 1)];
        let single_root = derive_merkle_root_haou(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<HaouWindBuffetingNode> = (0..5).map(|i| make_test_haou_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_haou(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_haou(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_haou(&odd5_rev));

        let even8: Vec<HaouWindBuffetingNode> = (0..8).map(|i| make_test_haou_node(i, 3)).collect();
        let even8_root = derive_merkle_root_haou(&even8);
        assert_eq!(even8_root, derive_merkle_root_haou(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn haou_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<HaouWindBuffetingNode> = (0..3).map(|i| make_test_haou_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].buffeting_damping_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "buffeting_damping_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].louver_flow_stability_ppm = MIN_HAOU_LOUVER_FLOW_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::ThresholdBelowMinimum {
                field: "louver_flow_stability_ppm",
                ..
            })
        ));
        bad[0].louver_flow_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "louver_flow_stability_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].acoustic_link_margin_db_x100 = MIN_HAOU_ACOUSTIC_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::ThresholdBelowMinimum {
                field: "acoustic_link_margin_db_x100",
                ..
            })
        ));
        bad[0].acoustic_link_margin_db_x100 = 8_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "acoustic_link_margin_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].piston_phase_lock_ppm = MIN_HAOU_PISTON_PHASE_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::ThresholdBelowMinimum {
                field: "piston_phase_lock_ppm",
                ..
            })
        ));
        bad[0].piston_phase_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "piston_phase_lock_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].slit_shear_wind_mps_x100 = 39;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "slit_shear_wind_mps_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].mirror_edge_deflection_nm = 461;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DOME_LOUVER_FLUSH_CONTROL, 1, &bad),
            Err(HaouError::BuffetingOutOfBounds {
                field: "mirror_edge_deflection_nm",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_LIDAR_GUST_SLIT_ORIENTATION, 4, &valid, 255_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &HAOU_MAGIC);
        assert_eq!(wire[4], HAOU_WIRE_VERSION);
        assert_eq!(wire[5], HAOU_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_LIDAR_GUST_SLIT_ORIENTATION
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
        assert_eq!(&wire[112..144], &desc.buffeting_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            HaouDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn haou_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = HaouWindBuffetingNode {
            terminal_node_id: 1,
            buffeting_damping_ppm: MIN_HAOU_BUFFETING_DAMPING_PPM,
            louver_flow_stability_ppm: MIN_HAOU_LOUVER_FLOW_STABILITY_PPM,
            acoustic_link_margin_db_x100: MIN_HAOU_ACOUSTIC_LINK_MARGIN_DB_X100,
            piston_phase_lock_ppm: MIN_HAOU_PISTON_PHASE_LOCK_PPM,
            slit_shear_wind_mps_x100: 40,
            mirror_edge_deflection_nm: 3,
            buffeting_telemetry_digest: blake3_hash(b"HAOU-MIN-BOUNDARY"),
        };
        let max_node = HaouWindBuffetingNode {
            terminal_node_id: 2,
            buffeting_damping_ppm: 1_000_000,
            louver_flow_stability_ppm: 1_000_000,
            acoustic_link_margin_db_x100: 8_000,
            piston_phase_lock_ppm: 1_000_000,
            slit_shear_wind_mps_x100: 3_200,
            mirror_edge_deflection_nm: 460,
            buffeting_telemetry_digest: blake3_hash(b"HAOU-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_PIEZOPAD_MIRROR_EDGE_DAMPER,
                1,
                &nodes,
                MAX_HAOU_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_buffeting_damping_ppm, 997_500);
        assert_eq!(desc.mean_louver_flow_stability_ppm, 998_000);
        assert_eq!(desc.mean_acoustic_link_margin_db_x100, 5_700);
        assert_eq!(desc.mean_piston_phase_lock_ppm, 997_000);
        assert_eq!(desc.mean_slit_shear_wind_mps_x100, 1_620);
        assert_eq!(desc.mean_mirror_edge_deflection_nm, 231);
        assert_eq!(desc.execution_latency_ns, MAX_HAOU_LATENCY_NS);

        assert_eq!(
            HaouDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
