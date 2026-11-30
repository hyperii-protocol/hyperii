#![forbid(unsafe_code)]

//! Stage 372 (`HAOH`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Fresnel-Zone Knife-Edge Diffraction &
//! Grazing-Horizon Optical Relay Mesh Fabric (`ADR-603`, `CONF-354`, Chapter 356).
//!
//! Enforces first-Fresnel-zone optical clearance fidelity, diffraction sidelobe nulling,
//! grazing-horizon link margins, knife-edge phase coherence, Fresnel radius and limb
//! grazing angle bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOH-FRESNEL-DIFFRACTION-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 372 (`HAOH`).
pub const HAOH_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x48];
/// Wire protocol version for Stage 372 descriptors.
pub const HAOH_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaohDescriptor`].
pub const HAOH_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 372 descriptors.
pub const HAOH_FLAG_FRESNEL_CLEAR_LOCKED: u8 = 0x01;
pub const HAOH_FLAG_SIDELOBE_DIFFRACT_NULL: u8 = 0x02;
pub const HAOH_FLAG_GRAZING_HORIZON_ARC: u8 = 0x04;
pub const HAOH_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOH_DEFAULT_FLAGS: u8 = HAOH_FLAG_FRESNEL_CLEAR_LOCKED
    | HAOH_FLAG_SIDELOBE_DIFFRACT_NULL
    | HAOH_FLAG_GRAZING_HORIZON_ARC
    | HAOH_FLAG_PQ_AUTHENTICATED;

/// Supported Fresnel-zone knife-edge diffraction & grazing-horizon profiles.
pub const PROFILE_FIRST_FRESNEL_ZONE_CLEAR: u16 = 0x0201;
pub const PROFILE_KNIFE_EDGE_APODIZED_MASK: u16 = 0x0202;
pub const PROFILE_GRAZING_HORIZON_RELAY_ARC: u16 = 0x0203;

/// Maximum permitted Fresnel diffraction engine execution latency (10.00 ms).
pub const MAX_HAOH_LATENCY_NS: u64 = 10_000_000;
/// Minimum required first-Fresnel-zone clearance efficiency (0.996000 = 996,000 ppm).
pub const MIN_HAOH_FRESNEL_CLEARANCE_PPM: u32 = 996_000;
/// Minimum required diffraction sidelobe nulling efficiency (0.995000 = 995,000 ppm).
pub const MIN_HAOH_DIFFRACTION_NULL_PPM: u32 = 995_000;
/// Minimum required grazing-horizon optical link margin (26.50 dB = 2,650 x100).
pub const MIN_HAOH_GRAZING_LINK_MARGIN_DB_X100: u32 = 2_650;
/// Minimum required knife-edge optical wavefront phase coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOH_EDGE_PHASE_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 372 keyed MACs.
pub const HAOH_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOH-FRESNEL-DIFFRACTION-V1";

/// Error variants surfaced by Stage 372 Fresnel diffraction & grazing-horizon engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaohError {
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
    EmptyFresnelNodeSet,
    FresnelOutOfBounds {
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

impl fmt::Display for HaohError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOH descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOH magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOH wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOH flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOH profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOH non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyFresnelNodeSet => {
                write!(f, "HAOH Fresnel diffraction node slice must not be empty")
            }
            Self::FresnelOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOH Fresnel node {index} field `{field}` out of bounds: {value}"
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
                    "HAOH Fresnel node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOH latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOH Fresnel Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOH telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOH latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOH keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaohError {}

/// Single optical Fresnel diffraction & grazing-horizon relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaohFresnelDiffractionNode {
    pub terminal_node_id: u32,
    pub fresnel_zone_clearance_ppm: u32,
    pub diffraction_sidelobe_null_ppm: u32,
    pub grazing_link_margin_db_x100: u32,
    pub edge_phase_coherence_ppm: u32,
    pub fresnel_radius_m: u32,
    pub limb_grazing_angle_mdeg: u32,
    pub fresnel_telemetry_digest: [u8; 32],
}

impl HaohFresnelDiffractionNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOHLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.fresnel_zone_clearance_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.diffraction_sidelobe_null_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.grazing_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.edge_phase_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.fresnel_radius_m.to_le_bytes());
        buf[32..36].copy_from_slice(&self.limb_grazing_angle_mdeg.to_le_bytes());
        buf[36..68].copy_from_slice(&self.fresnel_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 372 (`HAOH`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaohDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_fresnel_zone_clearance_ppm: u32,
    pub mean_diffraction_sidelobe_null_ppm: u32,
    pub mean_grazing_link_margin_db_x100: u32,
    pub mean_edge_phase_coherence_ppm: u32,
    pub mean_fresnel_radius_m: u32,
    pub mean_limb_grazing_angle_mdeg: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fresnel_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaohDescriptor>() == HAOH_DESCRIPTOR_BYTES);

/// Validated Fresnel diffraction mesh batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaohValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_fresnel_zone_clearance_ppm: u32,
    pub mean_diffraction_sidelobe_null_ppm: u32,
    pub mean_grazing_link_margin_db_x100: u32,
    pub mean_edge_phase_coherence_ppm: u32,
    pub mean_fresnel_radius_m: u32,
    pub mean_limb_grazing_angle_mdeg: u32,
    pub fresnel_merkle_root: [u8; 32],
}

/// Validates whether a Stage 372 Fresnel diffraction profile identifier is supported.
#[must_use]
pub const fn is_valid_haoh_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_FIRST_FRESNEL_ZONE_CLEAR
            | PROFILE_KNIFE_EDGE_APODIZED_MASK
            | PROFILE_GRAZING_HORIZON_RELAY_ARC
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over Fresnel nodes.
#[must_use]
pub fn derive_merkle_root_haoh(nodes: &[HaohFresnelDiffractionNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOH-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaohFresnelDiffractionNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOH");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over Fresnel diffraction means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoh(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    fresnel_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOH-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(fresnel_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoh(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    fresnel_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOH-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(fresnel_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOH_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoh_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOH_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoh_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaohError> {
    if value > max_allowed {
        return Err(HaohError::FresnelOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaohError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaohDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOH_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOH_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_fresnel_zone_clearance_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_diffraction_sidelobe_null_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_grazing_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_edge_phase_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_fresnel_radius_m.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_limb_grazing_angle_mdeg.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.fresnel_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaohError> {
        if bytes.len() != HAOH_DESCRIPTOR_BYTES {
            return Err(HaohError::InvalidLength {
                expected: HAOH_DESCRIPTOR_BYTES,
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
        let mean_fresnel_zone_clearance_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_diffraction_sidelobe_null_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_grazing_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_edge_phase_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_fresnel_radius_m =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_limb_grazing_angle_mdeg =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut fresnel_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        fresnel_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_fresnel_zone_clearance_ppm,
            mean_diffraction_sidelobe_null_ppm,
            mean_grazing_link_margin_db_x100,
            mean_edge_phase_coherence_ppm,
            mean_fresnel_radius_m,
            mean_limb_grazing_angle_mdeg,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            fresnel_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 372 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaohFresnelDiffractionNode]>,
    ) -> Result<Self, HaohError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOH_MAGIC {
            return Err(HaohError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOH_WIRE_VERSION {
            return Err(HaohError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOH_DEFAULT_FLAGS {
            return Err(HaohError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoh_profile(desc.profile_id) {
            return Err(HaohError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaohError::EmptyFresnelNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOH_LATENCY_NS {
            return Err(HaohError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOH_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaohError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoh(nodes);
            if desc.fresnel_merkle_root != expected_merkle {
                return Err(HaohError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoh(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_fresnel_zone_clearance_ppm,
                desc.mean_diffraction_sidelobe_null_ppm,
                desc.mean_grazing_link_margin_db_x100,
                desc.mean_edge_phase_coherence_ppm,
                desc.mean_fresnel_radius_m,
                desc.mean_limb_grazing_angle_mdeg,
            ],
            desc.execution_latency_ns,
            &desc.fresnel_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaohError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoh(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.fresnel_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaohError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoh_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaohError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 372 Fresnel Diffraction & Grazing-Horizon Mesh.
#[derive(Debug, Clone)]
pub struct HaohFresnelDiffractionEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaohFresnelDiffractionEngine {
    /// Initializes a new Fresnel diffraction engine with genesis root `HAOH-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOH-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, Fresnel diffraction bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaohFresnelDiffractionNode],
    ) -> Result<HaohValidatedBatch, HaohError> {
        if !is_valid_haoh_profile(profile_id) {
            return Err(HaohError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaohError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaohError::EmptyFresnelNodeSet);
        }

        let mut sum_clear: u64 = 0;
        let mut sum_null: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_rad: u64 = 0;
        let mut sum_ang: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoh_min_bound(
                index,
                "fresnel_zone_clearance_ppm",
                node.fresnel_zone_clearance_ppm,
                MIN_HAOH_FRESNEL_CLEARANCE_PPM,
                1_000_000,
            )?;
            check_haoh_min_bound(
                index,
                "diffraction_sidelobe_null_ppm",
                node.diffraction_sidelobe_null_ppm,
                MIN_HAOH_DIFFRACTION_NULL_PPM,
                1_000_000,
            )?;
            check_haoh_min_bound(
                index,
                "grazing_link_margin_db_x100",
                node.grazing_link_margin_db_x100,
                MIN_HAOH_GRAZING_LINK_MARGIN_DB_X100,
                6_800,
            )?;
            check_haoh_min_bound(
                index,
                "edge_phase_coherence_ppm",
                node.edge_phase_coherence_ppm,
                MIN_HAOH_EDGE_PHASE_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(2..=2_500).contains(&node.fresnel_radius_m) {
                return Err(HaohError::FresnelOutOfBounds {
                    index,
                    field: "fresnel_radius_m",
                    value: node.fresnel_radius_m,
                });
            }
            if !(5..=3_600).contains(&node.limb_grazing_angle_mdeg) {
                return Err(HaohError::FresnelOutOfBounds {
                    index,
                    field: "limb_grazing_angle_mdeg",
                    value: node.limb_grazing_angle_mdeg,
                });
            }

            sum_clear += u64::from(node.fresnel_zone_clearance_ppm);
            sum_null += u64::from(node.diffraction_sidelobe_null_ppm);
            sum_margin += u64::from(node.grazing_link_margin_db_x100);
            sum_coh += u64::from(node.edge_phase_coherence_ppm);
            sum_rad += u64::from(node.fresnel_radius_m);
            sum_ang += u64::from(node.limb_grazing_angle_mdeg);
        }

        let count = nodes.len() as u64;
        Ok(HaohValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_fresnel_zone_clearance_ppm: (sum_clear / count) as u32,
            mean_diffraction_sidelobe_null_ppm: (sum_null / count) as u32,
            mean_grazing_link_margin_db_x100: (sum_margin / count) as u32,
            mean_edge_phase_coherence_ppm: (sum_coh / count) as u32,
            mean_fresnel_radius_m: (sum_rad / count) as u32,
            mean_limb_grazing_angle_mdeg: (sum_ang / count) as u32,
            fresnel_merkle_root: derive_merkle_root_haoh(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaohDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaohValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaohDescriptor, HaohError> {
        if execution_latency_ns > MAX_HAOH_LATENCY_NS {
            return Err(HaohError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOH_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoh(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_fresnel_zone_clearance_ppm,
                batch.mean_diffraction_sidelobe_null_ppm,
                batch.mean_grazing_link_margin_db_x100,
                batch.mean_edge_phase_coherence_ppm,
                batch.mean_fresnel_radius_m,
                batch.mean_limb_grazing_angle_mdeg,
            ],
            execution_latency_ns,
            &batch.fresnel_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoh(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.fresnel_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaohDescriptor {
            magic: HAOH_MAGIC,
            version: HAOH_WIRE_VERSION,
            flags: HAOH_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_fresnel_zone_clearance_ppm: batch.mean_fresnel_zone_clearance_ppm,
            mean_diffraction_sidelobe_null_ppm: batch.mean_diffraction_sidelobe_null_ppm,
            mean_grazing_link_margin_db_x100: batch.mean_grazing_link_margin_db_x100,
            mean_edge_phase_coherence_ppm: batch.mean_edge_phase_coherence_ppm,
            mean_fresnel_radius_m: batch.mean_fresnel_radius_m,
            mean_limb_grazing_angle_mdeg: batch.mean_limb_grazing_angle_mdeg,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            fresnel_merkle_root: batch.fresnel_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoh_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaohDescriptor,
        nodes: &[HaohFresnelDiffractionNode],
    ) -> Result<[u8; HAOH_DESCRIPTOR_BYTES], HaohError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaohError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaohDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaohFresnelDiffractionNode],
        execution_latency_ns: u64,
    ) -> Result<(HaohDescriptor, [u8; HAOH_DESCRIPTOR_BYTES]), HaohError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Fresnel diffraction optical terminal node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoh_node(index: u32, epoch: u32) -> HaohFresnelDiffractionNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOHNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaohFresnelDiffractionNode {
        terminal_node_id: index + 1,
        fresnel_zone_clearance_ppm: 998_460 + (index * 19 + epoch * 7) % 1_390,
        diffraction_sidelobe_null_ppm: 997_740 + (index * 23 + epoch * 9) % 1_990,
        grazing_link_margin_db_x100: 3_620 + (index * 53 + epoch * 17) % 1_750,
        edge_phase_coherence_ppm: 996_980 + (index * 21 + epoch * 11) % 2_760,
        fresnel_radius_m: 68 + (index * 45 + epoch * 19) % 1_120,
        limb_grazing_angle_mdeg: 110 + (index * 75 + epoch * 31) % 1_650,
        fresnel_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaohFresnelDiffractionEngine {
        HaohFresnelDiffractionEngine::new(
            blake3_hash(b"HAOH-UNIT-MAC-KEY"),
            blake3_hash(b"HAOH-UNIT-TX-HGEI"),
            blake3_hash(b"HAOH-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoh_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaohDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_FIRST_FRESNEL_ZONE_CLEAR,
            PROFILE_KNIFE_EDGE_APODIZED_MASK,
            PROFILE_GRAZING_HORIZON_RELAY_ARC,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaohFresnelDiffractionNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoh_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOH_LATENCY_NS
            } else {
                220_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 372 HAOH latch must succeed");
            assert_eq!(desc.magic, HAOH_MAGIC);
            assert_eq!(desc.version, HAOH_WIRE_VERSION);
            assert_eq!(desc.flags, HAOH_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaohDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoh_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoh_node(0, 1)]),
            Err(HaohError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[]),
            Err(HaohError::EmptyFresnelNodeSet)
        ));

        let mut low_clear = vec![make_test_haoh_node(0, 1), make_test_haoh_node(1, 1)];
        low_clear[1].fresnel_zone_clearance_ppm = MIN_HAOH_FRESNEL_CLEARANCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_KNIFE_EDGE_APODIZED_MASK, 1, &low_clear, 150_000),
            Err(HaohError::ThresholdBelowMinimum {
                index: 1,
                field: "fresnel_zone_clearance_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoh_node(0, 1)];
        low_margin[0].grazing_link_margin_db_x100 = MIN_HAOH_GRAZING_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_GRAZING_HORIZON_RELAY_ARC, 1, &low_margin, 150_000),
            Err(HaohError::ThresholdBelowMinimum {
                field: "grazing_link_margin_db_x100",
                ..
            })
        ));

        let mut high_rad = vec![make_test_haoh_node(0, 1)];
        high_rad[0].fresnel_radius_m = 2_501;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_GRAZING_HORIZON_RELAY_ARC, 1, &high_rad, 150_000),
            Err(HaohError::FresnelOutOfBounds {
                field: "fresnel_radius_m",
                ..
            })
        ));

        let good = vec![make_test_haoh_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FIRST_FRESNEL_ZONE_CLEAR,
                1,
                &good,
                MAX_HAOH_LATENCY_NS + 1
            ),
            Err(HaohError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaohDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaohError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoh_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoh_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoh(&single),
            derive_merkle_root_haoh(&single)
        );
        let five: Vec<HaohFresnelDiffractionNode> =
            (0..5).map(|idx| make_test_haoh_node(idx, 3)).collect();
        let eight: Vec<HaohFresnelDiffractionNode> =
            (0..8).map(|idx| make_test_haoh_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoh(&five);
        let r8 = derive_merkle_root_haoh(&eight);
        assert_ne!(r5, derive_merkle_root_haoh(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoh(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoh(&[]),
            blake3_hash(b"HAOH-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoh_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoh_node(0, 1);
        n.fresnel_zone_clearance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "fresnel_zone_clearance_ppm",
                ..
            })
        ));

        let mut n = make_test_haoh_node(0, 1);
        n.diffraction_sidelobe_null_ppm = MIN_HAOH_DIFFRACTION_NULL_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FIRST_FRESNEL_ZONE_CLEAR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaohError::ThresholdBelowMinimum {
                field: "diffraction_sidelobe_null_ppm",
                ..
            })
        ));
        n.diffraction_sidelobe_null_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "diffraction_sidelobe_null_ppm",
                ..
            })
        ));

        let mut n = make_test_haoh_node(0, 1);
        n.grazing_link_margin_db_x100 = 6_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "grazing_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoh_node(0, 1);
        n.edge_phase_coherence_ppm = MIN_HAOH_EDGE_PHASE_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FIRST_FRESNEL_ZONE_CLEAR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaohError::ThresholdBelowMinimum {
                field: "edge_phase_coherence_ppm",
                ..
            })
        ));
        n.edge_phase_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "edge_phase_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haoh_node(0, 1);
        n.fresnel_radius_m = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "fresnel_radius_m",
                ..
            })
        ));

        let mut n = make_test_haoh_node(0, 1);
        n.limb_grazing_angle_mdeg = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FIRST_FRESNEL_ZONE_CLEAR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaohError::FresnelOutOfBounds {
                field: "limb_grazing_angle_mdeg",
                ..
            })
        ));
        n.limb_grazing_angle_mdeg = 3_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FIRST_FRESNEL_ZONE_CLEAR, 1, &[n]),
            Err(HaohError::FresnelOutOfBounds {
                field: "limb_grazing_angle_mdeg",
                ..
            })
        ));

        let nodes = vec![make_test_haoh_node(0, 1), make_test_haoh_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_KNIFE_EDGE_APODIZED_MASK, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOH");
        assert_eq!(wire[4], HAOH_WIRE_VERSION);
        assert_eq!(wire[5], HAOH_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_KNIFE_EDGE_APODIZED_MASK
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
            230_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.fresnel_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaohDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoh_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaohFresnelDiffractionNode {
            terminal_node_id: 1,
            fresnel_zone_clearance_ppm: MIN_HAOH_FRESNEL_CLEARANCE_PPM,
            diffraction_sidelobe_null_ppm: MIN_HAOH_DIFFRACTION_NULL_PPM,
            grazing_link_margin_db_x100: MIN_HAOH_GRAZING_LINK_MARGIN_DB_X100,
            edge_phase_coherence_ppm: MIN_HAOH_EDGE_PHASE_COHERENCE_PPM,
            fresnel_radius_m: 2,
            limb_grazing_angle_mdeg: 5,
            fresnel_telemetry_digest: blake3_hash(b"MIN-FRESNEL"),
        };
        let max_node = HaohFresnelDiffractionNode {
            terminal_node_id: 2,
            fresnel_zone_clearance_ppm: 1_000_000,
            diffraction_sidelobe_null_ppm: 1_000_000,
            grazing_link_margin_db_x100: 6_800,
            edge_phase_coherence_ppm: 1_000_000,
            fresnel_radius_m: 2_500,
            limb_grazing_angle_mdeg: 3_600,
            fresnel_telemetry_digest: blake3_hash(b"MAX-FRESNEL"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_GRAZING_HORIZON_RELAY_ARC,
                1,
                &[min_node, max_node],
                MAX_HAOH_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_fresnel_zone_clearance_ppm, 998_000);
        assert_eq!(desc.mean_diffraction_sidelobe_null_ppm, 997_500);
        assert_eq!(desc.mean_grazing_link_margin_db_x100, 4_725);
        assert_eq!(desc.mean_edge_phase_coherence_ppm, 997_000);
        assert_eq!(desc.mean_fresnel_radius_m, 1_251);
        assert_eq!(desc.mean_limb_grazing_angle_mdeg, 1_802);
        assert_eq!(desc.execution_latency_ns, MAX_HAOH_LATENCY_NS);
    }
}
