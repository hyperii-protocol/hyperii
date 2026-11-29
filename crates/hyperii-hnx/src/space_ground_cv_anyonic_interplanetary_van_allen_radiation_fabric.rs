#![forbid(unsafe_code)]

//! Stage 348 (`HANV` — ADR-579 / CONF-330 / Chapter 332):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Van-Allen Radiation-Belt Proton-Event Link Resilience &
//! SEU Optical Framing Hardening Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across Van-Allen radiation-belt hardened optical nodes, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`HANV`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANV-VAN-ALLEN-RADIATION-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 348 (`HANV`).
pub const HANV_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x56];
/// Wire protocol version for Stage 348 descriptors.
pub const HANV_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanvDescriptor`].
pub const HANV_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 348 descriptors.
pub const HANV_FLAG_PROTON_BURST_HARDENED: u8 = 0x01;
pub const HANV_FLAG_SEU_FRAMING_LOCKED: u8 = 0x02;
pub const HANV_FLAG_ANNEALING_MARGIN_ACTIVE: u8 = 0x04;
pub const HANV_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANV_DEFAULT_FLAGS: u8 = HANV_FLAG_PROTON_BURST_HARDENED
    | HANV_FLAG_SEU_FRAMING_LOCKED
    | HANV_FLAG_ANNEALING_MARGIN_ACTIVE
    | HANV_FLAG_PQ_AUTHENTICATED;

/// Supported Van-Allen radiation-belt resilience & SEU optical framing profiles.
pub const PROFILE_INNER_PROTON_BELT_CROSSING: u16 = 0x0201;
pub const PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING: u16 = 0x0202;
pub const PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC: u16 = 0x0203;

/// Maximum permitted Van-Allen resilience engine execution latency (10.00 ms).
pub const MAX_HANV_LATENCY_NS: u64 = 10_000_000;
/// Minimum required SEU optical frame recovery fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANV_SEU_RECOVERY_PPM: u32 = 995_000;
/// Minimum required star-tracker radiation flash immunity (0.996000 = 996,000 ppm).
pub const MIN_HANV_TRACKER_IMMUNITY_PPM: u32 = 996_000;
/// Minimum required belt-crossing optical link margin (22.00 dB = 2,200 x100).
pub const MIN_HANV_LINK_MARGIN_DB_X100: u32 = 2_200;
/// Minimum required laser diode radiation-annealing stability (0.994000 = 994,000 ppm).
pub const MIN_HANV_ANNEALING_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 348 keyed MACs.
pub const HANV_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANV-VAN-ALLEN-RADIATION-V1";

/// Error variants surfaced by Stage 348 Van-Allen radiation resilience synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanvError {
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
    EmptyBeltNodeSet,
    BeltOutOfBounds {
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

impl fmt::Display for HanvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANV byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANV magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANV wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANV flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANV Van-Allen profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANV epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyBeltNodeSet => write!(f, "empty HANV Van-Allen belt node set"),
            Self::BeltOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANV belt node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANV belt node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANV latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid HANV Van-Allen Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid HANV telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid HANV latched post-state root"),
            Self::InvalidMac => write!(f, "invalid HANV keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for HanvError {}

/// Per-node Van-Allen radiation-belt resilience & SEU optical framing telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanvVanAllenNode {
    pub belt_node_id: u32,
    pub seu_frame_recovery_fidelity_ppm: u32,
    pub star_tracker_rad_immunity_ppm: u32,
    pub belt_crossing_link_margin_db_x100: u32,
    pub laser_annealing_stability_ppm: u32,
    pub proton_flux_pfu: u32,
    pub scrub_cycle_latency_us: u32,
    pub radiation_telemetry_digest: [u8; 32],
}

impl HanvVanAllenNode {
    /// Deterministic BLAKE3 leaf hash representing this Van-Allen radiation-belt node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANVLEAF");
        buf[8..12].copy_from_slice(&self.belt_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.seu_frame_recovery_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.star_tracker_rad_immunity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.belt_crossing_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.laser_annealing_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.proton_flux_pfu.to_le_bytes());
        buf[32..36].copy_from_slice(&self.scrub_cycle_latency_us.to_le_bytes());
        buf[36..68].copy_from_slice(&self.radiation_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 348 (`HANV`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanvDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_seu_frame_recovery_fidelity_ppm: u32,
    pub mean_star_tracker_rad_immunity_ppm: u32,
    pub mean_belt_crossing_link_margin_db_x100: u32,
    pub mean_laser_annealing_stability_ppm: u32,
    pub mean_proton_flux_pfu: u32,
    pub mean_scrub_cycle_latency_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub belt_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanvDescriptor>() == HANV_DESCRIPTOR_BYTES);

/// Validated Van-Allen radiation-belt batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanvValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_seu_frame_recovery_fidelity_ppm: u32,
    pub mean_star_tracker_rad_immunity_ppm: u32,
    pub mean_belt_crossing_link_margin_db_x100: u32,
    pub mean_laser_annealing_stability_ppm: u32,
    pub mean_proton_flux_pfu: u32,
    pub mean_scrub_cycle_latency_us: u32,
    pub belt_merkle_root: [u8; 32],
}

/// Validates whether a Stage 348 Van-Allen radiation profile identifier is supported.
#[must_use]
pub const fn is_valid_hanv_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_INNER_PROTON_BELT_CROSSING
            | PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING
            | PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over Van-Allen belt nodes.
#[must_use]
pub fn derive_merkle_root_hanv(nodes: &[HanvVanAllenNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANV-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanvVanAllenNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANV");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over Van-Allen belt means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanv(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    belt_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANV-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(belt_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanv(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    belt_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANV-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(belt_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANV_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanv_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANV_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanv_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanvError> {
    if value > max_allowed {
        return Err(HanvError::BeltOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanvError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanvDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANV_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANV_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_seu_frame_recovery_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_star_tracker_rad_immunity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_belt_crossing_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_laser_annealing_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_proton_flux_pfu.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_scrub_cycle_latency_us.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.belt_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanvError> {
        if bytes.len() != HANV_DESCRIPTOR_BYTES {
            return Err(HanvError::InvalidLength {
                expected: HANV_DESCRIPTOR_BYTES,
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
        let mean_seu_frame_recovery_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_star_tracker_rad_immunity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_belt_crossing_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_laser_annealing_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_proton_flux_pfu = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_scrub_cycle_latency_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut belt_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        belt_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_seu_frame_recovery_fidelity_ppm,
            mean_star_tracker_rad_immunity_ppm,
            mean_belt_crossing_link_margin_db_x100,
            mean_laser_annealing_stability_ppm,
            mean_proton_flux_pfu,
            mean_scrub_cycle_latency_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            belt_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 348 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanvVanAllenNode]>,
    ) -> Result<Self, HanvError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANV_MAGIC {
            return Err(HanvError::InvalidMagic(desc.magic));
        }
        if desc.version != HANV_WIRE_VERSION {
            return Err(HanvError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANV_DEFAULT_FLAGS {
            return Err(HanvError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanv_profile(desc.profile_id) {
            return Err(HanvError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HanvError::EmptyBeltNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANV_LATENCY_NS {
            return Err(HanvError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANV_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HanvError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanv(nodes);
            if desc.belt_merkle_root != expected_merkle {
                return Err(HanvError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanv(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_seu_frame_recovery_fidelity_ppm,
                desc.mean_star_tracker_rad_immunity_ppm,
                desc.mean_belt_crossing_link_margin_db_x100,
                desc.mean_laser_annealing_stability_ppm,
                desc.mean_proton_flux_pfu,
                desc.mean_scrub_cycle_latency_us,
            ],
            desc.execution_latency_ns,
            &desc.belt_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanvError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanv(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.belt_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanvError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanv_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanvError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 348 Van-Allen Radiation-Belt Resilience Fabric.
#[derive(Debug, Clone)]
pub struct HanvVanAllenEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanvVanAllenEngine {
    /// Initializes a new Van-Allen resilience engine with genesis root `HANV-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANV-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, Van-Allen belt bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanvVanAllenNode],
    ) -> Result<HanvValidatedBatch, HanvError> {
        if !is_valid_hanv_profile(profile_id) {
            return Err(HanvError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanvError::EmptyBeltNodeSet);
        }

        let mut sum_seu: u64 = 0;
        let mut sum_rad: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_ann: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_scrub: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanv_threshold_bound(
                index,
                "seu_frame_recovery_fidelity_ppm",
                node.seu_frame_recovery_fidelity_ppm,
                MIN_HANV_SEU_RECOVERY_PPM,
                1_000_000,
            )?;
            check_hanv_threshold_bound(
                index,
                "star_tracker_rad_immunity_ppm",
                node.star_tracker_rad_immunity_ppm,
                MIN_HANV_TRACKER_IMMUNITY_PPM,
                1_000_000,
            )?;
            check_hanv_threshold_bound(
                index,
                "belt_crossing_link_margin_db_x100",
                node.belt_crossing_link_margin_db_x100,
                MIN_HANV_LINK_MARGIN_DB_X100,
                6_500,
            )?;
            check_hanv_threshold_bound(
                index,
                "laser_annealing_stability_ppm",
                node.laser_annealing_stability_ppm,
                MIN_HANV_ANNEALING_STABILITY_PPM,
                1_000_000,
            )?;
            if !(5..=15_000).contains(&node.proton_flux_pfu) {
                return Err(HanvError::BeltOutOfBounds {
                    index,
                    field: "proton_flux_pfu",
                    value: node.proton_flux_pfu,
                });
            }
            if !(10..=1_500).contains(&node.scrub_cycle_latency_us) {
                return Err(HanvError::BeltOutOfBounds {
                    index,
                    field: "scrub_cycle_latency_us",
                    value: node.scrub_cycle_latency_us,
                });
            }

            sum_seu += u64::from(node.seu_frame_recovery_fidelity_ppm);
            sum_rad += u64::from(node.star_tracker_rad_immunity_ppm);
            sum_margin += u64::from(node.belt_crossing_link_margin_db_x100);
            sum_ann += u64::from(node.laser_annealing_stability_ppm);
            sum_flux += u64::from(node.proton_flux_pfu);
            sum_scrub += u64::from(node.scrub_cycle_latency_us);
        }

        let count = nodes.len() as u64;
        Ok(HanvValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_seu_frame_recovery_fidelity_ppm: (sum_seu / count) as u32,
            mean_star_tracker_rad_immunity_ppm: (sum_rad / count) as u32,
            mean_belt_crossing_link_margin_db_x100: (sum_margin / count) as u32,
            mean_laser_annealing_stability_ppm: (sum_ann / count) as u32,
            mean_proton_flux_pfu: (sum_flux / count) as u32,
            mean_scrub_cycle_latency_us: (sum_scrub / count) as u32,
            belt_merkle_root: derive_merkle_root_hanv(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanvDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanvValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanvDescriptor, HanvError> {
        if execution_latency_ns > MAX_HANV_LATENCY_NS {
            return Err(HanvError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANV_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanv(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_seu_frame_recovery_fidelity_ppm,
                batch.mean_star_tracker_rad_immunity_ppm,
                batch.mean_belt_crossing_link_margin_db_x100,
                batch.mean_laser_annealing_stability_ppm,
                batch.mean_proton_flux_pfu,
                batch.mean_scrub_cycle_latency_us,
            ],
            execution_latency_ns,
            &batch.belt_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanv(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.belt_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanvDescriptor {
            magic: HANV_MAGIC,
            version: HANV_WIRE_VERSION,
            flags: HANV_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_seu_frame_recovery_fidelity_ppm: batch.mean_seu_frame_recovery_fidelity_ppm,
            mean_star_tracker_rad_immunity_ppm: batch.mean_star_tracker_rad_immunity_ppm,
            mean_belt_crossing_link_margin_db_x100: batch.mean_belt_crossing_link_margin_db_x100,
            mean_laser_annealing_stability_ppm: batch.mean_laser_annealing_stability_ppm,
            mean_proton_flux_pfu: batch.mean_proton_flux_pfu,
            mean_scrub_cycle_latency_us: batch.mean_scrub_cycle_latency_us,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            belt_merkle_root: batch.belt_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanv_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanvDescriptor,
        nodes: &[HanvVanAllenNode],
    ) -> Result<[u8; HANV_DESCRIPTOR_BYTES], HanvError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanvDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanvVanAllenNode],
        execution_latency_ns: u64,
    ) -> Result<(HanvDescriptor, [u8; HANV_DESCRIPTOR_BYTES]), HanvError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Van-Allen radiation-belt node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanv_node(index: u32, epoch: u32) -> HanvVanAllenNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANVNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanvVanAllenNode {
        belt_node_id: index + 1,
        seu_frame_recovery_fidelity_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        star_tracker_rad_immunity_ppm: 998_300 + (index * 17 + epoch * 5) % 1_600,
        belt_crossing_link_margin_db_x100: 2_940 + (index * 53 + epoch * 23) % 1_100,
        laser_annealing_stability_ppm: 996_900 + (index * 23 + epoch * 11) % 2_850,
        proton_flux_pfu: 420 + (index * 260 + epoch * 85) % 4_800,
        scrub_cycle_latency_us: 45 + (index * 37 + epoch * 17) % 520,
        radiation_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanvVanAllenEngine {
        HanvVanAllenEngine::new(
            blake3_hash(b"HANV-UNIT-MAC-KEY"),
            blake3_hash(b"HANV-UNIT-TX-HGEI"),
            blake3_hash(b"HANV-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanv_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanvDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_INNER_PROTON_BELT_CROSSING,
            PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING,
            PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanvVanAllenNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanv_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANV_LATENCY_NS
            } else {
                265_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 348 HANV latch must succeed");
            assert_eq!(desc.magic, HANV_MAGIC);
            assert_eq!(desc.version, HANV_WIRE_VERSION);
            assert_eq!(desc.flags, HANV_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanvDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanv_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanv_node(0, 1)]),
            Err(HanvError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_INNER_PROTON_BELT_CROSSING, 1, &[]),
            Err(HanvError::EmptyBeltNodeSet)
        ));

        let mut low_seu = vec![make_test_hanv_node(0, 1), make_test_hanv_node(1, 1)];
        low_seu[1].seu_frame_recovery_fidelity_ppm = MIN_HANV_SEU_RECOVERY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING,
                1,
                &low_seu,
                140_000
            ),
            Err(HanvError::ThresholdBelowMinimum {
                index: 1,
                field: "seu_frame_recovery_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanv_node(0, 1)];
        low_margin[0].belt_crossing_link_margin_db_x100 = MIN_HANV_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC,
                1,
                &low_margin,
                140_000
            ),
            Err(HanvError::ThresholdBelowMinimum {
                field: "belt_crossing_link_margin_db_x100",
                ..
            })
        ));

        let mut high_scrub = vec![make_test_hanv_node(0, 1)];
        high_scrub[0].scrub_cycle_latency_us = 1_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC,
                1,
                &high_scrub,
                140_000
            ),
            Err(HanvError::BeltOutOfBounds {
                field: "scrub_cycle_latency_us",
                ..
            })
        ));

        let good = vec![make_test_hanv_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                &good,
                MAX_HANV_LATENCY_NS + 1
            ),
            Err(HanvError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanvDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanvError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanv_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanv_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanv(&single),
            derive_merkle_root_hanv(&single)
        );
        let five: Vec<HanvVanAllenNode> = (0..5).map(|idx| make_test_hanv_node(idx, 3)).collect();
        let eight: Vec<HanvVanAllenNode> = (0..8).map(|idx| make_test_hanv_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanv(&five);
        let r8 = derive_merkle_root_hanv(&eight);
        assert_ne!(r5, derive_merkle_root_hanv(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanv(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanv(&[]),
            blake3_hash(b"HANV-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanv_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanv_node(0, 1);
        n.seu_frame_recovery_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_INNER_PROTON_BELT_CROSSING, 1, &[n]),
            Err(HanvError::BeltOutOfBounds {
                field: "seu_frame_recovery_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanv_node(0, 1);
        n.star_tracker_rad_immunity_ppm = MIN_HANV_TRACKER_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::ThresholdBelowMinimum {
                field: "star_tracker_rad_immunity_ppm",
                ..
            })
        ));
        n.star_tracker_rad_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::BeltOutOfBounds {
                field: "star_tracker_rad_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanv_node(0, 1);
        n.belt_crossing_link_margin_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_INNER_PROTON_BELT_CROSSING, 1, &[n]),
            Err(HanvError::BeltOutOfBounds {
                field: "belt_crossing_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanv_node(0, 1);
        n.laser_annealing_stability_ppm = MIN_HANV_ANNEALING_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::ThresholdBelowMinimum {
                field: "laser_annealing_stability_ppm",
                ..
            })
        ));
        n.laser_annealing_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::BeltOutOfBounds {
                field: "laser_annealing_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hanv_node(0, 1);
        n.proton_flux_pfu = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::BeltOutOfBounds {
                field: "proton_flux_pfu",
                ..
            })
        ));
        n.proton_flux_pfu = 15_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_INNER_PROTON_BELT_CROSSING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanvError::BeltOutOfBounds {
                field: "proton_flux_pfu",
                ..
            })
        ));

        let mut n = make_test_hanv_node(0, 1);
        n.scrub_cycle_latency_us = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_INNER_PROTON_BELT_CROSSING, 1, &[n]),
            Err(HanvError::BeltOutOfBounds {
                field: "scrub_cycle_latency_us",
                ..
            })
        ));

        let nodes = vec![make_test_hanv_node(0, 1), make_test_hanv_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING,
                1,
                &nodes,
                260_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANV");
        assert_eq!(wire[4], HANV_WIRE_VERSION);
        assert_eq!(wire[5], HANV_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_OUTER_ELECTRON_BELT_FEC_HARDENING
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
            260_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.belt_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanvDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanv_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanvVanAllenNode {
            belt_node_id: 1,
            seu_frame_recovery_fidelity_ppm: MIN_HANV_SEU_RECOVERY_PPM,
            star_tracker_rad_immunity_ppm: MIN_HANV_TRACKER_IMMUNITY_PPM,
            belt_crossing_link_margin_db_x100: MIN_HANV_LINK_MARGIN_DB_X100,
            laser_annealing_stability_ppm: MIN_HANV_ANNEALING_STABILITY_PPM,
            proton_flux_pfu: 5,
            scrub_cycle_latency_us: 10,
            radiation_telemetry_digest: blake3_hash(b"MIN-VAN-ALLEN"),
        };
        let max_node = HanvVanAllenNode {
            belt_node_id: 2,
            seu_frame_recovery_fidelity_ppm: 1_000_000,
            star_tracker_rad_immunity_ppm: 1_000_000,
            belt_crossing_link_margin_db_x100: 6_500,
            laser_annealing_stability_ppm: 1_000_000,
            proton_flux_pfu: 15_000,
            scrub_cycle_latency_us: 1_500,
            radiation_telemetry_digest: blake3_hash(b"MAX-VAN-ALLEN"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_MEO_RADIATION_SEU_SCRUB_SYNC,
                1,
                &[min_node, max_node],
                MAX_HANV_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_seu_frame_recovery_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_star_tracker_rad_immunity_ppm, 998_000);
        assert_eq!(desc.mean_belt_crossing_link_margin_db_x100, 4_350);
        assert_eq!(desc.mean_laser_annealing_stability_ppm, 997_000);
        assert_eq!(desc.mean_proton_flux_pfu, 7_502);
        assert_eq!(desc.mean_scrub_cycle_latency_us, 755);
        assert_eq!(desc.execution_latency_ns, MAX_HANV_LATENCY_NS);
    }
}
