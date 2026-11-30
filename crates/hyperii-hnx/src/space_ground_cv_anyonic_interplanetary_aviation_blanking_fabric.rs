#![forbid(unsafe_code)]

//! Stage 384 (`HAON`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Aviation-Corridor ADS-B Radar
//! Laser-Safety Beam-Blanking & Optical Shutter Interlock Mesh Fabric (`ADR-615`,
//! `CONF-366`, Chapter 368).
//!
//! Enforces optical blanking reliability, ADS-B/radar track-lock fidelity, buffered
//! handover link margins, frame-buffer continuity, shutter actuation and safety corridor
//! radius bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated with keyed BLAKE3 MACs under `HYPERII-V3-HAON-AVIATION-BLANKING-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 384 (`HAON`).
pub const HAON_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4E];
/// Wire protocol version for Stage 384 descriptors.
pub const HAON_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaonDescriptor`].
pub const HAON_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 384 descriptors.
pub const HAON_FLAG_ADSB_TRACKING_ARMED: u8 = 0x01;
pub const HAON_FLAG_OPTICAL_SHUTTER_INTERLOCKED: u8 = 0x02;
pub const HAON_FLAG_HANDOVER_PRE_STAGED: u8 = 0x04;
pub const HAON_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAON_DEFAULT_FLAGS: u8 = HAON_FLAG_ADSB_TRACKING_ARMED
    | HAON_FLAG_OPTICAL_SHUTTER_INTERLOCKED
    | HAON_FLAG_HANDOVER_PRE_STAGED
    | HAON_FLAG_PQ_AUTHENTICATED;

/// Supported aviation laser-safety beam-blanking & shutter interlock profiles.
pub const PROFILE_ADSB_DUAL_RADAR_BLANKING: u16 = 0x0201;
pub const PROFILE_THERMAL_LWIR_WINGTIP_GUARD: u16 = 0x0202;
pub const PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER: u16 = 0x0203;

/// Maximum permitted aviation blanking fabric execution latency (10.00 ms).
pub const MAX_HAON_LATENCY_NS: u64 = 10_000_000;
/// Minimum required shutter beam-blanking reliability (0.996000 = 996,000 ppm).
pub const MIN_HAON_BLANKING_RELIABILITY_PPM: u32 = 996_000;
/// Minimum required ADS-B / primary-radar track lock fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAON_RADAR_ADSB_TRACK_LOCK_PPM: u32 = 995_000;
/// Minimum required handover link margin during shutter gating (30.50 dB = 3,050 x100).
pub const MIN_HAON_HANDOFF_LINK_MARGIN_DB_X100: u32 = 3_050;
/// Minimum required frame-buffer continuity during blanking (0.994000 = 994,000 ppm).
pub const MIN_HAON_FRAME_BUFFER_CONTINUITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 384 keyed MACs.
pub const HAON_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAON-AVIATION-BLANKING-V1";

/// Error variants surfaced by Stage 384 aviation beam-blanking fabric engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaonError {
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
    EmptyBlankingNodeSet,
    BlankingOutOfBounds {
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

impl fmt::Display for HaonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAON descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAON magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAON wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAON flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAON profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAON non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyBlankingNodeSet => {
                write!(f, "HAON aviation blanking node slice must not be empty")
            }
            Self::BlankingOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAON blanking node {index} field `{field}` out of bounds: {value}"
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
                    "HAON blanking node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAON latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAON aviation blanking Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAON telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAON latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAON keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaonError {}

/// Single aviation-corridor ADS-B beam-blanking & optical shutter relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaonAviationBlankingNode {
    pub terminal_node_id: u32,
    pub blanking_reliability_ppm: u32,
    pub radar_adsb_track_lock_ppm: u32,
    pub handoff_link_margin_db_x100: u32,
    pub frame_buffer_continuity_ppm: u32,
    pub shutter_actuation_us: u32,
    pub corridor_guard_radius_m: u32,
    pub blanking_telemetry_digest: [u8; 32],
}

impl HaonAviationBlankingNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAONLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.blanking_reliability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.radar_adsb_track_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.handoff_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.frame_buffer_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.shutter_actuation_us.to_le_bytes());
        buf[32..36].copy_from_slice(&self.corridor_guard_radius_m.to_le_bytes());
        buf[36..68].copy_from_slice(&self.blanking_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 384 (`HAON`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaonDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_blanking_reliability_ppm: u32,
    pub mean_radar_adsb_track_lock_ppm: u32,
    pub mean_handoff_link_margin_db_x100: u32,
    pub mean_frame_buffer_continuity_ppm: u32,
    pub mean_shutter_actuation_us: u32,
    pub mean_corridor_guard_radius_m: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub blanking_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaonDescriptor>() == HAON_DESCRIPTOR_BYTES);

/// Validated aviation beam-blanking batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaonValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_blanking_reliability_ppm: u32,
    pub mean_radar_adsb_track_lock_ppm: u32,
    pub mean_handoff_link_margin_db_x100: u32,
    pub mean_frame_buffer_continuity_ppm: u32,
    pub mean_shutter_actuation_us: u32,
    pub mean_corridor_guard_radius_m: u32,
    pub blanking_merkle_root: [u8; 32],
}

/// Validates whether a Stage 384 aviation beam-blanking profile identifier is supported.
#[must_use]
pub const fn is_valid_haon_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ADSB_DUAL_RADAR_BLANKING
            | PROFILE_THERMAL_LWIR_WINGTIP_GUARD
            | PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over blanking nodes.
#[must_use]
pub fn derive_merkle_root_haon(nodes: &[HaonAviationBlankingNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAON-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaonAviationBlankingNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAON");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over aviation blanking means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haon(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    blanking_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAON-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(blanking_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haon(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    blanking_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAON-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(blanking_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAON_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haon_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAON_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haon_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaonError> {
    if value > max_allowed {
        return Err(HaonError::BlankingOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaonError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaonDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAON_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAON_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_blanking_reliability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_radar_adsb_track_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_handoff_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_frame_buffer_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_shutter_actuation_us.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_corridor_guard_radius_m.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.blanking_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaonError> {
        if bytes.len() != HAON_DESCRIPTOR_BYTES {
            return Err(HaonError::InvalidLength {
                expected: HAON_DESCRIPTOR_BYTES,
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
        let mean_blanking_reliability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_radar_adsb_track_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_handoff_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_frame_buffer_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_shutter_actuation_us =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_corridor_guard_radius_m =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut blanking_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        blanking_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_blanking_reliability_ppm,
            mean_radar_adsb_track_lock_ppm,
            mean_handoff_link_margin_db_x100,
            mean_frame_buffer_continuity_ppm,
            mean_shutter_actuation_us,
            mean_corridor_guard_radius_m,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            blanking_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 384 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaonAviationBlankingNode]>,
    ) -> Result<Self, HaonError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAON_MAGIC {
            return Err(HaonError::InvalidMagic(desc.magic));
        }
        if desc.version != HAON_WIRE_VERSION {
            return Err(HaonError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAON_DEFAULT_FLAGS {
            return Err(HaonError::InvalidFlags(desc.flags));
        }
        if !is_valid_haon_profile(desc.profile_id) {
            return Err(HaonError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaonError::EmptyBlankingNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAON_LATENCY_NS {
            return Err(HaonError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAON_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaonError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haon(nodes);
            if desc.blanking_merkle_root != expected_merkle {
                return Err(HaonError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haon(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_blanking_reliability_ppm,
                desc.mean_radar_adsb_track_lock_ppm,
                desc.mean_handoff_link_margin_db_x100,
                desc.mean_frame_buffer_continuity_ppm,
                desc.mean_shutter_actuation_us,
                desc.mean_corridor_guard_radius_m,
            ],
            desc.execution_latency_ns,
            &desc.blanking_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaonError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haon(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.blanking_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaonError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haon_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaonError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 384 Aviation Beam-Blanking Fabric.
#[derive(Debug, Clone)]
pub struct HaonAviationBlankingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaonAviationBlankingEngine {
    /// Initializes a new aviation blanking engine with genesis root `HAON-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAON-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, blanking bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaonAviationBlankingNode],
    ) -> Result<HaonValidatedBatch, HaonError> {
        if !is_valid_haon_profile(profile_id) {
            return Err(HaonError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaonError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaonError::EmptyBlankingNodeSet);
        }

        let mut sum_rel: u64 = 0;
        let mut sum_trk: u64 = 0;
        let mut sum_mrg: u64 = 0;
        let mut sum_buf: u64 = 0;
        let mut sum_act: u64 = 0;
        let mut sum_rad: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haon_min_bound(
                index,
                "blanking_reliability_ppm",
                node.blanking_reliability_ppm,
                MIN_HAON_BLANKING_RELIABILITY_PPM,
                1_000_000,
            )?;
            check_haon_min_bound(
                index,
                "radar_adsb_track_lock_ppm",
                node.radar_adsb_track_lock_ppm,
                MIN_HAON_RADAR_ADSB_TRACK_LOCK_PPM,
                1_000_000,
            )?;
            check_haon_min_bound(
                index,
                "handoff_link_margin_db_x100",
                node.handoff_link_margin_db_x100,
                MIN_HAON_HANDOFF_LINK_MARGIN_DB_X100,
                7_400,
            )?;
            check_haon_min_bound(
                index,
                "frame_buffer_continuity_ppm",
                node.frame_buffer_continuity_ppm,
                MIN_HAON_FRAME_BUFFER_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(15..=1_800).contains(&node.shutter_actuation_us) {
                return Err(HaonError::BlankingOutOfBounds {
                    index,
                    field: "shutter_actuation_us",
                    value: node.shutter_actuation_us,
                });
            }
            if !(120..=18_500).contains(&node.corridor_guard_radius_m) {
                return Err(HaonError::BlankingOutOfBounds {
                    index,
                    field: "corridor_guard_radius_m",
                    value: node.corridor_guard_radius_m,
                });
            }

            sum_rel += u64::from(node.blanking_reliability_ppm);
            sum_trk += u64::from(node.radar_adsb_track_lock_ppm);
            sum_mrg += u64::from(node.handoff_link_margin_db_x100);
            sum_buf += u64::from(node.frame_buffer_continuity_ppm);
            sum_act += u64::from(node.shutter_actuation_us);
            sum_rad += u64::from(node.corridor_guard_radius_m);
        }

        let count = nodes.len() as u64;
        Ok(HaonValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_blanking_reliability_ppm: (sum_rel / count) as u32,
            mean_radar_adsb_track_lock_ppm: (sum_trk / count) as u32,
            mean_handoff_link_margin_db_x100: (sum_mrg / count) as u32,
            mean_frame_buffer_continuity_ppm: (sum_buf / count) as u32,
            mean_shutter_actuation_us: (sum_act / count) as u32,
            mean_corridor_guard_radius_m: (sum_rad / count) as u32,
            blanking_merkle_root: derive_merkle_root_haon(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaonDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaonValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaonDescriptor, HaonError> {
        if execution_latency_ns > MAX_HAON_LATENCY_NS {
            return Err(HaonError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAON_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haon(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_blanking_reliability_ppm,
                batch.mean_radar_adsb_track_lock_ppm,
                batch.mean_handoff_link_margin_db_x100,
                batch.mean_frame_buffer_continuity_ppm,
                batch.mean_shutter_actuation_us,
                batch.mean_corridor_guard_radius_m,
            ],
            execution_latency_ns,
            &batch.blanking_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haon(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.blanking_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaonDescriptor {
            magic: HAON_MAGIC,
            version: HAON_WIRE_VERSION,
            flags: HAON_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_blanking_reliability_ppm: batch.mean_blanking_reliability_ppm,
            mean_radar_adsb_track_lock_ppm: batch.mean_radar_adsb_track_lock_ppm,
            mean_handoff_link_margin_db_x100: batch.mean_handoff_link_margin_db_x100,
            mean_frame_buffer_continuity_ppm: batch.mean_frame_buffer_continuity_ppm,
            mean_shutter_actuation_us: batch.mean_shutter_actuation_us,
            mean_corridor_guard_radius_m: batch.mean_corridor_guard_radius_m,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            blanking_merkle_root: batch.blanking_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haon_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaonDescriptor,
        nodes: &[HaonAviationBlankingNode],
    ) -> Result<[u8; HAON_DESCRIPTOR_BYTES], HaonError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaonError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaonDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaonAviationBlankingNode],
        execution_latency_ns: u64,
    ) -> Result<(HaonDescriptor, [u8; HAON_DESCRIPTOR_BYTES]), HaonError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an aviation beam-blanking optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haon_node(index: u32, epoch: u32) -> HaonAviationBlankingNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAONNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaonAviationBlankingNode {
        terminal_node_id: index + 1,
        blanking_reliability_ppm: 998_460 + (index * 19 + epoch * 7) % 1_360,
        radar_adsb_track_lock_ppm: 997_820 + (index * 23 + epoch * 9) % 1_920,
        handoff_link_margin_db_x100: 4_010 + (index * 53 + epoch * 17) % 1_920,
        frame_buffer_continuity_ppm: 996_940 + (index * 21 + epoch * 11) % 2_760,
        shutter_actuation_us: 95 + (index * 37 + epoch * 13) % 640,
        corridor_guard_radius_m: 1_250 + (index * 310 + epoch * 120) % 6_800,
        blanking_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaonAviationBlankingEngine {
        HaonAviationBlankingEngine::new(
            blake3_hash(b"HAON-UNIT-MAC-KEY"),
            blake3_hash(b"HAON-UNIT-TX-HGEI"),
            blake3_hash(b"HAON-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haon_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaonDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ADSB_DUAL_RADAR_BLANKING,
            PROFILE_THERMAL_LWIR_WINGTIP_GUARD,
            PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaonAviationBlankingNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haon_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAON_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 384 HAON latch must succeed");
            assert_eq!(desc.magic, HAON_MAGIC);
            assert_eq!(desc.version, HAON_WIRE_VERSION);
            assert_eq!(desc.flags, HAON_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaonDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haon_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haon_node(0, 1)]),
            Err(HaonError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[]),
            Err(HaonError::EmptyBlankingNodeSet)
        ));

        let mut low_rel = vec![make_test_haon_node(0, 1), make_test_haon_node(1, 1)];
        low_rel[1].blanking_reliability_ppm = MIN_HAON_BLANKING_RELIABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_THERMAL_LWIR_WINGTIP_GUARD, 1, &low_rel, 150_000),
            Err(HaonError::ThresholdBelowMinimum {
                index: 1,
                field: "blanking_reliability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haon_node(0, 1)];
        low_margin[0].handoff_link_margin_db_x100 = MIN_HAON_HANDOFF_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER,
                1,
                &low_margin,
                150_000
            ),
            Err(HaonError::ThresholdBelowMinimum {
                field: "handoff_link_margin_db_x100",
                ..
            })
        ));

        let mut high_act = vec![make_test_haon_node(0, 1)];
        high_act[0].shutter_actuation_us = 1_801;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER,
                1,
                &high_act,
                150_000
            ),
            Err(HaonError::BlankingOutOfBounds {
                field: "shutter_actuation_us",
                ..
            })
        ));

        let good = vec![make_test_haon_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADSB_DUAL_RADAR_BLANKING,
                1,
                &good,
                MAX_HAON_LATENCY_NS + 1
            ),
            Err(HaonError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaonDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaonError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haon_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haon_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haon(&single),
            derive_merkle_root_haon(&single)
        );
        let five: Vec<HaonAviationBlankingNode> =
            (0..5).map(|idx| make_test_haon_node(idx, 3)).collect();
        let eight: Vec<HaonAviationBlankingNode> =
            (0..8).map(|idx| make_test_haon_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haon(&five);
        let r8 = derive_merkle_root_haon(&eight);
        assert_ne!(r5, derive_merkle_root_haon(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haon(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haon(&[]),
            blake3_hash(b"HAON-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haon_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haon_node(0, 1);
        n.blanking_reliability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "blanking_reliability_ppm",
                ..
            })
        ));

        let mut n = make_test_haon_node(0, 1);
        n.radar_adsb_track_lock_ppm = MIN_HAON_RADAR_ADSB_TRACK_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADSB_DUAL_RADAR_BLANKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaonError::ThresholdBelowMinimum {
                field: "radar_adsb_track_lock_ppm",
                ..
            })
        ));
        n.radar_adsb_track_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "radar_adsb_track_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haon_node(0, 1);
        n.handoff_link_margin_db_x100 = 7_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "handoff_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haon_node(0, 1);
        n.frame_buffer_continuity_ppm = MIN_HAON_FRAME_BUFFER_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADSB_DUAL_RADAR_BLANKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaonError::ThresholdBelowMinimum {
                field: "frame_buffer_continuity_ppm",
                ..
            })
        ));
        n.frame_buffer_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "frame_buffer_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_haon_node(0, 1);
        n.shutter_actuation_us = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "shutter_actuation_us",
                ..
            })
        ));

        let mut n = make_test_haon_node(0, 1);
        n.corridor_guard_radius_m = 119;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADSB_DUAL_RADAR_BLANKING,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaonError::BlankingOutOfBounds {
                field: "corridor_guard_radius_m",
                ..
            })
        ));
        n.corridor_guard_radius_m = 18_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADSB_DUAL_RADAR_BLANKING, 1, &[n]),
            Err(HaonError::BlankingOutOfBounds {
                field: "corridor_guard_radius_m",
                ..
            })
        ));

        let nodes = vec![make_test_haon_node(0, 1), make_test_haon_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_THERMAL_LWIR_WINGTIP_GUARD, 1, &nodes, 215_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAON");
        assert_eq!(wire[4], HAON_WIRE_VERSION);
        assert_eq!(wire[5], HAON_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_THERMAL_LWIR_WINGTIP_GUARD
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
            215_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.blanking_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaonDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haon_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaonAviationBlankingNode {
            terminal_node_id: 1,
            blanking_reliability_ppm: MIN_HAON_BLANKING_RELIABILITY_PPM,
            radar_adsb_track_lock_ppm: MIN_HAON_RADAR_ADSB_TRACK_LOCK_PPM,
            handoff_link_margin_db_x100: MIN_HAON_HANDOFF_LINK_MARGIN_DB_X100,
            frame_buffer_continuity_ppm: MIN_HAON_FRAME_BUFFER_CONTINUITY_PPM,
            shutter_actuation_us: 15,
            corridor_guard_radius_m: 120,
            blanking_telemetry_digest: blake3_hash(b"MIN-BLANKING"),
        };
        let max_node = HaonAviationBlankingNode {
            terminal_node_id: 2,
            blanking_reliability_ppm: 1_000_000,
            radar_adsb_track_lock_ppm: 1_000_000,
            handoff_link_margin_db_x100: 7_400,
            frame_buffer_continuity_ppm: 1_000_000,
            shutter_actuation_us: 1_800,
            corridor_guard_radius_m: 18_500,
            blanking_telemetry_digest: blake3_hash(b"MAX-BLANKING"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_PREDICTIVE_GROUND_HANDOFF_SHUTTER,
                1,
                &[min_node, max_node],
                MAX_HAON_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_blanking_reliability_ppm, 998_000);
        assert_eq!(desc.mean_radar_adsb_track_lock_ppm, 997_500);
        assert_eq!(desc.mean_handoff_link_margin_db_x100, 5_225);
        assert_eq!(desc.mean_frame_buffer_continuity_ppm, 997_000);
        assert_eq!(desc.mean_shutter_actuation_us, 907);
        assert_eq!(desc.mean_corridor_guard_radius_m, 9_310);
        assert_eq!(desc.execution_latency_ns, MAX_HAON_LATENCY_NS);
    }
}
