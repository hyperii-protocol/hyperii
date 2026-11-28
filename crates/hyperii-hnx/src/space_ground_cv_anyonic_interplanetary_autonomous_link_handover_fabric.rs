#![forbid(unsafe_code)]

//! Stage 310 (`HANB` — ADR-541 / CONF-292 / Chapter 294):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Deep-Space Link-Budget Handover & Optical Power
//! Allocation Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space optical handover links, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANB`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANB-AUTONOMOUS-LINK-HANDOVER-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 310 (`HANB`).
pub const HANB_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x42];
/// Wire protocol version for Stage 310 descriptors.
pub const HANB_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanbDescriptor`].
pub const HANB_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 310 descriptors.
pub const HANB_FLAG_HANDOVER_READY: u8 = 0x01;
pub const HANB_FLAG_POWER_ALLOCATED: u8 = 0x02;
pub const HANB_FLAG_LINK_MARGIN_VERIFIED: u8 = 0x04;
pub const HANB_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANB_DEFAULT_FLAGS: u8 = HANB_FLAG_HANDOVER_READY
    | HANB_FLAG_POWER_ALLOCATED
    | HANB_FLAG_LINK_MARGIN_VERIFIED
    | HANB_FLAG_PQ_AUTHENTICATED;

/// Supported autonomous deep-space link handover & optical power allocation profiles.
pub const PROFILE_HITLESS_GROUND_SITE_DIVERSITY: u16 = 0x0201;
pub const PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR: u16 = 0x0202;
pub const PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW: u16 = 0x0203;

/// Maximum permitted handover orchestration execution latency (10.00 ms).
pub const MAX_HANB_LATENCY_NS: u64 = 10_000_000;
/// Minimum required optical link-budget margin (7.00 dB = 700 x100).
pub const MIN_HANB_MARGIN_DB_X100: u32 = 700;
/// Minimum required gimbal/relay slew readiness (0.992000 = 992,000 ppm).
pub const MIN_HANB_SLEW_READINESS_PPM: u32 = 992_000;
/// Minimum required orbital link availability SLO fidelity (0.996000 = 996,000 ppm).
pub const MIN_HANB_AVAILABILITY_PPM: u32 = 996_000;
/// Minimum required hitless switchover continuity (0.995000 = 995,000 ppm).
pub const MIN_HANB_CONTINUITY_PPM: u32 = 995_000;

/// Cryptographic domain separation string for Stage 310 keyed MACs.
pub const HANB_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANB-AUTONOMOUS-LINK-HANDOVER-V1";

/// Error variants surfaced by Stage 310 link handover, power allocation, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanbError {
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
    EmptyHandoverLinkSet,
    LinkNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    MarginBelowThreshold {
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

impl fmt::Display for HanbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANB byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANB magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANB wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANB flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANB handover profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANB epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyHandoverLinkSet => write!(f, "HANB handover link set cannot be empty"),
            Self::LinkNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANB link[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::MarginBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANB link[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANB execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANB handover Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANB telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANB latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANB keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanbError {}

/// Per-link deep-space autonomous handover & optical power allocation telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanbHandoverLinkNode {
    pub link_id: u32,
    pub link_budget_margin_db_x100: u32,
    pub handover_slew_readiness_ppm: u32,
    pub tx_optical_power_allocation_mw: u32,
    pub availability_slo_fidelity_ppm: u32,
    pub fade_depth_headroom_db_x100: u32,
    pub hitless_switchover_continuity_ppm: u32,
    pub handover_ephemeris_digest: [u8; 32],
}

impl HanbHandoverLinkNode {
    /// Deterministic BLAKE3 leaf hash representing this handover link node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANBLEAF");
        buf[8..12].copy_from_slice(&self.link_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.link_budget_margin_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.handover_slew_readiness_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.tx_optical_power_allocation_mw.to_le_bytes());
        buf[24..28].copy_from_slice(&self.availability_slo_fidelity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.fade_depth_headroom_db_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.hitless_switchover_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.handover_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 310 (`HANB`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanbDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_link_budget_margin_db_x100: u32,
    pub mean_handover_slew_readiness_ppm: u32,
    pub mean_tx_optical_power_allocation_mw: u32,
    pub mean_availability_slo_fidelity_ppm: u32,
    pub mean_fade_depth_headroom_db_x100: u32,
    pub mean_hitless_switchover_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub handover_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanbDescriptor>() == HANB_DESCRIPTOR_BYTES);

/// Validated link handover batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanbValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_link_budget_margin_db_x100: u32,
    pub mean_handover_slew_readiness_ppm: u32,
    pub mean_tx_optical_power_allocation_mw: u32,
    pub mean_availability_slo_fidelity_ppm: u32,
    pub mean_fade_depth_headroom_db_x100: u32,
    pub mean_hitless_switchover_continuity_ppm: u32,
    pub handover_merkle_root: [u8; 32],
}

/// Validates whether a deep-space link handover profile identifier is supported.
#[must_use]
pub const fn is_valid_hanb_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_HITLESS_GROUND_SITE_DIVERSITY
            | PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR
            | PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over handover link leaves.
#[must_use]
pub fn derive_merkle_root_hanb(links: &[HanbHandoverLinkNode]) -> [u8; 32] {
    if links.is_empty() {
        return blake3_hash(b"HANB-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = links.iter().map(HanbHandoverLinkNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANB");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over link handover means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanb(
    profile_id: u16,
    epoch: u32,
    evaluated_links_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    handover_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANB-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_links_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(handover_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanb(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    handover_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANB-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(handover_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANB_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanb_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANB_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANB_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl HanbDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANB_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANB_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_links_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_link_budget_margin_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_handover_slew_readiness_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_tx_optical_power_allocation_mw.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_availability_slo_fidelity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_fade_depth_headroom_db_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_hitless_switchover_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.handover_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanbError> {
        if bytes.len() != HANB_DESCRIPTOR_BYTES {
            return Err(HanbError::InvalidLength {
                expected: HANB_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_links_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_link_budget_margin_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_handover_slew_readiness_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_tx_optical_power_allocation_mw =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_availability_slo_fidelity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_fade_depth_headroom_db_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_hitless_switchover_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut handover_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        handover_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_links_count,
            mean_link_budget_margin_db_x100,
            mean_handover_slew_readiness_ppm,
            mean_tx_optical_power_allocation_mw,
            mean_availability_slo_fidelity_ppm,
            mean_fade_depth_headroom_db_x100,
            mean_hitless_switchover_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            handover_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 310 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_links: Option<&[HanbHandoverLinkNode]>,
    ) -> Result<Self, HanbError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANB_MAGIC {
            return Err(HanbError::InvalidMagic(desc.magic));
        }
        if desc.version != HANB_WIRE_VERSION {
            return Err(HanbError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANB_DEFAULT_FLAGS {
            return Err(HanbError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanb_profile(desc.profile_id) {
            return Err(HanbError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_links_count == 0 {
            return Err(HanbError::EmptyHandoverLinkSet);
        }
        if desc.execution_latency_ns > MAX_HANB_LATENCY_NS {
            return Err(HanbError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANB_LATENCY_NS,
            });
        }

        if let Some(links) = expected_links {
            if links.len() != desc.evaluated_links_count as usize {
                return Err(HanbError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanb(links);
            if desc.handover_merkle_root != expected_merkle {
                return Err(HanbError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanb(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_links_count,
            [
                desc.mean_link_budget_margin_db_x100,
                desc.mean_handover_slew_readiness_ppm,
                desc.mean_tx_optical_power_allocation_mw,
                desc.mean_availability_slo_fidelity_ppm,
                desc.mean_fade_depth_headroom_db_x100,
                desc.mean_hitless_switchover_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.handover_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanbError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanb(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.handover_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanbError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanb_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanbError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 310 Autonomous Deep-Space Link Handover.
#[derive(Debug, Clone)]
pub struct HanbLinkHandoverEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanbLinkHandoverEngine {
    /// Initializes a new link-handover engine with genesis state root `HANB-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANB-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, handover thresholds, and aggregates means.
    pub fn step1_validate_links(
        &self,
        profile_id: u16,
        epoch: u32,
        links: &[HanbHandoverLinkNode],
    ) -> Result<HanbValidatedBatch, HanbError> {
        if !is_valid_hanb_profile(profile_id) {
            return Err(HanbError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if links.is_empty() {
            return Err(HanbError::EmptyHandoverLinkSet);
        }

        let mut sum_margin: u64 = 0;
        let mut sum_slew: u64 = 0;
        let mut sum_power: u64 = 0;
        let mut sum_avail: u64 = 0;
        let mut sum_fade: u64 = 0;
        let mut sum_cont: u64 = 0;

        for (index, link) in links.iter().enumerate() {
            if link.link_budget_margin_db_x100 > 4_500 {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "link_budget_margin_db_x100",
                    value: link.link_budget_margin_db_x100,
                });
            }
            if link.link_budget_margin_db_x100 < MIN_HANB_MARGIN_DB_X100 {
                return Err(HanbError::MarginBelowThreshold {
                    index,
                    field: "link_budget_margin_db_x100",
                    value: link.link_budget_margin_db_x100,
                    minimum: MIN_HANB_MARGIN_DB_X100,
                });
            }
            if link.handover_slew_readiness_ppm > 1_000_000 {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "handover_slew_readiness_ppm",
                    value: link.handover_slew_readiness_ppm,
                });
            }
            if link.handover_slew_readiness_ppm < MIN_HANB_SLEW_READINESS_PPM {
                return Err(HanbError::MarginBelowThreshold {
                    index,
                    field: "handover_slew_readiness_ppm",
                    value: link.handover_slew_readiness_ppm,
                    minimum: MIN_HANB_SLEW_READINESS_PPM,
                });
            }
            if !(500..=50_000).contains(&link.tx_optical_power_allocation_mw) {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "tx_optical_power_allocation_mw",
                    value: link.tx_optical_power_allocation_mw,
                });
            }
            if link.availability_slo_fidelity_ppm > 1_000_000 {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "availability_slo_fidelity_ppm",
                    value: link.availability_slo_fidelity_ppm,
                });
            }
            if link.availability_slo_fidelity_ppm < MIN_HANB_AVAILABILITY_PPM {
                return Err(HanbError::MarginBelowThreshold {
                    index,
                    field: "availability_slo_fidelity_ppm",
                    value: link.availability_slo_fidelity_ppm,
                    minimum: MIN_HANB_AVAILABILITY_PPM,
                });
            }
            if !(600..=4_000).contains(&link.fade_depth_headroom_db_x100) {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "fade_depth_headroom_db_x100",
                    value: link.fade_depth_headroom_db_x100,
                });
            }
            if link.hitless_switchover_continuity_ppm > 1_000_000 {
                return Err(HanbError::LinkNodeOutOfBounds {
                    index,
                    field: "hitless_switchover_continuity_ppm",
                    value: link.hitless_switchover_continuity_ppm,
                });
            }
            if link.hitless_switchover_continuity_ppm < MIN_HANB_CONTINUITY_PPM {
                return Err(HanbError::MarginBelowThreshold {
                    index,
                    field: "hitless_switchover_continuity_ppm",
                    value: link.hitless_switchover_continuity_ppm,
                    minimum: MIN_HANB_CONTINUITY_PPM,
                });
            }

            sum_margin += u64::from(link.link_budget_margin_db_x100);
            sum_slew += u64::from(link.handover_slew_readiness_ppm);
            sum_power += u64::from(link.tx_optical_power_allocation_mw);
            sum_avail += u64::from(link.availability_slo_fidelity_ppm);
            sum_fade += u64::from(link.fade_depth_headroom_db_x100);
            sum_cont += u64::from(link.hitless_switchover_continuity_ppm);
        }

        let count = links.len() as u64;
        Ok(HanbValidatedBatch {
            profile_id,
            epoch,
            evaluated_links_count: links.len() as u32,
            mean_link_budget_margin_db_x100: (sum_margin / count) as u32,
            mean_handover_slew_readiness_ppm: (sum_slew / count) as u32,
            mean_tx_optical_power_allocation_mw: (sum_power / count) as u32,
            mean_availability_slo_fidelity_ppm: (sum_avail / count) as u32,
            mean_fade_depth_headroom_db_x100: (sum_fade / count) as u32,
            mean_hitless_switchover_continuity_ppm: (sum_cont / count) as u32,
            handover_merkle_root: derive_merkle_root_hanb(links),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanbDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanbValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanbDescriptor, HanbError> {
        if execution_latency_ns > MAX_HANB_LATENCY_NS {
            return Err(HanbError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANB_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanb(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_links_count,
            [
                batch.mean_link_budget_margin_db_x100,
                batch.mean_handover_slew_readiness_ppm,
                batch.mean_tx_optical_power_allocation_mw,
                batch.mean_availability_slo_fidelity_ppm,
                batch.mean_fade_depth_headroom_db_x100,
                batch.mean_hitless_switchover_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.handover_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanb(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.handover_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanbDescriptor {
            magic: HANB_MAGIC,
            version: HANB_WIRE_VERSION,
            flags: HANB_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_links_count: batch.evaluated_links_count,
            mean_link_budget_margin_db_x100: batch.mean_link_budget_margin_db_x100,
            mean_handover_slew_readiness_ppm: batch.mean_handover_slew_readiness_ppm,
            mean_tx_optical_power_allocation_mw: batch.mean_tx_optical_power_allocation_mw,
            mean_availability_slo_fidelity_ppm: batch.mean_availability_slo_fidelity_ppm,
            mean_fade_depth_headroom_db_x100: batch.mean_fade_depth_headroom_db_x100,
            mean_hitless_switchover_continuity_ppm: batch.mean_hitless_switchover_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            handover_merkle_root: batch.handover_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanb_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanbDescriptor,
        links: &[HanbHandoverLinkNode],
    ) -> Result<[u8; HANB_DESCRIPTOR_BYTES], HanbError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanbDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(links))?;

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
        links: &[HanbHandoverLinkNode],
        execution_latency_ns: u64,
    ) -> Result<(HanbDescriptor, [u8; HANB_DESCRIPTOR_BYTES]), HanbError> {
        let batch = self.step1_validate_links(profile_id, epoch, links)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, links)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a handover link node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanb_node(index: u32, epoch: u32) -> HanbHandoverLinkNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANBNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanbHandoverLinkNode {
        link_id: index + 1,
        link_budget_margin_db_x100: 1_580 + (index * 31 + epoch * 11) % 650,
        handover_slew_readiness_ppm: 997_400 + (index * 19 + epoch * 7) % 2_400,
        tx_optical_power_allocation_mw: 8_200 + (index * 175 + epoch * 43) % 4_500,
        availability_slo_fidelity_ppm: 998_400 + (index * 13 + epoch * 5) % 1_500,
        fade_depth_headroom_db_x100: 1_420 + (index * 27 + epoch * 9) % 550,
        hitless_switchover_continuity_ppm: 998_100 + (index * 17 + epoch * 3) % 1_750,
        handover_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanbLinkHandoverEngine {
        HanbLinkHandoverEngine::new(
            blake3_hash(b"HANB-UNIT-MAC-KEY"),
            blake3_hash(b"HANB-UNIT-TX-HGEI"),
            blake3_hash(b"HANB-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanb_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanbDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_HITLESS_GROUND_SITE_DIVERSITY,
            PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR,
            PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let links: Vec<HanbHandoverLinkNode> = (0..(4 + step as u32))
                .map(|idx| make_test_hanb_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANB_LATENCY_NS
            } else {
                385_000 + (step as u64) * 50_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &links, latency)
                .expect("valid Stage 310 HANB latch must succeed");
            assert_eq!(desc.magic, HANB_MAGIC);
            assert_eq!(desc.version, HANB_WIRE_VERSION);
            assert_eq!(desc.flags, HANB_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanbDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&links))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanb_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_links(0x2222, 1, &[make_test_hanb_node(0, 1)]),
            Err(HanbError::UnknownProfile(0x2222))
        ));
        assert!(matches!(
            engine.step1_validate_links(PROFILE_HITLESS_GROUND_SITE_DIVERSITY, 1, &[]),
            Err(HanbError::EmptyHandoverLinkSet)
        ));

        let mut low_margin = vec![make_test_hanb_node(0, 1), make_test_hanb_node(1, 1)];
        low_margin[1].link_budget_margin_db_x100 = MIN_HANB_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_OCCULTATION_RELAY_POWER_ALLOCATOR,
                1,
                &low_margin,
                180_000
            ),
            Err(HanbError::MarginBelowThreshold {
                index: 1,
                field: "link_budget_margin_db_x100",
                ..
            })
        ));

        let mut low_avail = vec![make_test_hanb_node(0, 1)];
        low_avail[0].availability_slo_fidelity_ppm = MIN_HANB_AVAILABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
                1,
                &low_avail,
                180_000
            ),
            Err(HanbError::MarginBelowThreshold {
                field: "availability_slo_fidelity_ppm",
                ..
            })
        ));

        let mut high_power = vec![make_test_hanb_node(0, 1)];
        high_power[0].tx_optical_power_allocation_mw = 50_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ATMOSPHERIC_FADE_ADAPTIVE_SLEW,
                1,
                &high_power,
                180_000
            ),
            Err(HanbError::LinkNodeOutOfBounds {
                field: "tx_optical_power_allocation_mw",
                ..
            })
        ));

        let good = vec![make_test_hanb_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HITLESS_GROUND_SITE_DIVERSITY,
                1,
                &good,
                MAX_HANB_LATENCY_NS + 1
            ),
            Err(HanbError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanbDescriptor::from_bytes_unchecked(&[0u8; 241]),
            Err(HanbError::InvalidLength {
                expected: 240,
                actual: 241
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanb_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanb_node(0, 7)];
        assert_eq!(
            derive_merkle_root_hanb(&single),
            derive_merkle_root_hanb(&single)
        );
        let seven: Vec<HanbHandoverLinkNode> =
            (0..7).map(|idx| make_test_hanb_node(idx, 7)).collect();
        let eight: Vec<HanbHandoverLinkNode> =
            (0..8).map(|idx| make_test_hanb_node(idx, 7)).collect();
        let r7 = derive_merkle_root_hanb(&seven);
        let r8 = derive_merkle_root_hanb(&eight);
        assert_ne!(r7, derive_merkle_root_hanb(&single));
        assert_ne!(r7, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
