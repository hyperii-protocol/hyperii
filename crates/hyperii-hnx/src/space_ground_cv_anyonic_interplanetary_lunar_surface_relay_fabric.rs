#![forbid(unsafe_code)]

//! Stage 340 (`HANR` — ADR-571 / CONF-322 / Chapter 324):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Lunar-Surface Regolith Optical Surface-Hop Relay &
//! Crater-Rim Line-of-Sight Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across lunar-surface optical relay nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANR`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANR-LUNAR-SURFACE-RELAY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 340 (`HANR`).
pub const HANR_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x52];
/// Wire protocol version for Stage 340 descriptors.
pub const HANR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanrDescriptor`].
pub const HANR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 340 descriptors.
pub const HANR_FLAG_SURFACE_HOP_LOCKED: u8 = 0x01;
pub const HANR_FLAG_CRATER_LOS_TRACKED: u8 = 0x02;
pub const HANR_FLAG_DUST_SCATTER_COMPENSATED: u8 = 0x04;
pub const HANR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANR_DEFAULT_FLAGS: u8 = HANR_FLAG_SURFACE_HOP_LOCKED
    | HANR_FLAG_CRATER_LOS_TRACKED
    | HANR_FLAG_DUST_SCATTER_COMPENSATED
    | HANR_FLAG_PQ_AUTHENTICATED;

/// Supported lunar-surface optical relay & crater-rim line-of-sight profiles.
pub const PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP: u16 = 0x0201;
pub const PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH: u16 = 0x0202;
pub const PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS: u16 = 0x0203;

/// Maximum permitted lunar-surface relay execution latency (10.00 ms).
pub const MAX_HANR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required surface-hop optical relay fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANR_SURFACE_HOP_FIDELITY_PPM: u32 = 995_000;
/// Minimum required crater-rim line-of-sight continuity (0.996000 = 996,000 ppm).
pub const MIN_HANR_CRATER_LOS_CONTINUITY_PPM: u32 = 996_000;
/// Minimum required lunar optical relay link margin (20.00 dB = 2,000 x100).
pub const MIN_HANR_LINK_MARGIN_DB_X100: u32 = 2_000;
/// Minimum required electrostatic regolith dust scatter mitigation (0.994000 = 994,000 ppm).
pub const MIN_HANR_DUST_MITIGATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 340 keyed MACs.
pub const HANR_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANR-LUNAR-SURFACE-RELAY-V1";

/// Error variants surfaced by Stage 340 lunar-surface optical relay synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanrError {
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
    EmptyLunarRelaySet,
    RelayOutOfBounds {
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

impl fmt::Display for HanrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANR flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANR lunar relay profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANR epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyLunarRelaySet => write!(f, "HANR lunar relay node set cannot be empty"),
            Self::RelayOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANR relay[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANR relay[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANR execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANR lunar relay Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANR keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanrError {}

/// Per-node lunar-surface optical relay & crater-rim line-of-sight telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanrLunarRelayNode {
    pub relay_node_id: u32,
    pub surface_hop_fidelity_ppm: u32,
    pub crater_rim_los_continuity_ppm: u32,
    pub lunar_relay_link_margin_db_x100: u32,
    pub dust_scatter_mitigation_ppm: u32,
    pub crater_span_range_m: u32,
    pub terminator_thermal_drift_mk: u32,
    pub relay_telemetry_digest: [u8; 32],
}

impl HanrLunarRelayNode {
    /// Deterministic BLAKE3 leaf hash representing this lunar-surface relay node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANRLEAF");
        buf[8..12].copy_from_slice(&self.relay_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.surface_hop_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.crater_rim_los_continuity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.lunar_relay_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dust_scatter_mitigation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.crater_span_range_m.to_le_bytes());
        buf[32..36].copy_from_slice(&self.terminator_thermal_drift_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.relay_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 340 (`HANR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_relays_count: u32,
    pub mean_surface_hop_fidelity_ppm: u32,
    pub mean_crater_rim_los_continuity_ppm: u32,
    pub mean_lunar_relay_link_margin_db_x100: u32,
    pub mean_dust_scatter_mitigation_ppm: u32,
    pub mean_crater_span_range_m: u32,
    pub mean_terminator_thermal_drift_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub relay_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanrDescriptor>() == HANR_DESCRIPTOR_BYTES);

/// Validated lunar-surface relay batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_relays_count: u32,
    pub mean_surface_hop_fidelity_ppm: u32,
    pub mean_crater_rim_los_continuity_ppm: u32,
    pub mean_lunar_relay_link_margin_db_x100: u32,
    pub mean_dust_scatter_mitigation_ppm: u32,
    pub mean_crater_span_range_m: u32,
    pub mean_terminator_thermal_drift_mk: u32,
    pub relay_merkle_root: [u8; 32],
}

/// Validates whether a Stage 340 lunar-surface relay profile identifier is supported.
#[must_use]
pub const fn is_valid_hanr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP
            | PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH
            | PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over lunar relay nodes.
#[must_use]
pub fn derive_merkle_root_hanr(nodes: &[HanrLunarRelayNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanrLunarRelayNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over lunar relay means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanr(
    profile_id: u16,
    epoch: u32,
    evaluated_relays_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    relay_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_relays_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(relay_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    relay_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(relay_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanr_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANR_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanr_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanrError> {
    if value > max_allowed {
        return Err(HanrError::RelayOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanrDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_relays_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_surface_hop_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_crater_rim_los_continuity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_lunar_relay_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dust_scatter_mitigation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_crater_span_range_m.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_terminator_thermal_drift_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.relay_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanrError> {
        if bytes.len() != HANR_DESCRIPTOR_BYTES {
            return Err(HanrError::InvalidLength {
                expected: HANR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_relays_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_surface_hop_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_crater_rim_los_continuity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_lunar_relay_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dust_scatter_mitigation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_crater_span_range_m =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_terminator_thermal_drift_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut relay_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        relay_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_relays_count,
            mean_surface_hop_fidelity_ppm,
            mean_crater_rim_los_continuity_ppm,
            mean_lunar_relay_link_margin_db_x100,
            mean_dust_scatter_mitigation_ppm,
            mean_crater_span_range_m,
            mean_terminator_thermal_drift_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 340 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanrLunarRelayNode]>,
    ) -> Result<Self, HanrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANR_MAGIC {
            return Err(HanrError::InvalidMagic(desc.magic));
        }
        if desc.version != HANR_WIRE_VERSION {
            return Err(HanrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANR_DEFAULT_FLAGS {
            return Err(HanrError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanr_profile(desc.profile_id) {
            return Err(HanrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_relays_count == 0 {
            return Err(HanrError::EmptyLunarRelaySet);
        }
        if desc.execution_latency_ns > MAX_HANR_LATENCY_NS {
            return Err(HanrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANR_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_relays_count as usize {
                return Err(HanrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanr(nodes);
            if desc.relay_merkle_root != expected_merkle {
                return Err(HanrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_relays_count,
            [
                desc.mean_surface_hop_fidelity_ppm,
                desc.mean_crater_rim_los_continuity_ppm,
                desc.mean_lunar_relay_link_margin_db_x100,
                desc.mean_dust_scatter_mitigation_ppm,
                desc.mean_crater_span_range_m,
                desc.mean_terminator_thermal_drift_mk,
            ],
            desc.execution_latency_ns,
            &desc.relay_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.relay_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 340 Lunar-Surface Optical Relay Fabric.
#[derive(Debug, Clone)]
pub struct HanrLunarSurfaceRelayEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanrLunarSurfaceRelayEngine {
    /// Initializes a new lunar-surface relay engine with genesis root `HANR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, lunar relay bounds, and means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanrLunarRelayNode],
    ) -> Result<HanrValidatedBatch, HanrError> {
        if !is_valid_hanr_profile(profile_id) {
            return Err(HanrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanrError::EmptyLunarRelaySet);
        }

        let mut sum_hop: u64 = 0;
        let mut sum_los: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_dust: u64 = 0;
        let mut sum_range: u64 = 0;
        let mut sum_drift: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanr_threshold_bound(
                index,
                "surface_hop_fidelity_ppm",
                node.surface_hop_fidelity_ppm,
                MIN_HANR_SURFACE_HOP_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hanr_threshold_bound(
                index,
                "crater_rim_los_continuity_ppm",
                node.crater_rim_los_continuity_ppm,
                MIN_HANR_CRATER_LOS_CONTINUITY_PPM,
                1_000_000,
            )?;
            check_hanr_threshold_bound(
                index,
                "lunar_relay_link_margin_db_x100",
                node.lunar_relay_link_margin_db_x100,
                MIN_HANR_LINK_MARGIN_DB_X100,
                6_000,
            )?;
            check_hanr_threshold_bound(
                index,
                "dust_scatter_mitigation_ppm",
                node.dust_scatter_mitigation_ppm,
                MIN_HANR_DUST_MITIGATION_PPM,
                1_000_000,
            )?;
            if !(100..=35_000).contains(&node.crater_span_range_m) {
                return Err(HanrError::RelayOutOfBounds {
                    index,
                    field: "crater_span_range_m",
                    value: node.crater_span_range_m,
                });
            }
            if !(10..=2_500).contains(&node.terminator_thermal_drift_mk) {
                return Err(HanrError::RelayOutOfBounds {
                    index,
                    field: "terminator_thermal_drift_mk",
                    value: node.terminator_thermal_drift_mk,
                });
            }

            sum_hop += u64::from(node.surface_hop_fidelity_ppm);
            sum_los += u64::from(node.crater_rim_los_continuity_ppm);
            sum_margin += u64::from(node.lunar_relay_link_margin_db_x100);
            sum_dust += u64::from(node.dust_scatter_mitigation_ppm);
            sum_range += u64::from(node.crater_span_range_m);
            sum_drift += u64::from(node.terminator_thermal_drift_mk);
        }

        let count = nodes.len() as u64;
        Ok(HanrValidatedBatch {
            profile_id,
            epoch,
            evaluated_relays_count: nodes.len() as u32,
            mean_surface_hop_fidelity_ppm: (sum_hop / count) as u32,
            mean_crater_rim_los_continuity_ppm: (sum_los / count) as u32,
            mean_lunar_relay_link_margin_db_x100: (sum_margin / count) as u32,
            mean_dust_scatter_mitigation_ppm: (sum_dust / count) as u32,
            mean_crater_span_range_m: (sum_range / count) as u32,
            mean_terminator_thermal_drift_mk: (sum_drift / count) as u32,
            relay_merkle_root: derive_merkle_root_hanr(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanrDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanrDescriptor, HanrError> {
        if execution_latency_ns > MAX_HANR_LATENCY_NS {
            return Err(HanrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_relays_count,
            [
                batch.mean_surface_hop_fidelity_ppm,
                batch.mean_crater_rim_los_continuity_ppm,
                batch.mean_lunar_relay_link_margin_db_x100,
                batch.mean_dust_scatter_mitigation_ppm,
                batch.mean_crater_span_range_m,
                batch.mean_terminator_thermal_drift_mk,
            ],
            execution_latency_ns,
            &batch.relay_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.relay_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanrDescriptor {
            magic: HANR_MAGIC,
            version: HANR_WIRE_VERSION,
            flags: HANR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_relays_count: batch.evaluated_relays_count,
            mean_surface_hop_fidelity_ppm: batch.mean_surface_hop_fidelity_ppm,
            mean_crater_rim_los_continuity_ppm: batch.mean_crater_rim_los_continuity_ppm,
            mean_lunar_relay_link_margin_db_x100: batch.mean_lunar_relay_link_margin_db_x100,
            mean_dust_scatter_mitigation_ppm: batch.mean_dust_scatter_mitigation_ppm,
            mean_crater_span_range_m: batch.mean_crater_span_range_m,
            mean_terminator_thermal_drift_mk: batch.mean_terminator_thermal_drift_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            relay_merkle_root: batch.relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanr_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanrDescriptor,
        nodes: &[HanrLunarRelayNode],
    ) -> Result<[u8; HANR_DESCRIPTOR_BYTES], HanrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanrDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HanrLunarRelayNode],
        execution_latency_ns: u64,
    ) -> Result<(HanrDescriptor, [u8; HANR_DESCRIPTOR_BYTES]), HanrError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a lunar-surface relay node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanr_node(index: u32, epoch: u32) -> HanrLunarRelayNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanrLunarRelayNode {
        relay_node_id: index + 1,
        surface_hop_fidelity_ppm: 997_700 + (index * 19 + epoch * 7) % 2_100,
        crater_rim_los_continuity_ppm: 998_200 + (index * 17 + epoch * 5) % 1_700,
        lunar_relay_link_margin_db_x100: 2_680 + (index * 47 + epoch * 23) % 920,
        dust_scatter_mitigation_ppm: 997_100 + (index * 23 + epoch * 11) % 2_600,
        crater_span_range_m: 4_500 + (index * 1_150 + epoch * 320) % 16_000,
        terminator_thermal_drift_mk: 120 + (index * 37 + epoch * 17) % 640,
        relay_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanrLunarSurfaceRelayEngine {
        HanrLunarSurfaceRelayEngine::new(
            blake3_hash(b"HANR-UNIT-MAC-KEY"),
            blake3_hash(b"HANR-UNIT-TX-HGEI"),
            blake3_hash(b"HANR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanr_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanrDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
            PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH,
            PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanrLunarRelayNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanr_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANR_LATENCY_NS
            } else {
                260_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 340 HANR latch must succeed");
            assert_eq!(desc.magic, HANR_MAGIC);
            assert_eq!(desc.version, HANR_WIRE_VERSION);
            assert_eq!(desc.flags, HANR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanrDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanr_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanr_node(0, 1)]),
            Err(HanrError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP, 1, &[]),
            Err(HanrError::EmptyLunarRelaySet)
        ));

        let mut low_hop = vec![make_test_hanr_node(0, 1), make_test_hanr_node(1, 1)];
        low_hop[1].surface_hop_fidelity_ppm = MIN_HANR_SURFACE_HOP_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH, 1, &low_hop, 150_000),
            Err(HanrError::ThresholdBelowMinimum {
                index: 1,
                field: "surface_hop_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanr_node(0, 1)];
        low_margin[0].lunar_relay_link_margin_db_x100 = MIN_HANR_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS,
                1,
                &low_margin,
                150_000
            ),
            Err(HanrError::ThresholdBelowMinimum {
                field: "lunar_relay_link_margin_db_x100",
                ..
            })
        ));

        let mut high_drift = vec![make_test_hanr_node(0, 1)];
        high_drift[0].terminator_thermal_drift_mk = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS,
                1,
                &high_drift,
                150_000
            ),
            Err(HanrError::RelayOutOfBounds {
                field: "terminator_thermal_drift_mk",
                ..
            })
        ));

        let good = vec![make_test_hanr_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                &good,
                MAX_HANR_LATENCY_NS + 1
            ),
            Err(HanrError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanrDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanrError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanr_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanr_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanr(&single),
            derive_merkle_root_hanr(&single)
        );
        let five: Vec<HanrLunarRelayNode> = (0..5).map(|idx| make_test_hanr_node(idx, 3)).collect();
        let eight: Vec<HanrLunarRelayNode> =
            (0..8).map(|idx| make_test_hanr_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanr(&five);
        let r8 = derive_merkle_root_hanr(&eight);
        assert_ne!(r5, derive_merkle_root_hanr(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanr(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanr(&[]),
            blake3_hash(b"HANR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanr_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanr_node(0, 1);
        n.surface_hop_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP, 1, &[n]),
            Err(HanrError::RelayOutOfBounds {
                field: "surface_hop_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanr_node(0, 1);
        n.crater_rim_los_continuity_ppm = MIN_HANR_CRATER_LOS_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::ThresholdBelowMinimum {
                field: "crater_rim_los_continuity_ppm",
                ..
            })
        ));
        n.crater_rim_los_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::RelayOutOfBounds {
                field: "crater_rim_los_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanr_node(0, 1);
        n.lunar_relay_link_margin_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP, 1, &[n]),
            Err(HanrError::RelayOutOfBounds {
                field: "lunar_relay_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanr_node(0, 1);
        n.dust_scatter_mitigation_ppm = MIN_HANR_DUST_MITIGATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::ThresholdBelowMinimum {
                field: "dust_scatter_mitigation_ppm",
                ..
            })
        ));
        n.dust_scatter_mitigation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::RelayOutOfBounds {
                field: "dust_scatter_mitigation_ppm",
                ..
            })
        ));

        let mut n = make_test_hanr_node(0, 1);
        n.crater_span_range_m = 99;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::RelayOutOfBounds {
                field: "crater_span_range_m",
                ..
            })
        ));
        n.crater_span_range_m = 35_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanrError::RelayOutOfBounds {
                field: "crater_span_range_m",
                ..
            })
        ));

        let mut n = make_test_hanr_node(0, 1);
        n.terminator_thermal_drift_mk = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SHACKLETON_CRATER_RIM_OPTICAL_HOP, 1, &[n]),
            Err(HanrError::RelayOutOfBounds {
                field: "terminator_thermal_drift_mk",
                ..
            })
        ));

        let nodes = vec![make_test_hanr_node(0, 1), make_test_hanr_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH, 1, &nodes, 245_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANR");
        assert_eq!(wire[4], HANR_WIRE_VERSION);
        assert_eq!(wire[5], HANR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MARE_LUNAR_SURFACE_ROVER_MESH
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
            245_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.relay_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanr_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanrLunarRelayNode {
            relay_node_id: 1,
            surface_hop_fidelity_ppm: MIN_HANR_SURFACE_HOP_FIDELITY_PPM,
            crater_rim_los_continuity_ppm: MIN_HANR_CRATER_LOS_CONTINUITY_PPM,
            lunar_relay_link_margin_db_x100: MIN_HANR_LINK_MARGIN_DB_X100,
            dust_scatter_mitigation_ppm: MIN_HANR_DUST_MITIGATION_PPM,
            crater_span_range_m: 100,
            terminator_thermal_drift_mk: 10,
            relay_telemetry_digest: blake3_hash(b"MIN-LUNAR-RELAY"),
        };
        let max_node = HanrLunarRelayNode {
            relay_node_id: 2,
            surface_hop_fidelity_ppm: 1_000_000,
            crater_rim_los_continuity_ppm: 1_000_000,
            lunar_relay_link_margin_db_x100: 6_000,
            dust_scatter_mitigation_ppm: 1_000_000,
            crater_span_range_m: 35_000,
            terminator_thermal_drift_mk: 2_500,
            relay_telemetry_digest: blake3_hash(b"MAX-LUNAR-RELAY"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ELECTROSTATIC_REGOLITH_DUST_BYPASS,
                1,
                &[min_node, max_node],
                MAX_HANR_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_surface_hop_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_crater_rim_los_continuity_ppm, 998_000);
        assert_eq!(desc.mean_lunar_relay_link_margin_db_x100, 4_000);
        assert_eq!(desc.mean_dust_scatter_mitigation_ppm, 997_000);
        assert_eq!(desc.mean_crater_span_range_m, 17_550);
        assert_eq!(desc.mean_terminator_thermal_drift_mk, 1_255);
        assert_eq!(desc.execution_latency_ns, MAX_HANR_LATENCY_NS);
    }
}
