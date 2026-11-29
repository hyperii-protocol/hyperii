#![forbid(unsafe_code)]

//! Stage 358 (`HAOA`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Sodium-Guide-Star Laser &
//! Multi-Conjugate Tomographic Wavefront Mesh Fabric (`ADR-589`, `CONF-340`, Chapter 342).
//!
//! Enforces multi-conjugate Strehl tomography, sodium beacon centroid stability,
//! wavefront link margins, Rayleigh fratricide gating, mesospheric sodium altitude bounds,
//! and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated with
//! keyed BLAKE3 MACs under `HYPERII-V3-HAOA-SODIUM-LGS-MCAO-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 358 (`HAOA`).
pub const HAOA_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x41];
/// Wire protocol version for Stage 358 descriptors.
pub const HAOA_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaoaDescriptor`].
pub const HAOA_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 358 descriptors.
pub const HAOA_FLAG_SODIUM_BEACON_LOCKED: u8 = 0x01;
pub const HAOA_FLAG_MCAO_TOMOGRAPHY_ACTIVE: u8 = 0x02;
pub const HAOA_FLAG_RAYLEIGH_GATED: u8 = 0x04;
pub const HAOA_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOA_DEFAULT_FLAGS: u8 = HAOA_FLAG_SODIUM_BEACON_LOCKED
    | HAOA_FLAG_MCAO_TOMOGRAPHY_ACTIVE
    | HAOA_FLAG_RAYLEIGH_GATED
    | HAOA_FLAG_PQ_AUTHENTICATED;

/// Supported sodium-LGS & multi-conjugate tomographic adaptive optics profiles.
pub const PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON: u16 = 0x0201;
pub const PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY: u16 = 0x0202;
pub const PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK: u16 = 0x0203;

/// Maximum permitted sodium-LGS MCAO engine execution latency (10.00 ms).
pub const MAX_HAOA_LATENCY_NS: u64 = 10_000_000;
/// Minimum required multi-conjugate Strehl tomography ratio (0.995000 = 995,000 ppm).
pub const MIN_HAOA_STREHL_TOMOGRAPHY_PPM: u32 = 995_000;
/// Minimum required sodium beacon centroid tracking stability (0.996000 = 996,000 ppm).
pub const MIN_HAOA_BEACON_CENTROID_STABILITY_PPM: u32 = 996_000;
/// Minimum required wavefront-compensated optical link margin (23.00 dB = 2,300 x100).
pub const MIN_HAOA_WAVEFRONT_LINK_MARGIN_DB_X100: u32 = 2_300;
/// Minimum required Rayleigh fratricide temporal gating selectivity (0.994000 = 994,000 ppm).
pub const MIN_HAOA_RAYLEIGH_GATING_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 358 keyed MACs.
pub const HAOA_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOA-SODIUM-LGS-MCAO-V1";

/// Error variants surfaced by Stage 358 sodium-LGS MCAO tomography engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaoaError {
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
    EmptyTomographyNodeSet,
    TomographyOutOfBounds {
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

impl fmt::Display for HaoaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOA descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOA magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOA wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOA flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOA profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOA non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyTomographyNodeSet => {
                write!(f, "HAOA tomography node slice must not be empty")
            }
            Self::TomographyOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOA tomography node {index} field `{field}` out of bounds: {value}"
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
                    "HAOA tomography node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOA latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOA tomography Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOA telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOA latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOA keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaoaError {}

/// Single sodium-LGS multi-conjugate tomographic wavefront telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoaSodiumMcaoNode {
    pub mcao_node_id: u32,
    pub strehl_tomography_ppm: u32,
    pub beacon_centroid_stability_ppm: u32,
    pub wavefront_link_margin_db_x100: u32,
    pub rayleigh_gating_ppm: u32,
    pub mesospheric_sodium_altitude_km: u32,
    pub lgs_pulse_rep_rate_hz: u32,
    pub tomography_telemetry_digest: [u8; 32],
}

impl HaoaSodiumMcaoNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOALEAF");
        buf[8..12].copy_from_slice(&self.mcao_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.strehl_tomography_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.beacon_centroid_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.wavefront_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.rayleigh_gating_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.mesospheric_sodium_altitude_km.to_le_bytes());
        buf[32..36].copy_from_slice(&self.lgs_pulse_rep_rate_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.tomography_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 358 (`HAOA`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaoaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_strehl_tomography_ppm: u32,
    pub mean_beacon_centroid_stability_ppm: u32,
    pub mean_wavefront_link_margin_db_x100: u32,
    pub mean_rayleigh_gating_ppm: u32,
    pub mean_mesospheric_sodium_altitude_km: u32,
    pub mean_lgs_pulse_rep_rate_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub tomography_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaoaDescriptor>() == HAOA_DESCRIPTOR_BYTES);

/// Validated sodium-LGS MCAO batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaoaValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_strehl_tomography_ppm: u32,
    pub mean_beacon_centroid_stability_ppm: u32,
    pub mean_wavefront_link_margin_db_x100: u32,
    pub mean_rayleigh_gating_ppm: u32,
    pub mean_mesospheric_sodium_altitude_km: u32,
    pub mean_lgs_pulse_rep_rate_hz: u32,
    pub tomography_merkle_root: [u8; 32],
}

/// Validates whether a Stage 358 sodium-LGS MCAO profile identifier is supported.
#[must_use]
pub const fn is_valid_haoa_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON
            | PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY
            | PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over tomography nodes.
#[must_use]
pub fn derive_merkle_root_haoa(nodes: &[HaoaSodiumMcaoNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOA-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaoaSodiumMcaoNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOA");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over MCAO means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoa(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    tomography_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOA-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(tomography_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoa(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    tomography_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOA-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(tomography_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOA_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoa_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOA_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoa_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaoaError> {
    if value > max_allowed {
        return Err(HaoaError::TomographyOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaoaError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaoaDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOA_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOA_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_strehl_tomography_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_beacon_centroid_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_wavefront_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_rayleigh_gating_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_mesospheric_sodium_altitude_km.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_lgs_pulse_rep_rate_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.tomography_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaoaError> {
        if bytes.len() != HAOA_DESCRIPTOR_BYTES {
            return Err(HaoaError::InvalidLength {
                expected: HAOA_DESCRIPTOR_BYTES,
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
        let mean_strehl_tomography_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_beacon_centroid_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_wavefront_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_rayleigh_gating_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_mesospheric_sodium_altitude_km =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_lgs_pulse_rep_rate_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut tomography_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        tomography_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_strehl_tomography_ppm,
            mean_beacon_centroid_stability_ppm,
            mean_wavefront_link_margin_db_x100,
            mean_rayleigh_gating_ppm,
            mean_mesospheric_sodium_altitude_km,
            mean_lgs_pulse_rep_rate_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tomography_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 358 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaoaSodiumMcaoNode]>,
    ) -> Result<Self, HaoaError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOA_MAGIC {
            return Err(HaoaError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOA_WIRE_VERSION {
            return Err(HaoaError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOA_DEFAULT_FLAGS {
            return Err(HaoaError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoa_profile(desc.profile_id) {
            return Err(HaoaError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaoaError::EmptyTomographyNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOA_LATENCY_NS {
            return Err(HaoaError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOA_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaoaError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoa(nodes);
            if desc.tomography_merkle_root != expected_merkle {
                return Err(HaoaError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoa(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_strehl_tomography_ppm,
                desc.mean_beacon_centroid_stability_ppm,
                desc.mean_wavefront_link_margin_db_x100,
                desc.mean_rayleigh_gating_ppm,
                desc.mean_mesospheric_sodium_altitude_km,
                desc.mean_lgs_pulse_rep_rate_hz,
            ],
            desc.execution_latency_ns,
            &desc.tomography_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaoaError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoa(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.tomography_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaoaError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoa_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaoaError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 358 Sodium-Guide-Star MCAO Wavefront Fabric.
#[derive(Debug, Clone)]
pub struct HaoaSodiumMcaoEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaoaSodiumMcaoEngine {
    /// Initializes a new sodium-LGS MCAO engine with genesis root `HAOA-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOA-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, MCAO bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaoaSodiumMcaoNode],
    ) -> Result<HaoaValidatedBatch, HaoaError> {
        if !is_valid_haoa_profile(profile_id) {
            return Err(HaoaError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaoaError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaoaError::EmptyTomographyNodeSet);
        }

        let mut sum_strehl: u64 = 0;
        let mut sum_cent: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_gate: u64 = 0;
        let mut sum_alt: u64 = 0;
        let mut sum_rep: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoa_threshold_bound(
                index,
                "strehl_tomography_ppm",
                node.strehl_tomography_ppm,
                MIN_HAOA_STREHL_TOMOGRAPHY_PPM,
                1_000_000,
            )?;
            check_haoa_threshold_bound(
                index,
                "beacon_centroid_stability_ppm",
                node.beacon_centroid_stability_ppm,
                MIN_HAOA_BEACON_CENTROID_STABILITY_PPM,
                1_000_000,
            )?;
            check_haoa_threshold_bound(
                index,
                "wavefront_link_margin_db_x100",
                node.wavefront_link_margin_db_x100,
                MIN_HAOA_WAVEFRONT_LINK_MARGIN_DB_X100,
                6_600,
            )?;
            check_haoa_threshold_bound(
                index,
                "rayleigh_gating_ppm",
                node.rayleigh_gating_ppm,
                MIN_HAOA_RAYLEIGH_GATING_PPM,
                1_000_000,
            )?;
            if !(75..=115).contains(&node.mesospheric_sodium_altitude_km) {
                return Err(HaoaError::TomographyOutOfBounds {
                    index,
                    field: "mesospheric_sodium_altitude_km",
                    value: node.mesospheric_sodium_altitude_km,
                });
            }
            if !(100..=3_600).contains(&node.lgs_pulse_rep_rate_hz) {
                return Err(HaoaError::TomographyOutOfBounds {
                    index,
                    field: "lgs_pulse_rep_rate_hz",
                    value: node.lgs_pulse_rep_rate_hz,
                });
            }

            sum_strehl += u64::from(node.strehl_tomography_ppm);
            sum_cent += u64::from(node.beacon_centroid_stability_ppm);
            sum_margin += u64::from(node.wavefront_link_margin_db_x100);
            sum_gate += u64::from(node.rayleigh_gating_ppm);
            sum_alt += u64::from(node.mesospheric_sodium_altitude_km);
            sum_rep += u64::from(node.lgs_pulse_rep_rate_hz);
        }

        let count = nodes.len() as u64;
        Ok(HaoaValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_strehl_tomography_ppm: (sum_strehl / count) as u32,
            mean_beacon_centroid_stability_ppm: (sum_cent / count) as u32,
            mean_wavefront_link_margin_db_x100: (sum_margin / count) as u32,
            mean_rayleigh_gating_ppm: (sum_gate / count) as u32,
            mean_mesospheric_sodium_altitude_km: (sum_alt / count) as u32,
            mean_lgs_pulse_rep_rate_hz: (sum_rep / count) as u32,
            tomography_merkle_root: derive_merkle_root_haoa(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaoaDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaoaValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaoaDescriptor, HaoaError> {
        if execution_latency_ns > MAX_HAOA_LATENCY_NS {
            return Err(HaoaError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOA_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoa(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_strehl_tomography_ppm,
                batch.mean_beacon_centroid_stability_ppm,
                batch.mean_wavefront_link_margin_db_x100,
                batch.mean_rayleigh_gating_ppm,
                batch.mean_mesospheric_sodium_altitude_km,
                batch.mean_lgs_pulse_rep_rate_hz,
            ],
            execution_latency_ns,
            &batch.tomography_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoa(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.tomography_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaoaDescriptor {
            magic: HAOA_MAGIC,
            version: HAOA_WIRE_VERSION,
            flags: HAOA_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_strehl_tomography_ppm: batch.mean_strehl_tomography_ppm,
            mean_beacon_centroid_stability_ppm: batch.mean_beacon_centroid_stability_ppm,
            mean_wavefront_link_margin_db_x100: batch.mean_wavefront_link_margin_db_x100,
            mean_rayleigh_gating_ppm: batch.mean_rayleigh_gating_ppm,
            mean_mesospheric_sodium_altitude_km: batch.mean_mesospheric_sodium_altitude_km,
            mean_lgs_pulse_rep_rate_hz: batch.mean_lgs_pulse_rep_rate_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            tomography_merkle_root: batch.tomography_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoa_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaoaDescriptor,
        nodes: &[HaoaSodiumMcaoNode],
    ) -> Result<[u8; HAOA_DESCRIPTOR_BYTES], HaoaError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaoaError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaoaDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaoaSodiumMcaoNode],
        execution_latency_ns: u64,
    ) -> Result<(HaoaDescriptor, [u8; HAOA_DESCRIPTOR_BYTES]), HaoaError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a sodium-LGS MCAO node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoa_node(index: u32, epoch: u32) -> HaoaSodiumMcaoNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOANODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaoaSodiumMcaoNode {
        mcao_node_id: index + 1,
        strehl_tomography_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        beacon_centroid_stability_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        wavefront_link_margin_db_x100: 3_050 + (index * 61 + epoch * 25) % 1_650,
        rayleigh_gating_ppm: 996_850 + (index * 23 + epoch * 11) % 2_900,
        mesospheric_sodium_altitude_km: 86 + (index * 3 + epoch * 2) % 18,
        lgs_pulse_rep_rate_hz: 650 + (index * 95 + epoch * 45) % 1_450,
        tomography_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaoaSodiumMcaoEngine {
        HaoaSodiumMcaoEngine::new(
            blake3_hash(b"HAOA-UNIT-MAC-KEY"),
            blake3_hash(b"HAOA-UNIT-TX-HGEI"),
            blake3_hash(b"HAOA-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoa_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaoaDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON,
            PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY,
            PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaoaSodiumMcaoNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoa_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOA_LATENCY_NS
            } else {
                235_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 358 HAOA latch must succeed");
            assert_eq!(desc.magic, HAOA_MAGIC);
            assert_eq!(desc.version, HAOA_WIRE_VERSION);
            assert_eq!(desc.flags, HAOA_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaoaDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoa_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoa_node(0, 1)]),
            Err(HaoaError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[]),
            Err(HaoaError::EmptyTomographyNodeSet)
        ));

        let mut low_strehl = vec![make_test_haoa_node(0, 1), make_test_haoa_node(1, 1)];
        low_strehl[1].strehl_tomography_ppm = MIN_HAOA_STREHL_TOMOGRAPHY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY,
                1,
                &low_strehl,
                150_000
            ),
            Err(HaoaError::ThresholdBelowMinimum {
                index: 1,
                field: "strehl_tomography_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoa_node(0, 1)];
        low_margin[0].wavefront_link_margin_db_x100 = MIN_HAOA_WAVEFRONT_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK,
                1,
                &low_margin,
                150_000
            ),
            Err(HaoaError::ThresholdBelowMinimum {
                field: "wavefront_link_margin_db_x100",
                ..
            })
        ));

        let mut high_rep = vec![make_test_haoa_node(0, 1)];
        high_rep[0].lgs_pulse_rep_rate_hz = 3_601;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK,
                1,
                &high_rep,
                150_000
            ),
            Err(HaoaError::TomographyOutOfBounds {
                field: "lgs_pulse_rep_rate_hz",
                ..
            })
        ));

        let good = vec![make_test_haoa_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON,
                1,
                &good,
                MAX_HAOA_LATENCY_NS + 1
            ),
            Err(HaoaError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaoaDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaoaError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoa_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoa_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoa(&single),
            derive_merkle_root_haoa(&single)
        );
        let five: Vec<HaoaSodiumMcaoNode> = (0..5).map(|idx| make_test_haoa_node(idx, 3)).collect();
        let eight: Vec<HaoaSodiumMcaoNode> =
            (0..8).map(|idx| make_test_haoa_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoa(&five);
        let r8 = derive_merkle_root_haoa(&eight);
        assert_ne!(r5, derive_merkle_root_haoa(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoa(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoa(&[]),
            blake3_hash(b"HAOA-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoa_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoa_node(0, 1);
        n.strehl_tomography_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "strehl_tomography_ppm",
                ..
            })
        ));

        let mut n = make_test_haoa_node(0, 1);
        n.beacon_centroid_stability_ppm = MIN_HAOA_BEACON_CENTROID_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoaError::ThresholdBelowMinimum {
                field: "beacon_centroid_stability_ppm",
                ..
            })
        ));
        n.beacon_centroid_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "beacon_centroid_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_haoa_node(0, 1);
        n.wavefront_link_margin_db_x100 = 6_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "wavefront_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoa_node(0, 1);
        n.rayleigh_gating_ppm = MIN_HAOA_RAYLEIGH_GATING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoaError::ThresholdBelowMinimum {
                field: "rayleigh_gating_ppm",
                ..
            })
        ));
        n.rayleigh_gating_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "rayleigh_gating_ppm",
                ..
            })
        ));

        let mut n = make_test_haoa_node(0, 1);
        n.mesospheric_sodium_altitude_km = 74;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaoaError::TomographyOutOfBounds {
                field: "mesospheric_sodium_altitude_km",
                ..
            })
        ));
        n.mesospheric_sodium_altitude_km = 116;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "mesospheric_sodium_altitude_km",
                ..
            })
        ));

        let mut n = make_test_haoa_node(0, 1);
        n.lgs_pulse_rep_rate_hz = 99;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_MESOSPHERIC_D2A_SODIUM_BEACON, 1, &[n]),
            Err(HaoaError::TomographyOutOfBounds {
                field: "lgs_pulse_rep_rate_hz",
                ..
            })
        ));

        let nodes = vec![make_test_haoa_node(0, 1), make_test_haoa_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY, 1, &nodes, 250_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOA");
        assert_eq!(wire[4], HAOA_WIRE_VERSION);
        assert_eq!(wire[5], HAOA_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MULTI_CONJUGATE_LAYER_TOMOGRAPHY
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
        assert_eq!(&wire[112..144], &desc.tomography_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaoaDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoa_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaoaSodiumMcaoNode {
            mcao_node_id: 1,
            strehl_tomography_ppm: MIN_HAOA_STREHL_TOMOGRAPHY_PPM,
            beacon_centroid_stability_ppm: MIN_HAOA_BEACON_CENTROID_STABILITY_PPM,
            wavefront_link_margin_db_x100: MIN_HAOA_WAVEFRONT_LINK_MARGIN_DB_X100,
            rayleigh_gating_ppm: MIN_HAOA_RAYLEIGH_GATING_PPM,
            mesospheric_sodium_altitude_km: 75,
            lgs_pulse_rep_rate_hz: 100,
            tomography_telemetry_digest: blake3_hash(b"MIN-SODIUM-MCAO"),
        };
        let max_node = HaoaSodiumMcaoNode {
            mcao_node_id: 2,
            strehl_tomography_ppm: 1_000_000,
            beacon_centroid_stability_ppm: 1_000_000,
            wavefront_link_margin_db_x100: 6_600,
            rayleigh_gating_ppm: 1_000_000,
            mesospheric_sodium_altitude_km: 115,
            lgs_pulse_rep_rate_hz: 3_600,
            tomography_telemetry_digest: blake3_hash(b"MAX-SODIUM-MCAO"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_RAYLEIGH_FRATRICIDE_GATED_UPLINK,
                1,
                &[min_node, max_node],
                MAX_HAOA_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_strehl_tomography_ppm, 997_500);
        assert_eq!(desc.mean_beacon_centroid_stability_ppm, 998_000);
        assert_eq!(desc.mean_wavefront_link_margin_db_x100, 4_450);
        assert_eq!(desc.mean_rayleigh_gating_ppm, 997_000);
        assert_eq!(desc.mean_mesospheric_sodium_altitude_km, 95);
        assert_eq!(desc.mean_lgs_pulse_rep_rate_hz, 1_850);
        assert_eq!(desc.execution_latency_ns, MAX_HAOA_LATENCY_NS);
    }
}
