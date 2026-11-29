#![forbid(unsafe_code)]

//! Stage 342 (`HANS` — ADR-573 / CONF-324 / Chapter 326):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Solar-Wind Plasma Scintillation & Heliospheric
//! Dispersion Compensation Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across heliospheric solar-wind optical relay nodes, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`HANS`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HANS-SOLAR-WIND-DISPERSION-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 342 (`HANS`).
pub const HANS_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x53];
/// Wire protocol version for Stage 342 descriptors.
pub const HANS_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HansDescriptor`].
pub const HANS_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 342 descriptors.
pub const HANS_FLAG_PLASMA_PHASE_LOCKED: u8 = 0x01;
pub const HANS_FLAG_SOLAR_WIND_SCINTILLATION_COMPENSATED: u8 = 0x02;
pub const HANS_FLAG_HELIOSPHERIC_TEC_TRACKED: u8 = 0x04;
pub const HANS_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANS_DEFAULT_FLAGS: u8 = HANS_FLAG_PLASMA_PHASE_LOCKED
    | HANS_FLAG_SOLAR_WIND_SCINTILLATION_COMPENSATED
    | HANS_FLAG_HELIOSPHERIC_TEC_TRACKED
    | HANS_FLAG_PQ_AUTHENTICATED;

/// Supported solar-wind plasma scintillation & heliospheric dispersion profiles.
pub const PROFILE_CORONAL_STREAMER_DISPERSION_COMP: u16 = 0x0201;
pub const PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK: u16 = 0x0202;
pub const PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION: u16 = 0x0203;

/// Maximum permitted solar-wind dispersion engine execution latency (10.00 ms).
pub const MAX_HANS_LATENCY_NS: u64 = 10_000_000;
/// Minimum required plasma wavefront phase stability (0.995000 = 995,000 ppm).
pub const MIN_HANS_PLASMA_PHASE_STABILITY_PPM: u32 = 995_000;
/// Minimum required solar-wind intensity scintillation suppression (0.996000 = 996,000 ppm).
pub const MIN_HANS_SCINTILLATION_SUPPRESSION_PPM: u32 = 996_000;
/// Minimum required heliospheric optical link margin (21.00 dB = 2,100 x100).
pub const MIN_HANS_LINK_MARGIN_DB_X100: u32 = 2_100;
/// Minimum required plasma TEC dispersion equalization fidelity (0.994000 = 994,000 ppm).
pub const MIN_HANS_DISPERSION_EQUALIZATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 342 keyed MACs.
pub const HANS_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANS-SOLAR-WIND-DISPERSION-V1";

/// Error variants surfaced by Stage 342 solar-wind dispersion synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HansError {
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
    EmptySolarWindNodeSet,
    NodeOutOfBounds {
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

impl fmt::Display for HansError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANS byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANS magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANS wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANS flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANS solar-wind profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANS epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptySolarWindNodeSet => write!(f, "empty HANS solar-wind node set"),
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANS solar-wind node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANS solar-wind node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANS latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid HANS solar-wind Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid HANS telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid HANS latched post-state root"),
            Self::InvalidMac => write!(f, "invalid HANS keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for HansError {}

/// Per-node heliospheric solar-wind plasma scintillation & dispersion telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HansSolarWindNode {
    pub heliospheric_node_id: u32,
    pub plasma_phase_stability_ppm: u32,
    pub scintillation_suppression_ppm: u32,
    pub heliospheric_link_margin_db_x100: u32,
    pub dispersion_equalization_ppm: u32,
    pub solar_wind_velocity_km_s: u32,
    pub tec_column_density_tecu: u32,
    pub heliospheric_telemetry_digest: [u8; 32],
}

impl HansSolarWindNode {
    /// Deterministic BLAKE3 leaf hash representing this heliospheric solar-wind node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANSLEAF");
        buf[8..12].copy_from_slice(&self.heliospheric_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.plasma_phase_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.scintillation_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.heliospheric_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dispersion_equalization_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.solar_wind_velocity_km_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.tec_column_density_tecu.to_le_bytes());
        buf[36..68].copy_from_slice(&self.heliospheric_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 342 (`HANS`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HansDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plasma_phase_stability_ppm: u32,
    pub mean_scintillation_suppression_ppm: u32,
    pub mean_heliospheric_link_margin_db_x100: u32,
    pub mean_dispersion_equalization_ppm: u32,
    pub mean_solar_wind_velocity_km_s: u32,
    pub mean_tec_column_density_tecu: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub heliospheric_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HansDescriptor>() == HANS_DESCRIPTOR_BYTES);

/// Validated solar-wind dispersion batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HansValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_plasma_phase_stability_ppm: u32,
    pub mean_scintillation_suppression_ppm: u32,
    pub mean_heliospheric_link_margin_db_x100: u32,
    pub mean_dispersion_equalization_ppm: u32,
    pub mean_solar_wind_velocity_km_s: u32,
    pub mean_tec_column_density_tecu: u32,
    pub heliospheric_merkle_root: [u8; 32],
}

/// Validates whether a Stage 342 solar-wind dispersion profile identifier is supported.
#[must_use]
pub const fn is_valid_hans_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CORONAL_STREAMER_DISPERSION_COMP
            | PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK
            | PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over solar-wind nodes.
#[must_use]
pub fn derive_merkle_root_hans(nodes: &[HansSolarWindNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANS-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HansSolarWindNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANS");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over solar-wind dispersion means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hans(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    heliospheric_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANS-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(heliospheric_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hans(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    heliospheric_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANS-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(heliospheric_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANS_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hans_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANS_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hans_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HansError> {
    if value > max_allowed {
        return Err(HansError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HansError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HansDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANS_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANS_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_plasma_phase_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_scintillation_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_heliospheric_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dispersion_equalization_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_solar_wind_velocity_km_s.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tec_column_density_tecu.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.heliospheric_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HansError> {
        if bytes.len() != HANS_DESCRIPTOR_BYTES {
            return Err(HansError::InvalidLength {
                expected: HANS_DESCRIPTOR_BYTES,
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
        let mean_plasma_phase_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_scintillation_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_heliospheric_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dispersion_equalization_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_solar_wind_velocity_km_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tec_column_density_tecu =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut heliospheric_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        heliospheric_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_plasma_phase_stability_ppm,
            mean_scintillation_suppression_ppm,
            mean_heliospheric_link_margin_db_x100,
            mean_dispersion_equalization_ppm,
            mean_solar_wind_velocity_km_s,
            mean_tec_column_density_tecu,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            heliospheric_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 342 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HansSolarWindNode]>,
    ) -> Result<Self, HansError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANS_MAGIC {
            return Err(HansError::InvalidMagic(desc.magic));
        }
        if desc.version != HANS_WIRE_VERSION {
            return Err(HansError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANS_DEFAULT_FLAGS {
            return Err(HansError::InvalidFlags(desc.flags));
        }
        if !is_valid_hans_profile(desc.profile_id) {
            return Err(HansError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HansError::EmptySolarWindNodeSet);
        }
        if desc.execution_latency_ns > MAX_HANS_LATENCY_NS {
            return Err(HansError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANS_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HansError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hans(nodes);
            if desc.heliospheric_merkle_root != expected_merkle {
                return Err(HansError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hans(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_plasma_phase_stability_ppm,
                desc.mean_scintillation_suppression_ppm,
                desc.mean_heliospheric_link_margin_db_x100,
                desc.mean_dispersion_equalization_ppm,
                desc.mean_solar_wind_velocity_km_s,
                desc.mean_tec_column_density_tecu,
            ],
            desc.execution_latency_ns,
            &desc.heliospheric_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HansError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hans(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.heliospheric_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HansError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hans_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HansError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 342 Solar-Wind Plasma Scintillation & Dispersion Fabric.
#[derive(Debug, Clone)]
pub struct HansSolarWindDispersionEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HansSolarWindDispersionEngine {
    /// Initializes a new solar-wind dispersion engine with genesis root `HANS-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANS-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, solar-wind bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HansSolarWindNode],
    ) -> Result<HansValidatedBatch, HansError> {
        if !is_valid_hans_profile(profile_id) {
            return Err(HansError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HansError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HansError::EmptySolarWindNodeSet);
        }

        let mut sum_phase: u64 = 0;
        let mut sum_scint: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_disp: u64 = 0;
        let mut sum_vel: u64 = 0;
        let mut sum_tec: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hans_threshold_bound(
                index,
                "plasma_phase_stability_ppm",
                node.plasma_phase_stability_ppm,
                MIN_HANS_PLASMA_PHASE_STABILITY_PPM,
                1_000_000,
            )?;
            check_hans_threshold_bound(
                index,
                "scintillation_suppression_ppm",
                node.scintillation_suppression_ppm,
                MIN_HANS_SCINTILLATION_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_hans_threshold_bound(
                index,
                "heliospheric_link_margin_db_x100",
                node.heliospheric_link_margin_db_x100,
                MIN_HANS_LINK_MARGIN_DB_X100,
                6_500,
            )?;
            check_hans_threshold_bound(
                index,
                "dispersion_equalization_ppm",
                node.dispersion_equalization_ppm,
                MIN_HANS_DISPERSION_EQUALIZATION_PPM,
                1_000_000,
            )?;
            if !(250..=2_500).contains(&node.solar_wind_velocity_km_s) {
                return Err(HansError::NodeOutOfBounds {
                    index,
                    field: "solar_wind_velocity_km_s",
                    value: node.solar_wind_velocity_km_s,
                });
            }
            if !(5..=1_500).contains(&node.tec_column_density_tecu) {
                return Err(HansError::NodeOutOfBounds {
                    index,
                    field: "tec_column_density_tecu",
                    value: node.tec_column_density_tecu,
                });
            }

            sum_phase += u64::from(node.plasma_phase_stability_ppm);
            sum_scint += u64::from(node.scintillation_suppression_ppm);
            sum_margin += u64::from(node.heliospheric_link_margin_db_x100);
            sum_disp += u64::from(node.dispersion_equalization_ppm);
            sum_vel += u64::from(node.solar_wind_velocity_km_s);
            sum_tec += u64::from(node.tec_column_density_tecu);
        }

        let count = nodes.len() as u64;
        Ok(HansValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_plasma_phase_stability_ppm: (sum_phase / count) as u32,
            mean_scintillation_suppression_ppm: (sum_scint / count) as u32,
            mean_heliospheric_link_margin_db_x100: (sum_margin / count) as u32,
            mean_dispersion_equalization_ppm: (sum_disp / count) as u32,
            mean_solar_wind_velocity_km_s: (sum_vel / count) as u32,
            mean_tec_column_density_tecu: (sum_tec / count) as u32,
            heliospheric_merkle_root: derive_merkle_root_hans(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HansDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HansValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HansDescriptor, HansError> {
        if execution_latency_ns > MAX_HANS_LATENCY_NS {
            return Err(HansError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANS_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hans(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_plasma_phase_stability_ppm,
                batch.mean_scintillation_suppression_ppm,
                batch.mean_heliospheric_link_margin_db_x100,
                batch.mean_dispersion_equalization_ppm,
                batch.mean_solar_wind_velocity_km_s,
                batch.mean_tec_column_density_tecu,
            ],
            execution_latency_ns,
            &batch.heliospheric_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hans(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.heliospheric_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HansDescriptor {
            magic: HANS_MAGIC,
            version: HANS_WIRE_VERSION,
            flags: HANS_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_plasma_phase_stability_ppm: batch.mean_plasma_phase_stability_ppm,
            mean_scintillation_suppression_ppm: batch.mean_scintillation_suppression_ppm,
            mean_heliospheric_link_margin_db_x100: batch.mean_heliospheric_link_margin_db_x100,
            mean_dispersion_equalization_ppm: batch.mean_dispersion_equalization_ppm,
            mean_solar_wind_velocity_km_s: batch.mean_solar_wind_velocity_km_s,
            mean_tec_column_density_tecu: batch.mean_tec_column_density_tecu,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            heliospheric_merkle_root: batch.heliospheric_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hans_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HansDescriptor,
        nodes: &[HansSolarWindNode],
    ) -> Result<[u8; HANS_DESCRIPTOR_BYTES], HansError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HansError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HansDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HansSolarWindNode],
        execution_latency_ns: u64,
    ) -> Result<(HansDescriptor, [u8; HANS_DESCRIPTOR_BYTES]), HansError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a heliospheric solar-wind node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hans_node(index: u32, epoch: u32) -> HansSolarWindNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANSNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HansSolarWindNode {
        heliospheric_node_id: index + 1,
        plasma_phase_stability_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        scintillation_suppression_ppm: 998_300 + (index * 17 + epoch * 5) % 1_600,
        heliospheric_link_margin_db_x100: 2_820 + (index * 53 + epoch * 23) % 1_100,
        dispersion_equalization_ppm: 996_900 + (index * 23 + epoch * 11) % 2_900,
        solar_wind_velocity_km_s: 420 + (index * 65 + epoch * 25) % 980,
        tec_column_density_tecu: 45 + (index * 29 + epoch * 13) % 420,
        heliospheric_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HansSolarWindDispersionEngine {
        HansSolarWindDispersionEngine::new(
            blake3_hash(b"HANS-UNIT-MAC-KEY"),
            blake3_hash(b"HANS-UNIT-TX-HGEI"),
            blake3_hash(b"HANS-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hans_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HansDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
            PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK,
            PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HansSolarWindNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hans_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANS_LATENCY_NS
            } else {
                260_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 342 HANS latch must succeed");
            assert_eq!(desc.magic, HANS_MAGIC);
            assert_eq!(desc.version, HANS_WIRE_VERSION);
            assert_eq!(desc.flags, HANS_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HansDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hans_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hans_node(0, 1)]),
            Err(HansError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CORONAL_STREAMER_DISPERSION_COMP, 1, &[]),
            Err(HansError::EmptySolarWindNodeSet)
        ));

        let mut low_phase = vec![make_test_hans_node(0, 1), make_test_hans_node(1, 1)];
        low_phase[1].plasma_phase_stability_ppm = MIN_HANS_PLASMA_PHASE_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK,
                1,
                &low_phase,
                140_000
            ),
            Err(HansError::ThresholdBelowMinimum {
                index: 1,
                field: "plasma_phase_stability_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hans_node(0, 1)];
        low_margin[0].heliospheric_link_margin_db_x100 = MIN_HANS_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION,
                1,
                &low_margin,
                140_000
            ),
            Err(HansError::ThresholdBelowMinimum {
                field: "heliospheric_link_margin_db_x100",
                ..
            })
        ));

        let mut high_vel = vec![make_test_hans_node(0, 1)];
        high_vel[0].solar_wind_velocity_km_s = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION,
                1,
                &high_vel,
                140_000
            ),
            Err(HansError::NodeOutOfBounds {
                field: "solar_wind_velocity_km_s",
                ..
            })
        ));

        let good = vec![make_test_hans_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                &good,
                MAX_HANS_LATENCY_NS + 1
            ),
            Err(HansError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HansDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HansError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hans_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hans_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hans(&single),
            derive_merkle_root_hans(&single)
        );
        let five: Vec<HansSolarWindNode> = (0..5).map(|idx| make_test_hans_node(idx, 3)).collect();
        let eight: Vec<HansSolarWindNode> = (0..8).map(|idx| make_test_hans_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hans(&five);
        let r8 = derive_merkle_root_hans(&eight);
        assert_ne!(r5, derive_merkle_root_hans(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hans(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hans(&[]),
            blake3_hash(b"HANS-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hans_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hans_node(0, 1);
        n.plasma_phase_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CORONAL_STREAMER_DISPERSION_COMP, 1, &[n]),
            Err(HansError::NodeOutOfBounds {
                field: "plasma_phase_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hans_node(0, 1);
        n.scintillation_suppression_ppm = MIN_HANS_SCINTILLATION_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::ThresholdBelowMinimum {
                field: "scintillation_suppression_ppm",
                ..
            })
        ));
        n.scintillation_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::NodeOutOfBounds {
                field: "scintillation_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_hans_node(0, 1);
        n.heliospheric_link_margin_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CORONAL_STREAMER_DISPERSION_COMP, 1, &[n]),
            Err(HansError::NodeOutOfBounds {
                field: "heliospheric_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hans_node(0, 1);
        n.dispersion_equalization_ppm = MIN_HANS_DISPERSION_EQUALIZATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::ThresholdBelowMinimum {
                field: "dispersion_equalization_ppm",
                ..
            })
        ));
        n.dispersion_equalization_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::NodeOutOfBounds {
                field: "dispersion_equalization_ppm",
                ..
            })
        ));

        let mut n = make_test_hans_node(0, 1);
        n.solar_wind_velocity_km_s = 249;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CORONAL_STREAMER_DISPERSION_COMP, 1, &[n]),
            Err(HansError::NodeOutOfBounds {
                field: "solar_wind_velocity_km_s",
                ..
            })
        ));

        let mut n = make_test_hans_node(0, 1);
        n.tec_column_density_tecu = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::NodeOutOfBounds {
                field: "tec_column_density_tecu",
                ..
            })
        ));
        n.tec_column_density_tecu = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CORONAL_STREAMER_DISPERSION_COMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HansError::NodeOutOfBounds {
                field: "tec_column_density_tecu",
                ..
            })
        ));

        let nodes = vec![make_test_hans_node(0, 1), make_test_hans_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK,
                1,
                &nodes,
                250_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANS");
        assert_eq!(wire[4], HANS_WIRE_VERSION);
        assert_eq!(wire[5], HANS_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SOLAR_WIND_TURBULENCE_ADAPTIVE_LOCK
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
        assert_eq!(&wire[112..144], &desc.heliospheric_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HansDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hans_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HansSolarWindNode {
            heliospheric_node_id: 1,
            plasma_phase_stability_ppm: MIN_HANS_PLASMA_PHASE_STABILITY_PPM,
            scintillation_suppression_ppm: MIN_HANS_SCINTILLATION_SUPPRESSION_PPM,
            heliospheric_link_margin_db_x100: MIN_HANS_LINK_MARGIN_DB_X100,
            dispersion_equalization_ppm: MIN_HANS_DISPERSION_EQUALIZATION_PPM,
            solar_wind_velocity_km_s: 250,
            tec_column_density_tecu: 5,
            heliospheric_telemetry_digest: blake3_hash(b"MIN-SOLAR-WIND"),
        };
        let max_node = HansSolarWindNode {
            heliospheric_node_id: 2,
            plasma_phase_stability_ppm: 1_000_000,
            scintillation_suppression_ppm: 1_000_000,
            heliospheric_link_margin_db_x100: 6_500,
            dispersion_equalization_ppm: 1_000_000,
            solar_wind_velocity_km_s: 2_500,
            tec_column_density_tecu: 1_500,
            heliospheric_telemetry_digest: blake3_hash(b"MAX-SOLAR-WIND"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_HELIOSPHERIC_CME_STORM_MITIGATION,
                1,
                &[min_node, max_node],
                MAX_HANS_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_plasma_phase_stability_ppm, 997_500);
        assert_eq!(desc.mean_scintillation_suppression_ppm, 998_000);
        assert_eq!(desc.mean_heliospheric_link_margin_db_x100, 4_300);
        assert_eq!(desc.mean_dispersion_equalization_ppm, 997_000);
        assert_eq!(desc.mean_solar_wind_velocity_km_s, 1_375);
        assert_eq!(desc.mean_tec_column_density_tecu, 752);
        assert_eq!(desc.execution_latency_ns, MAX_HANS_LATENCY_NS);
    }
}
