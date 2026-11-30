#![forbid(unsafe_code)]

//! Stage 393 (`SNRF`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Superfluid Helium-4 Rollin-Film Creep & Still-Orifice
//! Reflux Suppression Guard Engine (`ADR-624`, `CONF-375`, Chapter 377).
//!
//! Enforces Rollin-film creep suppression, still-orifice reflux stability,
//! thermal-bridge isolation margin, mixing-chamber bath regulation, residual
//! helium-4 vapor pressure and still-orifice temperature bounds, and `< 10.00 ms` SLO
//! gates over canonical 240-byte wire frames authenticated under
//! `HYPERII-V3-SNRF-ROLLIN-FILM-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 393 (`SNRF`).
pub const SNRF_MAGIC: [u8; 4] = [0x53, 0x4E, 0x52, 0x46];
/// Wire protocol version for Stage 393 descriptors.
pub const SNRF_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnrfDescriptor`].
pub const SNRF_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 393 descriptors.
pub const SNRF_FLAG_KNIFE_EDGE_BAFFLED: u8 = 0x01;
pub const SNRF_FLAG_HEATER_CHOKED: u8 = 0x02;
pub const SNRF_FLAG_REFLUX_DAMPED: u8 = 0x04;
pub const SNRF_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNRF_DEFAULT_FLAGS: u8 = SNRF_FLAG_KNIFE_EDGE_BAFFLED
    | SNRF_FLAG_HEATER_CHOKED
    | SNRF_FLAG_REFLUX_DAMPED
    | SNRF_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic superfluid Rollin-film creep suppression profiles.
pub const PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE: u16 = 0x0101;
pub const PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE: u16 = 0x0102;
pub const PROFILE_LAMINAR_POT_BAFFLE_CONDENSER: u16 = 0x0103;

/// Maximum permitted Rollin-film creep guard execution latency (10.00 ms).
pub const MAX_SNRF_LATENCY_NS: u64 = 10_000_000;
/// Minimum required superfluid Rollin-film creep suppression (0.996000 = 996,000 ppm).
pub const MIN_SNRF_FILM_CREEP_SUPPRESSION_PPM: u32 = 996_000;
/// Minimum required still-orifice reflux stability (0.995000 = 995,000 ppm).
pub const MIN_SNRF_STILL_REFLUX_STABILITY_PPM: u32 = 995_000;
/// Minimum required thermal-bridge isolation margin (39.60 dB = 3,960 x100).
pub const MIN_SNRF_THERMAL_BRIDGE_ISOLATION_DB_X100: u32 = 3_960;
/// Minimum required mixing-chamber bath regulation (0.994000 = 994,000 ppm).
pub const MIN_SNRF_MC_BATH_REGULATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 393 keyed MACs.
pub const SNRF_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNRF-ROLLIN-FILM-V1";

/// Error variants surfaced by Stage 393 Rollin-film creep guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnrfError {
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
    EmptyOrificeNodeSet,
    OrificeOutOfBounds {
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

impl fmt::Display for SnrfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNRF descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNRF magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNRF wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNRF flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNRF profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNRF non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyOrificeNodeSet => {
                write!(f, "SNRF still-orifice node slice must not be empty")
            }
            Self::OrificeOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNRF orifice node {index} field `{field}` out of bounds: {value}"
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
                    "SNRF orifice node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNRF latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNRF still-orifice Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNRF telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNRF latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNRF keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnrfError {}

/// Single cryogenic superfluid Rollin-film creep & still-orifice telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnrfRollinFilmNode {
    pub orifice_node_id: u32,
    pub film_creep_suppression_ppm: u32,
    pub still_reflux_stability_ppm: u32,
    pub thermal_bridge_isolation_db_x100: u32,
    pub mc_bath_regulation_ppm: u32,
    pub residual_he4_vapor_torr_x1e6: u32,
    pub still_orifice_temp_mk: u32,
    pub film_telemetry_digest: [u8; 32],
}

impl SnrfRollinFilmNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNRFLEAF");
        buf[8..12].copy_from_slice(&self.orifice_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.film_creep_suppression_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.still_reflux_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.thermal_bridge_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.mc_bath_regulation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_he4_vapor_torr_x1e6.to_le_bytes());
        buf[32..36].copy_from_slice(&self.still_orifice_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.film_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 393 (`SNRF`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnrfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_orifices_count: u32,
    pub mean_film_creep_suppression_ppm: u32,
    pub mean_still_reflux_stability_ppm: u32,
    pub mean_thermal_bridge_isolation_db_x100: u32,
    pub mean_mc_bath_regulation_ppm: u32,
    pub mean_residual_he4_vapor_torr_x1e6: u32,
    pub mean_still_orifice_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub orifice_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnrfDescriptor>() == SNRF_DESCRIPTOR_BYTES);

/// Validated Rollin-film creep guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnrfValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_orifices_count: u32,
    pub mean_film_creep_suppression_ppm: u32,
    pub mean_still_reflux_stability_ppm: u32,
    pub mean_thermal_bridge_isolation_db_x100: u32,
    pub mean_mc_bath_regulation_ppm: u32,
    pub mean_residual_he4_vapor_torr_x1e6: u32,
    pub mean_still_orifice_temp_mk: u32,
    pub orifice_merkle_root: [u8; 32],
}

/// Validates whether a Stage 393 Rollin-film creep profile identifier is supported.
#[must_use]
pub const fn is_valid_snrf_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE
            | PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE
            | PROFILE_LAMINAR_POT_BAFFLE_CONDENSER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over orifice nodes.
#[must_use]
pub fn derive_merkle_root_snrf(nodes: &[SnrfRollinFilmNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNRF-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnrfRollinFilmNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNRF");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over orifice means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snrf(
    profile_id: u16,
    epoch: u32,
    evaluated_orifices_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    orifice_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNRF-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_orifices_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(orifice_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snrf(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    orifice_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNRF-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(orifice_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNRF_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snrf_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNRF_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snrf_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnrfError> {
    if value > max_allowed {
        return Err(SnrfError::OrificeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnrfError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnrfDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNRF_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNRF_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_orifices_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_film_creep_suppression_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_still_reflux_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_thermal_bridge_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_mc_bath_regulation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_he4_vapor_torr_x1e6.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_still_orifice_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.orifice_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnrfError> {
        if bytes.len() != SNRF_DESCRIPTOR_BYTES {
            return Err(SnrfError::InvalidLength {
                expected: SNRF_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_orifices_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_film_creep_suppression_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_still_reflux_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_thermal_bridge_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_mc_bath_regulation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_he4_vapor_torr_x1e6 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_still_orifice_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut orifice_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        orifice_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_orifices_count,
            mean_film_creep_suppression_ppm,
            mean_still_reflux_stability_ppm,
            mean_thermal_bridge_isolation_db_x100,
            mean_mc_bath_regulation_ppm,
            mean_residual_he4_vapor_torr_x1e6,
            mean_still_orifice_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            orifice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 393 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnrfRollinFilmNode]>,
    ) -> Result<Self, SnrfError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNRF_MAGIC {
            return Err(SnrfError::InvalidMagic(desc.magic));
        }
        if desc.version != SNRF_WIRE_VERSION {
            return Err(SnrfError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNRF_DEFAULT_FLAGS {
            return Err(SnrfError::InvalidFlags(desc.flags));
        }
        if !is_valid_snrf_profile(desc.profile_id) {
            return Err(SnrfError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_orifices_count == 0 {
            return Err(SnrfError::EmptyOrificeNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNRF_LATENCY_NS {
            return Err(SnrfError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNRF_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_orifices_count as usize {
                return Err(SnrfError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snrf(nodes);
            if desc.orifice_merkle_root != expected_merkle {
                return Err(SnrfError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snrf(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_orifices_count,
            [
                desc.mean_film_creep_suppression_ppm,
                desc.mean_still_reflux_stability_ppm,
                desc.mean_thermal_bridge_isolation_db_x100,
                desc.mean_mc_bath_regulation_ppm,
                desc.mean_residual_he4_vapor_torr_x1e6,
                desc.mean_still_orifice_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.orifice_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnrfError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snrf(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.orifice_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnrfError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snrf_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnrfError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 393 Superfluid Rollin-Film Creep Guard.
#[derive(Debug, Clone)]
pub struct SnrfRollinFilmEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnrfRollinFilmEngine {
    /// Initializes a new Rollin-film creep guard engine with genesis root `SNRF-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNRF-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, orifice bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnrfRollinFilmNode],
    ) -> Result<SnrfValidatedBatch, SnrfError> {
        if !is_valid_snrf_profile(profile_id) {
            return Err(SnrfError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnrfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnrfError::EmptyOrificeNodeSet);
        }

        let mut sum_flm: u64 = 0;
        let mut sum_ref: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_reg: u64 = 0;
        let mut sum_vap: u64 = 0;
        let mut sum_tmp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snrf_min_bound(
                index,
                "film_creep_suppression_ppm",
                node.film_creep_suppression_ppm,
                MIN_SNRF_FILM_CREEP_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_snrf_min_bound(
                index,
                "still_reflux_stability_ppm",
                node.still_reflux_stability_ppm,
                MIN_SNRF_STILL_REFLUX_STABILITY_PPM,
                1_000_000,
            )?;
            check_snrf_min_bound(
                index,
                "thermal_bridge_isolation_db_x100",
                node.thermal_bridge_isolation_db_x100,
                MIN_SNRF_THERMAL_BRIDGE_ISOLATION_DB_X100,
                7_920,
            )?;
            check_snrf_min_bound(
                index,
                "mc_bath_regulation_ppm",
                node.mc_bath_regulation_ppm,
                MIN_SNRF_MC_BATH_REGULATION_PPM,
                1_000_000,
            )?;
            if !(4..=520).contains(&node.residual_he4_vapor_torr_x1e6) {
                return Err(SnrfError::OrificeOutOfBounds {
                    index,
                    field: "residual_he4_vapor_torr_x1e6",
                    value: node.residual_he4_vapor_torr_x1e6,
                });
            }
            if !(580..=920).contains(&node.still_orifice_temp_mk) {
                return Err(SnrfError::OrificeOutOfBounds {
                    index,
                    field: "still_orifice_temp_mk",
                    value: node.still_orifice_temp_mk,
                });
            }

            sum_flm += u64::from(node.film_creep_suppression_ppm);
            sum_ref += u64::from(node.still_reflux_stability_ppm);
            sum_iso += u64::from(node.thermal_bridge_isolation_db_x100);
            sum_reg += u64::from(node.mc_bath_regulation_ppm);
            sum_vap += u64::from(node.residual_he4_vapor_torr_x1e6);
            sum_tmp += u64::from(node.still_orifice_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnrfValidatedBatch {
            profile_id,
            epoch,
            evaluated_orifices_count: nodes.len() as u32,
            mean_film_creep_suppression_ppm: (sum_flm / count) as u32,
            mean_still_reflux_stability_ppm: (sum_ref / count) as u32,
            mean_thermal_bridge_isolation_db_x100: (sum_iso / count) as u32,
            mean_mc_bath_regulation_ppm: (sum_reg / count) as u32,
            mean_residual_he4_vapor_torr_x1e6: (sum_vap / count) as u32,
            mean_still_orifice_temp_mk: (sum_tmp / count) as u32,
            orifice_merkle_root: derive_merkle_root_snrf(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnrfDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnrfValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnrfDescriptor, SnrfError> {
        if execution_latency_ns > MAX_SNRF_LATENCY_NS {
            return Err(SnrfError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNRF_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snrf(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_orifices_count,
            [
                batch.mean_film_creep_suppression_ppm,
                batch.mean_still_reflux_stability_ppm,
                batch.mean_thermal_bridge_isolation_db_x100,
                batch.mean_mc_bath_regulation_ppm,
                batch.mean_residual_he4_vapor_torr_x1e6,
                batch.mean_still_orifice_temp_mk,
            ],
            execution_latency_ns,
            &batch.orifice_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snrf(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.orifice_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnrfDescriptor {
            magic: SNRF_MAGIC,
            version: SNRF_WIRE_VERSION,
            flags: SNRF_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_orifices_count: batch.evaluated_orifices_count,
            mean_film_creep_suppression_ppm: batch.mean_film_creep_suppression_ppm,
            mean_still_reflux_stability_ppm: batch.mean_still_reflux_stability_ppm,
            mean_thermal_bridge_isolation_db_x100: batch.mean_thermal_bridge_isolation_db_x100,
            mean_mc_bath_regulation_ppm: batch.mean_mc_bath_regulation_ppm,
            mean_residual_he4_vapor_torr_x1e6: batch.mean_residual_he4_vapor_torr_x1e6,
            mean_still_orifice_temp_mk: batch.mean_still_orifice_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            orifice_merkle_root: batch.orifice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snrf_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnrfDescriptor,
        nodes: &[SnrfRollinFilmNode],
    ) -> Result<[u8; SNRF_DESCRIPTOR_BYTES], SnrfError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnrfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnrfDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnrfRollinFilmNode],
        execution_latency_ns: u64,
    ) -> Result<(SnrfDescriptor, [u8; SNRF_DESCRIPTOR_BYTES]), SnrfError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic Rollin-film orifice node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snrf_node(index: u32, epoch: u32) -> SnrfRollinFilmNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNRFNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnrfRollinFilmNode {
        orifice_node_id: index + 1,
        film_creep_suppression_ppm: 998_390 + (index * 19 + epoch * 7) % 1_410,
        still_reflux_stability_ppm: 997_650 + (index * 21 + epoch * 9) % 2_050,
        thermal_bridge_isolation_db_x100: 4_980 + (index * 53 + epoch * 17) % 1_720,
        mc_bath_regulation_ppm: 996_920 + (index * 23 + epoch * 11) % 2_780,
        residual_he4_vapor_torr_x1e6: 16 + (index * 27 + epoch * 13) % 240,
        still_orifice_temp_mk: 620 + (index * 29 + epoch * 11) % 210,
        film_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnrfRollinFilmEngine {
        SnrfRollinFilmEngine::new(
            blake3_hash(b"SNRF-UNIT-MAC-KEY"),
            blake3_hash(b"SNRF-UNIT-TX-HGEI"),
            blake3_hash(b"SNRF-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snrf_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnrfDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE,
            PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE,
            PROFILE_LAMINAR_POT_BAFFLE_CONDENSER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnrfRollinFilmNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snrf_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNRF_LATENCY_NS
            } else {
                170_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 393 SNRF latch must succeed");
            assert_eq!(desc.magic, SNRF_MAGIC);
            assert_eq!(desc.version, SNRF_WIRE_VERSION);
            assert_eq!(desc.flags, SNRF_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnrfDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snrf_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snrf_node(0, 1)]),
            Err(SnrfError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[]),
            Err(SnrfError::EmptyOrificeNodeSet)
        ));

        let mut low_flm = vec![make_test_snrf_node(0, 1), make_test_snrf_node(1, 1)];
        low_flm[1].film_creep_suppression_ppm = MIN_SNRF_FILM_CREEP_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE,
                1,
                &low_flm,
                140_000
            ),
            Err(SnrfError::ThresholdBelowMinimum {
                index: 1,
                field: "film_creep_suppression_ppm",
                ..
            })
        ));

        let mut low_ref = vec![make_test_snrf_node(0, 1)];
        low_ref[0].still_reflux_stability_ppm = MIN_SNRF_STILL_REFLUX_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LAMINAR_POT_BAFFLE_CONDENSER, 1, &low_ref, 140_000),
            Err(SnrfError::ThresholdBelowMinimum {
                field: "still_reflux_stability_ppm",
                ..
            })
        ));

        let mut high_tmp = vec![make_test_snrf_node(0, 1)];
        high_tmp[0].still_orifice_temp_mk = 921;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LAMINAR_POT_BAFFLE_CONDENSER, 1, &high_tmp, 140_000),
            Err(SnrfError::OrificeOutOfBounds {
                field: "still_orifice_temp_mk",
                ..
            })
        ));

        let good = vec![make_test_snrf_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE,
                1,
                &good,
                MAX_SNRF_LATENCY_NS + 1
            ),
            Err(SnrfError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnrfDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnrfError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snrf_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snrf_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snrf(&single),
            derive_merkle_root_snrf(&single)
        );
        let five: Vec<SnrfRollinFilmNode> = (0..5).map(|idx| make_test_snrf_node(idx, 3)).collect();
        let eight: Vec<SnrfRollinFilmNode> =
            (0..8).map(|idx| make_test_snrf_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snrf(&five);
        let r8 = derive_merkle_root_snrf(&eight);
        assert_ne!(r5, derive_merkle_root_snrf(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snrf(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snrf(&[]),
            blake3_hash(b"SNRF-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snrf_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snrf_node(0, 1);
        n.film_creep_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "film_creep_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_snrf_node(0, 1);
        n.still_reflux_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "still_reflux_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snrf_node(0, 1);
        n.thermal_bridge_isolation_db_x100 = MIN_SNRF_THERMAL_BRIDGE_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnrfError::ThresholdBelowMinimum {
                field: "thermal_bridge_isolation_db_x100",
                ..
            })
        ));
        n.thermal_bridge_isolation_db_x100 = 7_921;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "thermal_bridge_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snrf_node(0, 1);
        n.mc_bath_regulation_ppm = MIN_SNRF_MC_BATH_REGULATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnrfError::ThresholdBelowMinimum {
                field: "mc_bath_regulation_ppm",
                ..
            })
        ));
        n.mc_bath_regulation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "mc_bath_regulation_ppm",
                ..
            })
        ));

        let mut n = make_test_snrf_node(0, 1);
        n.residual_he4_vapor_torr_x1e6 = 3;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnrfError::OrificeOutOfBounds {
                field: "residual_he4_vapor_torr_x1e6",
                ..
            })
        ));
        n.residual_he4_vapor_torr_x1e6 = 521;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "residual_he4_vapor_torr_x1e6",
                ..
            })
        ));

        let mut n = make_test_snrf_node(0, 1);
        n.still_orifice_temp_mk = 579;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_KNIFE_EDGE_ORIFICE, 1, &[n]),
            Err(SnrfError::OrificeOutOfBounds {
                field: "still_orifice_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snrf_node(0, 1), make_test_snrf_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNRF");
        assert_eq!(wire[4], SNRF_WIRE_VERSION);
        assert_eq!(wire[5], SNRF_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ACTIVE_STILL_VAPOR_REFLUX_CHOKE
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
            200_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.orifice_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnrfDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snrf_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnrfRollinFilmNode {
            orifice_node_id: 1,
            film_creep_suppression_ppm: MIN_SNRF_FILM_CREEP_SUPPRESSION_PPM,
            still_reflux_stability_ppm: MIN_SNRF_STILL_REFLUX_STABILITY_PPM,
            thermal_bridge_isolation_db_x100: MIN_SNRF_THERMAL_BRIDGE_ISOLATION_DB_X100,
            mc_bath_regulation_ppm: MIN_SNRF_MC_BATH_REGULATION_PPM,
            residual_he4_vapor_torr_x1e6: 4,
            still_orifice_temp_mk: 580,
            film_telemetry_digest: blake3_hash(b"MIN-ROLLIN"),
        };
        let max_node = SnrfRollinFilmNode {
            orifice_node_id: 2,
            film_creep_suppression_ppm: 1_000_000,
            still_reflux_stability_ppm: 1_000_000,
            thermal_bridge_isolation_db_x100: 7_920,
            mc_bath_regulation_ppm: 1_000_000,
            residual_he4_vapor_torr_x1e6: 520,
            still_orifice_temp_mk: 920,
            film_telemetry_digest: blake3_hash(b"MAX-ROLLIN"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_LAMINAR_POT_BAFFLE_CONDENSER,
                1,
                &[min_node, max_node],
                MAX_SNRF_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_film_creep_suppression_ppm, 998_000);
        assert_eq!(desc.mean_still_reflux_stability_ppm, 997_500);
        assert_eq!(desc.mean_thermal_bridge_isolation_db_x100, 5_940);
        assert_eq!(desc.mean_mc_bath_regulation_ppm, 997_000);
        assert_eq!(desc.mean_residual_he4_vapor_torr_x1e6, 262);
        assert_eq!(desc.mean_still_orifice_temp_mk, 750);
    }
}
