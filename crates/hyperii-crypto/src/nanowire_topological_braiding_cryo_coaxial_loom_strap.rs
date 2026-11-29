#![forbid(unsafe_code)]

//! Stage 343 (`SNCL` — ADR-574 / CONF-325 / Chapter 327):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin NbTi-Coaxial Loom & Copper Cold-Plate Thermal-Strap Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across sub-kelvin NbTi coaxial harness & thermal-strap nodes, a
//! fixed 240-byte zero-padding `#[repr(C)]` wire descriptor (`SNCL`), keyed BLAKE3
//! authentication bound to `HYPERII-V3-SNCL-CRYO-COAXIAL-LOOM-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 343 (`SNCL`).
pub const SNCL_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x4C];
/// Wire protocol version for Stage 343 descriptors.
pub const SNCL_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnclDescriptor`].
pub const SNCL_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 343 descriptors.
pub const SNCL_FLAG_LOOM_SUPERCONDUCTING: u8 = 0x01;
pub const SNCL_FLAG_COLD_PLATE_CLAMPED: u8 = 0x02;
pub const SNCL_FLAG_THERMAL_ANCHOR_LOCKED: u8 = 0x04;
pub const SNCL_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCL_DEFAULT_FLAGS: u8 = SNCL_FLAG_LOOM_SUPERCONDUCTING
    | SNCL_FLAG_COLD_PLATE_CLAMPED
    | SNCL_FLAG_THERMAL_ANCHOR_LOCKED
    | SNCL_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin NbTi coaxial loom & cold-plate thermal-strap profiles.
pub const PROFILE_NBTI_SEMI_RIGID_COAX_LOOM: u16 = 0x0101;
pub const PROFILE_OFHC_COPPER_COLD_PLATE_STRAP: u16 = 0x0102;
pub const PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS: u16 = 0x0103;

/// Maximum permitted coaxial-loom engine execution latency (10.00 ms).
pub const MAX_SNCL_LATENCY_NS: u64 = 10_000_000;
/// Minimum required thermal-anchor conductance stability (0.995000 = 995,000 ppm).
pub const MIN_SNCL_THERMAL_CONDUCTANCE_PPM: u32 = 995_000;
/// Minimum required NbTi superconducting wire integrity (0.996000 = 996,000 ppm).
pub const MIN_SNCL_NBTI_INTEGRITY_PPM: u32 = 996_000;
/// Minimum required coaxial crosstalk isolation (38.00 dB = 3,800 x100).
pub const MIN_SNCL_CROSSTALK_ISOLATION_DB_X100: u32 = 3_800;
/// Minimum required gold-plated cold-plate contact stability (0.994000 = 994,000 ppm).
pub const MIN_SNCL_CONTACT_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 343 keyed MACs.
pub const SNCL_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCL-CRYO-COAXIAL-LOOM-V1";

/// Error variants surfaced by Stage 343 coaxial-loom synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnclError {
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
    EmptyCoaxialLoomSet,
    LoomOutOfBounds {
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

impl fmt::Display for SnclError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCL byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNCL magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCL wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNCL flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNCL coaxial-loom profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNCL epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyCoaxialLoomSet => write!(f, "empty SNCL coaxial-loom node set"),
            Self::LoomOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNCL coaxial-loom node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNCL coaxial-loom node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCL latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid SNCL coaxial-loom Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid SNCL telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid SNCL latched post-state root"),
            Self::InvalidMac => write!(f, "invalid SNCL keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for SnclError {}

/// Per-node NbTi coaxial loom & cold-plate thermal-strap telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnclCoaxialLoomNode {
    pub loom_node_id: u32,
    pub thermal_anchor_conductance_ppm: u32,
    pub nbti_superconducting_integrity_ppm: u32,
    pub coaxial_crosstalk_isolation_db_x100: u32,
    pub gold_plated_contact_stability_ppm: u32,
    pub heat_load_leakage_nw: u32,
    pub strap_delta_temp_mk: u32,
    pub loom_telemetry_digest: [u8; 32],
}

impl SnclCoaxialLoomNode {
    /// Deterministic BLAKE3 leaf hash representing this coaxial-loom node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCLLEAF");
        buf[8..12].copy_from_slice(&self.loom_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.thermal_anchor_conductance_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.nbti_superconducting_integrity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.coaxial_crosstalk_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.gold_plated_contact_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.heat_load_leakage_nw.to_le_bytes());
        buf[32..36].copy_from_slice(&self.strap_delta_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.loom_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 343 (`SNCL`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnclDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_looms_count: u32,
    pub mean_thermal_anchor_conductance_ppm: u32,
    pub mean_nbti_superconducting_integrity_ppm: u32,
    pub mean_coaxial_crosstalk_isolation_db_x100: u32,
    pub mean_gold_plated_contact_stability_ppm: u32,
    pub mean_heat_load_leakage_nw: u32,
    pub mean_strap_delta_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub loom_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnclDescriptor>() == SNCL_DESCRIPTOR_BYTES);

/// Validated coaxial-loom batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnclValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_looms_count: u32,
    pub mean_thermal_anchor_conductance_ppm: u32,
    pub mean_nbti_superconducting_integrity_ppm: u32,
    pub mean_coaxial_crosstalk_isolation_db_x100: u32,
    pub mean_gold_plated_contact_stability_ppm: u32,
    pub mean_heat_load_leakage_nw: u32,
    pub mean_strap_delta_temp_mk: u32,
    pub loom_merkle_root: [u8; 32],
}

/// Validates whether a Stage 343 coaxial-loom profile identifier is supported.
#[must_use]
pub const fn is_valid_sncl_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_NBTI_SEMI_RIGID_COAX_LOOM
            | PROFILE_OFHC_COPPER_COLD_PLATE_STRAP
            | PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over coaxial-loom nodes.
#[must_use]
pub fn derive_merkle_root_sncl(nodes: &[SnclCoaxialLoomNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCL-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnclCoaxialLoomNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCL");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over coaxial-loom means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sncl(
    profile_id: u16,
    epoch: u32,
    evaluated_looms_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    loom_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCL-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_looms_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(loom_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sncl(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    loom_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCL-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(loom_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCL_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sncl_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCL_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sncl_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnclError> {
    if value > max_allowed {
        return Err(SnclError::LoomOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnclError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnclDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCL_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCL_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_looms_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_thermal_anchor_conductance_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_nbti_superconducting_integrity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_coaxial_crosstalk_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_gold_plated_contact_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_heat_load_leakage_nw.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_strap_delta_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.loom_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnclError> {
        if bytes.len() != SNCL_DESCRIPTOR_BYTES {
            return Err(SnclError::InvalidLength {
                expected: SNCL_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_looms_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_thermal_anchor_conductance_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_nbti_superconducting_integrity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_coaxial_crosstalk_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_gold_plated_contact_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_heat_load_leakage_nw =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_strap_delta_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut loom_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        loom_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_looms_count,
            mean_thermal_anchor_conductance_ppm,
            mean_nbti_superconducting_integrity_ppm,
            mean_coaxial_crosstalk_isolation_db_x100,
            mean_gold_plated_contact_stability_ppm,
            mean_heat_load_leakage_nw,
            mean_strap_delta_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            loom_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 343 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnclCoaxialLoomNode]>,
    ) -> Result<Self, SnclError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNCL_MAGIC {
            return Err(SnclError::InvalidMagic(desc.magic));
        }
        if desc.version != SNCL_WIRE_VERSION {
            return Err(SnclError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNCL_DEFAULT_FLAGS {
            return Err(SnclError::InvalidFlags(desc.flags));
        }
        if !is_valid_sncl_profile(desc.profile_id) {
            return Err(SnclError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_looms_count == 0 {
            return Err(SnclError::EmptyCoaxialLoomSet);
        }
        if desc.execution_latency_ns > MAX_SNCL_LATENCY_NS {
            return Err(SnclError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNCL_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_looms_count as usize {
                return Err(SnclError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sncl(nodes);
            if desc.loom_merkle_root != expected_merkle {
                return Err(SnclError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sncl(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_looms_count,
            [
                desc.mean_thermal_anchor_conductance_ppm,
                desc.mean_nbti_superconducting_integrity_ppm,
                desc.mean_coaxial_crosstalk_isolation_db_x100,
                desc.mean_gold_plated_contact_stability_ppm,
                desc.mean_heat_load_leakage_nw,
                desc.mean_strap_delta_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.loom_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnclError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sncl(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.loom_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnclError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sncl_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnclError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 343 NbTi-Coaxial Loom & Cold-Plate Thermal-Strap Engine.
#[derive(Debug, Clone)]
pub struct SnclCoaxialLoomEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnclCoaxialLoomEngine {
    /// Initializes a new coaxial-loom engine with genesis root `SNCL-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCL-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, coaxial-loom bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnclCoaxialLoomNode],
    ) -> Result<SnclValidatedBatch, SnclError> {
        if !is_valid_sncl_profile(profile_id) {
            return Err(SnclError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnclError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnclError::EmptyCoaxialLoomSet);
        }

        let mut sum_cond: u64 = 0;
        let mut sum_nbti: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_contact: u64 = 0;
        let mut sum_leak: u64 = 0;
        let mut sum_delta: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sncl_min_bound(
                index,
                "thermal_anchor_conductance_ppm",
                node.thermal_anchor_conductance_ppm,
                MIN_SNCL_THERMAL_CONDUCTANCE_PPM,
                1_000_000,
            )?;
            check_sncl_min_bound(
                index,
                "nbti_superconducting_integrity_ppm",
                node.nbti_superconducting_integrity_ppm,
                MIN_SNCL_NBTI_INTEGRITY_PPM,
                1_000_000,
            )?;
            check_sncl_min_bound(
                index,
                "coaxial_crosstalk_isolation_db_x100",
                node.coaxial_crosstalk_isolation_db_x100,
                MIN_SNCL_CROSSTALK_ISOLATION_DB_X100,
                8_500,
            )?;
            check_sncl_min_bound(
                index,
                "gold_plated_contact_stability_ppm",
                node.gold_plated_contact_stability_ppm,
                MIN_SNCL_CONTACT_STABILITY_PPM,
                1_000_000,
            )?;
            if !(10..=1_500).contains(&node.heat_load_leakage_nw) {
                return Err(SnclError::LoomOutOfBounds {
                    index,
                    field: "heat_load_leakage_nw",
                    value: node.heat_load_leakage_nw,
                });
            }
            if !(2..=250).contains(&node.strap_delta_temp_mk) {
                return Err(SnclError::LoomOutOfBounds {
                    index,
                    field: "strap_delta_temp_mk",
                    value: node.strap_delta_temp_mk,
                });
            }

            sum_cond += u64::from(node.thermal_anchor_conductance_ppm);
            sum_nbti += u64::from(node.nbti_superconducting_integrity_ppm);
            sum_iso += u64::from(node.coaxial_crosstalk_isolation_db_x100);
            sum_contact += u64::from(node.gold_plated_contact_stability_ppm);
            sum_leak += u64::from(node.heat_load_leakage_nw);
            sum_delta += u64::from(node.strap_delta_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnclValidatedBatch {
            profile_id,
            epoch,
            evaluated_looms_count: nodes.len() as u32,
            mean_thermal_anchor_conductance_ppm: (sum_cond / count) as u32,
            mean_nbti_superconducting_integrity_ppm: (sum_nbti / count) as u32,
            mean_coaxial_crosstalk_isolation_db_x100: (sum_iso / count) as u32,
            mean_gold_plated_contact_stability_ppm: (sum_contact / count) as u32,
            mean_heat_load_leakage_nw: (sum_leak / count) as u32,
            mean_strap_delta_temp_mk: (sum_delta / count) as u32,
            loom_merkle_root: derive_merkle_root_sncl(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnclDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnclValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnclDescriptor, SnclError> {
        if execution_latency_ns > MAX_SNCL_LATENCY_NS {
            return Err(SnclError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCL_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sncl(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_looms_count,
            [
                batch.mean_thermal_anchor_conductance_ppm,
                batch.mean_nbti_superconducting_integrity_ppm,
                batch.mean_coaxial_crosstalk_isolation_db_x100,
                batch.mean_gold_plated_contact_stability_ppm,
                batch.mean_heat_load_leakage_nw,
                batch.mean_strap_delta_temp_mk,
            ],
            execution_latency_ns,
            &batch.loom_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sncl(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.loom_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnclDescriptor {
            magic: SNCL_MAGIC,
            version: SNCL_WIRE_VERSION,
            flags: SNCL_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_looms_count: batch.evaluated_looms_count,
            mean_thermal_anchor_conductance_ppm: batch.mean_thermal_anchor_conductance_ppm,
            mean_nbti_superconducting_integrity_ppm: batch.mean_nbti_superconducting_integrity_ppm,
            mean_coaxial_crosstalk_isolation_db_x100: batch
                .mean_coaxial_crosstalk_isolation_db_x100,
            mean_gold_plated_contact_stability_ppm: batch.mean_gold_plated_contact_stability_ppm,
            mean_heat_load_leakage_nw: batch.mean_heat_load_leakage_nw,
            mean_strap_delta_temp_mk: batch.mean_strap_delta_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            loom_merkle_root: batch.loom_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sncl_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnclDescriptor,
        nodes: &[SnclCoaxialLoomNode],
    ) -> Result<[u8; SNCL_DESCRIPTOR_BYTES], SnclError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnclError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnclDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnclCoaxialLoomNode],
        execution_latency_ns: u64,
    ) -> Result<(SnclDescriptor, [u8; SNCL_DESCRIPTOR_BYTES]), SnclError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a coaxial-loom node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sncl_node(index: u32, epoch: u32) -> SnclCoaxialLoomNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNCLNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnclCoaxialLoomNode {
        loom_node_id: index + 1,
        thermal_anchor_conductance_ppm: 997_650 + (index * 19 + epoch * 7) % 2_100,
        nbti_superconducting_integrity_ppm: 998_250 + (index * 17 + epoch * 5) % 1_650,
        coaxial_crosstalk_isolation_db_x100: 4_520 + (index * 53 + epoch * 23) % 2_400,
        gold_plated_contact_stability_ppm: 996_950 + (index * 23 + epoch * 11) % 2_850,
        heat_load_leakage_nw: 95 + (index * 37 + epoch * 17) % 480,
        strap_delta_temp_mk: 12 + (index * 7 + epoch * 3) % 68,
        loom_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnclCoaxialLoomEngine {
        SnclCoaxialLoomEngine::new(
            blake3_hash(b"SNCL-UNIT-MAC-KEY"),
            blake3_hash(b"SNCL-UNIT-TX-HGEI"),
            blake3_hash(b"SNCL-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sncl_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnclDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
            PROFILE_OFHC_COPPER_COLD_PLATE_STRAP,
            PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnclCoaxialLoomNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sncl_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNCL_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 343 SNCL latch must succeed");
            assert_eq!(desc.magic, SNCL_MAGIC);
            assert_eq!(desc.version, SNCL_WIRE_VERSION);
            assert_eq!(desc.flags, SNCL_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnclDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sncl_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sncl_node(0, 1)]),
            Err(SnclError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NBTI_SEMI_RIGID_COAX_LOOM, 1, &[]),
            Err(SnclError::EmptyCoaxialLoomSet)
        ));

        let mut low_cond = vec![make_test_sncl_node(0, 1), make_test_sncl_node(1, 1)];
        low_cond[1].thermal_anchor_conductance_ppm = MIN_SNCL_THERMAL_CONDUCTANCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_OFHC_COPPER_COLD_PLATE_STRAP, 1, &low_cond, 140_000),
            Err(SnclError::ThresholdBelowMinimum {
                index: 1,
                field: "thermal_anchor_conductance_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_sncl_node(0, 1)];
        low_iso[0].coaxial_crosstalk_isolation_db_x100 = MIN_SNCL_CROSSTALK_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS,
                1,
                &low_iso,
                140_000
            ),
            Err(SnclError::ThresholdBelowMinimum {
                field: "coaxial_crosstalk_isolation_db_x100",
                ..
            })
        ));

        let mut high_temp = vec![make_test_sncl_node(0, 1)];
        high_temp[0].strap_delta_temp_mk = 251;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS,
                1,
                &high_temp,
                140_000
            ),
            Err(SnclError::LoomOutOfBounds {
                field: "strap_delta_temp_mk",
                ..
            })
        ));

        let good = vec![make_test_sncl_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                &good,
                MAX_SNCL_LATENCY_NS + 1
            ),
            Err(SnclError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnclDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnclError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sncl_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sncl_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sncl(&single),
            derive_merkle_root_sncl(&single)
        );
        let five: Vec<SnclCoaxialLoomNode> =
            (0..5).map(|idx| make_test_sncl_node(idx, 3)).collect();
        let eight: Vec<SnclCoaxialLoomNode> =
            (0..8).map(|idx| make_test_sncl_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sncl(&five);
        let r8 = derive_merkle_root_sncl(&eight);
        assert_ne!(r5, derive_merkle_root_sncl(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sncl(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sncl(&[]),
            blake3_hash(b"SNCL-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sncl_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sncl_node(0, 1);
        n.thermal_anchor_conductance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NBTI_SEMI_RIGID_COAX_LOOM, 1, &[n]),
            Err(SnclError::LoomOutOfBounds {
                field: "thermal_anchor_conductance_ppm",
                ..
            })
        ));

        let mut n = make_test_sncl_node(0, 1);
        n.nbti_superconducting_integrity_ppm = MIN_SNCL_NBTI_INTEGRITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::ThresholdBelowMinimum {
                field: "nbti_superconducting_integrity_ppm",
                ..
            })
        ));
        n.nbti_superconducting_integrity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::LoomOutOfBounds {
                field: "nbti_superconducting_integrity_ppm",
                ..
            })
        ));

        let mut n = make_test_sncl_node(0, 1);
        n.coaxial_crosstalk_isolation_db_x100 = 8_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NBTI_SEMI_RIGID_COAX_LOOM, 1, &[n]),
            Err(SnclError::LoomOutOfBounds {
                field: "coaxial_crosstalk_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_sncl_node(0, 1);
        n.gold_plated_contact_stability_ppm = MIN_SNCL_CONTACT_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::ThresholdBelowMinimum {
                field: "gold_plated_contact_stability_ppm",
                ..
            })
        ));
        n.gold_plated_contact_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::LoomOutOfBounds {
                field: "gold_plated_contact_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sncl_node(0, 1);
        n.heat_load_leakage_nw = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::LoomOutOfBounds {
                field: "heat_load_leakage_nw",
                ..
            })
        ));
        n.heat_load_leakage_nw = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NBTI_SEMI_RIGID_COAX_LOOM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnclError::LoomOutOfBounds {
                field: "heat_load_leakage_nw",
                ..
            })
        ));

        let mut n = make_test_sncl_node(0, 1);
        n.strap_delta_temp_mk = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NBTI_SEMI_RIGID_COAX_LOOM, 1, &[n]),
            Err(SnclError::LoomOutOfBounds {
                field: "strap_delta_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_sncl_node(0, 1), make_test_sncl_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_OFHC_COPPER_COLD_PLATE_STRAP, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNCL");
        assert_eq!(wire[4], SNCL_WIRE_VERSION);
        assert_eq!(wire[5], SNCL_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_OFHC_COPPER_COLD_PLATE_STRAP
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
        assert_eq!(&wire[112..144], &desc.loom_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnclDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sncl_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnclCoaxialLoomNode {
            loom_node_id: 1,
            thermal_anchor_conductance_ppm: MIN_SNCL_THERMAL_CONDUCTANCE_PPM,
            nbti_superconducting_integrity_ppm: MIN_SNCL_NBTI_INTEGRITY_PPM,
            coaxial_crosstalk_isolation_db_x100: MIN_SNCL_CROSSTALK_ISOLATION_DB_X100,
            gold_plated_contact_stability_ppm: MIN_SNCL_CONTACT_STABILITY_PPM,
            heat_load_leakage_nw: 10,
            strap_delta_temp_mk: 2,
            loom_telemetry_digest: blake3_hash(b"MIN-COAXIAL-LOOM"),
        };
        let max_node = SnclCoaxialLoomNode {
            loom_node_id: 2,
            thermal_anchor_conductance_ppm: 1_000_000,
            nbti_superconducting_integrity_ppm: 1_000_000,
            coaxial_crosstalk_isolation_db_x100: 8_500,
            gold_plated_contact_stability_ppm: 1_000_000,
            heat_load_leakage_nw: 1_500,
            strap_delta_temp_mk: 250,
            loom_telemetry_digest: blake3_hash(b"MAX-COAXIAL-LOOM"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SUPERCONDUCTING_WOVEN_RIBBON_BUS,
                1,
                &[min_node, max_node],
                MAX_SNCL_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_thermal_anchor_conductance_ppm, 997_500);
        assert_eq!(desc.mean_nbti_superconducting_integrity_ppm, 998_000);
        assert_eq!(desc.mean_coaxial_crosstalk_isolation_db_x100, 6_150);
        assert_eq!(desc.mean_gold_plated_contact_stability_ppm, 997_000);
        assert_eq!(desc.mean_heat_load_leakage_nw, 755);
        assert_eq!(desc.mean_strap_delta_temp_mk, 126);
        assert_eq!(desc.execution_latency_ns, MAX_SNCL_LATENCY_NS);
    }
}
