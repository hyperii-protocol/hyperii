#![forbid(unsafe_code)]

//! Stage 381 (`SNFH`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin NbTi-to-Copper RF Vacuum Hermetic Feedthrough &
//! Glass-to-Metal Seal Guard Engine (`ADR-612`, `CONF-363`, Chapter 365).
//!
//! Enforces hermetic vacuum seal integrity, RF bulkhead return loss, thermal-anchor
//! stability, superfluid He-4 rejection, helium leak-rate and dielectric stress bounds,
//! and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated under
//! `HYPERII-V3-SNFH-VACUUM-FEEDTHROUGH-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 381 (`SNFH`).
pub const SNFH_MAGIC: [u8; 4] = [0x53, 0x4E, 0x46, 0x48];
/// Wire protocol version for Stage 381 descriptors.
pub const SNFH_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnfhDescriptor`].
pub const SNFH_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 381 descriptors.
pub const SNFH_FLAG_HERMETIC_SEAL_LOCKED: u8 = 0x01;
pub const SNFH_FLAG_SUPERFLUID_LEAK_GUARD: u8 = 0x02;
pub const SNFH_FLAG_FLANGE_THERMALIZED: u8 = 0x04;
pub const SNFH_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNFH_DEFAULT_FLAGS: u8 = SNFH_FLAG_HERMETIC_SEAL_LOCKED
    | SNFH_FLAG_SUPERFLUID_LEAK_GUARD
    | SNFH_FLAG_FLANGE_THERMALIZED
    | SNFH_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic RF vacuum hermetic feedthrough guard profiles.
pub const PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD: u16 = 0x0101;
pub const PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN: u16 = 0x0102;
pub const PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER: u16 = 0x0103;

/// Maximum permitted vacuum feedthrough guard execution latency (10.00 ms).
pub const MAX_SNFH_LATENCY_NS: u64 = 10_000_000;
/// Minimum required hermetic seal integrity (0.996000 = 996,000 ppm).
pub const MIN_SNFH_HERMETIC_INTEGRITY_PPM: u32 = 996_000;
/// Minimum required RF feedthrough return loss (37.50 dB = 3,750 x100).
pub const MIN_SNFH_RF_RETURN_LOSS_DB_X100: u32 = 3_750;
/// Minimum required flange thermal-anchor stability (0.995000 = 995,000 ppm).
pub const MIN_SNFH_THERMAL_ANCHOR_STABILITY_PPM: u32 = 995_000;
/// Minimum required superfluid He-4 film leak rejection (0.994000 = 994,000 ppm).
pub const MIN_SNFH_SUPERFLUID_HE_REJECTION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 381 keyed MACs.
pub const SNFH_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNFH-VACUUM-FEEDTHROUGH-V1";

/// Error variants surfaced by Stage 381 vacuum hermetic feedthrough guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnfhError {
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
    EmptyFeedthroughNodeSet,
    FeedthroughOutOfBounds {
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

impl fmt::Display for SnfhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNFH descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNFH magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNFH wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNFH flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNFH profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNFH non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyFeedthroughNodeSet => {
                write!(f, "SNFH vacuum feedthrough node slice must not be empty")
            }
            Self::FeedthroughOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNFH feedthrough node {index} field `{field}` out of bounds: {value}"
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
                    "SNFH feedthrough node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNFH latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNFH feedthrough Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNFH telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNFH latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNFH keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnfhError {}

/// Single cryogenic RF vacuum hermetic feedthrough & seal telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfhVacuumFeedthroughNode {
    pub feedthrough_node_id: u32,
    pub hermetic_integrity_ppm: u32,
    pub rf_return_loss_db_x100: u32,
    pub thermal_anchor_stability_ppm: u32,
    pub superfluid_he_rejection_ppm: u32,
    pub residual_helium_leak_rate_ep12: u32,
    pub seal_dielectric_stress_kpa: u32,
    pub feedthrough_telemetry_digest: [u8; 32],
}

impl SnfhVacuumFeedthroughNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNFHLEAF");
        buf[8..12].copy_from_slice(&self.feedthrough_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.hermetic_integrity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.rf_return_loss_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.thermal_anchor_stability_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.superfluid_he_rejection_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_helium_leak_rate_ep12.to_le_bytes());
        buf[32..36].copy_from_slice(&self.seal_dielectric_stress_kpa.to_le_bytes());
        buf[36..68].copy_from_slice(&self.feedthrough_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 381 (`SNFH`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnfhDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_feedthroughs_count: u32,
    pub mean_hermetic_integrity_ppm: u32,
    pub mean_rf_return_loss_db_x100: u32,
    pub mean_thermal_anchor_stability_ppm: u32,
    pub mean_superfluid_he_rejection_ppm: u32,
    pub mean_residual_helium_leak_rate_ep12: u32,
    pub mean_seal_dielectric_stress_kpa: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub feedthrough_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnfhDescriptor>() == SNFH_DESCRIPTOR_BYTES);

/// Validated vacuum hermetic feedthrough batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnfhValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_feedthroughs_count: u32,
    pub mean_hermetic_integrity_ppm: u32,
    pub mean_rf_return_loss_db_x100: u32,
    pub mean_thermal_anchor_stability_ppm: u32,
    pub mean_superfluid_he_rejection_ppm: u32,
    pub mean_residual_helium_leak_rate_ep12: u32,
    pub mean_seal_dielectric_stress_kpa: u32,
    pub feedthrough_merkle_root: [u8; 32],
}

/// Validates whether a Stage 381 vacuum hermetic feedthrough profile identifier is supported.
#[must_use]
pub const fn is_valid_snfh_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD
            | PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN
            | PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over feedthrough ports.
#[must_use]
pub fn derive_merkle_root_snfh(nodes: &[SnfhVacuumFeedthroughNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNFH-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnfhVacuumFeedthroughNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNFH");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over feedthrough means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snfh(
    profile_id: u16,
    epoch: u32,
    evaluated_feedthroughs_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    feedthrough_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNFH-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_feedthroughs_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(feedthrough_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snfh(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    feedthrough_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNFH-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(feedthrough_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNFH_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snfh_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNFH_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snfh_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnfhError> {
    if value > max_allowed {
        return Err(SnfhError::FeedthroughOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnfhError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnfhDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNFH_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNFH_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_feedthroughs_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_hermetic_integrity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_rf_return_loss_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_thermal_anchor_stability_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_superfluid_he_rejection_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_helium_leak_rate_ep12.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_seal_dielectric_stress_kpa.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.feedthrough_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnfhError> {
        if bytes.len() != SNFH_DESCRIPTOR_BYTES {
            return Err(SnfhError::InvalidLength {
                expected: SNFH_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_feedthroughs_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_hermetic_integrity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_rf_return_loss_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_thermal_anchor_stability_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_superfluid_he_rejection_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_helium_leak_rate_ep12 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_seal_dielectric_stress_kpa =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut feedthrough_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        feedthrough_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_feedthroughs_count,
            mean_hermetic_integrity_ppm,
            mean_rf_return_loss_db_x100,
            mean_thermal_anchor_stability_ppm,
            mean_superfluid_he_rejection_ppm,
            mean_residual_helium_leak_rate_ep12,
            mean_seal_dielectric_stress_kpa,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            feedthrough_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 381 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnfhVacuumFeedthroughNode]>,
    ) -> Result<Self, SnfhError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNFH_MAGIC {
            return Err(SnfhError::InvalidMagic(desc.magic));
        }
        if desc.version != SNFH_WIRE_VERSION {
            return Err(SnfhError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNFH_DEFAULT_FLAGS {
            return Err(SnfhError::InvalidFlags(desc.flags));
        }
        if !is_valid_snfh_profile(desc.profile_id) {
            return Err(SnfhError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_feedthroughs_count == 0 {
            return Err(SnfhError::EmptyFeedthroughNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNFH_LATENCY_NS {
            return Err(SnfhError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNFH_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_feedthroughs_count as usize {
                return Err(SnfhError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snfh(nodes);
            if desc.feedthrough_merkle_root != expected_merkle {
                return Err(SnfhError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snfh(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_feedthroughs_count,
            [
                desc.mean_hermetic_integrity_ppm,
                desc.mean_rf_return_loss_db_x100,
                desc.mean_thermal_anchor_stability_ppm,
                desc.mean_superfluid_he_rejection_ppm,
                desc.mean_residual_helium_leak_rate_ep12,
                desc.mean_seal_dielectric_stress_kpa,
            ],
            desc.execution_latency_ns,
            &desc.feedthrough_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnfhError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snfh(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.feedthrough_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnfhError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snfh_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnfhError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 381 Vacuum Hermetic Feedthrough Guard.
#[derive(Debug, Clone)]
pub struct SnfhVacuumFeedthroughEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnfhVacuumFeedthroughEngine {
    /// Initializes a new vacuum feedthrough guard engine with genesis root `SNFH-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNFH-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, feedthrough bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnfhVacuumFeedthroughNode],
    ) -> Result<SnfhValidatedBatch, SnfhError> {
        if !is_valid_snfh_profile(profile_id) {
            return Err(SnfhError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnfhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnfhError::EmptyFeedthroughNodeSet);
        }

        let mut sum_herm: u64 = 0;
        let mut sum_rl: u64 = 0;
        let mut sum_anch: u64 = 0;
        let mut sum_he4: u64 = 0;
        let mut sum_leak: u64 = 0;
        let mut sum_stress: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snfh_min_bound(
                index,
                "hermetic_integrity_ppm",
                node.hermetic_integrity_ppm,
                MIN_SNFH_HERMETIC_INTEGRITY_PPM,
                1_000_000,
            )?;
            check_snfh_min_bound(
                index,
                "rf_return_loss_db_x100",
                node.rf_return_loss_db_x100,
                MIN_SNFH_RF_RETURN_LOSS_DB_X100,
                7_400,
            )?;
            check_snfh_min_bound(
                index,
                "thermal_anchor_stability_ppm",
                node.thermal_anchor_stability_ppm,
                MIN_SNFH_THERMAL_ANCHOR_STABILITY_PPM,
                1_000_000,
            )?;
            check_snfh_min_bound(
                index,
                "superfluid_he_rejection_ppm",
                node.superfluid_he_rejection_ppm,
                MIN_SNFH_SUPERFLUID_HE_REJECTION_PPM,
                1_000_000,
            )?;
            if !(1..=450).contains(&node.residual_helium_leak_rate_ep12) {
                return Err(SnfhError::FeedthroughOutOfBounds {
                    index,
                    field: "residual_helium_leak_rate_ep12",
                    value: node.residual_helium_leak_rate_ep12,
                });
            }
            if !(25..=3_200).contains(&node.seal_dielectric_stress_kpa) {
                return Err(SnfhError::FeedthroughOutOfBounds {
                    index,
                    field: "seal_dielectric_stress_kpa",
                    value: node.seal_dielectric_stress_kpa,
                });
            }

            sum_herm += u64::from(node.hermetic_integrity_ppm);
            sum_rl += u64::from(node.rf_return_loss_db_x100);
            sum_anch += u64::from(node.thermal_anchor_stability_ppm);
            sum_he4 += u64::from(node.superfluid_he_rejection_ppm);
            sum_leak += u64::from(node.residual_helium_leak_rate_ep12);
            sum_stress += u64::from(node.seal_dielectric_stress_kpa);
        }

        let count = nodes.len() as u64;
        Ok(SnfhValidatedBatch {
            profile_id,
            epoch,
            evaluated_feedthroughs_count: nodes.len() as u32,
            mean_hermetic_integrity_ppm: (sum_herm / count) as u32,
            mean_rf_return_loss_db_x100: (sum_rl / count) as u32,
            mean_thermal_anchor_stability_ppm: (sum_anch / count) as u32,
            mean_superfluid_he_rejection_ppm: (sum_he4 / count) as u32,
            mean_residual_helium_leak_rate_ep12: (sum_leak / count) as u32,
            mean_seal_dielectric_stress_kpa: (sum_stress / count) as u32,
            feedthrough_merkle_root: derive_merkle_root_snfh(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnfhDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnfhValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnfhDescriptor, SnfhError> {
        if execution_latency_ns > MAX_SNFH_LATENCY_NS {
            return Err(SnfhError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNFH_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snfh(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_feedthroughs_count,
            [
                batch.mean_hermetic_integrity_ppm,
                batch.mean_rf_return_loss_db_x100,
                batch.mean_thermal_anchor_stability_ppm,
                batch.mean_superfluid_he_rejection_ppm,
                batch.mean_residual_helium_leak_rate_ep12,
                batch.mean_seal_dielectric_stress_kpa,
            ],
            execution_latency_ns,
            &batch.feedthrough_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snfh(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.feedthrough_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnfhDescriptor {
            magic: SNFH_MAGIC,
            version: SNFH_WIRE_VERSION,
            flags: SNFH_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_feedthroughs_count: batch.evaluated_feedthroughs_count,
            mean_hermetic_integrity_ppm: batch.mean_hermetic_integrity_ppm,
            mean_rf_return_loss_db_x100: batch.mean_rf_return_loss_db_x100,
            mean_thermal_anchor_stability_ppm: batch.mean_thermal_anchor_stability_ppm,
            mean_superfluid_he_rejection_ppm: batch.mean_superfluid_he_rejection_ppm,
            mean_residual_helium_leak_rate_ep12: batch.mean_residual_helium_leak_rate_ep12,
            mean_seal_dielectric_stress_kpa: batch.mean_seal_dielectric_stress_kpa,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            feedthrough_merkle_root: batch.feedthrough_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snfh_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnfhDescriptor,
        nodes: &[SnfhVacuumFeedthroughNode],
    ) -> Result<[u8; SNFH_DESCRIPTOR_BYTES], SnfhError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnfhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnfhDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnfhVacuumFeedthroughNode],
        execution_latency_ns: u64,
    ) -> Result<(SnfhDescriptor, [u8; SNFH_DESCRIPTOR_BYTES]), SnfhError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a vacuum hermetic feedthrough node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snfh_node(index: u32, epoch: u32) -> SnfhVacuumFeedthroughNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNFHNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnfhVacuumFeedthroughNode {
        feedthrough_node_id: index + 1,
        hermetic_integrity_ppm: 998_380 + (index * 19 + epoch * 7) % 1_420,
        rf_return_loss_db_x100: 4_610 + (index * 53 + epoch * 17) % 1_560,
        thermal_anchor_stability_ppm: 997_650 + (index * 21 + epoch * 9) % 2_050,
        superfluid_he_rejection_ppm: 996_920 + (index * 23 + epoch * 11) % 2_780,
        residual_helium_leak_rate_ep12: 6 + (index * 17 + epoch * 5) % 180,
        seal_dielectric_stress_kpa: 180 + (index * 83 + epoch * 31) % 1_420,
        feedthrough_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnfhVacuumFeedthroughEngine {
        SnfhVacuumFeedthroughEngine::new(
            blake3_hash(b"SNFH-UNIT-MAC-KEY"),
            blake3_hash(b"SNFH-UNIT-TX-HGEI"),
            blake3_hash(b"SNFH-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snfh_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnfhDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD,
            PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN,
            PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnfhVacuumFeedthroughNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snfh_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNFH_LATENCY_NS
            } else {
                180_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 381 SNFH latch must succeed");
            assert_eq!(desc.magic, SNFH_MAGIC);
            assert_eq!(desc.version, SNFH_WIRE_VERSION);
            assert_eq!(desc.flags, SNFH_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnfhDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snfh_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snfh_node(0, 1)]),
            Err(SnfhError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[]),
            Err(SnfhError::EmptyFeedthroughNodeSet)
        ));

        let mut low_herm = vec![make_test_snfh_node(0, 1), make_test_snfh_node(1, 1)];
        low_herm[1].hermetic_integrity_ppm = MIN_SNFH_HERMETIC_INTEGRITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN,
                1,
                &low_herm,
                140_000
            ),
            Err(SnfhError::ThresholdBelowMinimum {
                index: 1,
                field: "hermetic_integrity_ppm",
                ..
            })
        ));

        let mut low_rl = vec![make_test_snfh_node(0, 1)];
        low_rl[0].rf_return_loss_db_x100 = MIN_SNFH_RF_RETURN_LOSS_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER, 1, &low_rl, 140_000),
            Err(SnfhError::ThresholdBelowMinimum {
                field: "rf_return_loss_db_x100",
                ..
            })
        ));

        let mut high_stress = vec![make_test_snfh_node(0, 1)];
        high_stress[0].seal_dielectric_stress_kpa = 3_201;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER,
                1,
                &high_stress,
                140_000
            ),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "seal_dielectric_stress_kpa",
                ..
            })
        ));

        let good = vec![make_test_snfh_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD,
                1,
                &good,
                MAX_SNFH_LATENCY_NS + 1
            ),
            Err(SnfhError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnfhDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnfhError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snfh_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snfh_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snfh(&single),
            derive_merkle_root_snfh(&single)
        );
        let five: Vec<SnfhVacuumFeedthroughNode> =
            (0..5).map(|idx| make_test_snfh_node(idx, 3)).collect();
        let eight: Vec<SnfhVacuumFeedthroughNode> =
            (0..8).map(|idx| make_test_snfh_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snfh(&five);
        let r8 = derive_merkle_root_snfh(&eight);
        assert_ne!(r5, derive_merkle_root_snfh(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snfh(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snfh(&[]),
            blake3_hash(b"SNFH-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snfh_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snfh_node(0, 1);
        n.hermetic_integrity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "hermetic_integrity_ppm",
                ..
            })
        ));

        let mut n = make_test_snfh_node(0, 1);
        n.rf_return_loss_db_x100 = 7_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "rf_return_loss_db_x100",
                ..
            })
        ));

        let mut n = make_test_snfh_node(0, 1);
        n.thermal_anchor_stability_ppm = MIN_SNFH_THERMAL_ANCHOR_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfhError::ThresholdBelowMinimum {
                field: "thermal_anchor_stability_ppm",
                ..
            })
        ));
        n.thermal_anchor_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "thermal_anchor_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snfh_node(0, 1);
        n.superfluid_he_rejection_ppm = MIN_SNFH_SUPERFLUID_HE_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfhError::ThresholdBelowMinimum {
                field: "superfluid_he_rejection_ppm",
                ..
            })
        ));
        n.superfluid_he_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "superfluid_he_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_snfh_node(0, 1);
        n.residual_helium_leak_rate_ep12 = 0;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "residual_helium_leak_rate_ep12",
                ..
            })
        ));
        n.residual_helium_leak_rate_ep12 = 451;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "residual_helium_leak_rate_ep12",
                ..
            })
        ));

        let mut n = make_test_snfh_node(0, 1);
        n.seal_dielectric_stress_kpa = 24;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BOROSILICATE_GLASS_SMA_BULKHEAD, 1, &[n]),
            Err(SnfhError::FeedthroughOutOfBounds {
                field: "seal_dielectric_stress_kpa",
                ..
            })
        ));

        let nodes = vec![make_test_snfh_node(0, 1), make_test_snfh_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNFH");
        assert_eq!(wire[4], SNFH_WIRE_VERSION);
        assert_eq!(wire[5], SNFH_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ALUMINA_CERAMIC_GOLD_BRAZE_PIN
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
        assert_eq!(&wire[112..144], &desc.feedthrough_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnfhDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snfh_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnfhVacuumFeedthroughNode {
            feedthrough_node_id: 1,
            hermetic_integrity_ppm: MIN_SNFH_HERMETIC_INTEGRITY_PPM,
            rf_return_loss_db_x100: MIN_SNFH_RF_RETURN_LOSS_DB_X100,
            thermal_anchor_stability_ppm: MIN_SNFH_THERMAL_ANCHOR_STABILITY_PPM,
            superfluid_he_rejection_ppm: MIN_SNFH_SUPERFLUID_HE_REJECTION_PPM,
            residual_helium_leak_rate_ep12: 1,
            seal_dielectric_stress_kpa: 25,
            feedthrough_telemetry_digest: blake3_hash(b"MIN-FEEDTHROUGH"),
        };
        let max_node = SnfhVacuumFeedthroughNode {
            feedthrough_node_id: 2,
            hermetic_integrity_ppm: 1_000_000,
            rf_return_loss_db_x100: 7_400,
            thermal_anchor_stability_ppm: 1_000_000,
            superfluid_he_rejection_ppm: 1_000_000,
            residual_helium_leak_rate_ep12: 450,
            seal_dielectric_stress_kpa: 3_200,
            feedthrough_telemetry_digest: blake3_hash(b"MAX-FEEDTHROUGH"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_CONFLAT_CU_GASKET_SMPM_CLUSTER,
                1,
                &[min_node, max_node],
                MAX_SNFH_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_hermetic_integrity_ppm, 998_000);
        assert_eq!(desc.mean_rf_return_loss_db_x100, 5_575);
        assert_eq!(desc.mean_thermal_anchor_stability_ppm, 997_500);
        assert_eq!(desc.mean_superfluid_he_rejection_ppm, 997_000);
        assert_eq!(desc.mean_residual_helium_leak_rate_ep12, 225);
        assert_eq!(desc.mean_seal_dielectric_stress_kpa, 1_612);
        assert_eq!(desc.execution_latency_ns, MAX_SNFH_LATENCY_NS);
    }
}
