#![forbid(unsafe_code)]

//! Stage 351 (`SNSQ`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding DC-SQUID Magnetometer Readout & Flux-Locked Loop Shunt Guard Engine
//! (`ADR-582`, `CONF-333`, Chapter 335).
//!
//! Enforces sub-kelvin flux-locked loop (FLL) lock stability, flux-to-voltage transfer
//! linearity, resistively-shunted junction backaction isolation, loop bandwidth margin,
//! flux noise ceilings, and `< 10.00 ms` execution latency SLOs over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNSQ-SQUID-FLL-GUARD-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 351 (`SNSQ`).
pub const SNSQ_MAGIC: [u8; 4] = [0x53, 0x4E, 0x53, 0x51];
/// Wire protocol version for Stage 351 descriptors.
pub const SNSQ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnsqDescriptor`].
pub const SNSQ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 351 descriptors.
pub const SNSQ_FLAG_FLL_LOCKED: u8 = 0x01;
pub const SNSQ_FLAG_SHUNT_STABILIZED: u8 = 0x02;
pub const SNSQ_FLAG_FLUX_NOISE_CLAMPED: u8 = 0x04;
pub const SNSQ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNSQ_DEFAULT_FLAGS: u8 = SNSQ_FLAG_FLL_LOCKED
    | SNSQ_FLAG_SHUNT_STABILIZED
    | SNSQ_FLAG_FLUX_NOISE_CLAMPED
    | SNSQ_FLAG_PQ_AUTHENTICATED;

/// Supported DC-SQUID FLL & shunt-guard readout hardware profiles.
pub const PROFILE_DC_SQUID_SERIES_ARRAY_FLL: u16 = 0x0101;
pub const PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT: u16 = 0x0102;
pub const PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR: u16 = 0x0103;

/// Maximum permitted SQUID FLL shunt guard execution latency (10.00 ms).
pub const MAX_SNSQ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required flux-locked loop lock stability (0.995000 = 995,000 ppm).
pub const MIN_SNSQ_FLL_LOCK_STABILITY_PPM: u32 = 995_000;
/// Minimum required flux-transfer linearity (0.996000 = 996,000 ppm).
pub const MIN_SNSQ_FLUX_TRANSFER_LINEARITY_PPM: u32 = 996_000;
/// Minimum required shunt backaction isolation (34.00 dB = 3,400 x100).
pub const MIN_SNSQ_SHUNT_ISOLATION_DB_X100: u32 = 3_400;
/// Minimum required loop bandwidth margin (0.994000 = 994,000 ppm).
pub const MIN_SNSQ_LOOP_BANDWIDTH_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 351 keyed MACs.
pub const SNSQ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNSQ-SQUID-FLL-GUARD-V1";

/// Error variants surfaced by Stage 351 DC-SQUID FLL & shunt guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnsqError {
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
    EmptySquidNodeSet,
    SquidOutOfBounds {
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

impl fmt::Display for SnsqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNSQ descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNSQ magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNSQ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNSQ flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNSQ profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNSQ non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptySquidNodeSet => write!(f, "SNSQ SQUID node slice must not be empty"),
            Self::SquidOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNSQ SQUID node {index} field `{field}` out of bounds: {value}"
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
                    "SNSQ SQUID node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNSQ latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNSQ SQUID Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNSQ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNSQ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNSQ keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnsqError {}

/// Single cryogenic DC-SQUID FLL & shunt guard telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnsqSquidFllNode {
    pub squid_node_id: u32,
    pub fll_lock_stability_ppm: u32,
    pub flux_transfer_linearity_ppm: u32,
    pub shunt_backaction_isolation_db_x100: u32,
    pub loop_bandwidth_margin_ppm: u32,
    pub flux_noise_floor_nphi0_rt_hz: u32,
    pub fll_feedback_slew_khz: u32,
    pub squid_telemetry_digest: [u8; 32],
}

impl SnsqSquidFllNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNSQLEAF");
        buf[8..12].copy_from_slice(&self.squid_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.fll_lock_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.flux_transfer_linearity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.shunt_backaction_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.loop_bandwidth_margin_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.flux_noise_floor_nphi0_rt_hz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.fll_feedback_slew_khz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.squid_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 351 (`SNSQ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnsqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_squids_count: u32,
    pub mean_fll_lock_stability_ppm: u32,
    pub mean_flux_transfer_linearity_ppm: u32,
    pub mean_shunt_backaction_isolation_db_x100: u32,
    pub mean_loop_bandwidth_margin_ppm: u32,
    pub mean_flux_noise_floor_nphi0_rt_hz: u32,
    pub mean_fll_feedback_slew_khz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub squid_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnsqDescriptor>() == SNSQ_DESCRIPTOR_BYTES);

/// Validated DC-SQUID FLL batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnsqValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_squids_count: u32,
    pub mean_fll_lock_stability_ppm: u32,
    pub mean_flux_transfer_linearity_ppm: u32,
    pub mean_shunt_backaction_isolation_db_x100: u32,
    pub mean_loop_bandwidth_margin_ppm: u32,
    pub mean_flux_noise_floor_nphi0_rt_hz: u32,
    pub mean_fll_feedback_slew_khz: u32,
    pub squid_merkle_root: [u8; 32],
}

/// Validates whether a Stage 351 SQUID FLL profile identifier is supported.
#[must_use]
pub const fn is_valid_snsq_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DC_SQUID_SERIES_ARRAY_FLL
            | PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT
            | PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over SQUID FLL nodes.
#[must_use]
pub fn derive_merkle_root_snsq(nodes: &[SnsqSquidFllNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNSQ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnsqSquidFllNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNSQ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over SQUID FLL means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snsq(
    profile_id: u16,
    epoch: u32,
    evaluated_squids_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    squid_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNSQ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_squids_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(squid_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snsq(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    squid_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNSQ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(squid_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNSQ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snsq_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNSQ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snsq_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnsqError> {
    if value > max_allowed {
        return Err(SnsqError::SquidOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnsqError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnsqDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNSQ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNSQ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_squids_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_fll_lock_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_flux_transfer_linearity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_shunt_backaction_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_loop_bandwidth_margin_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_flux_noise_floor_nphi0_rt_hz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_fll_feedback_slew_khz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.squid_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnsqError> {
        if bytes.len() != SNSQ_DESCRIPTOR_BYTES {
            return Err(SnsqError::InvalidLength {
                expected: SNSQ_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_squids_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_fll_lock_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_flux_transfer_linearity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_shunt_backaction_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_loop_bandwidth_margin_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_flux_noise_floor_nphi0_rt_hz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_fll_feedback_slew_khz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut squid_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        squid_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_squids_count,
            mean_fll_lock_stability_ppm,
            mean_flux_transfer_linearity_ppm,
            mean_shunt_backaction_isolation_db_x100,
            mean_loop_bandwidth_margin_ppm,
            mean_flux_noise_floor_nphi0_rt_hz,
            mean_fll_feedback_slew_khz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            squid_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 351 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnsqSquidFllNode]>,
    ) -> Result<Self, SnsqError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNSQ_MAGIC {
            return Err(SnsqError::InvalidMagic(desc.magic));
        }
        if desc.version != SNSQ_WIRE_VERSION {
            return Err(SnsqError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNSQ_DEFAULT_FLAGS {
            return Err(SnsqError::InvalidFlags(desc.flags));
        }
        if !is_valid_snsq_profile(desc.profile_id) {
            return Err(SnsqError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_squids_count == 0 {
            return Err(SnsqError::EmptySquidNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNSQ_LATENCY_NS {
            return Err(SnsqError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNSQ_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_squids_count as usize {
                return Err(SnsqError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snsq(nodes);
            if desc.squid_merkle_root != expected_merkle {
                return Err(SnsqError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snsq(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_squids_count,
            [
                desc.mean_fll_lock_stability_ppm,
                desc.mean_flux_transfer_linearity_ppm,
                desc.mean_shunt_backaction_isolation_db_x100,
                desc.mean_loop_bandwidth_margin_ppm,
                desc.mean_flux_noise_floor_nphi0_rt_hz,
                desc.mean_fll_feedback_slew_khz,
            ],
            desc.execution_latency_ns,
            &desc.squid_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnsqError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snsq(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.squid_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnsqError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snsq_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnsqError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 351 DC-SQUID FLL & Shunt Guard.
#[derive(Debug, Clone)]
pub struct SnsqSquidFllEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnsqSquidFllEngine {
    /// Initializes a new SQUID FLL shunt guard engine with genesis root `SNSQ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNSQ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, SQUID FLL bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnsqSquidFllNode],
    ) -> Result<SnsqValidatedBatch, SnsqError> {
        if !is_valid_snsq_profile(profile_id) {
            return Err(SnsqError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnsqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnsqError::EmptySquidNodeSet);
        }

        let mut sum_fll: u64 = 0;
        let mut sum_lin: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_bw: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_slew: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snsq_min_bound(
                index,
                "fll_lock_stability_ppm",
                node.fll_lock_stability_ppm,
                MIN_SNSQ_FLL_LOCK_STABILITY_PPM,
                1_000_000,
            )?;
            check_snsq_min_bound(
                index,
                "flux_transfer_linearity_ppm",
                node.flux_transfer_linearity_ppm,
                MIN_SNSQ_FLUX_TRANSFER_LINEARITY_PPM,
                1_000_000,
            )?;
            check_snsq_min_bound(
                index,
                "shunt_backaction_isolation_db_x100",
                node.shunt_backaction_isolation_db_x100,
                MIN_SNSQ_SHUNT_ISOLATION_DB_X100,
                6_400,
            )?;
            check_snsq_min_bound(
                index,
                "loop_bandwidth_margin_ppm",
                node.loop_bandwidth_margin_ppm,
                MIN_SNSQ_LOOP_BANDWIDTH_MARGIN_PPM,
                1_000_000,
            )?;
            if !(20..=1_500).contains(&node.flux_noise_floor_nphi0_rt_hz) {
                return Err(SnsqError::SquidOutOfBounds {
                    index,
                    field: "flux_noise_floor_nphi0_rt_hz",
                    value: node.flux_noise_floor_nphi0_rt_hz,
                });
            }
            if !(50..=4_800).contains(&node.fll_feedback_slew_khz) {
                return Err(SnsqError::SquidOutOfBounds {
                    index,
                    field: "fll_feedback_slew_khz",
                    value: node.fll_feedback_slew_khz,
                });
            }

            sum_fll += u64::from(node.fll_lock_stability_ppm);
            sum_lin += u64::from(node.flux_transfer_linearity_ppm);
            sum_iso += u64::from(node.shunt_backaction_isolation_db_x100);
            sum_bw += u64::from(node.loop_bandwidth_margin_ppm);
            sum_noise += u64::from(node.flux_noise_floor_nphi0_rt_hz);
            sum_slew += u64::from(node.fll_feedback_slew_khz);
        }

        let count = nodes.len() as u64;
        Ok(SnsqValidatedBatch {
            profile_id,
            epoch,
            evaluated_squids_count: nodes.len() as u32,
            mean_fll_lock_stability_ppm: (sum_fll / count) as u32,
            mean_flux_transfer_linearity_ppm: (sum_lin / count) as u32,
            mean_shunt_backaction_isolation_db_x100: (sum_iso / count) as u32,
            mean_loop_bandwidth_margin_ppm: (sum_bw / count) as u32,
            mean_flux_noise_floor_nphi0_rt_hz: (sum_noise / count) as u32,
            mean_fll_feedback_slew_khz: (sum_slew / count) as u32,
            squid_merkle_root: derive_merkle_root_snsq(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnsqDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnsqValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnsqDescriptor, SnsqError> {
        if execution_latency_ns > MAX_SNSQ_LATENCY_NS {
            return Err(SnsqError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNSQ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snsq(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_squids_count,
            [
                batch.mean_fll_lock_stability_ppm,
                batch.mean_flux_transfer_linearity_ppm,
                batch.mean_shunt_backaction_isolation_db_x100,
                batch.mean_loop_bandwidth_margin_ppm,
                batch.mean_flux_noise_floor_nphi0_rt_hz,
                batch.mean_fll_feedback_slew_khz,
            ],
            execution_latency_ns,
            &batch.squid_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snsq(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.squid_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnsqDescriptor {
            magic: SNSQ_MAGIC,
            version: SNSQ_WIRE_VERSION,
            flags: SNSQ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_squids_count: batch.evaluated_squids_count,
            mean_fll_lock_stability_ppm: batch.mean_fll_lock_stability_ppm,
            mean_flux_transfer_linearity_ppm: batch.mean_flux_transfer_linearity_ppm,
            mean_shunt_backaction_isolation_db_x100: batch.mean_shunt_backaction_isolation_db_x100,
            mean_loop_bandwidth_margin_ppm: batch.mean_loop_bandwidth_margin_ppm,
            mean_flux_noise_floor_nphi0_rt_hz: batch.mean_flux_noise_floor_nphi0_rt_hz,
            mean_fll_feedback_slew_khz: batch.mean_fll_feedback_slew_khz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            squid_merkle_root: batch.squid_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snsq_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnsqDescriptor,
        nodes: &[SnsqSquidFllNode],
    ) -> Result<[u8; SNSQ_DESCRIPTOR_BYTES], SnsqError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnsqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnsqDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnsqSquidFllNode],
        execution_latency_ns: u64,
    ) -> Result<(SnsqDescriptor, [u8; SNSQ_DESCRIPTOR_BYTES]), SnsqError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a SQUID FLL node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snsq_node(index: u32, epoch: u32) -> SnsqSquidFllNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNSQNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnsqSquidFllNode {
        squid_node_id: index + 1,
        fll_lock_stability_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        flux_transfer_linearity_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        shunt_backaction_isolation_db_x100: 4_020 + (index * 47 + epoch * 19) % 1_400,
        loop_bandwidth_margin_ppm: 996_850 + (index * 23 + epoch * 11) % 2_850,
        flux_noise_floor_nphi0_rt_hz: 110 + (index * 35 + epoch * 15) % 640,
        fll_feedback_slew_khz: 680 + (index * 115 + epoch * 45) % 2_100,
        squid_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnsqSquidFllEngine {
        SnsqSquidFllEngine::new(
            blake3_hash(b"SNSQ-UNIT-MAC-KEY"),
            blake3_hash(b"SNSQ-UNIT-TX-HGEI"),
            blake3_hash(b"SNSQ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snsq_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnsqDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_DC_SQUID_SERIES_ARRAY_FLL,
            PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT,
            PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnsqSquidFllNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snsq_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNSQ_LATENCY_NS
            } else {
                225_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 351 SNSQ latch must succeed");
            assert_eq!(desc.magic, SNSQ_MAGIC);
            assert_eq!(desc.version, SNSQ_WIRE_VERSION);
            assert_eq!(desc.flags, SNSQ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnsqDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snsq_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snsq_node(0, 1)]),
            Err(SnsqError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[]),
            Err(SnsqError::EmptySquidNodeSet)
        ));

        let mut low_fll = vec![make_test_snsq_node(0, 1), make_test_snsq_node(1, 1)];
        low_fll[1].fll_lock_stability_ppm = MIN_SNSQ_FLL_LOCK_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT, 1, &low_fll, 140_000),
            Err(SnsqError::ThresholdBelowMinimum {
                index: 1,
                field: "fll_lock_stability_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snsq_node(0, 1)];
        low_iso[0].shunt_backaction_isolation_db_x100 = MIN_SNSQ_SHUNT_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR, 1, &low_iso, 140_000),
            Err(SnsqError::ThresholdBelowMinimum {
                field: "shunt_backaction_isolation_db_x100",
                ..
            })
        ));

        let mut high_slew = vec![make_test_snsq_node(0, 1)];
        high_slew[0].fll_feedback_slew_khz = 4_801;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR, 1, &high_slew, 140_000),
            Err(SnsqError::SquidOutOfBounds {
                field: "fll_feedback_slew_khz",
                ..
            })
        ));

        let good = vec![make_test_snsq_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DC_SQUID_SERIES_ARRAY_FLL,
                1,
                &good,
                MAX_SNSQ_LATENCY_NS + 1
            ),
            Err(SnsqError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnsqDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnsqError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snsq_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snsq_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snsq(&single),
            derive_merkle_root_snsq(&single)
        );
        let five: Vec<SnsqSquidFllNode> = (0..5).map(|idx| make_test_snsq_node(idx, 3)).collect();
        let eight: Vec<SnsqSquidFllNode> = (0..8).map(|idx| make_test_snsq_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snsq(&five);
        let r8 = derive_merkle_root_snsq(&eight);
        assert_ne!(r5, derive_merkle_root_snsq(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snsq(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snsq(&[]),
            blake3_hash(b"SNSQ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snsq_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snsq_node(0, 1);
        n.fll_lock_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "fll_lock_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snsq_node(0, 1);
        n.flux_transfer_linearity_ppm = MIN_SNSQ_FLUX_TRANSFER_LINEARITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DC_SQUID_SERIES_ARRAY_FLL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnsqError::ThresholdBelowMinimum {
                field: "flux_transfer_linearity_ppm",
                ..
            })
        ));
        n.flux_transfer_linearity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "flux_transfer_linearity_ppm",
                ..
            })
        ));

        let mut n = make_test_snsq_node(0, 1);
        n.shunt_backaction_isolation_db_x100 = 6_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "shunt_backaction_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snsq_node(0, 1);
        n.loop_bandwidth_margin_ppm = MIN_SNSQ_LOOP_BANDWIDTH_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DC_SQUID_SERIES_ARRAY_FLL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnsqError::ThresholdBelowMinimum {
                field: "loop_bandwidth_margin_ppm",
                ..
            })
        ));
        n.loop_bandwidth_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "loop_bandwidth_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snsq_node(0, 1);
        n.flux_noise_floor_nphi0_rt_hz = 19;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DC_SQUID_SERIES_ARRAY_FLL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnsqError::SquidOutOfBounds {
                field: "flux_noise_floor_nphi0_rt_hz",
                ..
            })
        ));
        n.flux_noise_floor_nphi0_rt_hz = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "flux_noise_floor_nphi0_rt_hz",
                ..
            })
        ));

        let mut n = make_test_snsq_node(0, 1);
        n.fll_feedback_slew_khz = 49;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DC_SQUID_SERIES_ARRAY_FLL, 1, &[n]),
            Err(SnsqError::SquidOutOfBounds {
                field: "fll_feedback_slew_khz",
                ..
            })
        ));

        let nodes = vec![make_test_snsq_node(0, 1), make_test_snsq_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT, 1, &nodes, 240_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNSQ");
        assert_eq!(wire[4], SNSQ_WIRE_VERSION);
        assert_eq!(wire[5], SNSQ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_RESISTIVELY_SHUNTED_JJ_READOUT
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
            240_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.squid_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnsqDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snsq_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnsqSquidFllNode {
            squid_node_id: 1,
            fll_lock_stability_ppm: MIN_SNSQ_FLL_LOCK_STABILITY_PPM,
            flux_transfer_linearity_ppm: MIN_SNSQ_FLUX_TRANSFER_LINEARITY_PPM,
            shunt_backaction_isolation_db_x100: MIN_SNSQ_SHUNT_ISOLATION_DB_X100,
            loop_bandwidth_margin_ppm: MIN_SNSQ_LOOP_BANDWIDTH_MARGIN_PPM,
            flux_noise_floor_nphi0_rt_hz: 20,
            fll_feedback_slew_khz: 50,
            squid_telemetry_digest: blake3_hash(b"MIN-SQUID-FLL"),
        };
        let max_node = SnsqSquidFllNode {
            squid_node_id: 2,
            fll_lock_stability_ppm: 1_000_000,
            flux_transfer_linearity_ppm: 1_000_000,
            shunt_backaction_isolation_db_x100: 6_400,
            loop_bandwidth_margin_ppm: 1_000_000,
            flux_noise_floor_nphi0_rt_hz: 1_500,
            fll_feedback_slew_khz: 4_800,
            squid_telemetry_digest: blake3_hash(b"MAX-SQUID-FLL"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SLUG_CRYOGENIC_FLUX_SENSOR,
                1,
                &[min_node, max_node],
                MAX_SNSQ_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_fll_lock_stability_ppm, 997_500);
        assert_eq!(desc.mean_flux_transfer_linearity_ppm, 998_000);
        assert_eq!(desc.mean_shunt_backaction_isolation_db_x100, 4_900);
        assert_eq!(desc.mean_loop_bandwidth_margin_ppm, 997_000);
        assert_eq!(desc.mean_flux_noise_floor_nphi0_rt_hz, 760);
        assert_eq!(desc.mean_fll_feedback_slew_khz, 2_425);
        assert_eq!(desc.execution_latency_ns, MAX_SNSQ_LATENCY_NS);
    }
}
