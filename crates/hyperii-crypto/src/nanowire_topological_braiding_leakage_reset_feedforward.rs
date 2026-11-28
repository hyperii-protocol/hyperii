#![forbid(unsafe_code)]

//! Stage 313 (`SNLR` — ADR-544 / CONF-295 / Chapter 297):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Active Leakage Reset & Closed-Loop Cryo-CMOS Feedforward Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across leakage reset resonator banks, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNLR`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNLR-LEAKAGE-RESET-FEEDFORWARD-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 313 (`SNLR`).
pub const SNLR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4C, 0x52];
/// Wire protocol version for Stage 313 descriptors.
pub const SNLR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnlrDescriptor`].
pub const SNLR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 313 descriptors.
pub const SNLR_FLAG_LEAKAGE_PURGED: u8 = 0x01;
pub const SNLR_FLAG_FEEDFORWARD_LOCKED: u8 = 0x02;
pub const SNLR_FLAG_RESET_FIDELITY_VERIFIED: u8 = 0x04;
pub const SNLR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNLR_DEFAULT_FLAGS: u8 = SNLR_FLAG_LEAKAGE_PURGED
    | SNLR_FLAG_FEEDFORWARD_LOCKED
    | SNLR_FLAG_RESET_FIDELITY_VERIFIED
    | SNLR_FLAG_PQ_AUTHENTICATED;

/// Supported active leakage reset & closed-loop cryo-CMOS feedforward profiles.
pub const PROFILE_ACTIVE_LEAKAGE_RESET_PULSE: u16 = 0x0101;
pub const PROFILE_CRYO_CMOS_CONDITIONAL_FEEDFORWARD: u16 = 0x0102;
pub const PROFILE_TWO_LEVEL_SUBSPACE_PROJECTION: u16 = 0x0103;

/// Maximum permitted leakage reset feedforward execution latency (10.00 ms).
pub const MAX_SNLR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required non-computational leakage removal fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNLR_LEAKAGE_REMOVAL_PPM: u32 = 995_000;
/// Minimum required cryo-CMOS conditional feedforward branch fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNLR_FEEDFORWARD_FIDELITY_PPM: u32 = 994_000;
/// Minimum required computational subspace return margin (0.993000 = 993,000 ppm).
pub const MIN_SNLR_SUBSPACE_RETURN_PPM: u32 = 993_000;
/// Minimum required excited-state leakage reset suppression (28.00 dB = 2,800 x100).
pub const MIN_SNLR_RESET_SUPPRESSION_DB_X100: u32 = 2_800;

/// Cryptographic domain separation string for Stage 313 keyed MACs.
pub const SNLR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNLR-LEAKAGE-RESET-FEEDFORWARD-V1";

/// Error variants surfaced by Stage 313 leakage reset feedforward compilation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnlrError {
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
    EmptyLeakageNodeSet,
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

impl fmt::Display for SnlrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNLR byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNLR magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNLR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNLR flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNLR leakage reset profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNLR epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyLeakageNodeSet => write!(f, "SNLR leakage node set cannot be empty"),
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNLR node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNLR node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNLR execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNLR leakage reset Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNLR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNLR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNLR keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnlrError {}

/// Per-bank active leakage reset & cryo-CMOS feedforward telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnlrLeakageNode {
    pub resonator_bank_id: u32,
    pub leakage_removal_fidelity_ppm: u32,
    pub feedforward_branch_fidelity_ppm: u32,
    pub residual_leakage_population_ppm: u32,
    pub cryo_cmos_loop_latency_ns: u32,
    pub subspace_return_margin_ppm: u32,
    pub reset_pulse_suppression_db_x100: u32,
    pub reset_calibration_digest: [u8; 32],
}

impl SnlrLeakageNode {
    /// Deterministic BLAKE3 leaf hash representing this leakage reset resonator bank.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNLRLEAF");
        buf[8..12].copy_from_slice(&self.resonator_bank_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.leakage_removal_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.feedforward_branch_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.residual_leakage_population_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cryo_cmos_loop_latency_ns.to_le_bytes());
        buf[28..32].copy_from_slice(&self.subspace_return_margin_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.reset_pulse_suppression_db_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.reset_calibration_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 313 (`SNLR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnlrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_leakage_removal_fidelity_ppm: u32,
    pub mean_feedforward_branch_fidelity_ppm: u32,
    pub mean_residual_leakage_population_ppm: u32,
    pub mean_cryo_cmos_loop_latency_ns: u32,
    pub mean_subspace_return_margin_ppm: u32,
    pub mean_reset_pulse_suppression_db_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub leakage_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnlrDescriptor>() == SNLR_DESCRIPTOR_BYTES);

/// Validated leakage reset batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnlrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_leakage_removal_fidelity_ppm: u32,
    pub mean_feedforward_branch_fidelity_ppm: u32,
    pub mean_residual_leakage_population_ppm: u32,
    pub mean_cryo_cmos_loop_latency_ns: u32,
    pub mean_subspace_return_margin_ppm: u32,
    pub mean_reset_pulse_suppression_db_x100: u32,
    pub leakage_merkle_root: [u8; 32],
}

/// Validates whether a Stage 313 active leakage reset profile identifier is supported.
#[must_use]
pub const fn is_valid_snlr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ACTIVE_LEAKAGE_RESET_PULSE
            | PROFILE_CRYO_CMOS_CONDITIONAL_FEEDFORWARD
            | PROFILE_TWO_LEVEL_SUBSPACE_PROJECTION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over leakage reset nodes.
#[must_use]
pub fn derive_merkle_root_snlr(nodes: &[SnlrLeakageNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNLR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnlrLeakageNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNLR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over leakage reset means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snlr(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    leakage_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNLR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(leakage_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snlr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    leakage_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNLR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(leakage_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNLR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snlr_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNLR_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNLR_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_snlr_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnlrError> {
    if value > max_bound {
        return Err(SnlrError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnlrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnlrDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNLR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNLR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_leakage_removal_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_feedforward_branch_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_residual_leakage_population_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryo_cmos_loop_latency_ns.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_subspace_return_margin_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_reset_pulse_suppression_db_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.leakage_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnlrError> {
        if bytes.len() != SNLR_DESCRIPTOR_BYTES {
            return Err(SnlrError::InvalidLength {
                expected: SNLR_DESCRIPTOR_BYTES,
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
        let mean_leakage_removal_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_feedforward_branch_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_residual_leakage_population_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cryo_cmos_loop_latency_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_subspace_return_margin_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_reset_pulse_suppression_db_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut leakage_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        leakage_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_leakage_removal_fidelity_ppm,
            mean_feedforward_branch_fidelity_ppm,
            mean_residual_leakage_population_ppm,
            mean_cryo_cmos_loop_latency_ns,
            mean_subspace_return_margin_ppm,
            mean_reset_pulse_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            leakage_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 313 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnlrLeakageNode]>,
    ) -> Result<Self, SnlrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNLR_MAGIC {
            return Err(SnlrError::InvalidMagic(desc.magic));
        }
        if desc.version != SNLR_WIRE_VERSION {
            return Err(SnlrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNLR_DEFAULT_FLAGS {
            return Err(SnlrError::InvalidFlags(desc.flags));
        }
        if !is_valid_snlr_profile(desc.profile_id) {
            return Err(SnlrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnlrError::EmptyLeakageNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNLR_LATENCY_NS {
            return Err(SnlrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNLR_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnlrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snlr(nodes);
            if desc.leakage_merkle_root != expected_merkle {
                return Err(SnlrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snlr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_leakage_removal_fidelity_ppm,
                desc.mean_feedforward_branch_fidelity_ppm,
                desc.mean_residual_leakage_population_ppm,
                desc.mean_cryo_cmos_loop_latency_ns,
                desc.mean_subspace_return_margin_ppm,
                desc.mean_reset_pulse_suppression_db_x100,
            ],
            desc.execution_latency_ns,
            &desc.leakage_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnlrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snlr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.leakage_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnlrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snlr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnlrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 313 Active Leakage Reset & Cryo-CMOS Feedforward.
#[derive(Debug, Clone)]
pub struct SnlrLeakageResetEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnlrLeakageResetEngine {
    /// Initializes a new leakage reset engine with genesis state root `SNLR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNLR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, leakage reset bounds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnlrLeakageNode],
    ) -> Result<SnlrValidatedBatch, SnlrError> {
        if !is_valid_snlr_profile(profile_id) {
            return Err(SnlrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnlrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnlrError::EmptyLeakageNodeSet);
        }

        let mut sum_rem: u64 = 0;
        let mut sum_ff: u64 = 0;
        let mut sum_res: u64 = 0;
        let mut sum_loop: u64 = 0;
        let mut sum_sub: u64 = 0;
        let mut sum_supp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snlr_min_bound(
                index,
                "leakage_removal_fidelity_ppm",
                node.leakage_removal_fidelity_ppm,
                MIN_SNLR_LEAKAGE_REMOVAL_PPM,
                1_000_000,
            )?;
            check_snlr_min_bound(
                index,
                "feedforward_branch_fidelity_ppm",
                node.feedforward_branch_fidelity_ppm,
                MIN_SNLR_FEEDFORWARD_FIDELITY_PPM,
                1_000_000,
            )?;
            if !(50..=4_500).contains(&node.residual_leakage_population_ppm) {
                return Err(SnlrError::NodeOutOfBounds {
                    index,
                    field: "residual_leakage_population_ppm",
                    value: node.residual_leakage_population_ppm,
                });
            }
            if !(25..=2_500).contains(&node.cryo_cmos_loop_latency_ns) {
                return Err(SnlrError::NodeOutOfBounds {
                    index,
                    field: "cryo_cmos_loop_latency_ns",
                    value: node.cryo_cmos_loop_latency_ns,
                });
            }
            check_snlr_min_bound(
                index,
                "subspace_return_margin_ppm",
                node.subspace_return_margin_ppm,
                MIN_SNLR_SUBSPACE_RETURN_PPM,
                1_000_000,
            )?;
            check_snlr_min_bound(
                index,
                "reset_pulse_suppression_db_x100",
                node.reset_pulse_suppression_db_x100,
                MIN_SNLR_RESET_SUPPRESSION_DB_X100,
                8_000,
            )?;

            sum_rem += u64::from(node.leakage_removal_fidelity_ppm);
            sum_ff += u64::from(node.feedforward_branch_fidelity_ppm);
            sum_res += u64::from(node.residual_leakage_population_ppm);
            sum_loop += u64::from(node.cryo_cmos_loop_latency_ns);
            sum_sub += u64::from(node.subspace_return_margin_ppm);
            sum_supp += u64::from(node.reset_pulse_suppression_db_x100);
        }

        let count = nodes.len() as u64;
        Ok(SnlrValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_leakage_removal_fidelity_ppm: (sum_rem / count) as u32,
            mean_feedforward_branch_fidelity_ppm: (sum_ff / count) as u32,
            mean_residual_leakage_population_ppm: (sum_res / count) as u32,
            mean_cryo_cmos_loop_latency_ns: (sum_loop / count) as u32,
            mean_subspace_return_margin_ppm: (sum_sub / count) as u32,
            mean_reset_pulse_suppression_db_x100: (sum_supp / count) as u32,
            leakage_merkle_root: derive_merkle_root_snlr(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnlrDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnlrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnlrDescriptor, SnlrError> {
        if execution_latency_ns > MAX_SNLR_LATENCY_NS {
            return Err(SnlrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNLR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snlr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_leakage_removal_fidelity_ppm,
                batch.mean_feedforward_branch_fidelity_ppm,
                batch.mean_residual_leakage_population_ppm,
                batch.mean_cryo_cmos_loop_latency_ns,
                batch.mean_subspace_return_margin_ppm,
                batch.mean_reset_pulse_suppression_db_x100,
            ],
            execution_latency_ns,
            &batch.leakage_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snlr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.leakage_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnlrDescriptor {
            magic: SNLR_MAGIC,
            version: SNLR_WIRE_VERSION,
            flags: SNLR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_leakage_removal_fidelity_ppm: batch.mean_leakage_removal_fidelity_ppm,
            mean_feedforward_branch_fidelity_ppm: batch.mean_feedforward_branch_fidelity_ppm,
            mean_residual_leakage_population_ppm: batch.mean_residual_leakage_population_ppm,
            mean_cryo_cmos_loop_latency_ns: batch.mean_cryo_cmos_loop_latency_ns,
            mean_subspace_return_margin_ppm: batch.mean_subspace_return_margin_ppm,
            mean_reset_pulse_suppression_db_x100: batch.mean_reset_pulse_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            leakage_merkle_root: batch.leakage_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snlr_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnlrDescriptor,
        nodes: &[SnlrLeakageNode],
    ) -> Result<[u8; SNLR_DESCRIPTOR_BYTES], SnlrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnlrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnlrDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnlrLeakageNode],
        execution_latency_ns: u64,
    ) -> Result<(SnlrDescriptor, [u8; SNLR_DESCRIPTOR_BYTES]), SnlrError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a leakage reset resonator bank node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snlr_node(index: u32, epoch: u32) -> SnlrLeakageNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNLRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnlrLeakageNode {
        resonator_bank_id: index + 1,
        leakage_removal_fidelity_ppm: 997_900 + (index * 17 + epoch * 7) % 2_000,
        feedforward_branch_fidelity_ppm: 997_400 + (index * 13 + epoch * 5) % 2_400,
        residual_leakage_population_ppm: 310 + (index * 29 + epoch * 11) % 750,
        cryo_cmos_loop_latency_ns: 185 + (index * 19 + epoch * 7) % 260,
        subspace_return_margin_ppm: 996_900 + (index * 23 + epoch * 9) % 2_900,
        reset_pulse_suppression_db_x100: 3_650 + (index * 47 + epoch * 19) % 900,
        reset_calibration_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnlrLeakageResetEngine {
        SnlrLeakageResetEngine::new(
            blake3_hash(b"SNLR-UNIT-MAC-KEY"),
            blake3_hash(b"SNLR-UNIT-TX-HGEI"),
            blake3_hash(b"SNLR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snlr_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnlrDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ACTIVE_LEAKAGE_RESET_PULSE,
            PROFILE_CRYO_CMOS_CONDITIONAL_FEEDFORWARD,
            PROFILE_TWO_LEVEL_SUBSPACE_PROJECTION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnlrLeakageNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snlr_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNLR_LATENCY_NS
            } else {
                330_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 313 SNLR latch must succeed");
            assert_eq!(desc.magic, SNLR_MAGIC);
            assert_eq!(desc.version, SNLR_WIRE_VERSION);
            assert_eq!(desc.flags, SNLR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnlrDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snlr_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0x6666, 1, &[make_test_snlr_node(0, 1)]),
            Err(SnlrError::UnknownProfile(0x6666))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_LEAKAGE_RESET_PULSE, 1, &[]),
            Err(SnlrError::EmptyLeakageNodeSet)
        ));

        let mut low_rem = vec![make_test_snlr_node(0, 1), make_test_snlr_node(1, 1)];
        low_rem[1].leakage_removal_fidelity_ppm = MIN_SNLR_LEAKAGE_REMOVAL_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYO_CMOS_CONDITIONAL_FEEDFORWARD,
                1,
                &low_rem,
                145_000
            ),
            Err(SnlrError::ThresholdBelowMinimum {
                index: 1,
                field: "leakage_removal_fidelity_ppm",
                ..
            })
        ));

        let mut low_supp = vec![make_test_snlr_node(0, 1)];
        low_supp[0].reset_pulse_suppression_db_x100 = MIN_SNLR_RESET_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_TWO_LEVEL_SUBSPACE_PROJECTION, 1, &low_supp, 145_000),
            Err(SnlrError::ThresholdBelowMinimum {
                field: "reset_pulse_suppression_db_x100",
                ..
            })
        ));

        let mut high_loop = vec![make_test_snlr_node(0, 1)];
        high_loop[0].cryo_cmos_loop_latency_ns = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TWO_LEVEL_SUBSPACE_PROJECTION,
                1,
                &high_loop,
                145_000
            ),
            Err(SnlrError::NodeOutOfBounds {
                field: "cryo_cmos_loop_latency_ns",
                ..
            })
        ));

        let good = vec![make_test_snlr_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ACTIVE_LEAKAGE_RESET_PULSE,
                1,
                &good,
                MAX_SNLR_LATENCY_NS + 1
            ),
            Err(SnlrError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnlrDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnlrError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snlr_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snlr_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snlr(&single),
            derive_merkle_root_snlr(&single)
        );
        let five: Vec<SnlrLeakageNode> = (0..5).map(|idx| make_test_snlr_node(idx, 3)).collect();
        let eight: Vec<SnlrLeakageNode> = (0..8).map(|idx| make_test_snlr_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snlr(&five);
        let r8 = derive_merkle_root_snlr(&eight);
        assert_ne!(r5, derive_merkle_root_snlr(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
