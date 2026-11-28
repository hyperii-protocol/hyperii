#![forbid(unsafe_code)]

//! Stage 311 (`SNBP` — ADR-542 / CONF-293 / Chapter 295):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Correlated Error-Burst Belief-Propagation & Dynamic Code-Distance
//! Scaling Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across correlated burst detector nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNBP`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNBP-CORRELATED-BURST-DECODER-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 311 (`SNBP`).
pub const SNBP_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x50];
/// Wire protocol version for Stage 311 descriptors.
pub const SNBP_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnbpDescriptor`].
pub const SNBP_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 311 descriptors.
pub const SNBP_FLAG_BURST_ISOLATED: u8 = 0x01;
pub const SNBP_FLAG_BP_OSD_CONVERGED: u8 = 0x02;
pub const SNBP_FLAG_DISTANCE_ADAPTED: u8 = 0x04;
pub const SNBP_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNBP_DEFAULT_FLAGS: u8 = SNBP_FLAG_BURST_ISOLATED
    | SNBP_FLAG_BP_OSD_CONVERGED
    | SNBP_FLAG_DISTANCE_ADAPTED
    | SNBP_FLAG_PQ_AUTHENTICATED;

/// Supported correlated burst belief-propagation & code-distance profiles.
pub const PROFILE_BELIEF_PROPAGATION_OSD_BURST: u16 = 0x0101;
pub const PROFILE_COSMIC_RAY_BURST_ISOLATION: u16 = 0x0102;
pub const PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER: u16 = 0x0103;

/// Maximum permitted correlated burst decoder execution latency (10.00 ms).
pub const MAX_SNBP_LATENCY_NS: u64 = 10_000_000;
/// Minimum required correlated burst suppression fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNBP_BURST_SUPPRESSION_PPM: u32 = 994_000;
/// Minimum required BP+OSD convergence ratio (0.995000 = 995,000 ppm).
pub const MIN_SNBP_BP_CONVERGENCE_PPM: u32 = 995_000;
/// Minimum required dynamically adapted code distance (d >= 9.00 -> 900 x100).
pub const MIN_SNBP_CODE_DISTANCE_X100: u32 = 900;
/// Minimum required flag-qubit hook-error rejection ratio (0.993000 = 993,000 ppm).
pub const MIN_SNBP_HOOK_REJECTION_PPM: u32 = 993_000;

/// Cryptographic domain separation string for Stage 311 keyed MACs.
pub const SNBP_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBP-CORRELATED-BURST-DECODER-V1";

/// Error variants surfaced by Stage 311 correlated error-burst decoding and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnbpError {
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
    EmptyBurstNodeSet,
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

impl fmt::Display for SnbpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNBP byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNBP magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNBP wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNBP flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNBP burst decoder profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNBP epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyBurstNodeSet => write!(f, "SNBP burst node set cannot be empty"),
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNBP node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNBP node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNBP execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNBP burst Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNBP telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNBP latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNBP keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnbpError {}

/// Per-node correlated burst belief-propagation & dynamic code-distance telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbpBurstNode {
    pub detector_patch_id: u32,
    pub burst_suppression_fidelity_ppm: u32,
    pub bp_convergence_ratio_ppm: u32,
    pub correlated_cluster_radius_um: u32,
    pub adapted_code_distance_x100: u32,
    pub hook_error_rejection_ppm: u32,
    pub decoder_iteration_latency_ns: u32,
    pub syndrome_burst_digest: [u8; 32],
}

impl SnbpBurstNode {
    /// Deterministic BLAKE3 leaf hash representing this correlated burst detector node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNBPLEAF");
        buf[8..12].copy_from_slice(&self.detector_patch_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.burst_suppression_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.bp_convergence_ratio_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.correlated_cluster_radius_um.to_le_bytes());
        buf[24..28].copy_from_slice(&self.adapted_code_distance_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.hook_error_rejection_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.decoder_iteration_latency_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.syndrome_burst_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 311 (`SNBP`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_burst_suppression_fidelity_ppm: u32,
    pub mean_bp_convergence_ratio_ppm: u32,
    pub mean_correlated_cluster_radius_um: u32,
    pub mean_adapted_code_distance_x100: u32,
    pub mean_hook_error_rejection_ppm: u32,
    pub mean_decoder_iteration_latency_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub burst_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnbpDescriptor>() == SNBP_DESCRIPTOR_BYTES);

/// Validated correlated burst batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbpValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_burst_suppression_fidelity_ppm: u32,
    pub mean_bp_convergence_ratio_ppm: u32,
    pub mean_correlated_cluster_radius_um: u32,
    pub mean_adapted_code_distance_x100: u32,
    pub mean_hook_error_rejection_ppm: u32,
    pub mean_decoder_iteration_latency_ns: u32,
    pub burst_merkle_root: [u8; 32],
}

/// Validates whether a Stage 311 correlated burst decoder profile identifier is supported.
#[must_use]
pub const fn is_valid_snbp_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_BELIEF_PROPAGATION_OSD_BURST
            | PROFILE_COSMIC_RAY_BURST_ISOLATION
            | PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over burst detector leaves.
#[must_use]
pub fn derive_merkle_root_snbp(nodes: &[SnbpBurstNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNBP-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnbpBurstNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNBP");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over correlated burst decoder means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snbp(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    burst_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNBP-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(burst_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snbp(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    burst_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNBP-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(burst_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNBP_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snbp_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNBP_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNBP_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_ppm_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnbpError> {
    if value > max_bound {
        return Err(SnbpError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnbpError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnbpDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNBP_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNBP_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_burst_suppression_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_bp_convergence_ratio_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_correlated_cluster_radius_um.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_adapted_code_distance_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_hook_error_rejection_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_decoder_iteration_latency_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.burst_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnbpError> {
        if bytes.len() != SNBP_DESCRIPTOR_BYTES {
            return Err(SnbpError::InvalidLength {
                expected: SNBP_DESCRIPTOR_BYTES,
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
        let mean_burst_suppression_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_bp_convergence_ratio_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_correlated_cluster_radius_um =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_adapted_code_distance_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_hook_error_rejection_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_decoder_iteration_latency_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut burst_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        burst_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_burst_suppression_fidelity_ppm,
            mean_bp_convergence_ratio_ppm,
            mean_correlated_cluster_radius_um,
            mean_adapted_code_distance_x100,
            mean_hook_error_rejection_ppm,
            mean_decoder_iteration_latency_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            burst_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 311 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnbpBurstNode]>,
    ) -> Result<Self, SnbpError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNBP_MAGIC {
            return Err(SnbpError::InvalidMagic(desc.magic));
        }
        if desc.version != SNBP_WIRE_VERSION {
            return Err(SnbpError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNBP_DEFAULT_FLAGS {
            return Err(SnbpError::InvalidFlags(desc.flags));
        }
        if !is_valid_snbp_profile(desc.profile_id) {
            return Err(SnbpError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnbpError::EmptyBurstNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNBP_LATENCY_NS {
            return Err(SnbpError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNBP_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnbpError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snbp(nodes);
            if desc.burst_merkle_root != expected_merkle {
                return Err(SnbpError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snbp(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_burst_suppression_fidelity_ppm,
                desc.mean_bp_convergence_ratio_ppm,
                desc.mean_correlated_cluster_radius_um,
                desc.mean_adapted_code_distance_x100,
                desc.mean_hook_error_rejection_ppm,
                desc.mean_decoder_iteration_latency_ns,
            ],
            desc.execution_latency_ns,
            &desc.burst_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnbpError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snbp(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.burst_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnbpError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snbp_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnbpError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 311 Correlated Error-Burst Belief-Propagation Decoding.
#[derive(Debug, Clone)]
pub struct SnbpBurstDecoderEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnbpBurstDecoderEngine {
    /// Initializes a new correlated burst decoder engine with genesis state root `SNBP-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNBP-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, burst decoder bounds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnbpBurstNode],
    ) -> Result<SnbpValidatedBatch, SnbpError> {
        if !is_valid_snbp_profile(profile_id) {
            return Err(SnbpError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnbpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnbpError::EmptyBurstNodeSet);
        }

        let mut sum_supp: u64 = 0;
        let mut sum_bp: u64 = 0;
        let mut sum_radius: u64 = 0;
        let mut sum_dist: u64 = 0;
        let mut sum_hook: u64 = 0;
        let mut sum_iter_lat: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_ppm_min_bound(
                index,
                "burst_suppression_fidelity_ppm",
                node.burst_suppression_fidelity_ppm,
                MIN_SNBP_BURST_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_ppm_min_bound(
                index,
                "bp_convergence_ratio_ppm",
                node.bp_convergence_ratio_ppm,
                MIN_SNBP_BP_CONVERGENCE_PPM,
                1_000_000,
            )?;
            if !(50..=5_000).contains(&node.correlated_cluster_radius_um) {
                return Err(SnbpError::NodeOutOfBounds {
                    index,
                    field: "correlated_cluster_radius_um",
                    value: node.correlated_cluster_radius_um,
                });
            }
            check_ppm_min_bound(
                index,
                "adapted_code_distance_x100",
                node.adapted_code_distance_x100,
                MIN_SNBP_CODE_DISTANCE_X100,
                5_100,
            )?;
            check_ppm_min_bound(
                index,
                "hook_error_rejection_ppm",
                node.hook_error_rejection_ppm,
                MIN_SNBP_HOOK_REJECTION_PPM,
                1_000_000,
            )?;
            if !(40..=4_500).contains(&node.decoder_iteration_latency_ns) {
                return Err(SnbpError::NodeOutOfBounds {
                    index,
                    field: "decoder_iteration_latency_ns",
                    value: node.decoder_iteration_latency_ns,
                });
            }

            sum_supp += u64::from(node.burst_suppression_fidelity_ppm);
            sum_bp += u64::from(node.bp_convergence_ratio_ppm);
            sum_radius += u64::from(node.correlated_cluster_radius_um);
            sum_dist += u64::from(node.adapted_code_distance_x100);
            sum_hook += u64::from(node.hook_error_rejection_ppm);
            sum_iter_lat += u64::from(node.decoder_iteration_latency_ns);
        }

        let count = nodes.len() as u64;
        Ok(SnbpValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_burst_suppression_fidelity_ppm: (sum_supp / count) as u32,
            mean_bp_convergence_ratio_ppm: (sum_bp / count) as u32,
            mean_correlated_cluster_radius_um: (sum_radius / count) as u32,
            mean_adapted_code_distance_x100: (sum_dist / count) as u32,
            mean_hook_error_rejection_ppm: (sum_hook / count) as u32,
            mean_decoder_iteration_latency_ns: (sum_iter_lat / count) as u32,
            burst_merkle_root: derive_merkle_root_snbp(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnbpDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnbpValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnbpDescriptor, SnbpError> {
        if execution_latency_ns > MAX_SNBP_LATENCY_NS {
            return Err(SnbpError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNBP_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snbp(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_burst_suppression_fidelity_ppm,
                batch.mean_bp_convergence_ratio_ppm,
                batch.mean_correlated_cluster_radius_um,
                batch.mean_adapted_code_distance_x100,
                batch.mean_hook_error_rejection_ppm,
                batch.mean_decoder_iteration_latency_ns,
            ],
            execution_latency_ns,
            &batch.burst_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snbp(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.burst_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnbpDescriptor {
            magic: SNBP_MAGIC,
            version: SNBP_WIRE_VERSION,
            flags: SNBP_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_burst_suppression_fidelity_ppm: batch.mean_burst_suppression_fidelity_ppm,
            mean_bp_convergence_ratio_ppm: batch.mean_bp_convergence_ratio_ppm,
            mean_correlated_cluster_radius_um: batch.mean_correlated_cluster_radius_um,
            mean_adapted_code_distance_x100: batch.mean_adapted_code_distance_x100,
            mean_hook_error_rejection_ppm: batch.mean_hook_error_rejection_ppm,
            mean_decoder_iteration_latency_ns: batch.mean_decoder_iteration_latency_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            burst_merkle_root: batch.burst_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snbp_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnbpDescriptor,
        nodes: &[SnbpBurstNode],
    ) -> Result<[u8; SNBP_DESCRIPTOR_BYTES], SnbpError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnbpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnbpDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnbpBurstNode],
        execution_latency_ns: u64,
    ) -> Result<(SnbpDescriptor, [u8; SNBP_DESCRIPTOR_BYTES]), SnbpError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a correlated burst detector node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snbp_node(index: u32, epoch: u32) -> SnbpBurstNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNBPNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnbpBurstNode {
        detector_patch_id: index + 1,
        burst_suppression_fidelity_ppm: 997_600 + (index * 17 + epoch * 7) % 2_200,
        bp_convergence_ratio_ppm: 998_100 + (index * 13 + epoch * 5) % 1_800,
        correlated_cluster_radius_um: 420 + (index * 37 + epoch * 19) % 600,
        adapted_code_distance_x100: 1_500 + (index * 100 + epoch * 50) % 800,
        hook_error_rejection_ppm: 996_800 + (index * 23 + epoch * 11) % 3_000,
        decoder_iteration_latency_ns: 510 + (index * 19 + epoch * 7) % 290,
        syndrome_burst_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnbpBurstDecoderEngine {
        SnbpBurstDecoderEngine::new(
            blake3_hash(b"SNBP-UNIT-MAC-KEY"),
            blake3_hash(b"SNBP-UNIT-TX-HGEI"),
            blake3_hash(b"SNBP-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snbp_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnbpDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_BELIEF_PROPAGATION_OSD_BURST,
            PROFILE_COSMIC_RAY_BURST_ISOLATION,
            PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnbpBurstNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snbp_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNBP_LATENCY_NS
            } else {
                340_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 311 SNBP latch must succeed");
            assert_eq!(desc.magic, SNBP_MAGIC);
            assert_eq!(desc.version, SNBP_WIRE_VERSION);
            assert_eq!(desc.flags, SNBP_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnbpDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snbp_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0x4444, 1, &[make_test_snbp_node(0, 1)]),
            Err(SnbpError::UnknownProfile(0x4444))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_BELIEF_PROPAGATION_OSD_BURST, 1, &[]),
            Err(SnbpError::EmptyBurstNodeSet)
        ));

        let mut low_supp = vec![make_test_snbp_node(0, 1), make_test_snbp_node(1, 1)];
        low_supp[1].burst_suppression_fidelity_ppm = MIN_SNBP_BURST_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_COSMIC_RAY_BURST_ISOLATION, 1, &low_supp, 150_000),
            Err(SnbpError::ThresholdBelowMinimum {
                index: 1,
                field: "burst_suppression_fidelity_ppm",
                ..
            })
        ));

        let mut low_dist = vec![make_test_snbp_node(0, 1)];
        low_dist[0].adapted_code_distance_x100 = MIN_SNBP_CODE_DISTANCE_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER, 1, &low_dist, 150_000),
            Err(SnbpError::ThresholdBelowMinimum {
                field: "adapted_code_distance_x100",
                ..
            })
        ));

        let mut bad_radius = vec![make_test_snbp_node(0, 1)];
        bad_radius[0].correlated_cluster_radius_um = 5_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DYNAMIC_CODE_DISTANCE_ADAPTER,
                1,
                &bad_radius,
                150_000
            ),
            Err(SnbpError::NodeOutOfBounds {
                field: "correlated_cluster_radius_um",
                ..
            })
        ));

        let good = vec![make_test_snbp_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_BELIEF_PROPAGATION_OSD_BURST,
                1,
                &good,
                MAX_SNBP_LATENCY_NS + 1
            ),
            Err(SnbpError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnbpDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnbpError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snbp_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snbp_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snbp(&single),
            derive_merkle_root_snbp(&single)
        );
        let five: Vec<SnbpBurstNode> = (0..5).map(|idx| make_test_snbp_node(idx, 3)).collect();
        let eight: Vec<SnbpBurstNode> = (0..8).map(|idx| make_test_snbp_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snbp(&five);
        let r8 = derive_merkle_root_snbp(&eight);
        assert_ne!(r5, derive_merkle_root_snbp(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
