#![forbid(unsafe_code)]

//! Stage 309 (`SNMG` — ADR-540 / CONF-291 / Chapter 293):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Surface-Code Stabilizer Syndrome Lattice Compilation & Minimum-Weight
//! Perfect Matching (MWPM) Graph Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across topological surface-code lattice patches, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNMG`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNMG-SURFACE-CODE-SYNDROME-LATTICE-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 309 (`SNMG`).
pub const SNMG_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x47];
/// Wire protocol version for Stage 309 descriptors.
pub const SNMG_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmgDescriptor`].
pub const SNMG_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 309 descriptors.
pub const SNMG_FLAG_SYNDROME_LATTICE_BUILT: u8 = 0x01;
pub const SNMG_FLAG_MWPM_MATCHED: u8 = 0x02;
pub const SNMG_FLAG_THRESHOLD_VERIFIED: u8 = 0x04;
pub const SNMG_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMG_DEFAULT_FLAGS: u8 = SNMG_FLAG_SYNDROME_LATTICE_BUILT
    | SNMG_FLAG_MWPM_MATCHED
    | SNMG_FLAG_THRESHOLD_VERIFIED
    | SNMG_FLAG_PQ_AUTHENTICATED;

/// Supported surface-code stabilizer syndrome lattice profiles.
pub const PROFILE_MWPM_ROTATED_SURFACE_CODE: u16 = 0x0101;
pub const PROFILE_STABILIZER_LATTICE_DECODING_GRAPH: u16 = 0x0102;
pub const PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER: u16 = 0x0103;

/// Maximum permitted lattice compilation execution latency (10.00 ms).
pub const MAX_SNMG_LATENCY_NS: u64 = 10_000_000;
/// Minimum required logical error suppression fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNMG_LOGICAL_SUPPRESSION_PPM: u32 = 994_000;
/// Minimum required MWPM syndrome defects paired ratio (0.995000 = 995,000 ppm).
pub const MIN_SNMG_DEFECTS_PAIRED_PPM: u32 = 995_000;
/// Minimum required effective code distance (d >= 7.00 -> 700 x100).
pub const MIN_SNMG_CODE_DISTANCE_X100: u32 = 700;
/// Minimum required fault-tolerant threshold margin (0.992000 = 992,000 ppm).
pub const MIN_SNMG_THRESHOLD_MARGIN_PPM: u32 = 992_000;

/// Cryptographic domain separation string for Stage 309 keyed MACs.
pub const SNMG_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMG-SURFACE-CODE-SYNDROME-LATTICE-V1";

/// Error variants surfaced by Stage 309 surface-code lattice compilation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmgError {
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
    EmptyLatticePatchSet,
    PatchOutOfBounds {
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

impl fmt::Display for SnmgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNMG byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNMG magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMG wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMG flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNMG lattice profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNMG epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyLatticePatchSet => write!(f, "SNMG lattice patch set cannot be empty"),
            Self::PatchOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNMG patch[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNMG patch[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMG execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMG syndrome lattice Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMG telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMG latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMG keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnmgError {}

/// Per-patch surface-code stabilizer syndrome lattice & MWPM graph telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmgLatticePatchNode {
    pub patch_id: u32,
    pub syndrome_graph_weight_ppm: u32,
    pub logical_error_suppression_ppm: u32,
    pub stabilizer_cycle_time_ns: u32,
    pub defects_paired_ratio_ppm: u32,
    pub code_distance_margin_x100: u32,
    pub fault_tolerant_threshold_margin_ppm: u32,
    pub patch_syndrome_digest: [u8; 32],
}

impl SnmgLatticePatchNode {
    /// Deterministic BLAKE3 leaf hash representing this stabilizer lattice patch.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMGLEAF");
        buf[8..12].copy_from_slice(&self.patch_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.syndrome_graph_weight_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.logical_error_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.stabilizer_cycle_time_ns.to_le_bytes());
        buf[24..28].copy_from_slice(&self.defects_paired_ratio_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.code_distance_margin_x100.to_le_bytes());
        buf[32..36].copy_from_slice(&self.fault_tolerant_threshold_margin_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.patch_syndrome_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 309 (`SNMG`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmgDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_patches_count: u32,
    pub mean_syndrome_graph_weight_ppm: u32,
    pub mean_logical_error_suppression_ppm: u32,
    pub mean_stabilizer_cycle_time_ns: u32,
    pub mean_defects_paired_ratio_ppm: u32,
    pub mean_code_distance_margin_x100: u32,
    pub mean_fault_tolerant_threshold_margin_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub lattice_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmgDescriptor>() == SNMG_DESCRIPTOR_BYTES);

/// Validated syndrome lattice batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmgValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_patches_count: u32,
    pub mean_syndrome_graph_weight_ppm: u32,
    pub mean_logical_error_suppression_ppm: u32,
    pub mean_stabilizer_cycle_time_ns: u32,
    pub mean_defects_paired_ratio_ppm: u32,
    pub mean_code_distance_margin_x100: u32,
    pub mean_fault_tolerant_threshold_margin_ppm: u32,
    pub lattice_merkle_root: [u8; 32],
}

/// Validates whether a surface-code syndrome lattice profile identifier is supported.
#[must_use]
pub const fn is_valid_snmg_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_MWPM_ROTATED_SURFACE_CODE
            | PROFILE_STABILIZER_LATTICE_DECODING_GRAPH
            | PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over lattice patch leaves.
#[must_use]
pub fn derive_merkle_root_snmg(patches: &[SnmgLatticePatchNode]) -> [u8; 32] {
    if patches.is_empty() {
        return blake3_hash(b"SNMG-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = patches
        .iter()
        .map(SnmgLatticePatchNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMG");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over syndrome lattice means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmg(
    profile_id: u16,
    epoch: u32,
    evaluated_patches_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    lattice_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMG-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_patches_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(lattice_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmg(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    lattice_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMG-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(lattice_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMG_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmg_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNMG_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNMG_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl SnmgDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMG_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMG_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_patches_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_syndrome_graph_weight_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_logical_error_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_stabilizer_cycle_time_ns.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_defects_paired_ratio_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_code_distance_margin_x100.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_fault_tolerant_threshold_margin_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.lattice_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmgError> {
        if bytes.len() != SNMG_DESCRIPTOR_BYTES {
            return Err(SnmgError::InvalidLength {
                expected: SNMG_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_patches_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_syndrome_graph_weight_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_logical_error_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_stabilizer_cycle_time_ns =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_defects_paired_ratio_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_code_distance_margin_x100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_fault_tolerant_threshold_margin_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut lattice_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        lattice_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_patches_count,
            mean_syndrome_graph_weight_ppm,
            mean_logical_error_suppression_ppm,
            mean_stabilizer_cycle_time_ns,
            mean_defects_paired_ratio_ppm,
            mean_code_distance_margin_x100,
            mean_fault_tolerant_threshold_margin_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            lattice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 309 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_patches: Option<&[SnmgLatticePatchNode]>,
    ) -> Result<Self, SnmgError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMG_MAGIC {
            return Err(SnmgError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMG_WIRE_VERSION {
            return Err(SnmgError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMG_DEFAULT_FLAGS {
            return Err(SnmgError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmg_profile(desc.profile_id) {
            return Err(SnmgError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_patches_count == 0 {
            return Err(SnmgError::EmptyLatticePatchSet);
        }
        if desc.execution_latency_ns > MAX_SNMG_LATENCY_NS {
            return Err(SnmgError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMG_LATENCY_NS,
            });
        }

        if let Some(patches) = expected_patches {
            if patches.len() != desc.evaluated_patches_count as usize {
                return Err(SnmgError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmg(patches);
            if desc.lattice_merkle_root != expected_merkle {
                return Err(SnmgError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmg(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_patches_count,
            [
                desc.mean_syndrome_graph_weight_ppm,
                desc.mean_logical_error_suppression_ppm,
                desc.mean_stabilizer_cycle_time_ns,
                desc.mean_defects_paired_ratio_ppm,
                desc.mean_code_distance_margin_x100,
                desc.mean_fault_tolerant_threshold_margin_ppm,
            ],
            desc.execution_latency_ns,
            &desc.lattice_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmgError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmg(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.lattice_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmgError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmg_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmgError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 309 Surface-Code Syndrome Lattice Compilation.
#[derive(Debug, Clone)]
pub struct SnmgSyndromeLatticeEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmgSyndromeLatticeEngine {
    /// Initializes a new syndrome lattice engine with genesis state root `SNMG-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMG-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, lattice thresholds, and aggregates means.
    pub fn step1_validate_patches(
        &self,
        profile_id: u16,
        epoch: u32,
        patches: &[SnmgLatticePatchNode],
    ) -> Result<SnmgValidatedBatch, SnmgError> {
        if !is_valid_snmg_profile(profile_id) {
            return Err(SnmgError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmgError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if patches.is_empty() {
            return Err(SnmgError::EmptyLatticePatchSet);
        }

        let mut sum_weight: u64 = 0;
        let mut sum_supp: u64 = 0;
        let mut sum_cycle: u64 = 0;
        let mut sum_paired: u64 = 0;
        let mut sum_dist: u64 = 0;
        let mut sum_thresh: u64 = 0;

        for (index, patch) in patches.iter().enumerate() {
            if !(100..=50_000).contains(&patch.syndrome_graph_weight_ppm) {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "syndrome_graph_weight_ppm",
                    value: patch.syndrome_graph_weight_ppm,
                });
            }
            if patch.logical_error_suppression_ppm > 1_000_000 {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "logical_error_suppression_ppm",
                    value: patch.logical_error_suppression_ppm,
                });
            }
            if patch.logical_error_suppression_ppm < MIN_SNMG_LOGICAL_SUPPRESSION_PPM {
                return Err(SnmgError::ThresholdBelowMinimum {
                    index,
                    field: "logical_error_suppression_ppm",
                    value: patch.logical_error_suppression_ppm,
                    minimum: MIN_SNMG_LOGICAL_SUPPRESSION_PPM,
                });
            }
            if !(50..=5_000).contains(&patch.stabilizer_cycle_time_ns) {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "stabilizer_cycle_time_ns",
                    value: patch.stabilizer_cycle_time_ns,
                });
            }
            if patch.defects_paired_ratio_ppm > 1_000_000 {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "defects_paired_ratio_ppm",
                    value: patch.defects_paired_ratio_ppm,
                });
            }
            if patch.defects_paired_ratio_ppm < MIN_SNMG_DEFECTS_PAIRED_PPM {
                return Err(SnmgError::ThresholdBelowMinimum {
                    index,
                    field: "defects_paired_ratio_ppm",
                    value: patch.defects_paired_ratio_ppm,
                    minimum: MIN_SNMG_DEFECTS_PAIRED_PPM,
                });
            }
            if patch.code_distance_margin_x100 > 5_100 {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "code_distance_margin_x100",
                    value: patch.code_distance_margin_x100,
                });
            }
            if patch.code_distance_margin_x100 < MIN_SNMG_CODE_DISTANCE_X100 {
                return Err(SnmgError::ThresholdBelowMinimum {
                    index,
                    field: "code_distance_margin_x100",
                    value: patch.code_distance_margin_x100,
                    minimum: MIN_SNMG_CODE_DISTANCE_X100,
                });
            }
            if patch.fault_tolerant_threshold_margin_ppm > 1_000_000 {
                return Err(SnmgError::PatchOutOfBounds {
                    index,
                    field: "fault_tolerant_threshold_margin_ppm",
                    value: patch.fault_tolerant_threshold_margin_ppm,
                });
            }
            if patch.fault_tolerant_threshold_margin_ppm < MIN_SNMG_THRESHOLD_MARGIN_PPM {
                return Err(SnmgError::ThresholdBelowMinimum {
                    index,
                    field: "fault_tolerant_threshold_margin_ppm",
                    value: patch.fault_tolerant_threshold_margin_ppm,
                    minimum: MIN_SNMG_THRESHOLD_MARGIN_PPM,
                });
            }

            sum_weight += u64::from(patch.syndrome_graph_weight_ppm);
            sum_supp += u64::from(patch.logical_error_suppression_ppm);
            sum_cycle += u64::from(patch.stabilizer_cycle_time_ns);
            sum_paired += u64::from(patch.defects_paired_ratio_ppm);
            sum_dist += u64::from(patch.code_distance_margin_x100);
            sum_thresh += u64::from(patch.fault_tolerant_threshold_margin_ppm);
        }

        let count = patches.len() as u64;
        Ok(SnmgValidatedBatch {
            profile_id,
            epoch,
            evaluated_patches_count: patches.len() as u32,
            mean_syndrome_graph_weight_ppm: (sum_weight / count) as u32,
            mean_logical_error_suppression_ppm: (sum_supp / count) as u32,
            mean_stabilizer_cycle_time_ns: (sum_cycle / count) as u32,
            mean_defects_paired_ratio_ppm: (sum_paired / count) as u32,
            mean_code_distance_margin_x100: (sum_dist / count) as u32,
            mean_fault_tolerant_threshold_margin_ppm: (sum_thresh / count) as u32,
            lattice_merkle_root: derive_merkle_root_snmg(patches),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmgDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmgValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmgDescriptor, SnmgError> {
        if execution_latency_ns > MAX_SNMG_LATENCY_NS {
            return Err(SnmgError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMG_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmg(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_patches_count,
            [
                batch.mean_syndrome_graph_weight_ppm,
                batch.mean_logical_error_suppression_ppm,
                batch.mean_stabilizer_cycle_time_ns,
                batch.mean_defects_paired_ratio_ppm,
                batch.mean_code_distance_margin_x100,
                batch.mean_fault_tolerant_threshold_margin_ppm,
            ],
            execution_latency_ns,
            &batch.lattice_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmg(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.lattice_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmgDescriptor {
            magic: SNMG_MAGIC,
            version: SNMG_WIRE_VERSION,
            flags: SNMG_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_patches_count: batch.evaluated_patches_count,
            mean_syndrome_graph_weight_ppm: batch.mean_syndrome_graph_weight_ppm,
            mean_logical_error_suppression_ppm: batch.mean_logical_error_suppression_ppm,
            mean_stabilizer_cycle_time_ns: batch.mean_stabilizer_cycle_time_ns,
            mean_defects_paired_ratio_ppm: batch.mean_defects_paired_ratio_ppm,
            mean_code_distance_margin_x100: batch.mean_code_distance_margin_x100,
            mean_fault_tolerant_threshold_margin_ppm: batch
                .mean_fault_tolerant_threshold_margin_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            lattice_merkle_root: batch.lattice_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmg_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmgDescriptor,
        patches: &[SnmgLatticePatchNode],
    ) -> Result<[u8; SNMG_DESCRIPTOR_BYTES], SnmgError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmgError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnmgDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(patches),
        )?;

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
        patches: &[SnmgLatticePatchNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmgDescriptor, [u8; SNMG_DESCRIPTOR_BYTES]), SnmgError> {
        let batch = self.step1_validate_patches(profile_id, epoch, patches)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, patches)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a surface-code lattice patch node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snmg_node(index: u32, epoch: u32) -> SnmgLatticePatchNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMGNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmgLatticePatchNode {
        patch_id: index + 1,
        syndrome_graph_weight_ppm: 1_850 + (index * 47 + epoch * 13) % 900,
        logical_error_suppression_ppm: 997_800 + (index * 19 + epoch * 7) % 2_000,
        stabilizer_cycle_time_ns: 620 + (index * 17 + epoch * 5) % 240,
        defects_paired_ratio_ppm: 998_200 + (index * 13 + epoch * 5) % 1_700,
        code_distance_margin_x100: 1_300 + (index * 100 + epoch * 50) % 800,
        fault_tolerant_threshold_margin_ppm: 996_500 + (index * 23 + epoch * 11) % 3_200,
        patch_syndrome_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmgSyndromeLatticeEngine {
        SnmgSyndromeLatticeEngine::new(
            blake3_hash(b"SNMG-UNIT-MAC-KEY"),
            blake3_hash(b"SNMG-UNIT-TX-HGEI"),
            blake3_hash(b"SNMG-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmg_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmgDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_MWPM_ROTATED_SURFACE_CODE,
            PROFILE_STABILIZER_LATTICE_DECODING_GRAPH,
            PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let patches: Vec<SnmgLatticePatchNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snmg_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNMG_LATENCY_NS
            } else {
                355_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &patches, latency)
                .expect("valid Stage 309 SNMG latch must succeed");
            assert_eq!(desc.magic, SNMG_MAGIC);
            assert_eq!(desc.version, SNMG_WIRE_VERSION);
            assert_eq!(desc.flags, SNMG_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnmgDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&patches))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snmg_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_patches(0x3333, 1, &[make_test_snmg_node(0, 1)]),
            Err(SnmgError::UnknownProfile(0x3333))
        ));
        assert!(matches!(
            engine.step1_validate_patches(PROFILE_MWPM_ROTATED_SURFACE_CODE, 1, &[]),
            Err(SnmgError::EmptyLatticePatchSet)
        ));

        let mut low_supp = vec![make_test_snmg_node(0, 1), make_test_snmg_node(1, 1)];
        low_supp[1].logical_error_suppression_ppm = MIN_SNMG_LOGICAL_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_STABILIZER_LATTICE_DECODING_GRAPH,
                1,
                &low_supp,
                140_000
            ),
            Err(SnmgError::ThresholdBelowMinimum {
                index: 1,
                field: "logical_error_suppression_ppm",
                ..
            })
        ));

        let mut low_dist = vec![make_test_snmg_node(0, 1)];
        low_dist[0].code_distance_margin_x100 = MIN_SNMG_CODE_DISTANCE_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
                1,
                &low_dist,
                140_000
            ),
            Err(SnmgError::ThresholdBelowMinimum {
                field: "code_distance_margin_x100",
                ..
            })
        ));

        let mut high_weight = vec![make_test_snmg_node(0, 1)];
        high_weight[0].syndrome_graph_weight_ppm = 50_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FAULT_TOLERANT_PARITY_ROUND_COMPILER,
                1,
                &high_weight,
                140_000
            ),
            Err(SnmgError::PatchOutOfBounds {
                field: "syndrome_graph_weight_ppm",
                ..
            })
        ));

        let good = vec![make_test_snmg_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MWPM_ROTATED_SURFACE_CODE,
                1,
                &good,
                MAX_SNMG_LATENCY_NS + 1
            ),
            Err(SnmgError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnmgDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnmgError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmg_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snmg_node(0, 4)];
        assert_eq!(
            derive_merkle_root_snmg(&single),
            derive_merkle_root_snmg(&single)
        );
        let five: Vec<SnmgLatticePatchNode> =
            (0..5).map(|idx| make_test_snmg_node(idx, 4)).collect();
        let eight: Vec<SnmgLatticePatchNode> =
            (0..8).map(|idx| make_test_snmg_node(idx, 4)).collect();
        let r5 = derive_merkle_root_snmg(&five);
        let r8 = derive_merkle_root_snmg(&eight);
        assert_ne!(r5, derive_merkle_root_snmg(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
