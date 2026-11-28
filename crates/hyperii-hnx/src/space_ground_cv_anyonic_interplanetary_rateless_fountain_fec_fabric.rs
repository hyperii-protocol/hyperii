#![forbid(unsafe_code)]

//! Stage 306 (`HAMM` — ADR-537 / CONF-288 / Chapter 290):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Rateless Fountain FEC & Memoryless Deep-Space Frame Recovery Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across fountain-coded erasure blocks, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HAMM`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HAMM-RATELESS-FOUNTAIN-FEC-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 306 (`HAMM`).
pub const HAMM_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x4D];
/// Wire protocol version for Stage 306 descriptors.
pub const HAMM_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HammDescriptor`].
pub const HAMM_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 306 descriptors.
pub const HAMM_FLAG_FOUNTAIN_LOCKED: u8 = 0x01;
pub const HAMM_FLAG_FEC_VERIFIED: u8 = 0x02;
pub const HAMM_FLAG_ERASURE_BOUNDED: u8 = 0x04;
pub const HAMM_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAMM_DEFAULT_FLAGS: u8 = HAMM_FLAG_FOUNTAIN_LOCKED
    | HAMM_FLAG_FEC_VERIFIED
    | HAMM_FLAG_ERASURE_BOUNDED
    | HAMM_FLAG_PQ_AUTHENTICATED;

/// Supported rateless fountain FEC profiles.
pub const PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC: u16 = 0x0201;
pub const PROFILE_LT_FOUNTAIN_HYBRID_ARQ: u16 = 0x0202;
pub const PROFILE_ERASURE_DEEP_SPACE_RECOVERY: u16 = 0x0203;

/// Maximum permitted frame-recovery execution latency (10.00 ms).
pub const MAX_HAMM_LATENCY_NS: u64 = 10_000_000;
/// Minimum required erasure recovery rate (0.995000 = 995,000 ppm).
pub const MIN_HAMM_RECOVERY_RATE_PPM: u32 = 995_000;
/// Minimum required FEC coding gain (7.50 dB = 750 x100).
pub const MIN_HAMM_CODING_GAIN_DB_X100: u32 = 750;
/// Minimum required frame reconstruction fidelity (0.996000 = 996,000 ppm).
pub const MIN_HAMM_RECONSTRUCTION_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 306 keyed MACs.
pub const HAMM_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMM-RATELESS-FOUNTAIN-FEC-V1";

/// Error variants surfaced by Stage 306 fountain coding, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HammError {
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
    EmptyFountainBlockSet,
    FountainBlockOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    RecoveryBelowThreshold {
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

impl fmt::Display for HammError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAMM byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HAMM magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAMM wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAMM flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HAMM FEC profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAMM epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyFountainBlockSet => write!(f, "HAMM fountain block set cannot be empty"),
            Self::FountainBlockOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAMM block[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::RecoveryBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAMM block[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAMM execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAMM fountain Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAMM telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAMM latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAMM keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HammError {}

/// Per-block rateless fountain FEC & erasure-recovery telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HammFountainBlockNode {
    pub block_id: u32,
    pub coding_overhead_ppm: u32,
    pub erasure_recovery_rate_ppm: u32,
    pub belief_propagation_iterations: u32,
    pub fec_coding_gain_db_x100: u32,
    pub syndrome_residual_ppm: u32,
    pub frame_reconstruction_fidelity_ppm: u32,
    pub block_syndrome_digest: [u8; 32],
}

impl HammFountainBlockNode {
    /// Deterministic BLAKE3 leaf hash representing this rateless fountain FEC block.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAMMLEAF");
        buf[8..12].copy_from_slice(&self.block_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.coding_overhead_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.erasure_recovery_rate_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.belief_propagation_iterations.to_le_bytes());
        buf[24..28].copy_from_slice(&self.fec_coding_gain_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.syndrome_residual_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.frame_reconstruction_fidelity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.block_syndrome_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 306 (`HAMM`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HammDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_blocks_count: u32,
    pub mean_coding_overhead_ppm: u32,
    pub mean_erasure_recovery_rate_ppm: u32,
    pub mean_belief_propagation_iterations: u32,
    pub mean_fec_coding_gain_db_x100: u32,
    pub mean_syndrome_residual_ppm: u32,
    pub mean_frame_reconstruction_fidelity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub fountain_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HammDescriptor>() == HAMM_DESCRIPTOR_BYTES);

/// Validated fountain FEC batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HammValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_blocks_count: u32,
    pub mean_coding_overhead_ppm: u32,
    pub mean_erasure_recovery_rate_ppm: u32,
    pub mean_belief_propagation_iterations: u32,
    pub mean_fec_coding_gain_db_x100: u32,
    pub mean_syndrome_residual_ppm: u32,
    pub mean_frame_reconstruction_fidelity_ppm: u32,
    pub fountain_merkle_root: [u8; 32],
}

/// Validates whether a rateless fountain FEC profile identifier is supported.
#[must_use]
pub const fn is_valid_hamm_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC
            | PROFILE_LT_FOUNTAIN_HYBRID_ARQ
            | PROFILE_ERASURE_DEEP_SPACE_RECOVERY
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over fountain block leaves.
#[must_use]
pub fn derive_merkle_root_hamm(blocks: &[HammFountainBlockNode]) -> [u8; 32] {
    if blocks.is_empty() {
        return blake3_hash(b"HAMM-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = blocks
        .iter()
        .map(HammFountainBlockNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAMM");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over fountain FEC means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hamm(
    profile_id: u16,
    epoch: u32,
    evaluated_blocks_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    fountain_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAMM-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_blocks_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(fountain_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hamm(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    fountain_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAMM-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(fountain_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAMM_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hamm_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HAMM_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HAMM_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl HammDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAMM_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAMM_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_blocks_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_coding_overhead_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_erasure_recovery_rate_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_belief_propagation_iterations.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_fec_coding_gain_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_syndrome_residual_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_frame_reconstruction_fidelity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.fountain_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HammError> {
        if bytes.len() != HAMM_DESCRIPTOR_BYTES {
            return Err(HammError::InvalidLength {
                expected: HAMM_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_blocks_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_coding_overhead_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_erasure_recovery_rate_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_belief_propagation_iterations =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_fec_coding_gain_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_syndrome_residual_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_frame_reconstruction_fidelity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut fountain_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        fountain_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_blocks_count,
            mean_coding_overhead_ppm,
            mean_erasure_recovery_rate_ppm,
            mean_belief_propagation_iterations,
            mean_fec_coding_gain_db_x100,
            mean_syndrome_residual_ppm,
            mean_frame_reconstruction_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            fountain_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 306 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_blocks: Option<&[HammFountainBlockNode]>,
    ) -> Result<Self, HammError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAMM_MAGIC {
            return Err(HammError::InvalidMagic(desc.magic));
        }
        if desc.version != HAMM_WIRE_VERSION {
            return Err(HammError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAMM_DEFAULT_FLAGS {
            return Err(HammError::InvalidFlags(desc.flags));
        }
        if !is_valid_hamm_profile(desc.profile_id) {
            return Err(HammError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_blocks_count == 0 {
            return Err(HammError::EmptyFountainBlockSet);
        }
        if desc.execution_latency_ns > MAX_HAMM_LATENCY_NS {
            return Err(HammError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAMM_LATENCY_NS,
            });
        }

        if let Some(blocks) = expected_blocks {
            if blocks.len() != desc.evaluated_blocks_count as usize {
                return Err(HammError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hamm(blocks);
            if desc.fountain_merkle_root != expected_merkle {
                return Err(HammError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hamm(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_blocks_count,
            [
                desc.mean_coding_overhead_ppm,
                desc.mean_erasure_recovery_rate_ppm,
                desc.mean_belief_propagation_iterations,
                desc.mean_fec_coding_gain_db_x100,
                desc.mean_syndrome_residual_ppm,
                desc.mean_frame_reconstruction_fidelity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.fountain_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HammError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hamm(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.fountain_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HammError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hamm_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HammError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 306 Rateless Fountain FEC & Frame Recovery.
#[derive(Debug, Clone)]
pub struct HammFountainFecEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HammFountainFecEngine {
    /// Initializes a new rateless fountain FEC engine with genesis state root `HAMM-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAMM-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, FEC thresholds, and aggregates means.
    pub fn step1_validate_blocks(
        &self,
        profile_id: u16,
        epoch: u32,
        blocks: &[HammFountainBlockNode],
    ) -> Result<HammValidatedBatch, HammError> {
        if !is_valid_hamm_profile(profile_id) {
            return Err(HammError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HammError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if blocks.is_empty() {
            return Err(HammError::EmptyFountainBlockSet);
        }

        let mut sum_overhead: u64 = 0;
        let mut sum_recovery: u64 = 0;
        let mut sum_iters: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_syndrome: u64 = 0;
        let mut sum_recon: u64 = 0;

        for (index, blk) in blocks.iter().enumerate() {
            if !(1_000..=150_000).contains(&blk.coding_overhead_ppm) {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "coding_overhead_ppm",
                    value: blk.coding_overhead_ppm,
                });
            }
            if blk.erasure_recovery_rate_ppm > 1_000_000 {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "erasure_recovery_rate_ppm",
                    value: blk.erasure_recovery_rate_ppm,
                });
            }
            if blk.erasure_recovery_rate_ppm < MIN_HAMM_RECOVERY_RATE_PPM {
                return Err(HammError::RecoveryBelowThreshold {
                    index,
                    field: "erasure_recovery_rate_ppm",
                    value: blk.erasure_recovery_rate_ppm,
                    minimum: MIN_HAMM_RECOVERY_RATE_PPM,
                });
            }
            if !(1..=256).contains(&blk.belief_propagation_iterations) {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "belief_propagation_iterations",
                    value: blk.belief_propagation_iterations,
                });
            }
            if blk.fec_coding_gain_db_x100 > 2_500 {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "fec_coding_gain_db_x100",
                    value: blk.fec_coding_gain_db_x100,
                });
            }
            if blk.fec_coding_gain_db_x100 < MIN_HAMM_CODING_GAIN_DB_X100 {
                return Err(HammError::RecoveryBelowThreshold {
                    index,
                    field: "fec_coding_gain_db_x100",
                    value: blk.fec_coding_gain_db_x100,
                    minimum: MIN_HAMM_CODING_GAIN_DB_X100,
                });
            }
            if blk.syndrome_residual_ppm > 2_000 {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "syndrome_residual_ppm",
                    value: blk.syndrome_residual_ppm,
                });
            }
            if blk.frame_reconstruction_fidelity_ppm > 1_000_000 {
                return Err(HammError::FountainBlockOutOfBounds {
                    index,
                    field: "frame_reconstruction_fidelity_ppm",
                    value: blk.frame_reconstruction_fidelity_ppm,
                });
            }
            if blk.frame_reconstruction_fidelity_ppm < MIN_HAMM_RECONSTRUCTION_PPM {
                return Err(HammError::RecoveryBelowThreshold {
                    index,
                    field: "frame_reconstruction_fidelity_ppm",
                    value: blk.frame_reconstruction_fidelity_ppm,
                    minimum: MIN_HAMM_RECONSTRUCTION_PPM,
                });
            }

            sum_overhead += u64::from(blk.coding_overhead_ppm);
            sum_recovery += u64::from(blk.erasure_recovery_rate_ppm);
            sum_iters += u64::from(blk.belief_propagation_iterations);
            sum_gain += u64::from(blk.fec_coding_gain_db_x100);
            sum_syndrome += u64::from(blk.syndrome_residual_ppm);
            sum_recon += u64::from(blk.frame_reconstruction_fidelity_ppm);
        }

        let count = blocks.len() as u64;
        Ok(HammValidatedBatch {
            profile_id,
            epoch,
            evaluated_blocks_count: blocks.len() as u32,
            mean_coding_overhead_ppm: (sum_overhead / count) as u32,
            mean_erasure_recovery_rate_ppm: (sum_recovery / count) as u32,
            mean_belief_propagation_iterations: (sum_iters / count) as u32,
            mean_fec_coding_gain_db_x100: (sum_gain / count) as u32,
            mean_syndrome_residual_ppm: (sum_syndrome / count) as u32,
            mean_frame_reconstruction_fidelity_ppm: (sum_recon / count) as u32,
            fountain_merkle_root: derive_merkle_root_hamm(blocks),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HammDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HammValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HammDescriptor, HammError> {
        if execution_latency_ns > MAX_HAMM_LATENCY_NS {
            return Err(HammError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAMM_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hamm(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_blocks_count,
            [
                batch.mean_coding_overhead_ppm,
                batch.mean_erasure_recovery_rate_ppm,
                batch.mean_belief_propagation_iterations,
                batch.mean_fec_coding_gain_db_x100,
                batch.mean_syndrome_residual_ppm,
                batch.mean_frame_reconstruction_fidelity_ppm,
            ],
            execution_latency_ns,
            &batch.fountain_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hamm(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.fountain_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HammDescriptor {
            magic: HAMM_MAGIC,
            version: HAMM_WIRE_VERSION,
            flags: HAMM_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_blocks_count: batch.evaluated_blocks_count,
            mean_coding_overhead_ppm: batch.mean_coding_overhead_ppm,
            mean_erasure_recovery_rate_ppm: batch.mean_erasure_recovery_rate_ppm,
            mean_belief_propagation_iterations: batch.mean_belief_propagation_iterations,
            mean_fec_coding_gain_db_x100: batch.mean_fec_coding_gain_db_x100,
            mean_syndrome_residual_ppm: batch.mean_syndrome_residual_ppm,
            mean_frame_reconstruction_fidelity_ppm: batch.mean_frame_reconstruction_fidelity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            fountain_merkle_root: batch.fountain_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hamm_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HammDescriptor,
        blocks: &[HammFountainBlockNode],
    ) -> Result<[u8; HAMM_DESCRIPTOR_BYTES], HammError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HammError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HammDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(blocks),
        )?;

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
        blocks: &[HammFountainBlockNode],
        execution_latency_ns: u64,
    ) -> Result<(HammDescriptor, [u8; HAMM_DESCRIPTOR_BYTES]), HammError> {
        let batch = self.step1_validate_blocks(profile_id, epoch, blocks)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, blocks)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a rateless fountain block node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hamm_node(index: u32, epoch: u32) -> HammFountainBlockNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAMMNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HammFountainBlockNode {
        block_id: index + 1,
        coding_overhead_ppm: 18_500 + (index * 210 + epoch * 37) % 12_000,
        erasure_recovery_rate_ppm: 998_200 + (index * 17 + epoch * 7) % 1_700,
        belief_propagation_iterations: 22 + (index * 3 + epoch) % 18,
        fec_coding_gain_db_x100: 1_140 + (index * 27 + epoch * 11) % 350,
        syndrome_residual_ppm: 35 + (index * 11 + epoch * 3) % 120,
        frame_reconstruction_fidelity_ppm: 998_900 + (index * 13 + epoch * 5) % 1_000,
        block_syndrome_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HammFountainFecEngine {
        HammFountainFecEngine::new(
            blake3_hash(b"HAMM-UNIT-MAC-KEY"),
            blake3_hash(b"HAMM-UNIT-TX-HGEI"),
            blake3_hash(b"HAMM-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hamm_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HammDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC,
            PROFILE_LT_FOUNTAIN_HYBRID_ARQ,
            PROFILE_ERASURE_DEEP_SPACE_RECOVERY,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let blocks: Vec<HammFountainBlockNode> = (0..(4 + step as u32))
                .map(|idx| make_test_hamm_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAMM_LATENCY_NS
            } else {
                405_000 + (step as u64) * 65_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &blocks, latency)
                .expect("valid Stage 306 HAMM latch must succeed");
            assert_eq!(desc.magic, HAMM_MAGIC);
            assert_eq!(desc.version, HAMM_WIRE_VERSION);
            assert_eq!(desc.flags, HAMM_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HammDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&blocks))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hamm_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_blocks(0x6666, 1, &[make_test_hamm_node(0, 1)]),
            Err(HammError::UnknownProfile(0x6666))
        ));
        assert!(matches!(
            engine.step1_validate_blocks(PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC, 1, &[]),
            Err(HammError::EmptyFountainBlockSet)
        ));

        let mut low_recovery = vec![make_test_hamm_node(0, 1), make_test_hamm_node(1, 1)];
        low_recovery[1].erasure_recovery_rate_ppm = MIN_HAMM_RECOVERY_RATE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_LT_FOUNTAIN_HYBRID_ARQ, 1, &low_recovery, 200_000),
            Err(HammError::RecoveryBelowThreshold {
                index: 1,
                field: "erasure_recovery_rate_ppm",
                ..
            })
        ));

        let mut low_gain = vec![make_test_hamm_node(0, 1)];
        low_gain[0].fec_coding_gain_db_x100 = MIN_HAMM_CODING_GAIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ERASURE_DEEP_SPACE_RECOVERY, 1, &low_gain, 200_000),
            Err(HammError::RecoveryBelowThreshold {
                field: "fec_coding_gain_db_x100",
                ..
            })
        ));

        let mut high_iters = vec![make_test_hamm_node(0, 1)];
        high_iters[0].belief_propagation_iterations = 257;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ERASURE_DEEP_SPACE_RECOVERY, 1, &high_iters, 200_000),
            Err(HammError::FountainBlockOutOfBounds {
                field: "belief_propagation_iterations",
                ..
            })
        ));

        let good = vec![make_test_hamm_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_RAPTORQ_CONTINUOUS_VARIABLE_FEC,
                1,
                &good,
                MAX_HAMM_LATENCY_NS + 1
            ),
            Err(HammError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HammDescriptor::from_bytes_unchecked(&[0u8; 241]),
            Err(HammError::InvalidLength {
                expected: 240,
                actual: 241
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hamm_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hamm_node(0, 5)];
        assert_eq!(
            derive_merkle_root_hamm(&single),
            derive_merkle_root_hamm(&single)
        );
        let seven: Vec<HammFountainBlockNode> =
            (0..7).map(|idx| make_test_hamm_node(idx, 5)).collect();
        let eight: Vec<HammFountainBlockNode> =
            (0..8).map(|idx| make_test_hamm_node(idx, 5)).collect();
        let r7 = derive_merkle_root_hamm(&seven);
        let r8 = derive_merkle_root_hamm(&eight);
        assert_ne!(r7, derive_merkle_root_hamm(&single));
        assert_ne!(r7, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
