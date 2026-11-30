#![forbid(unsafe_code)]

//! Stage 367 (`SNCR`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Common-Mode Magnetic-Pickup & Cryo-Ground-Loop Rejection Guard Engine
//! (`ADR-598`, `CONF-349`, Chapter 351).
//!
//! Enforces common-mode rejection ratios, star-point ground isolation stability, magnetic
//! pickup cancellation fidelity, return-loop phase coherence, residual line hum and choke
//! cutoff bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNCR-CRYO-GROUND-LOOP-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 367 (`SNCR`).
pub const SNCR_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x52];
/// Wire protocol version for Stage 367 descriptors.
pub const SNCR_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SncrDescriptor`].
pub const SNCR_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 367 descriptors.
pub const SNCR_FLAG_COMMON_MODE_REJECTED: u8 = 0x01;
pub const SNCR_FLAG_GROUND_STAR_ISOLATED: u8 = 0x02;
pub const SNCR_FLAG_MAGNETIC_PICKUP_NULLED: u8 = 0x04;
pub const SNCR_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCR_DEFAULT_FLAGS: u8 = SNCR_FLAG_COMMON_MODE_REJECTED
    | SNCR_FLAG_GROUND_STAR_ISOLATED
    | SNCR_FLAG_MAGNETIC_PICKUP_NULLED
    | SNCR_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic common-mode & ground-loop rejection profiles.
pub const PROFILE_STAR_POINT_CRYO_GROUND_ISO: u16 = 0x0101;
pub const PROFILE_TRIAX_COMMON_MODE_BALUN: u16 = 0x0102;
pub const PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE: u16 = 0x0103;

/// Maximum permitted cryo ground-loop guard engine execution latency (10.00 ms).
pub const MAX_SNCR_LATENCY_NS: u64 = 10_000_000;
/// Minimum required common-mode rejection ratio (37.00 dB = 3,700 x100).
pub const MIN_SNCR_COMMON_MODE_REJECTION_DB_X100: u32 = 3_700;
/// Minimum required star-point ground isolation stability (0.996000 = 996,000 ppm).
pub const MIN_SNCR_GROUND_ISOLATION_PPM: u32 = 996_000;
/// Minimum required magnetic pickup loop cancellation (0.995000 = 995,000 ppm).
pub const MIN_SNCR_PICKUP_CANCELLATION_PPM: u32 = 995_000;
/// Minimum required return-loop phase coherence (0.994000 = 994,000 ppm).
pub const MIN_SNCR_LOOP_PHASE_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 367 keyed MACs.
pub const SNCR_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCR-CRYO-GROUND-LOOP-V1";

/// Error variants surfaced by Stage 367 common-mode & cryo-ground-loop guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SncrError {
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
    EmptyGroundLoopNodeSet,
    GroundLoopOutOfBounds {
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

impl fmt::Display for SncrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCR descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNCR magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCR wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNCR flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNCR profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNCR non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyGroundLoopNodeSet => {
                write!(f, "SNCR ground-loop node slice must not be empty")
            }
            Self::GroundLoopOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNCR ground-loop node {index} field `{field}` out of bounds: {value}"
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
                    "SNCR ground-loop node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCR latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNCR ground-loop Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNCR telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNCR latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNCR keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SncrError {}

/// Single cryogenic common-mode pickup & cryo-ground-loop telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncrCryoGroundLoopNode {
    pub isolator_node_id: u32,
    pub common_mode_rejection_db_x100: u32,
    pub ground_isolation_ppm: u32,
    pub pickup_cancellation_ppm: u32,
    pub loop_phase_coherence_ppm: u32,
    pub residual_hum_nv: u32,
    pub choke_cutoff_hz: u32,
    pub ground_loop_telemetry_digest: [u8; 32],
}

impl SncrCryoGroundLoopNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCRLEAF");
        buf[8..12].copy_from_slice(&self.isolator_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.common_mode_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.ground_isolation_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.pickup_cancellation_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.loop_phase_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_hum_nv.to_le_bytes());
        buf[32..36].copy_from_slice(&self.choke_cutoff_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.ground_loop_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 367 (`SNCR`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_isolators_count: u32,
    pub mean_common_mode_rejection_db_x100: u32,
    pub mean_ground_isolation_ppm: u32,
    pub mean_pickup_cancellation_ppm: u32,
    pub mean_loop_phase_coherence_ppm: u32,
    pub mean_residual_hum_nv: u32,
    pub mean_choke_cutoff_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ground_loop_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SncrDescriptor>() == SNCR_DESCRIPTOR_BYTES);

/// Validated cryo ground-loop guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SncrValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_isolators_count: u32,
    pub mean_common_mode_rejection_db_x100: u32,
    pub mean_ground_isolation_ppm: u32,
    pub mean_pickup_cancellation_ppm: u32,
    pub mean_loop_phase_coherence_ppm: u32,
    pub mean_residual_hum_nv: u32,
    pub mean_choke_cutoff_hz: u32,
    pub ground_loop_merkle_root: [u8; 32],
}

/// Validates whether a Stage 367 cryo ground-loop profile identifier is supported.
#[must_use]
pub const fn is_valid_sncr_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_STAR_POINT_CRYO_GROUND_ISO
            | PROFILE_TRIAX_COMMON_MODE_BALUN
            | PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over isolator nodes.
#[must_use]
pub fn derive_merkle_root_sncr(nodes: &[SncrCryoGroundLoopNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCR-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SncrCryoGroundLoopNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCR");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over isolator means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sncr(
    profile_id: u16,
    epoch: u32,
    evaluated_isolators_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    ground_loop_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCR-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_isolators_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(ground_loop_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sncr(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    ground_loop_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCR-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(ground_loop_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCR_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sncr_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCR_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sncr_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SncrError> {
    if value > max_allowed {
        return Err(SncrError::GroundLoopOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SncrError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SncrDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCR_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCR_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_isolators_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_common_mode_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_ground_isolation_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_pickup_cancellation_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_loop_phase_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_hum_nv.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_choke_cutoff_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ground_loop_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SncrError> {
        if bytes.len() != SNCR_DESCRIPTOR_BYTES {
            return Err(SncrError::InvalidLength {
                expected: SNCR_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_isolators_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_common_mode_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_ground_isolation_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_pickup_cancellation_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_loop_phase_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_hum_nv = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_choke_cutoff_hz = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut ground_loop_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        ground_loop_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_isolators_count,
            mean_common_mode_rejection_db_x100,
            mean_ground_isolation_ppm,
            mean_pickup_cancellation_ppm,
            mean_loop_phase_coherence_ppm,
            mean_residual_hum_nv,
            mean_choke_cutoff_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ground_loop_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 367 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SncrCryoGroundLoopNode]>,
    ) -> Result<Self, SncrError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNCR_MAGIC {
            return Err(SncrError::InvalidMagic(desc.magic));
        }
        if desc.version != SNCR_WIRE_VERSION {
            return Err(SncrError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNCR_DEFAULT_FLAGS {
            return Err(SncrError::InvalidFlags(desc.flags));
        }
        if !is_valid_sncr_profile(desc.profile_id) {
            return Err(SncrError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_isolators_count == 0 {
            return Err(SncrError::EmptyGroundLoopNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNCR_LATENCY_NS {
            return Err(SncrError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNCR_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_isolators_count as usize {
                return Err(SncrError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sncr(nodes);
            if desc.ground_loop_merkle_root != expected_merkle {
                return Err(SncrError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sncr(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_isolators_count,
            [
                desc.mean_common_mode_rejection_db_x100,
                desc.mean_ground_isolation_ppm,
                desc.mean_pickup_cancellation_ppm,
                desc.mean_loop_phase_coherence_ppm,
                desc.mean_residual_hum_nv,
                desc.mean_choke_cutoff_hz,
            ],
            desc.execution_latency_ns,
            &desc.ground_loop_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SncrError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sncr(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.ground_loop_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SncrError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sncr_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SncrError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 367 Common-Mode & Cryo-Ground-Loop Guard.
#[derive(Debug, Clone)]
pub struct SncrCryoGroundLoopEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SncrCryoGroundLoopEngine {
    /// Initializes a new cryo ground-loop guard engine with genesis root `SNCR-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCR-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, ground-loop bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncrCryoGroundLoopNode],
    ) -> Result<SncrValidatedBatch, SncrError> {
        if !is_valid_sncr_profile(profile_id) {
            return Err(SncrError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SncrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SncrError::EmptyGroundLoopNodeSet);
        }

        let mut sum_cmrr: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_pick: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_hum: u64 = 0;
        let mut sum_cut: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sncr_min_bound(
                index,
                "common_mode_rejection_db_x100",
                node.common_mode_rejection_db_x100,
                MIN_SNCR_COMMON_MODE_REJECTION_DB_X100,
                7_000,
            )?;
            check_sncr_min_bound(
                index,
                "ground_isolation_ppm",
                node.ground_isolation_ppm,
                MIN_SNCR_GROUND_ISOLATION_PPM,
                1_000_000,
            )?;
            check_sncr_min_bound(
                index,
                "pickup_cancellation_ppm",
                node.pickup_cancellation_ppm,
                MIN_SNCR_PICKUP_CANCELLATION_PPM,
                1_000_000,
            )?;
            check_sncr_min_bound(
                index,
                "loop_phase_coherence_ppm",
                node.loop_phase_coherence_ppm,
                MIN_SNCR_LOOP_PHASE_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(1..=900).contains(&node.residual_hum_nv) {
                return Err(SncrError::GroundLoopOutOfBounds {
                    index,
                    field: "residual_hum_nv",
                    value: node.residual_hum_nv,
                });
            }
            if !(10..=2_400).contains(&node.choke_cutoff_hz) {
                return Err(SncrError::GroundLoopOutOfBounds {
                    index,
                    field: "choke_cutoff_hz",
                    value: node.choke_cutoff_hz,
                });
            }

            sum_cmrr += u64::from(node.common_mode_rejection_db_x100);
            sum_iso += u64::from(node.ground_isolation_ppm);
            sum_pick += u64::from(node.pickup_cancellation_ppm);
            sum_coh += u64::from(node.loop_phase_coherence_ppm);
            sum_hum += u64::from(node.residual_hum_nv);
            sum_cut += u64::from(node.choke_cutoff_hz);
        }

        let count = nodes.len() as u64;
        Ok(SncrValidatedBatch {
            profile_id,
            epoch,
            evaluated_isolators_count: nodes.len() as u32,
            mean_common_mode_rejection_db_x100: (sum_cmrr / count) as u32,
            mean_ground_isolation_ppm: (sum_iso / count) as u32,
            mean_pickup_cancellation_ppm: (sum_pick / count) as u32,
            mean_loop_phase_coherence_ppm: (sum_coh / count) as u32,
            mean_residual_hum_nv: (sum_hum / count) as u32,
            mean_choke_cutoff_hz: (sum_cut / count) as u32,
            ground_loop_merkle_root: derive_merkle_root_sncr(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SncrDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SncrValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SncrDescriptor, SncrError> {
        if execution_latency_ns > MAX_SNCR_LATENCY_NS {
            return Err(SncrError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCR_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sncr(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_isolators_count,
            [
                batch.mean_common_mode_rejection_db_x100,
                batch.mean_ground_isolation_ppm,
                batch.mean_pickup_cancellation_ppm,
                batch.mean_loop_phase_coherence_ppm,
                batch.mean_residual_hum_nv,
                batch.mean_choke_cutoff_hz,
            ],
            execution_latency_ns,
            &batch.ground_loop_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sncr(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.ground_loop_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SncrDescriptor {
            magic: SNCR_MAGIC,
            version: SNCR_WIRE_VERSION,
            flags: SNCR_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_isolators_count: batch.evaluated_isolators_count,
            mean_common_mode_rejection_db_x100: batch.mean_common_mode_rejection_db_x100,
            mean_ground_isolation_ppm: batch.mean_ground_isolation_ppm,
            mean_pickup_cancellation_ppm: batch.mean_pickup_cancellation_ppm,
            mean_loop_phase_coherence_ppm: batch.mean_loop_phase_coherence_ppm,
            mean_residual_hum_nv: batch.mean_residual_hum_nv,
            mean_choke_cutoff_hz: batch.mean_choke_cutoff_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ground_loop_merkle_root: batch.ground_loop_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sncr_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SncrDescriptor,
        nodes: &[SncrCryoGroundLoopNode],
    ) -> Result<[u8; SNCR_DESCRIPTOR_BYTES], SncrError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SncrError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SncrDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SncrCryoGroundLoopNode],
        execution_latency_ns: u64,
    ) -> Result<(SncrDescriptor, [u8; SNCR_DESCRIPTOR_BYTES]), SncrError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryo ground-loop isolator node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sncr_node(index: u32, epoch: u32) -> SncrCryoGroundLoopNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNCRNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SncrCryoGroundLoopNode {
        isolator_node_id: index + 1,
        common_mode_rejection_db_x100: 4_440 + (index * 51 + epoch * 17) % 1_500,
        ground_isolation_ppm: 998_400 + (index * 17 + epoch * 7) % 1_450,
        pickup_cancellation_ppm: 997_700 + (index * 21 + epoch * 9) % 2_050,
        loop_phase_coherence_ppm: 996_940 + (index * 23 + epoch * 11) % 2_800,
        residual_hum_nv: 52 + (index * 29 + epoch * 13) % 360,
        choke_cutoff_hz: 120 + (index * 65 + epoch * 25) % 980,
        ground_loop_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SncrCryoGroundLoopEngine {
        SncrCryoGroundLoopEngine::new(
            blake3_hash(b"SNCR-UNIT-MAC-KEY"),
            blake3_hash(b"SNCR-UNIT-TX-HGEI"),
            blake3_hash(b"SNCR-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sncr_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SncrDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_STAR_POINT_CRYO_GROUND_ISO,
            PROFILE_TRIAX_COMMON_MODE_BALUN,
            PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SncrCryoGroundLoopNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sncr_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNCR_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 367 SNCR latch must succeed");
            assert_eq!(desc.magic, SNCR_MAGIC);
            assert_eq!(desc.version, SNCR_WIRE_VERSION);
            assert_eq!(desc.flags, SNCR_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SncrDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sncr_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sncr_node(0, 1)]),
            Err(SncrError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[]),
            Err(SncrError::EmptyGroundLoopNodeSet)
        ));

        let mut low_cmrr = vec![make_test_sncr_node(0, 1), make_test_sncr_node(1, 1)];
        low_cmrr[1].common_mode_rejection_db_x100 = MIN_SNCR_COMMON_MODE_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_TRIAX_COMMON_MODE_BALUN, 1, &low_cmrr, 140_000),
            Err(SncrError::ThresholdBelowMinimum {
                index: 1,
                field: "common_mode_rejection_db_x100",
                ..
            })
        ));

        let mut low_pick = vec![make_test_sncr_node(0, 1)];
        low_pick[0].pickup_cancellation_ppm = MIN_SNCR_PICKUP_CANCELLATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE, 1, &low_pick, 140_000),
            Err(SncrError::ThresholdBelowMinimum {
                field: "pickup_cancellation_ppm",
                ..
            })
        ));

        let mut high_hum = vec![make_test_sncr_node(0, 1)];
        high_hum[0].residual_hum_nv = 901;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE, 1, &high_hum, 140_000),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "residual_hum_nv",
                ..
            })
        ));

        let good = vec![make_test_sncr_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_STAR_POINT_CRYO_GROUND_ISO,
                1,
                &good,
                MAX_SNCR_LATENCY_NS + 1
            ),
            Err(SncrError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SncrDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SncrError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sncr_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sncr_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sncr(&single),
            derive_merkle_root_sncr(&single)
        );
        let five: Vec<SncrCryoGroundLoopNode> =
            (0..5).map(|idx| make_test_sncr_node(idx, 3)).collect();
        let eight: Vec<SncrCryoGroundLoopNode> =
            (0..8).map(|idx| make_test_sncr_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sncr(&five);
        let r8 = derive_merkle_root_sncr(&eight);
        assert_ne!(r5, derive_merkle_root_sncr(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sncr(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sncr(&[]),
            blake3_hash(b"SNCR-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sncr_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sncr_node(0, 1);
        n.common_mode_rejection_db_x100 = 7_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "common_mode_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_sncr_node(0, 1);
        n.ground_isolation_ppm = MIN_SNCR_GROUND_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STAR_POINT_CRYO_GROUND_ISO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncrError::ThresholdBelowMinimum {
                field: "ground_isolation_ppm",
                ..
            })
        ));
        n.ground_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "ground_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_sncr_node(0, 1);
        n.pickup_cancellation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "pickup_cancellation_ppm",
                ..
            })
        ));

        let mut n = make_test_sncr_node(0, 1);
        n.loop_phase_coherence_ppm = MIN_SNCR_LOOP_PHASE_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STAR_POINT_CRYO_GROUND_ISO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncrError::ThresholdBelowMinimum {
                field: "loop_phase_coherence_ppm",
                ..
            })
        ));
        n.loop_phase_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "loop_phase_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_sncr_node(0, 1);
        n.residual_hum_nv = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "residual_hum_nv",
                ..
            })
        ));

        let mut n = make_test_sncr_node(0, 1);
        n.choke_cutoff_hz = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_STAR_POINT_CRYO_GROUND_ISO,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "choke_cutoff_hz",
                ..
            })
        ));
        n.choke_cutoff_hz = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_STAR_POINT_CRYO_GROUND_ISO, 1, &[n]),
            Err(SncrError::GroundLoopOutOfBounds {
                field: "choke_cutoff_hz",
                ..
            })
        ));

        let nodes = vec![make_test_sncr_node(0, 1), make_test_sncr_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_TRIAX_COMMON_MODE_BALUN, 1, &nodes, 215_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNCR");
        assert_eq!(wire[4], SNCR_WIRE_VERSION);
        assert_eq!(wire[5], SNCR_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_TRIAX_COMMON_MODE_BALUN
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
            215_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.ground_loop_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SncrDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sncr_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SncrCryoGroundLoopNode {
            isolator_node_id: 1,
            common_mode_rejection_db_x100: MIN_SNCR_COMMON_MODE_REJECTION_DB_X100,
            ground_isolation_ppm: MIN_SNCR_GROUND_ISOLATION_PPM,
            pickup_cancellation_ppm: MIN_SNCR_PICKUP_CANCELLATION_PPM,
            loop_phase_coherence_ppm: MIN_SNCR_LOOP_PHASE_COHERENCE_PPM,
            residual_hum_nv: 1,
            choke_cutoff_hz: 10,
            ground_loop_telemetry_digest: blake3_hash(b"MIN-GROUND-LOOP"),
        };
        let max_node = SncrCryoGroundLoopNode {
            isolator_node_id: 2,
            common_mode_rejection_db_x100: 7_000,
            ground_isolation_ppm: 1_000_000,
            pickup_cancellation_ppm: 1_000_000,
            loop_phase_coherence_ppm: 1_000_000,
            residual_hum_nv: 900,
            choke_cutoff_hz: 2_400,
            ground_loop_telemetry_digest: blake3_hash(b"MAX-GROUND-LOOP"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_BIFILAR_MAGNETIC_PICKUP_CHOKE,
                1,
                &[min_node, max_node],
                MAX_SNCR_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_common_mode_rejection_db_x100, 5_350);
        assert_eq!(desc.mean_ground_isolation_ppm, 998_000);
        assert_eq!(desc.mean_pickup_cancellation_ppm, 997_500);
        assert_eq!(desc.mean_loop_phase_coherence_ppm, 997_000);
        assert_eq!(desc.mean_residual_hum_nv, 450);
        assert_eq!(desc.mean_choke_cutoff_hz, 1_205);
        assert_eq!(desc.execution_latency_ns, MAX_SNCR_LATENCY_NS);
    }
}
