#![forbid(unsafe_code)]

//! Stage 355 (`SNKQ`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Cryo-Switch Matrix & Kinetic-Inductance Readout Demux Engine
//! (`ADR-586`, `CONF-337`, Chapter 339).
//!
//! Enforces sub-kelvin channel demux fidelity, kinetic-inductance tuning precision,
//! adjacent-channel isolation, timing uniformity, kinetic sheet inductance bounds,
//! and `< 10.00 ms` execution latency SLOs over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNKQ-KINETIC-DEMUX-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 355 (`SNKQ`).
pub const SNKQ_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4B, 0x51];
/// Wire protocol version for Stage 355 descriptors.
pub const SNKQ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnkqDescriptor`].
pub const SNKQ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 355 descriptors.
pub const SNKQ_FLAG_DEMUX_LINEARITY_LOCKED: u8 = 0x01;
pub const SNKQ_FLAG_KINETIC_TUNING_ACTIVE: u8 = 0x02;
pub const SNKQ_FLAG_CROSSTALK_GUARDED: u8 = 0x04;
pub const SNKQ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNKQ_DEFAULT_FLAGS: u8 = SNKQ_FLAG_DEMUX_LINEARITY_LOCKED
    | SNKQ_FLAG_KINETIC_TUNING_ACTIVE
    | SNKQ_FLAG_CROSSTALK_GUARDED
    | SNKQ_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic switch matrix & kinetic-inductance demux profiles.
pub const PROFILE_KINETIC_INDUCTANCE_MUX_TREE: u16 = 0x0101;
pub const PROFILE_Y_BRANCH_CURRENT_DEMUX: u16 = 0x0102;
pub const PROFILE_PHASE_CODED_MKID_BANKS: u16 = 0x0103;

/// Maximum permitted kinetic-inductance demux engine execution latency (10.00 ms).
pub const MAX_SNKQ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required demux channel fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNKQ_DEMUX_FIDELITY_PPM: u32 = 995_000;
/// Minimum required kinetic-inductance tuning precision (0.996000 = 996,000 ppm).
pub const MIN_SNKQ_KINETIC_TUNING_PPM: u32 = 996_000;
/// Minimum required adjacent-channel crosstalk isolation (33.00 dB = 3,300 x100).
pub const MIN_SNKQ_CHANNEL_ISOLATION_DB_X100: u32 = 3_300;
/// Minimum required demux timing uniformity (0.994000 = 994,000 ppm).
pub const MIN_SNKQ_TIMING_UNIFORMITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 355 keyed MACs.
pub const SNKQ_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNKQ-KINETIC-DEMUX-V1";

/// Error variants surfaced by Stage 355 kinetic-inductance demux engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnkqError {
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
    EmptyDemuxNodeSet,
    DemuxOutOfBounds {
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

impl fmt::Display for SnkqError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNKQ descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNKQ magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNKQ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNKQ flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNKQ profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNKQ non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyDemuxNodeSet => write!(f, "SNKQ demux node slice must not be empty"),
            Self::DemuxOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNKQ demux node {index} field `{field}` out of bounds: {value}"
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
                    "SNKQ demux node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNKQ latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNKQ demux Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNKQ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNKQ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNKQ keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnkqError {}

/// Single cryogenic kinetic-inductance readout demux telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnkqKineticDemuxNode {
    pub demux_node_id: u32,
    pub demux_channel_fidelity_ppm: u32,
    pub kinetic_inductance_tuning_ppm: u32,
    pub adjacent_channel_isolation_db_x100: u32,
    pub demux_timing_uniformity_ppm: u32,
    pub kinetic_inductance_ph_sq: u32,
    pub channel_spacing_mhz: u32,
    pub demux_telemetry_digest: [u8; 32],
}

impl SnkqKineticDemuxNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNKQLEAF");
        buf[8..12].copy_from_slice(&self.demux_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.demux_channel_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.kinetic_inductance_tuning_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.adjacent_channel_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.demux_timing_uniformity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.kinetic_inductance_ph_sq.to_le_bytes());
        buf[32..36].copy_from_slice(&self.channel_spacing_mhz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.demux_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 355 (`SNKQ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnkqDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_demuxes_count: u32,
    pub mean_demux_channel_fidelity_ppm: u32,
    pub mean_kinetic_inductance_tuning_ppm: u32,
    pub mean_adjacent_channel_isolation_db_x100: u32,
    pub mean_demux_timing_uniformity_ppm: u32,
    pub mean_kinetic_inductance_ph_sq: u32,
    pub mean_channel_spacing_mhz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub demux_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnkqDescriptor>() == SNKQ_DESCRIPTOR_BYTES);

/// Validated kinetic-inductance demux batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnkqValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_demuxes_count: u32,
    pub mean_demux_channel_fidelity_ppm: u32,
    pub mean_kinetic_inductance_tuning_ppm: u32,
    pub mean_adjacent_channel_isolation_db_x100: u32,
    pub mean_demux_timing_uniformity_ppm: u32,
    pub mean_kinetic_inductance_ph_sq: u32,
    pub mean_channel_spacing_mhz: u32,
    pub demux_merkle_root: [u8; 32],
}

/// Validates whether a Stage 355 kinetic-inductance demux profile identifier is supported.
#[must_use]
pub const fn is_valid_snkq_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_KINETIC_INDUCTANCE_MUX_TREE
            | PROFILE_Y_BRANCH_CURRENT_DEMUX
            | PROFILE_PHASE_CODED_MKID_BANKS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over demux nodes.
#[must_use]
pub fn derive_merkle_root_snkq(nodes: &[SnkqKineticDemuxNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNKQ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnkqKineticDemuxNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNKQ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over demux means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snkq(
    profile_id: u16,
    epoch: u32,
    evaluated_demuxes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    demux_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNKQ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_demuxes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(demux_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snkq(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    demux_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNKQ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(demux_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNKQ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snkq_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNKQ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snkq_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnkqError> {
    if value > max_allowed {
        return Err(SnkqError::DemuxOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnkqError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnkqDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNKQ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNKQ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_demuxes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_demux_channel_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_kinetic_inductance_tuning_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_adjacent_channel_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_demux_timing_uniformity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_kinetic_inductance_ph_sq.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_channel_spacing_mhz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.demux_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnkqError> {
        if bytes.len() != SNKQ_DESCRIPTOR_BYTES {
            return Err(SnkqError::InvalidLength {
                expected: SNKQ_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_demuxes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_demux_channel_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_kinetic_inductance_tuning_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_adjacent_channel_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_demux_timing_uniformity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_kinetic_inductance_ph_sq =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_channel_spacing_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut demux_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        demux_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_demuxes_count,
            mean_demux_channel_fidelity_ppm,
            mean_kinetic_inductance_tuning_ppm,
            mean_adjacent_channel_isolation_db_x100,
            mean_demux_timing_uniformity_ppm,
            mean_kinetic_inductance_ph_sq,
            mean_channel_spacing_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            demux_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 355 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnkqKineticDemuxNode]>,
    ) -> Result<Self, SnkqError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNKQ_MAGIC {
            return Err(SnkqError::InvalidMagic(desc.magic));
        }
        if desc.version != SNKQ_WIRE_VERSION {
            return Err(SnkqError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNKQ_DEFAULT_FLAGS {
            return Err(SnkqError::InvalidFlags(desc.flags));
        }
        if !is_valid_snkq_profile(desc.profile_id) {
            return Err(SnkqError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_demuxes_count == 0 {
            return Err(SnkqError::EmptyDemuxNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNKQ_LATENCY_NS {
            return Err(SnkqError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNKQ_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_demuxes_count as usize {
                return Err(SnkqError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snkq(nodes);
            if desc.demux_merkle_root != expected_merkle {
                return Err(SnkqError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snkq(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_demuxes_count,
            [
                desc.mean_demux_channel_fidelity_ppm,
                desc.mean_kinetic_inductance_tuning_ppm,
                desc.mean_adjacent_channel_isolation_db_x100,
                desc.mean_demux_timing_uniformity_ppm,
                desc.mean_kinetic_inductance_ph_sq,
                desc.mean_channel_spacing_mhz,
            ],
            desc.execution_latency_ns,
            &desc.demux_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnkqError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snkq(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.demux_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnkqError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snkq_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnkqError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 355 Cryo-Switch Matrix & Kinetic-Inductance Demux.
#[derive(Debug, Clone)]
pub struct SnkqKineticDemuxEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnkqKineticDemuxEngine {
    /// Initializes a new kinetic-inductance demux engine with genesis root `SNKQ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNKQ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, demux bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnkqKineticDemuxNode],
    ) -> Result<SnkqValidatedBatch, SnkqError> {
        if !is_valid_snkq_profile(profile_id) {
            return Err(SnkqError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnkqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnkqError::EmptyDemuxNodeSet);
        }

        let mut sum_fid: u64 = 0;
        let mut sum_tune: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_unif: u64 = 0;
        let mut sum_ind: u64 = 0;
        let mut sum_sp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snkq_min_bound(
                index,
                "demux_channel_fidelity_ppm",
                node.demux_channel_fidelity_ppm,
                MIN_SNKQ_DEMUX_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snkq_min_bound(
                index,
                "kinetic_inductance_tuning_ppm",
                node.kinetic_inductance_tuning_ppm,
                MIN_SNKQ_KINETIC_TUNING_PPM,
                1_000_000,
            )?;
            check_snkq_min_bound(
                index,
                "adjacent_channel_isolation_db_x100",
                node.adjacent_channel_isolation_db_x100,
                MIN_SNKQ_CHANNEL_ISOLATION_DB_X100,
                6_200,
            )?;
            check_snkq_min_bound(
                index,
                "demux_timing_uniformity_ppm",
                node.demux_timing_uniformity_ppm,
                MIN_SNKQ_TIMING_UNIFORMITY_PPM,
                1_000_000,
            )?;
            if !(5..=1_800).contains(&node.kinetic_inductance_ph_sq) {
                return Err(SnkqError::DemuxOutOfBounds {
                    index,
                    field: "kinetic_inductance_ph_sq",
                    value: node.kinetic_inductance_ph_sq,
                });
            }
            if !(15..=1_400).contains(&node.channel_spacing_mhz) {
                return Err(SnkqError::DemuxOutOfBounds {
                    index,
                    field: "channel_spacing_mhz",
                    value: node.channel_spacing_mhz,
                });
            }

            sum_fid += u64::from(node.demux_channel_fidelity_ppm);
            sum_tune += u64::from(node.kinetic_inductance_tuning_ppm);
            sum_iso += u64::from(node.adjacent_channel_isolation_db_x100);
            sum_unif += u64::from(node.demux_timing_uniformity_ppm);
            sum_ind += u64::from(node.kinetic_inductance_ph_sq);
            sum_sp += u64::from(node.channel_spacing_mhz);
        }

        let count = nodes.len() as u64;
        Ok(SnkqValidatedBatch {
            profile_id,
            epoch,
            evaluated_demuxes_count: nodes.len() as u32,
            mean_demux_channel_fidelity_ppm: (sum_fid / count) as u32,
            mean_kinetic_inductance_tuning_ppm: (sum_tune / count) as u32,
            mean_adjacent_channel_isolation_db_x100: (sum_iso / count) as u32,
            mean_demux_timing_uniformity_ppm: (sum_unif / count) as u32,
            mean_kinetic_inductance_ph_sq: (sum_ind / count) as u32,
            mean_channel_spacing_mhz: (sum_sp / count) as u32,
            demux_merkle_root: derive_merkle_root_snkq(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnkqDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnkqValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnkqDescriptor, SnkqError> {
        if execution_latency_ns > MAX_SNKQ_LATENCY_NS {
            return Err(SnkqError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNKQ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snkq(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_demuxes_count,
            [
                batch.mean_demux_channel_fidelity_ppm,
                batch.mean_kinetic_inductance_tuning_ppm,
                batch.mean_adjacent_channel_isolation_db_x100,
                batch.mean_demux_timing_uniformity_ppm,
                batch.mean_kinetic_inductance_ph_sq,
                batch.mean_channel_spacing_mhz,
            ],
            execution_latency_ns,
            &batch.demux_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snkq(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.demux_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnkqDescriptor {
            magic: SNKQ_MAGIC,
            version: SNKQ_WIRE_VERSION,
            flags: SNKQ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_demuxes_count: batch.evaluated_demuxes_count,
            mean_demux_channel_fidelity_ppm: batch.mean_demux_channel_fidelity_ppm,
            mean_kinetic_inductance_tuning_ppm: batch.mean_kinetic_inductance_tuning_ppm,
            mean_adjacent_channel_isolation_db_x100: batch.mean_adjacent_channel_isolation_db_x100,
            mean_demux_timing_uniformity_ppm: batch.mean_demux_timing_uniformity_ppm,
            mean_kinetic_inductance_ph_sq: batch.mean_kinetic_inductance_ph_sq,
            mean_channel_spacing_mhz: batch.mean_channel_spacing_mhz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            demux_merkle_root: batch.demux_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snkq_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnkqDescriptor,
        nodes: &[SnkqKineticDemuxNode],
    ) -> Result<[u8; SNKQ_DESCRIPTOR_BYTES], SnkqError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnkqError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnkqDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnkqKineticDemuxNode],
        execution_latency_ns: u64,
    ) -> Result<(SnkqDescriptor, [u8; SNKQ_DESCRIPTOR_BYTES]), SnkqError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a kinetic-inductance demux node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snkq_node(index: u32, epoch: u32) -> SnkqKineticDemuxNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNKQNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnkqKineticDemuxNode {
        demux_node_id: index + 1,
        demux_channel_fidelity_ppm: 997_550 + (index * 19 + epoch * 7) % 2_250,
        kinetic_inductance_tuning_ppm: 998_200 + (index * 17 + epoch * 5) % 1_650,
        adjacent_channel_isolation_db_x100: 3_960 + (index * 47 + epoch * 19) % 1_450,
        demux_timing_uniformity_ppm: 996_750 + (index * 23 + epoch * 11) % 3_000,
        kinetic_inductance_ph_sq: 120 + (index * 45 + epoch * 15) % 950,
        channel_spacing_mhz: 110 + (index * 35 + epoch * 15) % 680,
        demux_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnkqKineticDemuxEngine {
        SnkqKineticDemuxEngine::new(
            blake3_hash(b"SNKQ-UNIT-MAC-KEY"),
            blake3_hash(b"SNKQ-UNIT-TX-HGEI"),
            blake3_hash(b"SNKQ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snkq_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnkqDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_KINETIC_INDUCTANCE_MUX_TREE,
            PROFILE_Y_BRANCH_CURRENT_DEMUX,
            PROFILE_PHASE_CODED_MKID_BANKS,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnkqKineticDemuxNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snkq_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNKQ_LATENCY_NS
            } else {
                225_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 355 SNKQ latch must succeed");
            assert_eq!(desc.magic, SNKQ_MAGIC);
            assert_eq!(desc.version, SNKQ_WIRE_VERSION);
            assert_eq!(desc.flags, SNKQ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnkqDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snkq_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snkq_node(0, 1)]),
            Err(SnkqError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[]),
            Err(SnkqError::EmptyDemuxNodeSet)
        ));

        let mut low_fid = vec![make_test_snkq_node(0, 1), make_test_snkq_node(1, 1)];
        low_fid[1].demux_channel_fidelity_ppm = MIN_SNKQ_DEMUX_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_Y_BRANCH_CURRENT_DEMUX, 1, &low_fid, 140_000),
            Err(SnkqError::ThresholdBelowMinimum {
                index: 1,
                field: "demux_channel_fidelity_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snkq_node(0, 1)];
        low_iso[0].adjacent_channel_isolation_db_x100 = MIN_SNKQ_CHANNEL_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PHASE_CODED_MKID_BANKS, 1, &low_iso, 140_000),
            Err(SnkqError::ThresholdBelowMinimum {
                field: "adjacent_channel_isolation_db_x100",
                ..
            })
        ));

        let mut high_sp = vec![make_test_snkq_node(0, 1)];
        high_sp[0].channel_spacing_mhz = 1_401;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PHASE_CODED_MKID_BANKS, 1, &high_sp, 140_000),
            Err(SnkqError::DemuxOutOfBounds {
                field: "channel_spacing_mhz",
                ..
            })
        ));

        let good = vec![make_test_snkq_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_KINETIC_INDUCTANCE_MUX_TREE,
                1,
                &good,
                MAX_SNKQ_LATENCY_NS + 1
            ),
            Err(SnkqError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnkqDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnkqError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snkq_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snkq_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snkq(&single),
            derive_merkle_root_snkq(&single)
        );
        let five: Vec<SnkqKineticDemuxNode> =
            (0..5).map(|idx| make_test_snkq_node(idx, 3)).collect();
        let eight: Vec<SnkqKineticDemuxNode> =
            (0..8).map(|idx| make_test_snkq_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snkq(&five);
        let r8 = derive_merkle_root_snkq(&eight);
        assert_ne!(r5, derive_merkle_root_snkq(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snkq(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snkq(&[]),
            blake3_hash(b"SNKQ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snkq_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snkq_node(0, 1);
        n.demux_channel_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "demux_channel_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snkq_node(0, 1);
        n.kinetic_inductance_tuning_ppm = MIN_SNKQ_KINETIC_TUNING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KINETIC_INDUCTANCE_MUX_TREE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkqError::ThresholdBelowMinimum {
                field: "kinetic_inductance_tuning_ppm",
                ..
            })
        ));
        n.kinetic_inductance_tuning_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "kinetic_inductance_tuning_ppm",
                ..
            })
        ));

        let mut n = make_test_snkq_node(0, 1);
        n.adjacent_channel_isolation_db_x100 = 6_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "adjacent_channel_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snkq_node(0, 1);
        n.demux_timing_uniformity_ppm = MIN_SNKQ_TIMING_UNIFORMITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KINETIC_INDUCTANCE_MUX_TREE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkqError::ThresholdBelowMinimum {
                field: "demux_timing_uniformity_ppm",
                ..
            })
        ));
        n.demux_timing_uniformity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "demux_timing_uniformity_ppm",
                ..
            })
        ));

        let mut n = make_test_snkq_node(0, 1);
        n.kinetic_inductance_ph_sq = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_KINETIC_INDUCTANCE_MUX_TREE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnkqError::DemuxOutOfBounds {
                field: "kinetic_inductance_ph_sq",
                ..
            })
        ));
        n.kinetic_inductance_ph_sq = 1_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "kinetic_inductance_ph_sq",
                ..
            })
        ));

        let mut n = make_test_snkq_node(0, 1);
        n.channel_spacing_mhz = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_KINETIC_INDUCTANCE_MUX_TREE, 1, &[n]),
            Err(SnkqError::DemuxOutOfBounds {
                field: "channel_spacing_mhz",
                ..
            })
        ));

        let nodes = vec![make_test_snkq_node(0, 1), make_test_snkq_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_Y_BRANCH_CURRENT_DEMUX, 1, &nodes, 240_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNKQ");
        assert_eq!(wire[4], SNKQ_WIRE_VERSION);
        assert_eq!(wire[5], SNKQ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_Y_BRANCH_CURRENT_DEMUX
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
        assert_eq!(&wire[112..144], &desc.demux_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnkqDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snkq_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnkqKineticDemuxNode {
            demux_node_id: 1,
            demux_channel_fidelity_ppm: MIN_SNKQ_DEMUX_FIDELITY_PPM,
            kinetic_inductance_tuning_ppm: MIN_SNKQ_KINETIC_TUNING_PPM,
            adjacent_channel_isolation_db_x100: MIN_SNKQ_CHANNEL_ISOLATION_DB_X100,
            demux_timing_uniformity_ppm: MIN_SNKQ_TIMING_UNIFORMITY_PPM,
            kinetic_inductance_ph_sq: 5,
            channel_spacing_mhz: 15,
            demux_telemetry_digest: blake3_hash(b"MIN-DEMUX-NODE"),
        };
        let max_node = SnkqKineticDemuxNode {
            demux_node_id: 2,
            demux_channel_fidelity_ppm: 1_000_000,
            kinetic_inductance_tuning_ppm: 1_000_000,
            adjacent_channel_isolation_db_x100: 6_200,
            demux_timing_uniformity_ppm: 1_000_000,
            kinetic_inductance_ph_sq: 1_800,
            channel_spacing_mhz: 1_400,
            demux_telemetry_digest: blake3_hash(b"MAX-DEMUX-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_PHASE_CODED_MKID_BANKS,
                1,
                &[min_node, max_node],
                MAX_SNKQ_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_demux_channel_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_kinetic_inductance_tuning_ppm, 998_000);
        assert_eq!(desc.mean_adjacent_channel_isolation_db_x100, 4_750);
        assert_eq!(desc.mean_demux_timing_uniformity_ppm, 997_000);
        assert_eq!(desc.mean_kinetic_inductance_ph_sq, 902);
        assert_eq!(desc.mean_channel_spacing_mhz, 707);
        assert_eq!(desc.execution_latency_ns, MAX_SNKQ_LATENCY_NS);
    }
}
