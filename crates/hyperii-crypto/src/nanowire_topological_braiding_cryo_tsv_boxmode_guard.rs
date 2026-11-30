#![forbid(unsafe_code)]

//! Stage 373 (`SNTV`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Through-Silicon Via (`TSV`) Box-Mode Suppression &
//! Ground-Plane Shield Guard Engine (`ADR-604`, `CONF-355`, Chapter 357).
//!
//! Enforces cavity box-mode attenuation, ground-plane stitching fidelity, TSV
//! superconducting continuity, slotline mode isolation, box-mode cutoff frequency and
//! parasitic inductance bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNTV-TSV-BOXMODE-SHIELD-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 373 (`SNTV`).
pub const SNTV_MAGIC: [u8; 4] = [0x53, 0x4E, 0x54, 0x56];
/// Wire protocol version for Stage 373 descriptors.
pub const SNTV_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SntvDescriptor`].
pub const SNTV_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 373 descriptors.
pub const SNTV_FLAG_TSV_FENCE_LOCKED: u8 = 0x01;
pub const SNTV_FLAG_BOXMODE_SUPPRESSED: u8 = 0x02;
pub const SNTV_FLAG_SLOTLINE_ISOLATED: u8 = 0x04;
pub const SNTV_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNTV_DEFAULT_FLAGS: u8 = SNTV_FLAG_TSV_FENCE_LOCKED
    | SNTV_FLAG_BOXMODE_SUPPRESSED
    | SNTV_FLAG_SLOTLINE_ISOLATED
    | SNTV_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Through-Silicon Via (`TSV`) box-mode suppression profiles.
pub const PROFILE_NB_LINED_SILICON_TSV_FENCE: u16 = 0x0101;
pub const PROFILE_INDIUM_BUMP_CAVITY_STITCH: u16 = 0x0102;
pub const PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD: u16 = 0x0103;

/// Maximum permitted TSV box-mode shield guard execution latency (10.00 ms).
pub const MAX_SNTV_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cavity box-mode suppression attenuation (40.00 dB = 4,000 x100).
pub const MIN_SNTV_BOXMODE_SUPPRESSION_DB_X100: u32 = 4_000;
/// Minimum required ground-plane stitching fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNTV_GROUND_STITCHING_PPM: u32 = 996_000;
/// Minimum required TSV superconducting continuity ratio (0.995000 = 995,000 ppm).
pub const MIN_SNTV_TSV_CONTINUITY_PPM: u32 = 995_000;
/// Minimum required parasitic slotline mode isolation (0.994000 = 994,000 ppm).
pub const MIN_SNTV_SLOTLINE_ISOLATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 373 keyed MACs.
pub const SNTV_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNTV-TSV-BOXMODE-SHIELD-V1";

/// Error variants surfaced by Stage 373 TSV box-mode shield guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntvError {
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
    EmptyTsvNodeSet,
    TsvOutOfBounds {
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

impl fmt::Display for SntvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNTV descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNTV magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNTV wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNTV flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNTV profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNTV non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyTsvNodeSet => {
                write!(f, "SNTV TSV box-mode node slice must not be empty")
            }
            Self::TsvOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNTV TSV node {index} field `{field}` out of bounds: {value}"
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
                    "SNTV TSV node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNTV latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNTV TSV Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNTV telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNTV latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNTV keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SntvError {}

/// Single cryogenic Through-Silicon Via (`TSV`) box-mode shield telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntvTsvBoxmodeNode {
    pub tsv_node_id: u32,
    pub boxmode_suppression_db_x100: u32,
    pub ground_plane_stitching_ppm: u32,
    pub tsv_superconducting_continuity_ppm: u32,
    pub slotline_mode_isolation_ppm: u32,
    pub boxmode_cutoff_ghz: u32,
    pub tsv_parasitic_inductance_ph: u32,
    pub tsv_telemetry_digest: [u8; 32],
}

impl SntvTsvBoxmodeNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNTVLEAF");
        buf[8..12].copy_from_slice(&self.tsv_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.boxmode_suppression_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.ground_plane_stitching_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.tsv_superconducting_continuity_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.slotline_mode_isolation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.boxmode_cutoff_ghz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.tsv_parasitic_inductance_ph.to_le_bytes());
        buf[36..68].copy_from_slice(&self.tsv_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 373 (`SNTV`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntvDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_vias_count: u32,
    pub mean_boxmode_suppression_db_x100: u32,
    pub mean_ground_plane_stitching_ppm: u32,
    pub mean_tsv_superconducting_continuity_ppm: u32,
    pub mean_slotline_mode_isolation_ppm: u32,
    pub mean_boxmode_cutoff_ghz: u32,
    pub mean_tsv_parasitic_inductance_ph: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub tsv_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SntvDescriptor>() == SNTV_DESCRIPTOR_BYTES);

/// Validated TSV box-mode shield guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntvValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_vias_count: u32,
    pub mean_boxmode_suppression_db_x100: u32,
    pub mean_ground_plane_stitching_ppm: u32,
    pub mean_tsv_superconducting_continuity_ppm: u32,
    pub mean_slotline_mode_isolation_ppm: u32,
    pub mean_boxmode_cutoff_ghz: u32,
    pub mean_tsv_parasitic_inductance_ph: u32,
    pub tsv_merkle_root: [u8; 32],
}

/// Validates whether a Stage 373 TSV box-mode profile identifier is supported.
#[must_use]
pub const fn is_valid_sntv_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_NB_LINED_SILICON_TSV_FENCE
            | PROFILE_INDIUM_BUMP_CAVITY_STITCH
            | PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over TSV nodes.
#[must_use]
pub fn derive_merkle_root_sntv(nodes: &[SntvTsvBoxmodeNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNTV-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SntvTsvBoxmodeNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNTV");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over TSV box-mode means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sntv(
    profile_id: u16,
    epoch: u32,
    evaluated_vias_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    tsv_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNTV-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_vias_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(tsv_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sntv(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    tsv_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNTV-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(tsv_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNTV_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sntv_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNTV_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sntv_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SntvError> {
    if value > max_allowed {
        return Err(SntvError::TsvOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SntvError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SntvDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNTV_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNTV_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_vias_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_boxmode_suppression_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_ground_plane_stitching_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_tsv_superconducting_continuity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_slotline_mode_isolation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_boxmode_cutoff_ghz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tsv_parasitic_inductance_ph.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.tsv_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SntvError> {
        if bytes.len() != SNTV_DESCRIPTOR_BYTES {
            return Err(SntvError::InvalidLength {
                expected: SNTV_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_vias_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_boxmode_suppression_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_ground_plane_stitching_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_tsv_superconducting_continuity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_slotline_mode_isolation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_boxmode_cutoff_ghz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tsv_parasitic_inductance_ph =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut tsv_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        tsv_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_vias_count,
            mean_boxmode_suppression_db_x100,
            mean_ground_plane_stitching_ppm,
            mean_tsv_superconducting_continuity_ppm,
            mean_slotline_mode_isolation_ppm,
            mean_boxmode_cutoff_ghz,
            mean_tsv_parasitic_inductance_ph,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            tsv_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 373 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SntvTsvBoxmodeNode]>,
    ) -> Result<Self, SntvError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNTV_MAGIC {
            return Err(SntvError::InvalidMagic(desc.magic));
        }
        if desc.version != SNTV_WIRE_VERSION {
            return Err(SntvError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNTV_DEFAULT_FLAGS {
            return Err(SntvError::InvalidFlags(desc.flags));
        }
        if !is_valid_sntv_profile(desc.profile_id) {
            return Err(SntvError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_vias_count == 0 {
            return Err(SntvError::EmptyTsvNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNTV_LATENCY_NS {
            return Err(SntvError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNTV_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_vias_count as usize {
                return Err(SntvError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sntv(nodes);
            if desc.tsv_merkle_root != expected_merkle {
                return Err(SntvError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sntv(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_vias_count,
            [
                desc.mean_boxmode_suppression_db_x100,
                desc.mean_ground_plane_stitching_ppm,
                desc.mean_tsv_superconducting_continuity_ppm,
                desc.mean_slotline_mode_isolation_ppm,
                desc.mean_boxmode_cutoff_ghz,
                desc.mean_tsv_parasitic_inductance_ph,
            ],
            desc.execution_latency_ns,
            &desc.tsv_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SntvError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sntv(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.tsv_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SntvError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sntv_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SntvError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 373 TSV Box-Mode Suppression & Ground Shield Guard.
#[derive(Debug, Clone)]
pub struct SntvTsvBoxmodeGuardEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SntvTsvBoxmodeGuardEngine {
    /// Initializes a new TSV box-mode shield guard engine with genesis root `SNTV-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNTV-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, TSV box-mode bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SntvTsvBoxmodeNode],
    ) -> Result<SntvValidatedBatch, SntvError> {
        if !is_valid_sntv_profile(profile_id) {
            return Err(SntvError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SntvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SntvError::EmptyTsvNodeSet);
        }

        let mut sum_box: u64 = 0;
        let mut sum_stitch: u64 = 0;
        let mut sum_cont: u64 = 0;
        let mut sum_slot: u64 = 0;
        let mut sum_cutoff: u64 = 0;
        let mut sum_ind: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sntv_min_bound(
                index,
                "boxmode_suppression_db_x100",
                node.boxmode_suppression_db_x100,
                MIN_SNTV_BOXMODE_SUPPRESSION_DB_X100,
                8_200,
            )?;
            check_sntv_min_bound(
                index,
                "ground_plane_stitching_ppm",
                node.ground_plane_stitching_ppm,
                MIN_SNTV_GROUND_STITCHING_PPM,
                1_000_000,
            )?;
            check_sntv_min_bound(
                index,
                "tsv_superconducting_continuity_ppm",
                node.tsv_superconducting_continuity_ppm,
                MIN_SNTV_TSV_CONTINUITY_PPM,
                1_000_000,
            )?;
            check_sntv_min_bound(
                index,
                "slotline_mode_isolation_ppm",
                node.slotline_mode_isolation_ppm,
                MIN_SNTV_SLOTLINE_ISOLATION_PPM,
                1_000_000,
            )?;
            if !(5..=250).contains(&node.boxmode_cutoff_ghz) {
                return Err(SntvError::TsvOutOfBounds {
                    index,
                    field: "boxmode_cutoff_ghz",
                    value: node.boxmode_cutoff_ghz,
                });
            }
            if !(1..=180).contains(&node.tsv_parasitic_inductance_ph) {
                return Err(SntvError::TsvOutOfBounds {
                    index,
                    field: "tsv_parasitic_inductance_ph",
                    value: node.tsv_parasitic_inductance_ph,
                });
            }

            sum_box += u64::from(node.boxmode_suppression_db_x100);
            sum_stitch += u64::from(node.ground_plane_stitching_ppm);
            sum_cont += u64::from(node.tsv_superconducting_continuity_ppm);
            sum_slot += u64::from(node.slotline_mode_isolation_ppm);
            sum_cutoff += u64::from(node.boxmode_cutoff_ghz);
            sum_ind += u64::from(node.tsv_parasitic_inductance_ph);
        }

        let count = nodes.len() as u64;
        Ok(SntvValidatedBatch {
            profile_id,
            epoch,
            evaluated_vias_count: nodes.len() as u32,
            mean_boxmode_suppression_db_x100: (sum_box / count) as u32,
            mean_ground_plane_stitching_ppm: (sum_stitch / count) as u32,
            mean_tsv_superconducting_continuity_ppm: (sum_cont / count) as u32,
            mean_slotline_mode_isolation_ppm: (sum_slot / count) as u32,
            mean_boxmode_cutoff_ghz: (sum_cutoff / count) as u32,
            mean_tsv_parasitic_inductance_ph: (sum_ind / count) as u32,
            tsv_merkle_root: derive_merkle_root_sntv(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SntvDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SntvValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SntvDescriptor, SntvError> {
        if execution_latency_ns > MAX_SNTV_LATENCY_NS {
            return Err(SntvError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNTV_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sntv(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_vias_count,
            [
                batch.mean_boxmode_suppression_db_x100,
                batch.mean_ground_plane_stitching_ppm,
                batch.mean_tsv_superconducting_continuity_ppm,
                batch.mean_slotline_mode_isolation_ppm,
                batch.mean_boxmode_cutoff_ghz,
                batch.mean_tsv_parasitic_inductance_ph,
            ],
            execution_latency_ns,
            &batch.tsv_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sntv(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.tsv_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SntvDescriptor {
            magic: SNTV_MAGIC,
            version: SNTV_WIRE_VERSION,
            flags: SNTV_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_vias_count: batch.evaluated_vias_count,
            mean_boxmode_suppression_db_x100: batch.mean_boxmode_suppression_db_x100,
            mean_ground_plane_stitching_ppm: batch.mean_ground_plane_stitching_ppm,
            mean_tsv_superconducting_continuity_ppm: batch.mean_tsv_superconducting_continuity_ppm,
            mean_slotline_mode_isolation_ppm: batch.mean_slotline_mode_isolation_ppm,
            mean_boxmode_cutoff_ghz: batch.mean_boxmode_cutoff_ghz,
            mean_tsv_parasitic_inductance_ph: batch.mean_tsv_parasitic_inductance_ph,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            tsv_merkle_root: batch.tsv_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sntv_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SntvDescriptor,
        nodes: &[SntvTsvBoxmodeNode],
    ) -> Result<[u8; SNTV_DESCRIPTOR_BYTES], SntvError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SntvError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SntvDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SntvTsvBoxmodeNode],
        execution_latency_ns: u64,
    ) -> Result<(SntvDescriptor, [u8; SNTV_DESCRIPTOR_BYTES]), SntvError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic TSV box-mode node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sntv_node(index: u32, epoch: u32) -> SntvTsvBoxmodeNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNTVNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SntvTsvBoxmodeNode {
        tsv_node_id: index + 1,
        boxmode_suppression_db_x100: 4_820 + (index * 59 + epoch * 19) % 1_680,
        ground_plane_stitching_ppm: 998_380 + (index * 23 + epoch * 7) % 1_450,
        tsv_superconducting_continuity_ppm: 997_640 + (index * 19 + epoch * 11) % 2_080,
        slotline_mode_isolation_ppm: 996_880 + (index * 27 + epoch * 13) % 2_820,
        boxmode_cutoff_ghz: 32 + (index * 17 + epoch * 7) % 140,
        tsv_parasitic_inductance_ph: 9 + (index * 11 + epoch * 5) % 95,
        tsv_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SntvTsvBoxmodeGuardEngine {
        SntvTsvBoxmodeGuardEngine::new(
            blake3_hash(b"SNTV-UNIT-MAC-KEY"),
            blake3_hash(b"SNTV-UNIT-TX-HGEI"),
            blake3_hash(b"SNTV-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sntv_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SntvDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_NB_LINED_SILICON_TSV_FENCE,
            PROFILE_INDIUM_BUMP_CAVITY_STITCH,
            PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SntvTsvBoxmodeNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sntv_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNTV_LATENCY_NS
            } else {
                185_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 373 SNTV latch must succeed");
            assert_eq!(desc.magic, SNTV_MAGIC);
            assert_eq!(desc.version, SNTV_WIRE_VERSION);
            assert_eq!(desc.flags, SNTV_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SntvDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sntv_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sntv_node(0, 1)]),
            Err(SntvError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[]),
            Err(SntvError::EmptyTsvNodeSet)
        ));

        let mut low_box = vec![make_test_sntv_node(0, 1), make_test_sntv_node(1, 1)];
        low_box[1].boxmode_suppression_db_x100 = MIN_SNTV_BOXMODE_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_INDIUM_BUMP_CAVITY_STITCH, 1, &low_box, 140_000),
            Err(SntvError::ThresholdBelowMinimum {
                index: 1,
                field: "boxmode_suppression_db_x100",
                ..
            })
        ));

        let mut low_cont = vec![make_test_sntv_node(0, 1)];
        low_cont[0].tsv_superconducting_continuity_ppm = MIN_SNTV_TSV_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD, 1, &low_cont, 140_000),
            Err(SntvError::ThresholdBelowMinimum {
                field: "tsv_superconducting_continuity_ppm",
                ..
            })
        ));

        let mut high_ind = vec![make_test_sntv_node(0, 1)];
        high_ind[0].tsv_parasitic_inductance_ph = 181;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD, 1, &high_ind, 140_000),
            Err(SntvError::TsvOutOfBounds {
                field: "tsv_parasitic_inductance_ph",
                ..
            })
        ));

        let good = vec![make_test_sntv_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_NB_LINED_SILICON_TSV_FENCE,
                1,
                &good,
                MAX_SNTV_LATENCY_NS + 1
            ),
            Err(SntvError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SntvDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SntvError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sntv_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sntv_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sntv(&single),
            derive_merkle_root_sntv(&single)
        );
        let five: Vec<SntvTsvBoxmodeNode> = (0..5).map(|idx| make_test_sntv_node(idx, 3)).collect();
        let eight: Vec<SntvTsvBoxmodeNode> =
            (0..8).map(|idx| make_test_sntv_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sntv(&five);
        let r8 = derive_merkle_root_sntv(&eight);
        assert_ne!(r5, derive_merkle_root_sntv(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sntv(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sntv(&[]),
            blake3_hash(b"SNTV-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sntv_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sntv_node(0, 1);
        n.boxmode_suppression_db_x100 = 8_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "boxmode_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_sntv_node(0, 1);
        n.ground_plane_stitching_ppm = MIN_SNTV_GROUND_STITCHING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_LINED_SILICON_TSV_FENCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntvError::ThresholdBelowMinimum {
                field: "ground_plane_stitching_ppm",
                ..
            })
        ));
        n.ground_plane_stitching_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "ground_plane_stitching_ppm",
                ..
            })
        ));

        let mut n = make_test_sntv_node(0, 1);
        n.tsv_superconducting_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "tsv_superconducting_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_sntv_node(0, 1);
        n.slotline_mode_isolation_ppm = MIN_SNTV_SLOTLINE_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_LINED_SILICON_TSV_FENCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntvError::ThresholdBelowMinimum {
                field: "slotline_mode_isolation_ppm",
                ..
            })
        ));
        n.slotline_mode_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "slotline_mode_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_sntv_node(0, 1);
        n.boxmode_cutoff_ghz = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_LINED_SILICON_TSV_FENCE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntvError::TsvOutOfBounds {
                field: "boxmode_cutoff_ghz",
                ..
            })
        ));
        n.boxmode_cutoff_ghz = 251;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "boxmode_cutoff_ghz",
                ..
            })
        ));

        let mut n = make_test_sntv_node(0, 1);
        n.tsv_parasitic_inductance_ph = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_LINED_SILICON_TSV_FENCE, 1, &[n]),
            Err(SntvError::TsvOutOfBounds {
                field: "tsv_parasitic_inductance_ph",
                ..
            })
        ));

        let nodes = vec![make_test_sntv_node(0, 1), make_test_sntv_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_INDIUM_BUMP_CAVITY_STITCH, 1, &nodes, 205_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNTV");
        assert_eq!(wire[4], SNTV_WIRE_VERSION);
        assert_eq!(wire[5], SNTV_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_INDIUM_BUMP_CAVITY_STITCH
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
            205_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.tsv_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SntvDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sntv_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SntvTsvBoxmodeNode {
            tsv_node_id: 1,
            boxmode_suppression_db_x100: MIN_SNTV_BOXMODE_SUPPRESSION_DB_X100,
            ground_plane_stitching_ppm: MIN_SNTV_GROUND_STITCHING_PPM,
            tsv_superconducting_continuity_ppm: MIN_SNTV_TSV_CONTINUITY_PPM,
            slotline_mode_isolation_ppm: MIN_SNTV_SLOTLINE_ISOLATION_PPM,
            boxmode_cutoff_ghz: 5,
            tsv_parasitic_inductance_ph: 1,
            tsv_telemetry_digest: blake3_hash(b"MIN-TSV"),
        };
        let max_node = SntvTsvBoxmodeNode {
            tsv_node_id: 2,
            boxmode_suppression_db_x100: 8_200,
            ground_plane_stitching_ppm: 1_000_000,
            tsv_superconducting_continuity_ppm: 1_000_000,
            slotline_mode_isolation_ppm: 1_000_000,
            boxmode_cutoff_ghz: 250,
            tsv_parasitic_inductance_ph: 180,
            tsv_telemetry_digest: blake3_hash(b"MAX-TSV"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DUAL_GROUND_VIA_CAGE_SHIELD,
                1,
                &[min_node, max_node],
                MAX_SNTV_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_boxmode_suppression_db_x100, 6_100);
        assert_eq!(desc.mean_ground_plane_stitching_ppm, 998_000);
        assert_eq!(desc.mean_tsv_superconducting_continuity_ppm, 997_500);
        assert_eq!(desc.mean_slotline_mode_isolation_ppm, 997_000);
        assert_eq!(desc.mean_boxmode_cutoff_ghz, 127);
        assert_eq!(desc.mean_tsv_parasitic_inductance_ph, 90);
        assert_eq!(desc.execution_latency_ns, MAX_SNTV_LATENCY_NS);
    }
}
