#![forbid(unsafe_code)]

//! Stage 379 (`SNBM`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Blind-Mate SMPM Coaxial Interposer & Spring-Detent Contact
//! Guard Engine (`ADR-610`, `CONF-361`, Chapter 363).
//!
//! Enforces blind-mate SMPM return loss, spring-detent contact continuity, radial float
//! alignment fidelity, coax outer-shield isolation, axial spring travel and contact
//! resistance bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNBM-BLIND-MATE-SMPM-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 379 (`SNBM`).
pub const SNBM_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x4D];
/// Wire protocol version for Stage 379 descriptors.
pub const SNBM_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnbmDescriptor`].
pub const SNBM_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 379 descriptors.
pub const SNBM_FLAG_SMPM_DETENT_SEATED: u8 = 0x01;
pub const SNBM_FLAG_SPRING_PRELOAD_LOCKED: u8 = 0x02;
pub const SNBM_FLAG_CRYO_CONTACT_THERMALIZED: u8 = 0x04;
pub const SNBM_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNBM_DEFAULT_FLAGS: u8 = SNBM_FLAG_SMPM_DETENT_SEATED
    | SNBM_FLAG_SPRING_PRELOAD_LOCKED
    | SNBM_FLAG_CRYO_CONTACT_THERMALIZED
    | SNBM_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic blind-mate SMPM coaxial interposer profiles.
pub const PROFILE_FULL_DETENT_BULKHEAD_SMPM: u16 = 0x0101;
pub const PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER: u16 = 0x0102;
pub const PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD: u16 = 0x0103;

/// Maximum permitted blind-mate SMPM guard execution latency (10.00 ms).
pub const MAX_SNBM_LATENCY_NS: u64 = 10_000_000;
/// Minimum required mated SMPM return loss (38.00 dB = 3,800 x100).
pub const MIN_SNBM_RETURN_LOSS_DB_X100: u32 = 3_800;
/// Minimum required spring-detent contact continuity (0.995000 = 995,000 ppm).
pub const MIN_SNBM_CONTACT_CONTINUITY_PPM: u32 = 995_000;
/// Minimum required radial float alignment fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNBM_RADIAL_ALIGNMENT_PPM: u32 = 996_000;
/// Minimum required coaxial outer-shield RF isolation (0.994000 = 994,000 ppm).
pub const MIN_SNBM_ISOLATION_COAX_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 379 keyed MACs.
pub const SNBM_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBM-BLIND-MATE-SMPM-V1";

/// Error variants surfaced by Stage 379 blind-mate SMPM guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnbmError {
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
    EmptyInterposerNodeSet,
    InterposerOutOfBounds {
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

impl fmt::Display for SnbmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNBM descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNBM magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNBM wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNBM flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNBM profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNBM non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyInterposerNodeSet => {
                write!(f, "SNBM blind-mate SMPM node slice must not be empty")
            }
            Self::InterposerOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNBM interposer node {index} field `{field}` out of bounds: {value}"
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
                    "SNBM interposer node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNBM latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNBM interposer Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNBM telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNBM latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNBM keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnbmError {}

/// Single cryogenic blind-mate SMPM coaxial interposer telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbmBlindMateSmpmNode {
    pub interposer_node_id: u32,
    pub mated_return_loss_db_x100: u32,
    pub spring_contact_continuity_ppm: u32,
    pub radial_float_alignment_ppm: u32,
    pub coax_shield_isolation_ppm: u32,
    pub axial_spring_float_um: u32,
    pub mated_contact_resistance_uohm: u32,
    pub smpm_telemetry_digest: [u8; 32],
}

impl SnbmBlindMateSmpmNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNBMLEAF");
        buf[8..12].copy_from_slice(&self.interposer_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.mated_return_loss_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.spring_contact_continuity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.radial_float_alignment_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.coax_shield_isolation_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.axial_spring_float_um.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mated_contact_resistance_uohm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.smpm_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 379 (`SNBM`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbmDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_interposers_count: u32,
    pub mean_mated_return_loss_db_x100: u32,
    pub mean_spring_contact_continuity_ppm: u32,
    pub mean_radial_float_alignment_ppm: u32,
    pub mean_coax_shield_isolation_ppm: u32,
    pub mean_axial_spring_float_um: u32,
    pub mean_mated_contact_resistance_uohm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub interposer_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnbmDescriptor>() == SNBM_DESCRIPTOR_BYTES);

/// Validated blind-mate SMPM guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbmValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_interposers_count: u32,
    pub mean_mated_return_loss_db_x100: u32,
    pub mean_spring_contact_continuity_ppm: u32,
    pub mean_radial_float_alignment_ppm: u32,
    pub mean_coax_shield_isolation_ppm: u32,
    pub mean_axial_spring_float_um: u32,
    pub mean_mated_contact_resistance_uohm: u32,
    pub interposer_merkle_root: [u8; 32],
}

/// Validates whether a Stage 379 blind-mate SMPM profile identifier is supported.
#[must_use]
pub const fn is_valid_snbm_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_FULL_DETENT_BULKHEAD_SMPM
            | PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER
            | PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over SMPM interposers.
#[must_use]
pub fn derive_merkle_root_snbm(nodes: &[SnbmBlindMateSmpmNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNBM-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnbmBlindMateSmpmNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNBM");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over blind-mate SMPM means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snbm(
    profile_id: u16,
    epoch: u32,
    evaluated_interposers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    interposer_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNBM-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_interposers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(interposer_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snbm(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    interposer_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNBM-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(interposer_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNBM_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snbm_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNBM_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snbm_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnbmError> {
    if value > max_allowed {
        return Err(SnbmError::InterposerOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnbmError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnbmDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNBM_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNBM_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_interposers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_mated_return_loss_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_spring_contact_continuity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_radial_float_alignment_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_coax_shield_isolation_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_axial_spring_float_um.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_mated_contact_resistance_uohm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.interposer_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnbmError> {
        if bytes.len() != SNBM_DESCRIPTOR_BYTES {
            return Err(SnbmError::InvalidLength {
                expected: SNBM_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_interposers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_mated_return_loss_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_spring_contact_continuity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_radial_float_alignment_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_coax_shield_isolation_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_axial_spring_float_um =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mated_contact_resistance_uohm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut interposer_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        interposer_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_interposers_count,
            mean_mated_return_loss_db_x100,
            mean_spring_contact_continuity_ppm,
            mean_radial_float_alignment_ppm,
            mean_coax_shield_isolation_ppm,
            mean_axial_spring_float_um,
            mean_mated_contact_resistance_uohm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            interposer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 379 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnbmBlindMateSmpmNode]>,
    ) -> Result<Self, SnbmError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNBM_MAGIC {
            return Err(SnbmError::InvalidMagic(desc.magic));
        }
        if desc.version != SNBM_WIRE_VERSION {
            return Err(SnbmError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNBM_DEFAULT_FLAGS {
            return Err(SnbmError::InvalidFlags(desc.flags));
        }
        if !is_valid_snbm_profile(desc.profile_id) {
            return Err(SnbmError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_interposers_count == 0 {
            return Err(SnbmError::EmptyInterposerNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNBM_LATENCY_NS {
            return Err(SnbmError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNBM_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_interposers_count as usize {
                return Err(SnbmError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snbm(nodes);
            if desc.interposer_merkle_root != expected_merkle {
                return Err(SnbmError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snbm(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_interposers_count,
            [
                desc.mean_mated_return_loss_db_x100,
                desc.mean_spring_contact_continuity_ppm,
                desc.mean_radial_float_alignment_ppm,
                desc.mean_coax_shield_isolation_ppm,
                desc.mean_axial_spring_float_um,
                desc.mean_mated_contact_resistance_uohm,
            ],
            desc.execution_latency_ns,
            &desc.interposer_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnbmError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snbm(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.interposer_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnbmError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snbm_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnbmError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 379 Blind-Mate SMPM Coaxial Interposer Guard.
#[derive(Debug, Clone)]
pub struct SnbmBlindMateSmpmEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnbmBlindMateSmpmEngine {
    /// Initializes a new blind-mate SMPM guard engine with genesis root `SNBM-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNBM-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, SMPM bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnbmBlindMateSmpmNode],
    ) -> Result<SnbmValidatedBatch, SnbmError> {
        if !is_valid_snbm_profile(profile_id) {
            return Err(SnbmError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnbmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnbmError::EmptyInterposerNodeSet);
        }

        let mut sum_rl: u64 = 0;
        let mut sum_cont: u64 = 0;
        let mut sum_radial: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_float: u64 = 0;
        let mut sum_res: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snbm_min_bound(
                index,
                "mated_return_loss_db_x100",
                node.mated_return_loss_db_x100,
                MIN_SNBM_RETURN_LOSS_DB_X100,
                7_500,
            )?;
            check_snbm_min_bound(
                index,
                "spring_contact_continuity_ppm",
                node.spring_contact_continuity_ppm,
                MIN_SNBM_CONTACT_CONTINUITY_PPM,
                1_000_000,
            )?;
            check_snbm_min_bound(
                index,
                "radial_float_alignment_ppm",
                node.radial_float_alignment_ppm,
                MIN_SNBM_RADIAL_ALIGNMENT_PPM,
                1_000_000,
            )?;
            check_snbm_min_bound(
                index,
                "coax_shield_isolation_ppm",
                node.coax_shield_isolation_ppm,
                MIN_SNBM_ISOLATION_COAX_PPM,
                1_000_000,
            )?;
            if !(50..=1_400).contains(&node.axial_spring_float_um) {
                return Err(SnbmError::InterposerOutOfBounds {
                    index,
                    field: "axial_spring_float_um",
                    value: node.axial_spring_float_um,
                });
            }
            if !(5..=950).contains(&node.mated_contact_resistance_uohm) {
                return Err(SnbmError::InterposerOutOfBounds {
                    index,
                    field: "mated_contact_resistance_uohm",
                    value: node.mated_contact_resistance_uohm,
                });
            }

            sum_rl += u64::from(node.mated_return_loss_db_x100);
            sum_cont += u64::from(node.spring_contact_continuity_ppm);
            sum_radial += u64::from(node.radial_float_alignment_ppm);
            sum_iso += u64::from(node.coax_shield_isolation_ppm);
            sum_float += u64::from(node.axial_spring_float_um);
            sum_res += u64::from(node.mated_contact_resistance_uohm);
        }

        let count = nodes.len() as u64;
        Ok(SnbmValidatedBatch {
            profile_id,
            epoch,
            evaluated_interposers_count: nodes.len() as u32,
            mean_mated_return_loss_db_x100: (sum_rl / count) as u32,
            mean_spring_contact_continuity_ppm: (sum_cont / count) as u32,
            mean_radial_float_alignment_ppm: (sum_radial / count) as u32,
            mean_coax_shield_isolation_ppm: (sum_iso / count) as u32,
            mean_axial_spring_float_um: (sum_float / count) as u32,
            mean_mated_contact_resistance_uohm: (sum_res / count) as u32,
            interposer_merkle_root: derive_merkle_root_snbm(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnbmDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnbmValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnbmDescriptor, SnbmError> {
        if execution_latency_ns > MAX_SNBM_LATENCY_NS {
            return Err(SnbmError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNBM_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snbm(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_interposers_count,
            [
                batch.mean_mated_return_loss_db_x100,
                batch.mean_spring_contact_continuity_ppm,
                batch.mean_radial_float_alignment_ppm,
                batch.mean_coax_shield_isolation_ppm,
                batch.mean_axial_spring_float_um,
                batch.mean_mated_contact_resistance_uohm,
            ],
            execution_latency_ns,
            &batch.interposer_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snbm(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.interposer_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnbmDescriptor {
            magic: SNBM_MAGIC,
            version: SNBM_WIRE_VERSION,
            flags: SNBM_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_interposers_count: batch.evaluated_interposers_count,
            mean_mated_return_loss_db_x100: batch.mean_mated_return_loss_db_x100,
            mean_spring_contact_continuity_ppm: batch.mean_spring_contact_continuity_ppm,
            mean_radial_float_alignment_ppm: batch.mean_radial_float_alignment_ppm,
            mean_coax_shield_isolation_ppm: batch.mean_coax_shield_isolation_ppm,
            mean_axial_spring_float_um: batch.mean_axial_spring_float_um,
            mean_mated_contact_resistance_uohm: batch.mean_mated_contact_resistance_uohm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            interposer_merkle_root: batch.interposer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snbm_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnbmDescriptor,
        nodes: &[SnbmBlindMateSmpmNode],
    ) -> Result<[u8; SNBM_DESCRIPTOR_BYTES], SnbmError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnbmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnbmDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnbmBlindMateSmpmNode],
        execution_latency_ns: u64,
    ) -> Result<(SnbmDescriptor, [u8; SNBM_DESCRIPTOR_BYTES]), SnbmError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic blind-mate SMPM node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snbm_node(index: u32, epoch: u32) -> SnbmBlindMateSmpmNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNBMNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnbmBlindMateSmpmNode {
        interposer_node_id: index + 1,
        mated_return_loss_db_x100: 4_620 + (index * 53 + epoch * 17) % 1_580,
        spring_contact_continuity_ppm: 997_690 + (index * 21 + epoch * 9) % 2_010,
        radial_float_alignment_ppm: 998_440 + (index * 19 + epoch * 7) % 1_390,
        coax_shield_isolation_ppm: 996_950 + (index * 23 + epoch * 11) % 2_750,
        axial_spring_float_um: 140 + (index * 37 + epoch * 13) % 720,
        mated_contact_resistance_uohm: 45 + (index * 29 + epoch * 11) % 410,
        smpm_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnbmBlindMateSmpmEngine {
        SnbmBlindMateSmpmEngine::new(
            blake3_hash(b"SNBM-UNIT-MAC-KEY"),
            blake3_hash(b"SNBM-UNIT-TX-HGEI"),
            blake3_hash(b"SNBM-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snbm_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnbmDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_FULL_DETENT_BULKHEAD_SMPM,
            PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER,
            PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnbmBlindMateSmpmNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snbm_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNBM_LATENCY_NS
            } else {
                175_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 379 SNBM latch must succeed");
            assert_eq!(desc.magic, SNBM_MAGIC);
            assert_eq!(desc.version, SNBM_WIRE_VERSION);
            assert_eq!(desc.flags, SNBM_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnbmDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snbm_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snbm_node(0, 1)]),
            Err(SnbmError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[]),
            Err(SnbmError::EmptyInterposerNodeSet)
        ));

        let mut low_rl = vec![make_test_snbm_node(0, 1), make_test_snbm_node(1, 1)];
        low_rl[1].mated_return_loss_db_x100 = MIN_SNBM_RETURN_LOSS_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER, 1, &low_rl, 140_000),
            Err(SnbmError::ThresholdBelowMinimum {
                index: 1,
                field: "mated_return_loss_db_x100",
                ..
            })
        ));

        let mut low_rad = vec![make_test_snbm_node(0, 1)];
        low_rad[0].radial_float_alignment_ppm = MIN_SNBM_RADIAL_ALIGNMENT_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD, 1, &low_rad, 140_000),
            Err(SnbmError::ThresholdBelowMinimum {
                field: "radial_float_alignment_ppm",
                ..
            })
        ));

        let mut high_res = vec![make_test_snbm_node(0, 1)];
        high_res[0].mated_contact_resistance_uohm = 951;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD,
                1,
                &high_res,
                140_000
            ),
            Err(SnbmError::InterposerOutOfBounds {
                field: "mated_contact_resistance_uohm",
                ..
            })
        ));

        let good = vec![make_test_snbm_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FULL_DETENT_BULKHEAD_SMPM,
                1,
                &good,
                MAX_SNBM_LATENCY_NS + 1
            ),
            Err(SnbmError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnbmDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnbmError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snbm_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snbm_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snbm(&single),
            derive_merkle_root_snbm(&single)
        );
        let five: Vec<SnbmBlindMateSmpmNode> =
            (0..5).map(|idx| make_test_snbm_node(idx, 3)).collect();
        let eight: Vec<SnbmBlindMateSmpmNode> =
            (0..8).map(|idx| make_test_snbm_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snbm(&five);
        let r8 = derive_merkle_root_snbm(&eight);
        assert_ne!(r5, derive_merkle_root_snbm(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snbm(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snbm(&[]),
            blake3_hash(b"SNBM-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snbm_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snbm_node(0, 1);
        n.mated_return_loss_db_x100 = 7_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "mated_return_loss_db_x100",
                ..
            })
        ));

        let mut n = make_test_snbm_node(0, 1);
        n.spring_contact_continuity_ppm = MIN_SNBM_CONTACT_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FULL_DETENT_BULKHEAD_SMPM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbmError::ThresholdBelowMinimum {
                field: "spring_contact_continuity_ppm",
                ..
            })
        ));
        n.spring_contact_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "spring_contact_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_snbm_node(0, 1);
        n.radial_float_alignment_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "radial_float_alignment_ppm",
                ..
            })
        ));

        let mut n = make_test_snbm_node(0, 1);
        n.coax_shield_isolation_ppm = MIN_SNBM_ISOLATION_COAX_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FULL_DETENT_BULKHEAD_SMPM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbmError::ThresholdBelowMinimum {
                field: "coax_shield_isolation_ppm",
                ..
            })
        ));
        n.coax_shield_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "coax_shield_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_snbm_node(0, 1);
        n.axial_spring_float_um = 49;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_FULL_DETENT_BULKHEAD_SMPM,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbmError::InterposerOutOfBounds {
                field: "axial_spring_float_um",
                ..
            })
        ));
        n.axial_spring_float_um = 1_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "axial_spring_float_um",
                ..
            })
        ));

        let mut n = make_test_snbm_node(0, 1);
        n.mated_contact_resistance_uohm = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_FULL_DETENT_BULKHEAD_SMPM, 1, &[n]),
            Err(SnbmError::InterposerOutOfBounds {
                field: "mated_contact_resistance_uohm",
                ..
            })
        ));

        let nodes = vec![make_test_snbm_node(0, 1), make_test_snbm_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNBM");
        assert_eq!(wire[4], SNBM_WIRE_VERSION);
        assert_eq!(wire[5], SNBM_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SMOOTH_BORE_FLOAT_INTERPOSER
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
        assert_eq!(&wire[112..144], &desc.interposer_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnbmDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snbm_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnbmBlindMateSmpmNode {
            interposer_node_id: 1,
            mated_return_loss_db_x100: MIN_SNBM_RETURN_LOSS_DB_X100,
            spring_contact_continuity_ppm: MIN_SNBM_CONTACT_CONTINUITY_PPM,
            radial_float_alignment_ppm: MIN_SNBM_RADIAL_ALIGNMENT_PPM,
            coax_shield_isolation_ppm: MIN_SNBM_ISOLATION_COAX_PPM,
            axial_spring_float_um: 50,
            mated_contact_resistance_uohm: 5,
            smpm_telemetry_digest: blake3_hash(b"MIN-SMPM"),
        };
        let max_node = SnbmBlindMateSmpmNode {
            interposer_node_id: 2,
            mated_return_loss_db_x100: 7_500,
            spring_contact_continuity_ppm: 1_000_000,
            radial_float_alignment_ppm: 1_000_000,
            coax_shield_isolation_ppm: 1_000_000,
            axial_spring_float_um: 1_400,
            mated_contact_resistance_uohm: 950,
            smpm_telemetry_digest: blake3_hash(b"MAX-SMPM"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_NONMAG_BERYLLIUM_CRYO_BULKHEAD,
                1,
                &[min_node, max_node],
                MAX_SNBM_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_mated_return_loss_db_x100, 5_650);
        assert_eq!(desc.mean_spring_contact_continuity_ppm, 997_500);
        assert_eq!(desc.mean_radial_float_alignment_ppm, 998_000);
        assert_eq!(desc.mean_coax_shield_isolation_ppm, 997_000);
        assert_eq!(desc.mean_axial_spring_float_um, 725);
        assert_eq!(desc.mean_mated_contact_resistance_uohm, 477);
        assert_eq!(desc.execution_latency_ns, MAX_SNBM_LATENCY_NS);
    }
}
