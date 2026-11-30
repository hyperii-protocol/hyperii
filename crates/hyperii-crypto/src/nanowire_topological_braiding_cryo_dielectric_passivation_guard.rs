#![forbid(unsafe_code)]

//! Stage 369 (`SNTL`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Dielectric Loss-Tangent & Surface-Oxide Passivation Guard Engine
//! (`ADR-600`, `CONF-351`, Chapter 353).
//!
//! Enforces two-level-system (TLS) dielectric passivation fidelity, surface-oxide defect
//! suppression, resonator quality-factor margins, coherence stability, loss-tangent ppb
//! and interface-trap density bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNTL-DIELECTRIC-PASSIVATION-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 369 (`SNTL`).
pub const SNTL_MAGIC: [u8; 4] = [0x53, 0x4E, 0x54, 0x4C];
/// Wire protocol version for Stage 369 descriptors.
pub const SNTL_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SntlDescriptor`].
pub const SNTL_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 369 descriptors.
pub const SNTL_FLAG_OXIDE_PASSIVATED: u8 = 0x01;
pub const SNTL_FLAG_LOSS_TANGENT_LOCKED: u8 = 0x02;
pub const SNTL_FLAG_TLS_SATURATION_NULLED: u8 = 0x04;
pub const SNTL_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNTL_DEFAULT_FLAGS: u8 = SNTL_FLAG_OXIDE_PASSIVATED
    | SNTL_FLAG_LOSS_TANGENT_LOCKED
    | SNTL_FLAG_TLS_SATURATION_NULLED
    | SNTL_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic dielectric passivation & loss-tangent guard profiles.
pub const PROFILE_TA_OXIDE_PASSIVATION_TRENCH: u16 = 0x0101;
pub const PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL: u16 = 0x0102;
pub const PROFILE_VACUUM_GAP_CAPACITOR_SHUNT: u16 = 0x0103;

/// Maximum permitted dielectric passivation guard engine execution latency (10.00 ms).
pub const MAX_SNTL_LATENCY_NS: u64 = 10_000_000;
/// Minimum required dielectric passivation efficiency (0.996000 = 996,000 ppm).
pub const MIN_SNTL_DIELECTRIC_PASSIVATION_PPM: u32 = 996_000;
/// Minimum required surface-oxide defect suppression (0.995000 = 995,000 ppm).
pub const MIN_SNTL_OXIDE_DEFECT_SUPPRESSION_PPM: u32 = 995_000;
/// Minimum required resonator quality-factor margin (37.50 dB = 3,750 x100).
pub const MIN_SNTL_RESONATOR_Q_MARGIN_DB_X100: u32 = 3_750;
/// Minimum required multi-qubit dielectric coherence stability (0.994000 = 994,000 ppm).
pub const MIN_SNTL_COHERENCE_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 369 keyed MACs.
pub const SNTL_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNTL-DIELECTRIC-PASSIVATION-V1";

/// Error variants surfaced by Stage 369 dielectric loss-tangent & surface-oxide passivation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntlError {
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
    EmptyDielectricNodeSet,
    DielectricOutOfBounds {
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

impl fmt::Display for SntlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNTL descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNTL magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNTL wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNTL flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNTL profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNTL non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyDielectricNodeSet => {
                write!(f, "SNTL dielectric node slice must not be empty")
            }
            Self::DielectricOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNTL dielectric node {index} field `{field}` out of bounds: {value}"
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
                    "SNTL dielectric node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNTL latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNTL dielectric Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNTL telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNTL latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNTL keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SntlError {}

/// Single cryogenic dielectric loss-tangent & surface-oxide passivation telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntlDielectricNode {
    pub dielectric_node_id: u32,
    pub dielectric_passivation_ppm: u32,
    pub oxide_defect_suppression_ppm: u32,
    pub resonator_q_margin_db_x100: u32,
    pub coherence_stability_ppm: u32,
    pub loss_tangent_ppb: u32,
    pub interface_trap_density_e10: u32,
    pub dielectric_telemetry_digest: [u8; 32],
}

impl SntlDielectricNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNTLLEAF");
        buf[8..12].copy_from_slice(&self.dielectric_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.dielectric_passivation_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.oxide_defect_suppression_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.resonator_q_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.coherence_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.loss_tangent_ppb.to_le_bytes());
        buf[32..36].copy_from_slice(&self.interface_trap_density_e10.to_le_bytes());
        buf[36..68].copy_from_slice(&self.dielectric_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 369 (`SNTL`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntlDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dielectric_passivation_ppm: u32,
    pub mean_oxide_defect_suppression_ppm: u32,
    pub mean_resonator_q_margin_db_x100: u32,
    pub mean_coherence_stability_ppm: u32,
    pub mean_loss_tangent_ppb: u32,
    pub mean_interface_trap_density_e10: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub dielectric_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SntlDescriptor>() == SNTL_DESCRIPTOR_BYTES);

/// Validated dielectric passivation guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntlValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_dielectric_passivation_ppm: u32,
    pub mean_oxide_defect_suppression_ppm: u32,
    pub mean_resonator_q_margin_db_x100: u32,
    pub mean_coherence_stability_ppm: u32,
    pub mean_loss_tangent_ppb: u32,
    pub mean_interface_trap_density_e10: u32,
    pub dielectric_merkle_root: [u8; 32],
}

/// Validates whether a Stage 369 dielectric passivation profile identifier is supported.
#[must_use]
pub const fn is_valid_sntl_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_TA_OXIDE_PASSIVATION_TRENCH
            | PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL
            | PROFILE_VACUUM_GAP_CAPACITOR_SHUNT
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over dielectric nodes.
#[must_use]
pub fn derive_merkle_root_sntl(nodes: &[SntlDielectricNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNTL-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SntlDielectricNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNTL");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over dielectric means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sntl(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    dielectric_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNTL-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(dielectric_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sntl(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    dielectric_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNTL-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(dielectric_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNTL_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sntl_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNTL_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sntl_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SntlError> {
    if value > max_allowed {
        return Err(SntlError::DielectricOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SntlError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SntlDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNTL_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNTL_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_dielectric_passivation_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_oxide_defect_suppression_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_resonator_q_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_coherence_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_loss_tangent_ppb.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_interface_trap_density_e10.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.dielectric_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SntlError> {
        if bytes.len() != SNTL_DESCRIPTOR_BYTES {
            return Err(SntlError::InvalidLength {
                expected: SNTL_DESCRIPTOR_BYTES,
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
        let mean_dielectric_passivation_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_oxide_defect_suppression_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_resonator_q_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_coherence_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_loss_tangent_ppb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_interface_trap_density_e10 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut dielectric_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        dielectric_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_dielectric_passivation_ppm,
            mean_oxide_defect_suppression_ppm,
            mean_resonator_q_margin_db_x100,
            mean_coherence_stability_ppm,
            mean_loss_tangent_ppb,
            mean_interface_trap_density_e10,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            dielectric_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 369 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SntlDielectricNode]>,
    ) -> Result<Self, SntlError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNTL_MAGIC {
            return Err(SntlError::InvalidMagic(desc.magic));
        }
        if desc.version != SNTL_WIRE_VERSION {
            return Err(SntlError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNTL_DEFAULT_FLAGS {
            return Err(SntlError::InvalidFlags(desc.flags));
        }
        if !is_valid_sntl_profile(desc.profile_id) {
            return Err(SntlError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SntlError::EmptyDielectricNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNTL_LATENCY_NS {
            return Err(SntlError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNTL_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SntlError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sntl(nodes);
            if desc.dielectric_merkle_root != expected_merkle {
                return Err(SntlError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sntl(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_dielectric_passivation_ppm,
                desc.mean_oxide_defect_suppression_ppm,
                desc.mean_resonator_q_margin_db_x100,
                desc.mean_coherence_stability_ppm,
                desc.mean_loss_tangent_ppb,
                desc.mean_interface_trap_density_e10,
            ],
            desc.execution_latency_ns,
            &desc.dielectric_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SntlError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sntl(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.dielectric_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SntlError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sntl_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SntlError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 369 Dielectric Loss-Tangent & Surface-Oxide Passivation Guard.
#[derive(Debug, Clone)]
pub struct SntlDielectricPassivationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SntlDielectricPassivationEngine {
    /// Initializes a new dielectric passivation guard engine with genesis root `SNTL-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNTL-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, dielectric bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SntlDielectricNode],
    ) -> Result<SntlValidatedBatch, SntlError> {
        if !is_valid_sntl_profile(profile_id) {
            return Err(SntlError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SntlError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SntlError::EmptyDielectricNodeSet);
        }

        let mut sum_pass: u64 = 0;
        let mut sum_ox: u64 = 0;
        let mut sum_q: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_tan: u64 = 0;
        let mut sum_trap: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sntl_min_bound(
                index,
                "dielectric_passivation_ppm",
                node.dielectric_passivation_ppm,
                MIN_SNTL_DIELECTRIC_PASSIVATION_PPM,
                1_000_000,
            )?;
            check_sntl_min_bound(
                index,
                "oxide_defect_suppression_ppm",
                node.oxide_defect_suppression_ppm,
                MIN_SNTL_OXIDE_DEFECT_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_sntl_min_bound(
                index,
                "resonator_q_margin_db_x100",
                node.resonator_q_margin_db_x100,
                MIN_SNTL_RESONATOR_Q_MARGIN_DB_X100,
                7_200,
            )?;
            check_sntl_min_bound(
                index,
                "coherence_stability_ppm",
                node.coherence_stability_ppm,
                MIN_SNTL_COHERENCE_STABILITY_PPM,
                1_000_000,
            )?;
            if !(1..=850).contains(&node.loss_tangent_ppb) {
                return Err(SntlError::DielectricOutOfBounds {
                    index,
                    field: "loss_tangent_ppb",
                    value: node.loss_tangent_ppb,
                });
            }
            if !(5..=1_600).contains(&node.interface_trap_density_e10) {
                return Err(SntlError::DielectricOutOfBounds {
                    index,
                    field: "interface_trap_density_e10",
                    value: node.interface_trap_density_e10,
                });
            }

            sum_pass += u64::from(node.dielectric_passivation_ppm);
            sum_ox += u64::from(node.oxide_defect_suppression_ppm);
            sum_q += u64::from(node.resonator_q_margin_db_x100);
            sum_coh += u64::from(node.coherence_stability_ppm);
            sum_tan += u64::from(node.loss_tangent_ppb);
            sum_trap += u64::from(node.interface_trap_density_e10);
        }

        let count = nodes.len() as u64;
        Ok(SntlValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_dielectric_passivation_ppm: (sum_pass / count) as u32,
            mean_oxide_defect_suppression_ppm: (sum_ox / count) as u32,
            mean_resonator_q_margin_db_x100: (sum_q / count) as u32,
            mean_coherence_stability_ppm: (sum_coh / count) as u32,
            mean_loss_tangent_ppb: (sum_tan / count) as u32,
            mean_interface_trap_density_e10: (sum_trap / count) as u32,
            dielectric_merkle_root: derive_merkle_root_sntl(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SntlDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SntlValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SntlDescriptor, SntlError> {
        if execution_latency_ns > MAX_SNTL_LATENCY_NS {
            return Err(SntlError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNTL_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sntl(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_dielectric_passivation_ppm,
                batch.mean_oxide_defect_suppression_ppm,
                batch.mean_resonator_q_margin_db_x100,
                batch.mean_coherence_stability_ppm,
                batch.mean_loss_tangent_ppb,
                batch.mean_interface_trap_density_e10,
            ],
            execution_latency_ns,
            &batch.dielectric_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sntl(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.dielectric_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SntlDescriptor {
            magic: SNTL_MAGIC,
            version: SNTL_WIRE_VERSION,
            flags: SNTL_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_dielectric_passivation_ppm: batch.mean_dielectric_passivation_ppm,
            mean_oxide_defect_suppression_ppm: batch.mean_oxide_defect_suppression_ppm,
            mean_resonator_q_margin_db_x100: batch.mean_resonator_q_margin_db_x100,
            mean_coherence_stability_ppm: batch.mean_coherence_stability_ppm,
            mean_loss_tangent_ppb: batch.mean_loss_tangent_ppb,
            mean_interface_trap_density_e10: batch.mean_interface_trap_density_e10,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            dielectric_merkle_root: batch.dielectric_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sntl_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SntlDescriptor,
        nodes: &[SntlDielectricNode],
    ) -> Result<[u8; SNTL_DESCRIPTOR_BYTES], SntlError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SntlError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SntlDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SntlDielectricNode],
        execution_latency_ns: u64,
    ) -> Result<(SntlDescriptor, [u8; SNTL_DESCRIPTOR_BYTES]), SntlError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic dielectric passivation node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sntl_node(index: u32, epoch: u32) -> SntlDielectricNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNTLNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SntlDielectricNode {
        dielectric_node_id: index + 1,
        dielectric_passivation_ppm: 998_420 + (index * 19 + epoch * 7) % 1_420,
        oxide_defect_suppression_ppm: 997_680 + (index * 23 + epoch * 9) % 2_050,
        resonator_q_margin_db_x100: 4_520 + (index * 53 + epoch * 17) % 1_450,
        coherence_stability_ppm: 996_920 + (index * 21 + epoch * 11) % 2_820,
        loss_tangent_ppb: 42 + (index * 31 + epoch * 13) % 340,
        interface_trap_density_e10: 75 + (index * 47 + epoch * 19) % 680,
        dielectric_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SntlDielectricPassivationEngine {
        SntlDielectricPassivationEngine::new(
            blake3_hash(b"SNTL-UNIT-MAC-KEY"),
            blake3_hash(b"SNTL-UNIT-TX-HGEI"),
            blake3_hash(b"SNTL-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sntl_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SntlDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_TA_OXIDE_PASSIVATION_TRENCH,
            PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL,
            PROFILE_VACUUM_GAP_CAPACITOR_SHUNT,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SntlDielectricNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sntl_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNTL_LATENCY_NS
            } else {
                195_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 369 SNTL latch must succeed");
            assert_eq!(desc.magic, SNTL_MAGIC);
            assert_eq!(desc.version, SNTL_WIRE_VERSION);
            assert_eq!(desc.flags, SNTL_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SntlDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sntl_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sntl_node(0, 1)]),
            Err(SntlError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[]),
            Err(SntlError::EmptyDielectricNodeSet)
        ));

        let mut low_pass = vec![make_test_sntl_node(0, 1), make_test_sntl_node(1, 1)];
        low_pass[1].dielectric_passivation_ppm = MIN_SNTL_DIELECTRIC_PASSIVATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL, 1, &low_pass, 140_000),
            Err(SntlError::ThresholdBelowMinimum {
                index: 1,
                field: "dielectric_passivation_ppm",
                ..
            })
        ));

        let mut low_q = vec![make_test_sntl_node(0, 1)];
        low_q[0].resonator_q_margin_db_x100 = MIN_SNTL_RESONATOR_Q_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_VACUUM_GAP_CAPACITOR_SHUNT, 1, &low_q, 140_000),
            Err(SntlError::ThresholdBelowMinimum {
                field: "resonator_q_margin_db_x100",
                ..
            })
        ));

        let mut high_tan = vec![make_test_sntl_node(0, 1)];
        high_tan[0].loss_tangent_ppb = 851;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_VACUUM_GAP_CAPACITOR_SHUNT, 1, &high_tan, 140_000),
            Err(SntlError::DielectricOutOfBounds {
                field: "loss_tangent_ppb",
                ..
            })
        ));

        let good = vec![make_test_sntl_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TA_OXIDE_PASSIVATION_TRENCH,
                1,
                &good,
                MAX_SNTL_LATENCY_NS + 1
            ),
            Err(SntlError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SntlDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SntlError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sntl_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sntl_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sntl(&single),
            derive_merkle_root_sntl(&single)
        );
        let five: Vec<SntlDielectricNode> = (0..5).map(|idx| make_test_sntl_node(idx, 3)).collect();
        let eight: Vec<SntlDielectricNode> =
            (0..8).map(|idx| make_test_sntl_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sntl(&five);
        let r8 = derive_merkle_root_sntl(&eight);
        assert_ne!(r5, derive_merkle_root_sntl(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sntl(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sntl(&[]),
            blake3_hash(b"SNTL-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sntl_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sntl_node(0, 1);
        n.dielectric_passivation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "dielectric_passivation_ppm",
                ..
            })
        ));

        let mut n = make_test_sntl_node(0, 1);
        n.oxide_defect_suppression_ppm = MIN_SNTL_OXIDE_DEFECT_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TA_OXIDE_PASSIVATION_TRENCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntlError::ThresholdBelowMinimum {
                field: "oxide_defect_suppression_ppm",
                ..
            })
        ));
        n.oxide_defect_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "oxide_defect_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_sntl_node(0, 1);
        n.resonator_q_margin_db_x100 = 7_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "resonator_q_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_sntl_node(0, 1);
        n.coherence_stability_ppm = MIN_SNTL_COHERENCE_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TA_OXIDE_PASSIVATION_TRENCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntlError::ThresholdBelowMinimum {
                field: "coherence_stability_ppm",
                ..
            })
        ));
        n.coherence_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "coherence_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sntl_node(0, 1);
        n.loss_tangent_ppb = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "loss_tangent_ppb",
                ..
            })
        ));

        let mut n = make_test_sntl_node(0, 1);
        n.interface_trap_density_e10 = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TA_OXIDE_PASSIVATION_TRENCH,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntlError::DielectricOutOfBounds {
                field: "interface_trap_density_e10",
                ..
            })
        ));
        n.interface_trap_density_e10 = 1_601;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TA_OXIDE_PASSIVATION_TRENCH, 1, &[n]),
            Err(SntlError::DielectricOutOfBounds {
                field: "interface_trap_density_e10",
                ..
            })
        ));

        let nodes = vec![make_test_sntl_node(0, 1), make_test_sntl_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL, 1, &nodes, 205_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNTL");
        assert_eq!(wire[4], SNTL_WIRE_VERSION);
        assert_eq!(wire[5], SNTL_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SAPPHIRE_SUBSTRATE_ANNEAL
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
        assert_eq!(&wire[112..144], &desc.dielectric_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SntlDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sntl_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SntlDielectricNode {
            dielectric_node_id: 1,
            dielectric_passivation_ppm: MIN_SNTL_DIELECTRIC_PASSIVATION_PPM,
            oxide_defect_suppression_ppm: MIN_SNTL_OXIDE_DEFECT_SUPPRESSION_PPM,
            resonator_q_margin_db_x100: MIN_SNTL_RESONATOR_Q_MARGIN_DB_X100,
            coherence_stability_ppm: MIN_SNTL_COHERENCE_STABILITY_PPM,
            loss_tangent_ppb: 1,
            interface_trap_density_e10: 5,
            dielectric_telemetry_digest: blake3_hash(b"MIN-DIELECTRIC"),
        };
        let max_node = SntlDielectricNode {
            dielectric_node_id: 2,
            dielectric_passivation_ppm: 1_000_000,
            oxide_defect_suppression_ppm: 1_000_000,
            resonator_q_margin_db_x100: 7_200,
            coherence_stability_ppm: 1_000_000,
            loss_tangent_ppb: 850,
            interface_trap_density_e10: 1_600,
            dielectric_telemetry_digest: blake3_hash(b"MAX-DIELECTRIC"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_VACUUM_GAP_CAPACITOR_SHUNT,
                1,
                &[min_node, max_node],
                MAX_SNTL_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_dielectric_passivation_ppm, 998_000);
        assert_eq!(desc.mean_oxide_defect_suppression_ppm, 997_500);
        assert_eq!(desc.mean_resonator_q_margin_db_x100, 5_475);
        assert_eq!(desc.mean_coherence_stability_ppm, 997_000);
        assert_eq!(desc.mean_loss_tangent_ppb, 425);
        assert_eq!(desc.mean_interface_trap_density_e10, 802);
        assert_eq!(desc.execution_latency_ns, MAX_SNTL_LATENCY_NS);
    }
}
