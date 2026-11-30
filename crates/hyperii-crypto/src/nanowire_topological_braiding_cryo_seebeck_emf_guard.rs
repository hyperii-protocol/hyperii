#![forbid(unsafe_code)]

//! Stage 387 (`SNSE`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Phosphor-Bronze Ribbon Loom & Seebeck Thermoelectric-EMF
//! Nulling Guard Engine (`ADR-618`, `CONF-369`, Chapter 371).
//!
//! Enforces Seebeck thermoelectric-EMF rejection, isothermal sapphire anchor fidelity,
//! DC bias zero-trim accuracy, polarity-reversal chopper symmetry, residual
//! thermoelectric voltage and junction delta-T bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated under `HYPERII-V3-SNSE-SEEBECK-EMF-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 387 (`SNSE`).
pub const SNSE_MAGIC: [u8; 4] = [0x53, 0x4E, 0x53, 0x45];
/// Wire protocol version for Stage 387 descriptors.
pub const SNSE_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnseDescriptor`].
pub const SNSE_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 387 descriptors.
pub const SNSE_FLAG_SEEBECK_EMF_NULLED: u8 = 0x01;
pub const SNSE_FLAG_REVERSAL_CHOPPED: u8 = 0x02;
pub const SNSE_FLAG_ISOTHERMAL_ANCHOR_LOCKED: u8 = 0x04;
pub const SNSE_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNSE_DEFAULT_FLAGS: u8 = SNSE_FLAG_SEEBECK_EMF_NULLED
    | SNSE_FLAG_REVERSAL_CHOPPED
    | SNSE_FLAG_ISOTHERMAL_ANCHOR_LOCKED
    | SNSE_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Seebeck thermoelectric-EMF nulling profiles.
pub const PROFILE_CURRENT_REVERSAL_CHOPPER_NULL: u16 = 0x0101;
pub const PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT: u16 = 0x0102;
pub const PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR: u16 = 0x0103;

/// Maximum permitted Seebeck EMF guard execution latency (10.00 ms).
pub const MAX_SNSE_LATENCY_NS: u64 = 10_000_000;
/// Minimum required Seebeck EMF rejection (39.00 dB = 3,900 x100).
pub const MIN_SNSE_SEEBECK_EMF_REJECTION_DB_X100: u32 = 3_900;
/// Minimum required isothermal anchor fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNSE_ISOTHERMAL_ANCHOR_FIDELITY_PPM: u32 = 996_000;
/// Minimum required DC bias zero-trim accuracy (0.995000 = 995,000 ppm).
pub const MIN_SNSE_BIAS_ZERO_TRIM_ACCURACY_PPM: u32 = 995_000;
/// Minimum required reversal chopper symmetry (0.994000 = 994,000 ppm).
pub const MIN_SNSE_CHOPPER_SYMMETRY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 387 keyed MACs.
pub const SNSE_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNSE-SEEBECK-EMF-V1";

/// Error variants surfaced by Stage 387 Seebeck thermoelectric-EMF guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnseError {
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
    EmptyLoomNodeSet,
    LoomOutOfBounds {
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

impl fmt::Display for SnseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNSE descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNSE magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNSE wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNSE flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNSE profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNSE non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyLoomNodeSet => {
                write!(f, "SNSE Seebeck EMF loom node slice must not be empty")
            }
            Self::LoomOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNSE loom node {index} field `{field}` out of bounds: {value}"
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
                    "SNSE loom node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNSE latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNSE ribbon-loom Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNSE telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNSE latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNSE keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnseError {}

/// Single cryogenic Seebeck thermoelectric-EMF & ribbon-loom telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnseSeebeckEmfNode {
    pub loom_node_id: u32,
    pub seebeck_emf_rejection_db_x100: u32,
    pub isothermal_anchor_fidelity_ppm: u32,
    pub bias_zero_trim_accuracy_ppm: u32,
    pub chopper_symmetry_ppm: u32,
    pub residual_thermoelectric_nv: u32,
    pub junction_delta_temp_mk: u32,
    pub seebeck_telemetry_digest: [u8; 32],
}

impl SnseSeebeckEmfNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNSELEAF");
        buf[8..12].copy_from_slice(&self.loom_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.seebeck_emf_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.isothermal_anchor_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.bias_zero_trim_accuracy_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.chopper_symmetry_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_thermoelectric_nv.to_le_bytes());
        buf[32..36].copy_from_slice(&self.junction_delta_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.seebeck_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 387 (`SNSE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnseDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_looms_count: u32,
    pub mean_seebeck_emf_rejection_db_x100: u32,
    pub mean_isothermal_anchor_fidelity_ppm: u32,
    pub mean_bias_zero_trim_accuracy_ppm: u32,
    pub mean_chopper_symmetry_ppm: u32,
    pub mean_residual_thermoelectric_nv: u32,
    pub mean_junction_delta_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub loom_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnseDescriptor>() == SNSE_DESCRIPTOR_BYTES);

/// Validated Seebeck thermoelectric-EMF batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnseValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_looms_count: u32,
    pub mean_seebeck_emf_rejection_db_x100: u32,
    pub mean_isothermal_anchor_fidelity_ppm: u32,
    pub mean_bias_zero_trim_accuracy_ppm: u32,
    pub mean_chopper_symmetry_ppm: u32,
    pub mean_residual_thermoelectric_nv: u32,
    pub mean_junction_delta_temp_mk: u32,
    pub loom_merkle_root: [u8; 32],
}

/// Validates whether a Stage 387 Seebeck EMF profile identifier is supported.
#[must_use]
pub const fn is_valid_snse_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_CURRENT_REVERSAL_CHOPPER_NULL
            | PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT
            | PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over ribbon-loom nodes.
#[must_use]
pub fn derive_merkle_root_snse(nodes: &[SnseSeebeckEmfNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNSE-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnseSeebeckEmfNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNSE");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over ribbon-loom means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snse(
    profile_id: u16,
    epoch: u32,
    evaluated_looms_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    loom_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNSE-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_looms_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(loom_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snse(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    loom_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNSE-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(loom_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNSE_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snse_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNSE_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snse_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnseError> {
    if value > max_allowed {
        return Err(SnseError::LoomOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnseError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnseDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNSE_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNSE_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_looms_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_seebeck_emf_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_isothermal_anchor_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_bias_zero_trim_accuracy_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_chopper_symmetry_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_thermoelectric_nv.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_junction_delta_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.loom_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnseError> {
        if bytes.len() != SNSE_DESCRIPTOR_BYTES {
            return Err(SnseError::InvalidLength {
                expected: SNSE_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_looms_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_seebeck_emf_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_isothermal_anchor_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_bias_zero_trim_accuracy_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_chopper_symmetry_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_thermoelectric_nv =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_junction_delta_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut loom_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        loom_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_looms_count,
            mean_seebeck_emf_rejection_db_x100,
            mean_isothermal_anchor_fidelity_ppm,
            mean_bias_zero_trim_accuracy_ppm,
            mean_chopper_symmetry_ppm,
            mean_residual_thermoelectric_nv,
            mean_junction_delta_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            loom_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 387 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnseSeebeckEmfNode]>,
    ) -> Result<Self, SnseError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNSE_MAGIC {
            return Err(SnseError::InvalidMagic(desc.magic));
        }
        if desc.version != SNSE_WIRE_VERSION {
            return Err(SnseError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNSE_DEFAULT_FLAGS {
            return Err(SnseError::InvalidFlags(desc.flags));
        }
        if !is_valid_snse_profile(desc.profile_id) {
            return Err(SnseError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_looms_count == 0 {
            return Err(SnseError::EmptyLoomNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNSE_LATENCY_NS {
            return Err(SnseError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNSE_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_looms_count as usize {
                return Err(SnseError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snse(nodes);
            if desc.loom_merkle_root != expected_merkle {
                return Err(SnseError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snse(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_looms_count,
            [
                desc.mean_seebeck_emf_rejection_db_x100,
                desc.mean_isothermal_anchor_fidelity_ppm,
                desc.mean_bias_zero_trim_accuracy_ppm,
                desc.mean_chopper_symmetry_ppm,
                desc.mean_residual_thermoelectric_nv,
                desc.mean_junction_delta_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.loom_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnseError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snse(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.loom_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnseError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snse_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnseError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 387 Seebeck Thermoelectric-EMF Nulling Guard.
#[derive(Debug, Clone)]
pub struct SnseSeebeckEmfEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnseSeebeckEmfEngine {
    /// Initializes a new Seebeck EMF guard engine with genesis root `SNSE-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNSE-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, ribbon-loom bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnseSeebeckEmfNode],
    ) -> Result<SnseValidatedBatch, SnseError> {
        if !is_valid_snse_profile(profile_id) {
            return Err(SnseError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnseError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnseError::EmptyLoomNodeSet);
        }

        let mut sum_rej: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_trim: u64 = 0;
        let mut sum_chop: u64 = 0;
        let mut sum_emf_nv: u64 = 0;
        let mut sum_dt: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snse_min_bound(
                index,
                "seebeck_emf_rejection_db_x100",
                node.seebeck_emf_rejection_db_x100,
                MIN_SNSE_SEEBECK_EMF_REJECTION_DB_X100,
                7_800,
            )?;
            check_snse_min_bound(
                index,
                "isothermal_anchor_fidelity_ppm",
                node.isothermal_anchor_fidelity_ppm,
                MIN_SNSE_ISOTHERMAL_ANCHOR_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snse_min_bound(
                index,
                "bias_zero_trim_accuracy_ppm",
                node.bias_zero_trim_accuracy_ppm,
                MIN_SNSE_BIAS_ZERO_TRIM_ACCURACY_PPM,
                1_000_000,
            )?;
            check_snse_min_bound(
                index,
                "chopper_symmetry_ppm",
                node.chopper_symmetry_ppm,
                MIN_SNSE_CHOPPER_SYMMETRY_PPM,
                1_000_000,
            )?;
            if !(5..=420).contains(&node.residual_thermoelectric_nv) {
                return Err(SnseError::LoomOutOfBounds {
                    index,
                    field: "residual_thermoelectric_nv",
                    value: node.residual_thermoelectric_nv,
                });
            }
            if !(2..=180).contains(&node.junction_delta_temp_mk) {
                return Err(SnseError::LoomOutOfBounds {
                    index,
                    field: "junction_delta_temp_mk",
                    value: node.junction_delta_temp_mk,
                });
            }

            sum_rej += u64::from(node.seebeck_emf_rejection_db_x100);
            sum_iso += u64::from(node.isothermal_anchor_fidelity_ppm);
            sum_trim += u64::from(node.bias_zero_trim_accuracy_ppm);
            sum_chop += u64::from(node.chopper_symmetry_ppm);
            sum_emf_nv += u64::from(node.residual_thermoelectric_nv);
            sum_dt += u64::from(node.junction_delta_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnseValidatedBatch {
            profile_id,
            epoch,
            evaluated_looms_count: nodes.len() as u32,
            mean_seebeck_emf_rejection_db_x100: (sum_rej / count) as u32,
            mean_isothermal_anchor_fidelity_ppm: (sum_iso / count) as u32,
            mean_bias_zero_trim_accuracy_ppm: (sum_trim / count) as u32,
            mean_chopper_symmetry_ppm: (sum_chop / count) as u32,
            mean_residual_thermoelectric_nv: (sum_emf_nv / count) as u32,
            mean_junction_delta_temp_mk: (sum_dt / count) as u32,
            loom_merkle_root: derive_merkle_root_snse(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnseDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnseValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnseDescriptor, SnseError> {
        if execution_latency_ns > MAX_SNSE_LATENCY_NS {
            return Err(SnseError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNSE_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snse(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_looms_count,
            [
                batch.mean_seebeck_emf_rejection_db_x100,
                batch.mean_isothermal_anchor_fidelity_ppm,
                batch.mean_bias_zero_trim_accuracy_ppm,
                batch.mean_chopper_symmetry_ppm,
                batch.mean_residual_thermoelectric_nv,
                batch.mean_junction_delta_temp_mk,
            ],
            execution_latency_ns,
            &batch.loom_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snse(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.loom_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnseDescriptor {
            magic: SNSE_MAGIC,
            version: SNSE_WIRE_VERSION,
            flags: SNSE_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_looms_count: batch.evaluated_looms_count,
            mean_seebeck_emf_rejection_db_x100: batch.mean_seebeck_emf_rejection_db_x100,
            mean_isothermal_anchor_fidelity_ppm: batch.mean_isothermal_anchor_fidelity_ppm,
            mean_bias_zero_trim_accuracy_ppm: batch.mean_bias_zero_trim_accuracy_ppm,
            mean_chopper_symmetry_ppm: batch.mean_chopper_symmetry_ppm,
            mean_residual_thermoelectric_nv: batch.mean_residual_thermoelectric_nv,
            mean_junction_delta_temp_mk: batch.mean_junction_delta_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            loom_merkle_root: batch.loom_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snse_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnseDescriptor,
        nodes: &[SnseSeebeckEmfNode],
    ) -> Result<[u8; SNSE_DESCRIPTOR_BYTES], SnseError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnseError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnseDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnseSeebeckEmfNode],
        execution_latency_ns: u64,
    ) -> Result<(SnseDescriptor, [u8; SNSE_DESCRIPTOR_BYTES]), SnseError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic Seebeck EMF ribbon-loom node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snse_node(index: u32, epoch: u32) -> SnseSeebeckEmfNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNSENODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnseSeebeckEmfNode {
        loom_node_id: index + 1,
        seebeck_emf_rejection_db_x100: 4_820 + (index * 53 + epoch * 17) % 1_650,
        isothermal_anchor_fidelity_ppm: 998_420 + (index * 19 + epoch * 7) % 1_380,
        bias_zero_trim_accuracy_ppm: 997_710 + (index * 21 + epoch * 9) % 1_990,
        chopper_symmetry_ppm: 996_980 + (index * 23 + epoch * 11) % 2_720,
        residual_thermoelectric_nv: 14 + (index * 13 + epoch * 7) % 190,
        junction_delta_temp_mk: 6 + (index * 7 + epoch * 3) % 72,
        seebeck_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnseSeebeckEmfEngine {
        SnseSeebeckEmfEngine::new(
            blake3_hash(b"SNSE-UNIT-MAC-KEY"),
            blake3_hash(b"SNSE-UNIT-TX-HGEI"),
            blake3_hash(b"SNSE-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snse_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnseDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_CURRENT_REVERSAL_CHOPPER_NULL,
            PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT,
            PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnseSeebeckEmfNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snse_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNSE_LATENCY_NS
            } else {
                175_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 387 SNSE latch must succeed");
            assert_eq!(desc.magic, SNSE_MAGIC);
            assert_eq!(desc.version, SNSE_WIRE_VERSION);
            assert_eq!(desc.flags, SNSE_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnseDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snse_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snse_node(0, 1)]),
            Err(SnseError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[]),
            Err(SnseError::EmptyLoomNodeSet)
        ));

        let mut low_rej = vec![make_test_snse_node(0, 1), make_test_snse_node(1, 1)];
        low_rej[1].seebeck_emf_rejection_db_x100 = MIN_SNSE_SEEBECK_EMF_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT,
                1,
                &low_rej,
                140_000
            ),
            Err(SnseError::ThresholdBelowMinimum {
                index: 1,
                field: "seebeck_emf_rejection_db_x100",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snse_node(0, 1)];
        low_iso[0].isothermal_anchor_fidelity_ppm = MIN_SNSE_ISOTHERMAL_ANCHOR_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR, 1, &low_iso, 140_000),
            Err(SnseError::ThresholdBelowMinimum {
                field: "isothermal_anchor_fidelity_ppm",
                ..
            })
        ));

        let mut high_dt = vec![make_test_snse_node(0, 1)];
        high_dt[0].junction_delta_temp_mk = 181;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR, 1, &high_dt, 140_000),
            Err(SnseError::LoomOutOfBounds {
                field: "junction_delta_temp_mk",
                ..
            })
        ));

        let good = vec![make_test_snse_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CURRENT_REVERSAL_CHOPPER_NULL,
                1,
                &good,
                MAX_SNSE_LATENCY_NS + 1
            ),
            Err(SnseError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnseDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnseError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snse_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snse_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snse(&single),
            derive_merkle_root_snse(&single)
        );
        let five: Vec<SnseSeebeckEmfNode> = (0..5).map(|idx| make_test_snse_node(idx, 3)).collect();
        let eight: Vec<SnseSeebeckEmfNode> =
            (0..8).map(|idx| make_test_snse_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snse(&five);
        let r8 = derive_merkle_root_snse(&eight);
        assert_ne!(r5, derive_merkle_root_snse(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snse(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snse(&[]),
            blake3_hash(b"SNSE-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snse_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snse_node(0, 1);
        n.seebeck_emf_rejection_db_x100 = 7_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "seebeck_emf_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_snse_node(0, 1);
        n.isothermal_anchor_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "isothermal_anchor_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snse_node(0, 1);
        n.bias_zero_trim_accuracy_ppm = MIN_SNSE_BIAS_ZERO_TRIM_ACCURACY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CURRENT_REVERSAL_CHOPPER_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnseError::ThresholdBelowMinimum {
                field: "bias_zero_trim_accuracy_ppm",
                ..
            })
        ));
        n.bias_zero_trim_accuracy_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "bias_zero_trim_accuracy_ppm",
                ..
            })
        ));

        let mut n = make_test_snse_node(0, 1);
        n.chopper_symmetry_ppm = MIN_SNSE_CHOPPER_SYMMETRY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CURRENT_REVERSAL_CHOPPER_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnseError::ThresholdBelowMinimum {
                field: "chopper_symmetry_ppm",
                ..
            })
        ));
        n.chopper_symmetry_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "chopper_symmetry_ppm",
                ..
            })
        ));

        let mut n = make_test_snse_node(0, 1);
        n.residual_thermoelectric_nv = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_CURRENT_REVERSAL_CHOPPER_NULL,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnseError::LoomOutOfBounds {
                field: "residual_thermoelectric_nv",
                ..
            })
        ));
        n.residual_thermoelectric_nv = 421;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "residual_thermoelectric_nv",
                ..
            })
        ));

        let mut n = make_test_snse_node(0, 1);
        n.junction_delta_temp_mk = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_CURRENT_REVERSAL_CHOPPER_NULL, 1, &[n]),
            Err(SnseError::LoomOutOfBounds {
                field: "junction_delta_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snse_node(0, 1), make_test_snse_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNSE");
        assert_eq!(wire[4], SNSE_WIRE_VERSION);
        assert_eq!(wire[5], SNSE_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ISOTHERMAL_SAPPHIRE_ANCHOR_SHUNT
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
        assert_eq!(&wire[112..144], &desc.loom_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnseDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snse_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnseSeebeckEmfNode {
            loom_node_id: 1,
            seebeck_emf_rejection_db_x100: MIN_SNSE_SEEBECK_EMF_REJECTION_DB_X100,
            isothermal_anchor_fidelity_ppm: MIN_SNSE_ISOTHERMAL_ANCHOR_FIDELITY_PPM,
            bias_zero_trim_accuracy_ppm: MIN_SNSE_BIAS_ZERO_TRIM_ACCURACY_PPM,
            chopper_symmetry_ppm: MIN_SNSE_CHOPPER_SYMMETRY_PPM,
            residual_thermoelectric_nv: 5,
            junction_delta_temp_mk: 2,
            seebeck_telemetry_digest: blake3_hash(b"MIN-SEEBECK"),
        };
        let max_node = SnseSeebeckEmfNode {
            loom_node_id: 2,
            seebeck_emf_rejection_db_x100: 7_800,
            isothermal_anchor_fidelity_ppm: 1_000_000,
            bias_zero_trim_accuracy_ppm: 1_000_000,
            chopper_symmetry_ppm: 1_000_000,
            residual_thermoelectric_nv: 420,
            junction_delta_temp_mk: 180,
            seebeck_telemetry_digest: blake3_hash(b"MAX-SEEBECK"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_NB_CRYO_RIBBON_SYMMETRIC_PAIR,
                1,
                &[min_node, max_node],
                MAX_SNSE_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_seebeck_emf_rejection_db_x100, 5_850);
        assert_eq!(desc.mean_isothermal_anchor_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_bias_zero_trim_accuracy_ppm, 997_500);
        assert_eq!(desc.mean_chopper_symmetry_ppm, 997_000);
        assert_eq!(desc.mean_residual_thermoelectric_nv, 212);
        assert_eq!(desc.mean_junction_delta_temp_mk, 91);
    }
}
