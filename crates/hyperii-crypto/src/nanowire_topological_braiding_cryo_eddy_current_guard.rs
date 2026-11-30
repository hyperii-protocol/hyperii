#![forbid(unsafe_code)]

//! Stage 365 (`SNEC`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Eddy-Current Normal-Metal Thermalization & Lorentz-Force Damping
//! Guard Engine (`ADR-596`, `CONF-347`, Chapter 349).
//!
//! Enforces eddy-current electromagnetic attenuation, Lorentz-force torque damping
//! stability, cryogenic thermalization margin, Joule-heating rejection, residual
//! Joule dissipation and skin-depth cutoff bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated under `HYPERII-V3-SNEC-EDDY-CURRENT-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 365 (`SNEC`).
pub const SNEC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x45, 0x43];
/// Wire protocol version for Stage 365 descriptors.
pub const SNEC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnecDescriptor`].
pub const SNEC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 365 descriptors.
pub const SNEC_FLAG_EDDY_DAMPED: u8 = 0x01;
pub const SNEC_FLAG_LORENTZ_BALANCED: u8 = 0x02;
pub const SNEC_FLAG_THERMAL_STRAPS_LOCKED: u8 = 0x04;
pub const SNEC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNEC_DEFAULT_FLAGS: u8 = SNEC_FLAG_EDDY_DAMPED
    | SNEC_FLAG_LORENTZ_BALANCED
    | SNEC_FLAG_THERMAL_STRAPS_LOCKED
    | SNEC_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic eddy-current & Lorentz-force damping profiles.
pub const PROFILE_LAMINATED_OFHC_COLD_PLATE: u16 = 0x0101;
pub const PROFILE_SLOTTED_NB_SHIELD_SHUNT: u16 = 0x0102;
pub const PROFILE_HALBACH_LORENTZ_DAMPING_RING: u16 = 0x0103;

/// Maximum permitted eddy-current damping guard engine execution latency (10.00 ms).
pub const MAX_SNEC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required eddy-current electromagnetic attenuation (36.50 dB = 3,650 x100).
pub const MIN_SNEC_EDDY_ATTENUATION_DB_X100: u32 = 3_650;
/// Minimum required Lorentz-force torque damping stability (0.996000 = 996,000 ppm).
pub const MIN_SNEC_LORENTZ_TORQUE_STABILITY_PPM: u32 = 996_000;
/// Minimum required cryogenic cold-plate thermalization margin (0.995000 = 995,000 ppm).
pub const MIN_SNEC_CRYOTEMP_MARGIN_PPM: u32 = 995_000;
/// Minimum required Joule-heating dissipation rejection (0.994000 = 994,000 ppm).
pub const MIN_SNEC_JOULE_HEAT_REJECTION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 365 keyed MACs.
pub const SNEC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNEC-EDDY-CURRENT-V1";

/// Error variants surfaced by Stage 365 eddy-current & Lorentz-force damping engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnecError {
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
    EmptyEddyNodeSet,
    EddyOutOfBounds {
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

impl fmt::Display for SnecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNEC descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNEC magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNEC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNEC flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNEC profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNEC non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyEddyNodeSet => write!(f, "SNEC eddy-current node slice must not be empty"),
            Self::EddyOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNEC eddy-current node {index} field `{field}` out of bounds: {value}"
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
                    "SNEC eddy-current node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNEC latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNEC eddy-current Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNEC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNEC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNEC keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnecError {}

/// Single cryogenic eddy-current & Lorentz-force damping telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnecEddyCurrentNode {
    pub damper_node_id: u32,
    pub eddy_attenuation_db_x100: u32,
    pub lorentz_torque_stability_ppm: u32,
    pub cryotemp_margin_ppm: u32,
    pub joule_heat_rejection_ppm: u32,
    pub residual_joule_load_uw: u32,
    pub skin_depth_cutoff_khz: u32,
    pub damper_telemetry_digest: [u8; 32],
}

impl SnecEddyCurrentNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNECLEAF");
        buf[8..12].copy_from_slice(&self.damper_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.eddy_attenuation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.lorentz_torque_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cryotemp_margin_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.joule_heat_rejection_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_joule_load_uw.to_le_bytes());
        buf[32..36].copy_from_slice(&self.skin_depth_cutoff_khz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.damper_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 365 (`SNEC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnecDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dampers_count: u32,
    pub mean_eddy_attenuation_db_x100: u32,
    pub mean_lorentz_torque_stability_ppm: u32,
    pub mean_cryotemp_margin_ppm: u32,
    pub mean_joule_heat_rejection_ppm: u32,
    pub mean_residual_joule_load_uw: u32,
    pub mean_skin_depth_cutoff_khz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub damper_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnecDescriptor>() == SNEC_DESCRIPTOR_BYTES);

/// Validated eddy-current damping batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnecValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dampers_count: u32,
    pub mean_eddy_attenuation_db_x100: u32,
    pub mean_lorentz_torque_stability_ppm: u32,
    pub mean_cryotemp_margin_ppm: u32,
    pub mean_joule_heat_rejection_ppm: u32,
    pub mean_residual_joule_load_uw: u32,
    pub mean_skin_depth_cutoff_khz: u32,
    pub damper_merkle_root: [u8; 32],
}

/// Validates whether a Stage 365 eddy-current damping profile identifier is supported.
#[must_use]
pub const fn is_valid_snec_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_LAMINATED_OFHC_COLD_PLATE
            | PROFILE_SLOTTED_NB_SHIELD_SHUNT
            | PROFILE_HALBACH_LORENTZ_DAMPING_RING
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over damper nodes.
#[must_use]
pub fn derive_merkle_root_snec(nodes: &[SnecEddyCurrentNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNEC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnecEddyCurrentNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNEC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over damper means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snec(
    profile_id: u16,
    epoch: u32,
    evaluated_dampers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    damper_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNEC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_dampers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(damper_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snec(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    damper_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNEC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(damper_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNEC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snec_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNEC_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snec_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnecError> {
    if value > max_allowed {
        return Err(SnecError::EddyOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnecError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnecDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNEC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNEC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_dampers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_eddy_attenuation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_lorentz_torque_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryotemp_margin_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_joule_heat_rejection_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_joule_load_uw.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_skin_depth_cutoff_khz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.damper_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnecError> {
        if bytes.len() != SNEC_DESCRIPTOR_BYTES {
            return Err(SnecError::InvalidLength {
                expected: SNEC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_dampers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_eddy_attenuation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_lorentz_torque_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cryotemp_margin_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_joule_heat_rejection_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_joule_load_uw =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_skin_depth_cutoff_khz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut damper_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        damper_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_dampers_count,
            mean_eddy_attenuation_db_x100,
            mean_lorentz_torque_stability_ppm,
            mean_cryotemp_margin_ppm,
            mean_joule_heat_rejection_ppm,
            mean_residual_joule_load_uw,
            mean_skin_depth_cutoff_khz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            damper_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 365 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnecEddyCurrentNode]>,
    ) -> Result<Self, SnecError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNEC_MAGIC {
            return Err(SnecError::InvalidMagic(desc.magic));
        }
        if desc.version != SNEC_WIRE_VERSION {
            return Err(SnecError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNEC_DEFAULT_FLAGS {
            return Err(SnecError::InvalidFlags(desc.flags));
        }
        if !is_valid_snec_profile(desc.profile_id) {
            return Err(SnecError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_dampers_count == 0 {
            return Err(SnecError::EmptyEddyNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNEC_LATENCY_NS {
            return Err(SnecError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNEC_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_dampers_count as usize {
                return Err(SnecError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snec(nodes);
            if desc.damper_merkle_root != expected_merkle {
                return Err(SnecError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snec(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_dampers_count,
            [
                desc.mean_eddy_attenuation_db_x100,
                desc.mean_lorentz_torque_stability_ppm,
                desc.mean_cryotemp_margin_ppm,
                desc.mean_joule_heat_rejection_ppm,
                desc.mean_residual_joule_load_uw,
                desc.mean_skin_depth_cutoff_khz,
            ],
            desc.execution_latency_ns,
            &desc.damper_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnecError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snec(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.damper_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnecError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snec_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnecError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 365 Eddy-Current & Lorentz-Force Damping Guard.
#[derive(Debug, Clone)]
pub struct SnecEddyCurrentEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnecEddyCurrentEngine {
    /// Initializes a new eddy-current damping guard engine with genesis root `SNEC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNEC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, eddy-current bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnecEddyCurrentNode],
    ) -> Result<SnecValidatedBatch, SnecError> {
        if !is_valid_snec_profile(profile_id) {
            return Err(SnecError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnecError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnecError::EmptyEddyNodeSet);
        }

        let mut sum_att: u64 = 0;
        let mut sum_torq: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_joule_rej: u64 = 0;
        let mut sum_load: u64 = 0;
        let mut sum_cut: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snec_min_bound(
                index,
                "eddy_attenuation_db_x100",
                node.eddy_attenuation_db_x100,
                MIN_SNEC_EDDY_ATTENUATION_DB_X100,
                6_900,
            )?;
            check_snec_min_bound(
                index,
                "lorentz_torque_stability_ppm",
                node.lorentz_torque_stability_ppm,
                MIN_SNEC_LORENTZ_TORQUE_STABILITY_PPM,
                1_000_000,
            )?;
            check_snec_min_bound(
                index,
                "cryotemp_margin_ppm",
                node.cryotemp_margin_ppm,
                MIN_SNEC_CRYOTEMP_MARGIN_PPM,
                1_000_000,
            )?;
            check_snec_min_bound(
                index,
                "joule_heat_rejection_ppm",
                node.joule_heat_rejection_ppm,
                MIN_SNEC_JOULE_HEAT_REJECTION_PPM,
                1_000_000,
            )?;
            if !(1..=800).contains(&node.residual_joule_load_uw) {
                return Err(SnecError::EddyOutOfBounds {
                    index,
                    field: "residual_joule_load_uw",
                    value: node.residual_joule_load_uw,
                });
            }
            if !(5..=1_200).contains(&node.skin_depth_cutoff_khz) {
                return Err(SnecError::EddyOutOfBounds {
                    index,
                    field: "skin_depth_cutoff_khz",
                    value: node.skin_depth_cutoff_khz,
                });
            }

            sum_att += u64::from(node.eddy_attenuation_db_x100);
            sum_torq += u64::from(node.lorentz_torque_stability_ppm);
            sum_temp += u64::from(node.cryotemp_margin_ppm);
            sum_joule_rej += u64::from(node.joule_heat_rejection_ppm);
            sum_load += u64::from(node.residual_joule_load_uw);
            sum_cut += u64::from(node.skin_depth_cutoff_khz);
        }

        let count = nodes.len() as u64;
        Ok(SnecValidatedBatch {
            profile_id,
            epoch,
            evaluated_dampers_count: nodes.len() as u32,
            mean_eddy_attenuation_db_x100: (sum_att / count) as u32,
            mean_lorentz_torque_stability_ppm: (sum_torq / count) as u32,
            mean_cryotemp_margin_ppm: (sum_temp / count) as u32,
            mean_joule_heat_rejection_ppm: (sum_joule_rej / count) as u32,
            mean_residual_joule_load_uw: (sum_load / count) as u32,
            mean_skin_depth_cutoff_khz: (sum_cut / count) as u32,
            damper_merkle_root: derive_merkle_root_snec(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnecDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnecValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnecDescriptor, SnecError> {
        if execution_latency_ns > MAX_SNEC_LATENCY_NS {
            return Err(SnecError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNEC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snec(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_dampers_count,
            [
                batch.mean_eddy_attenuation_db_x100,
                batch.mean_lorentz_torque_stability_ppm,
                batch.mean_cryotemp_margin_ppm,
                batch.mean_joule_heat_rejection_ppm,
                batch.mean_residual_joule_load_uw,
                batch.mean_skin_depth_cutoff_khz,
            ],
            execution_latency_ns,
            &batch.damper_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snec(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.damper_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnecDescriptor {
            magic: SNEC_MAGIC,
            version: SNEC_WIRE_VERSION,
            flags: SNEC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_dampers_count: batch.evaluated_dampers_count,
            mean_eddy_attenuation_db_x100: batch.mean_eddy_attenuation_db_x100,
            mean_lorentz_torque_stability_ppm: batch.mean_lorentz_torque_stability_ppm,
            mean_cryotemp_margin_ppm: batch.mean_cryotemp_margin_ppm,
            mean_joule_heat_rejection_ppm: batch.mean_joule_heat_rejection_ppm,
            mean_residual_joule_load_uw: batch.mean_residual_joule_load_uw,
            mean_skin_depth_cutoff_khz: batch.mean_skin_depth_cutoff_khz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            damper_merkle_root: batch.damper_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snec_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnecDescriptor,
        nodes: &[SnecEddyCurrentNode],
    ) -> Result<[u8; SNEC_DESCRIPTOR_BYTES], SnecError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnecError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnecDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnecEddyCurrentNode],
        execution_latency_ns: u64,
    ) -> Result<(SnecDescriptor, [u8; SNEC_DESCRIPTOR_BYTES]), SnecError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an eddy-current damper telemetry node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snec_node(index: u32, epoch: u32) -> SnecEddyCurrentNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNECNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnecEddyCurrentNode {
        damper_node_id: index + 1,
        eddy_attenuation_db_x100: 4_390 + (index * 51 + epoch * 17) % 1_500,
        lorentz_torque_stability_ppm: 998_380 + (index * 17 + epoch * 7) % 1_450,
        cryotemp_margin_ppm: 997_680 + (index * 21 + epoch * 9) % 2_050,
        joule_heat_rejection_ppm: 996_920 + (index * 23 + epoch * 11) % 2_800,
        residual_joule_load_uw: 45 + (index * 29 + epoch * 13) % 340,
        skin_depth_cutoff_khz: 110 + (index * 35 + epoch * 15) % 620,
        damper_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnecEddyCurrentEngine {
        SnecEddyCurrentEngine::new(
            blake3_hash(b"SNEC-UNIT-MAC-KEY"),
            blake3_hash(b"SNEC-UNIT-TX-HGEI"),
            blake3_hash(b"SNEC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snec_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnecDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_LAMINATED_OFHC_COLD_PLATE,
            PROFILE_SLOTTED_NB_SHIELD_SHUNT,
            PROFILE_HALBACH_LORENTZ_DAMPING_RING,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnecEddyCurrentNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snec_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNEC_LATENCY_NS
            } else {
                205_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 365 SNEC latch must succeed");
            assert_eq!(desc.magic, SNEC_MAGIC);
            assert_eq!(desc.version, SNEC_WIRE_VERSION);
            assert_eq!(desc.flags, SNEC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnecDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snec_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snec_node(0, 1)]),
            Err(SnecError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[]),
            Err(SnecError::EmptyEddyNodeSet)
        ));

        let mut low_att = vec![make_test_snec_node(0, 1), make_test_snec_node(1, 1)];
        low_att[1].eddy_attenuation_db_x100 = MIN_SNEC_EDDY_ATTENUATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SLOTTED_NB_SHIELD_SHUNT, 1, &low_att, 140_000),
            Err(SnecError::ThresholdBelowMinimum {
                index: 1,
                field: "eddy_attenuation_db_x100",
                ..
            })
        ));

        let mut low_temp = vec![make_test_snec_node(0, 1)];
        low_temp[0].cryotemp_margin_ppm = MIN_SNEC_CRYOTEMP_MARGIN_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_HALBACH_LORENTZ_DAMPING_RING, 1, &low_temp, 140_000),
            Err(SnecError::ThresholdBelowMinimum {
                field: "cryotemp_margin_ppm",
                ..
            })
        ));

        let mut high_load = vec![make_test_snec_node(0, 1)];
        high_load[0].residual_joule_load_uw = 801;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_HALBACH_LORENTZ_DAMPING_RING, 1, &high_load, 140_000),
            Err(SnecError::EddyOutOfBounds {
                field: "residual_joule_load_uw",
                ..
            })
        ));

        let good = vec![make_test_snec_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LAMINATED_OFHC_COLD_PLATE,
                1,
                &good,
                MAX_SNEC_LATENCY_NS + 1
            ),
            Err(SnecError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnecDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnecError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snec_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snec_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snec(&single),
            derive_merkle_root_snec(&single)
        );
        let five: Vec<SnecEddyCurrentNode> =
            (0..5).map(|idx| make_test_snec_node(idx, 3)).collect();
        let eight: Vec<SnecEddyCurrentNode> =
            (0..8).map(|idx| make_test_snec_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snec(&five);
        let r8 = derive_merkle_root_snec(&eight);
        assert_ne!(r5, derive_merkle_root_snec(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snec(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snec(&[]),
            blake3_hash(b"SNEC-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snec_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snec_node(0, 1);
        n.eddy_attenuation_db_x100 = 6_901;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "eddy_attenuation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snec_node(0, 1);
        n.lorentz_torque_stability_ppm = MIN_SNEC_LORENTZ_TORQUE_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LAMINATED_OFHC_COLD_PLATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnecError::ThresholdBelowMinimum {
                field: "lorentz_torque_stability_ppm",
                ..
            })
        ));
        n.lorentz_torque_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "lorentz_torque_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snec_node(0, 1);
        n.cryotemp_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "cryotemp_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snec_node(0, 1);
        n.joule_heat_rejection_ppm = MIN_SNEC_JOULE_HEAT_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LAMINATED_OFHC_COLD_PLATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnecError::ThresholdBelowMinimum {
                field: "joule_heat_rejection_ppm",
                ..
            })
        ));
        n.joule_heat_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "joule_heat_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_snec_node(0, 1);
        n.residual_joule_load_uw = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "residual_joule_load_uw",
                ..
            })
        ));

        let mut n = make_test_snec_node(0, 1);
        n.skin_depth_cutoff_khz = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LAMINATED_OFHC_COLD_PLATE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnecError::EddyOutOfBounds {
                field: "skin_depth_cutoff_khz",
                ..
            })
        ));
        n.skin_depth_cutoff_khz = 1_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LAMINATED_OFHC_COLD_PLATE, 1, &[n]),
            Err(SnecError::EddyOutOfBounds {
                field: "skin_depth_cutoff_khz",
                ..
            })
        ));

        let nodes = vec![make_test_snec_node(0, 1), make_test_snec_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_SLOTTED_NB_SHIELD_SHUNT, 1, &nodes, 220_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNEC");
        assert_eq!(wire[4], SNEC_WIRE_VERSION);
        assert_eq!(wire[5], SNEC_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_SLOTTED_NB_SHIELD_SHUNT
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
            220_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.damper_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnecDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snec_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnecEddyCurrentNode {
            damper_node_id: 1,
            eddy_attenuation_db_x100: MIN_SNEC_EDDY_ATTENUATION_DB_X100,
            lorentz_torque_stability_ppm: MIN_SNEC_LORENTZ_TORQUE_STABILITY_PPM,
            cryotemp_margin_ppm: MIN_SNEC_CRYOTEMP_MARGIN_PPM,
            joule_heat_rejection_ppm: MIN_SNEC_JOULE_HEAT_REJECTION_PPM,
            residual_joule_load_uw: 1,
            skin_depth_cutoff_khz: 5,
            damper_telemetry_digest: blake3_hash(b"MIN-EDDY-CURRENT"),
        };
        let max_node = SnecEddyCurrentNode {
            damper_node_id: 2,
            eddy_attenuation_db_x100: 6_900,
            lorentz_torque_stability_ppm: 1_000_000,
            cryotemp_margin_ppm: 1_000_000,
            joule_heat_rejection_ppm: 1_000_000,
            residual_joule_load_uw: 800,
            skin_depth_cutoff_khz: 1_200,
            damper_telemetry_digest: blake3_hash(b"MAX-EDDY-CURRENT"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_HALBACH_LORENTZ_DAMPING_RING,
                1,
                &[min_node, max_node],
                MAX_SNEC_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_eddy_attenuation_db_x100, 5_275);
        assert_eq!(desc.mean_lorentz_torque_stability_ppm, 998_000);
        assert_eq!(desc.mean_cryotemp_margin_ppm, 997_500);
        assert_eq!(desc.mean_joule_heat_rejection_ppm, 997_000);
        assert_eq!(desc.mean_residual_joule_load_uw, 400);
        assert_eq!(desc.mean_skin_depth_cutoff_khz, 602);
        assert_eq!(desc.execution_latency_ns, MAX_SNEC_LATENCY_NS);
    }
}
