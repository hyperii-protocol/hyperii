#![forbid(unsafe_code)]

//! Stage 391 (`SNQS`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Normal-Zone Resistive Quench Propagation & Active
//! Shunt-Diverter Runaway Guard Engine (`ADR-622`, `CONF-373`, Chapter 375).
//!
//! Enforces normal-zone quench arrest speed, active MOSFET shunt-diverter efficiency,
//! diathermal thermal-recovery margin, adjacent-nanowire crosstalk immunity, quench
//! arrest time and peak normal-zone voltage bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated under
//! `HYPERII-V3-SNQS-QUENCH-PROPAGATION-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 391 (`SNQS`).
pub const SNQS_MAGIC: [u8; 4] = [0x53, 0x4E, 0x51, 0x53];
/// Wire protocol version for Stage 391 descriptors.
pub const SNQS_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnqsDescriptor`].
pub const SNQS_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 391 descriptors.
pub const SNQS_FLAG_SHUNT_DIVERTER_ARMED: u8 = 0x01;
pub const SNQS_FLAG_NORMAL_ZONE_HALTED: u8 = 0x02;
pub const SNQS_FLAG_CRYO_RELIEF_LOCKED: u8 = 0x04;
pub const SNQS_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNQS_DEFAULT_FLAGS: u8 = SNQS_FLAG_SHUNT_DIVERTER_ARMED
    | SNQS_FLAG_NORMAL_ZONE_HALTED
    | SNQS_FLAG_CRYO_RELIEF_LOCKED
    | SNQS_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic normal-zone quench propagation guard profiles.
pub const PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER: u16 = 0x0101;
pub const PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR: u16 = 0x0102;
pub const PROFILE_FAST_RAMP_CURRENT_FOLD_BACK: u16 = 0x0103;

/// Maximum permitted quench propagation guard execution latency (10.00 ms).
pub const MAX_SNQS_LATENCY_NS: u64 = 10_000_000;
/// Minimum required normal-zone quench arrest speed fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNQS_QUENCH_ARREST_SPEED_PPM: u32 = 996_000;
/// Minimum required shunt-diverter bypass efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNQS_SHUNT_BYPASS_EFFICIENCY_PPM: u32 = 995_000;
/// Minimum required diathermal recovery margin (39.50 dB = 3,950 x100).
pub const MIN_SNQS_DIATHERMAL_RECOVERY_DB_X100: u32 = 3_950;
/// Minimum required adjacent-wire thermal runaway immunity (0.994000 = 994,000 ppm).
pub const MIN_SNQS_ADJACENT_WIRE_IMMUNITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 391 keyed MACs.
pub const SNQS_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNQS-QUENCH-PROPAGATION-V1";

/// Error variants surfaced by Stage 391 normal-zone quench propagation guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnqsError {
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
    EmptyQuenchNodeSet,
    QuenchOutOfBounds {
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

impl fmt::Display for SnqsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNQS descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNQS magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNQS wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNQS flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNQS profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNQS non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyQuenchNodeSet => {
                write!(f, "SNQS quench propagation node slice must not be empty")
            }
            Self::QuenchOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNQS quench node {index} field `{field}` out of bounds: {value}"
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
                    "SNQS quench node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNQS latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNQS quench Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNQS telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNQS latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNQS keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnqsError {}

/// Single cryogenic normal-zone quench propagation & shunt-diverter telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqsQuenchPropagationNode {
    pub quench_node_id: u32,
    pub quench_arrest_speed_ppm: u32,
    pub shunt_bypass_efficiency_ppm: u32,
    pub diathermal_recovery_db_x100: u32,
    pub adjacent_wire_immunity_ppm: u32,
    pub quench_arrest_time_ns: u32,
    pub peak_normal_zone_uv: u32,
    pub quench_telemetry_digest: [u8; 32],
}

impl SnqsQuenchPropagationNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNQSLEAF");
        buf[8..12].copy_from_slice(&self.quench_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.quench_arrest_speed_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.shunt_bypass_efficiency_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.diathermal_recovery_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.adjacent_wire_immunity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.quench_arrest_time_ns.to_le_bytes());
        buf[32..36].copy_from_slice(&self.peak_normal_zone_uv.to_le_bytes());
        buf[36..68].copy_from_slice(&self.quench_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 391 (`SNQS`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqsDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_quenches_count: u32,
    pub mean_quench_arrest_speed_ppm: u32,
    pub mean_shunt_bypass_efficiency_ppm: u32,
    pub mean_diathermal_recovery_db_x100: u32,
    pub mean_adjacent_wire_immunity_ppm: u32,
    pub mean_quench_arrest_time_ns: u32,
    pub mean_peak_normal_zone_uv: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub quench_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnqsDescriptor>() == SNQS_DESCRIPTOR_BYTES);

/// Validated normal-zone quench guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqsValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_quenches_count: u32,
    pub mean_quench_arrest_speed_ppm: u32,
    pub mean_shunt_bypass_efficiency_ppm: u32,
    pub mean_diathermal_recovery_db_x100: u32,
    pub mean_adjacent_wire_immunity_ppm: u32,
    pub mean_quench_arrest_time_ns: u32,
    pub mean_peak_normal_zone_uv: u32,
    pub quench_merkle_root: [u8; 32],
}

/// Validates whether a Stage 391 quench propagation guard profile identifier is supported.
#[must_use]
pub const fn is_valid_snqs_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER
            | PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR
            | PROFILE_FAST_RAMP_CURRENT_FOLD_BACK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over quench nodes.
#[must_use]
pub fn derive_merkle_root_snqs(nodes: &[SnqsQuenchPropagationNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNQS-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnqsQuenchPropagationNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNQS");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over quench propagation means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snqs(
    profile_id: u16,
    epoch: u32,
    evaluated_quenches_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    quench_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNQS-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_quenches_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(quench_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snqs(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    quench_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNQS-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(quench_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNQS_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snqs_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNQS_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snqs_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnqsError> {
    if value > max_allowed {
        return Err(SnqsError::QuenchOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnqsError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnqsDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNQS_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNQS_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_quenches_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_quench_arrest_speed_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_shunt_bypass_efficiency_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_diathermal_recovery_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_adjacent_wire_immunity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_quench_arrest_time_ns.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_peak_normal_zone_uv.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.quench_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnqsError> {
        if bytes.len() != SNQS_DESCRIPTOR_BYTES {
            return Err(SnqsError::InvalidLength {
                expected: SNQS_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_quenches_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_quench_arrest_speed_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_shunt_bypass_efficiency_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_diathermal_recovery_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_adjacent_wire_immunity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_quench_arrest_time_ns =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_peak_normal_zone_uv =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut quench_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        quench_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_quenches_count,
            mean_quench_arrest_speed_ppm,
            mean_shunt_bypass_efficiency_ppm,
            mean_diathermal_recovery_db_x100,
            mean_adjacent_wire_immunity_ppm,
            mean_quench_arrest_time_ns,
            mean_peak_normal_zone_uv,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            quench_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 391 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnqsQuenchPropagationNode]>,
    ) -> Result<Self, SnqsError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNQS_MAGIC {
            return Err(SnqsError::InvalidMagic(desc.magic));
        }
        if desc.version != SNQS_WIRE_VERSION {
            return Err(SnqsError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNQS_DEFAULT_FLAGS {
            return Err(SnqsError::InvalidFlags(desc.flags));
        }
        if !is_valid_snqs_profile(desc.profile_id) {
            return Err(SnqsError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_quenches_count == 0 {
            return Err(SnqsError::EmptyQuenchNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNQS_LATENCY_NS {
            return Err(SnqsError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNQS_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_quenches_count as usize {
                return Err(SnqsError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snqs(nodes);
            if desc.quench_merkle_root != expected_merkle {
                return Err(SnqsError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snqs(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_quenches_count,
            [
                desc.mean_quench_arrest_speed_ppm,
                desc.mean_shunt_bypass_efficiency_ppm,
                desc.mean_diathermal_recovery_db_x100,
                desc.mean_adjacent_wire_immunity_ppm,
                desc.mean_quench_arrest_time_ns,
                desc.mean_peak_normal_zone_uv,
            ],
            desc.execution_latency_ns,
            &desc.quench_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnqsError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snqs(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.quench_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnqsError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snqs_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnqsError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 391 Normal-Zone Quench Propagation Guard.
#[derive(Debug, Clone)]
pub struct SnqsQuenchPropagationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnqsQuenchPropagationEngine {
    /// Initializes a new quench propagation guard engine with genesis root `SNQS-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNQS-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, quench bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnqsQuenchPropagationNode],
    ) -> Result<SnqsValidatedBatch, SnqsError> {
        if !is_valid_snqs_profile(profile_id) {
            return Err(SnqsError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnqsError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnqsError::EmptyQuenchNodeSet);
        }

        let mut sum_spd: u64 = 0;
        let mut sum_byp: u64 = 0;
        let mut sum_rec: u64 = 0;
        let mut sum_imm: u64 = 0;
        let mut sum_t_ns: u64 = 0;
        let mut sum_uv: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snqs_min_bound(
                index,
                "quench_arrest_speed_ppm",
                node.quench_arrest_speed_ppm,
                MIN_SNQS_QUENCH_ARREST_SPEED_PPM,
                1_000_000,
            )?;
            check_snqs_min_bound(
                index,
                "shunt_bypass_efficiency_ppm",
                node.shunt_bypass_efficiency_ppm,
                MIN_SNQS_SHUNT_BYPASS_EFFICIENCY_PPM,
                1_000_000,
            )?;
            check_snqs_min_bound(
                index,
                "diathermal_recovery_db_x100",
                node.diathermal_recovery_db_x100,
                MIN_SNQS_DIATHERMAL_RECOVERY_DB_X100,
                7_900,
            )?;
            check_snqs_min_bound(
                index,
                "adjacent_wire_immunity_ppm",
                node.adjacent_wire_immunity_ppm,
                MIN_SNQS_ADJACENT_WIRE_IMMUNITY_PPM,
                1_000_000,
            )?;
            if !(15..=950).contains(&node.quench_arrest_time_ns) {
                return Err(SnqsError::QuenchOutOfBounds {
                    index,
                    field: "quench_arrest_time_ns",
                    value: node.quench_arrest_time_ns,
                });
            }
            if !(8..=850).contains(&node.peak_normal_zone_uv) {
                return Err(SnqsError::QuenchOutOfBounds {
                    index,
                    field: "peak_normal_zone_uv",
                    value: node.peak_normal_zone_uv,
                });
            }

            sum_spd += u64::from(node.quench_arrest_speed_ppm);
            sum_byp += u64::from(node.shunt_bypass_efficiency_ppm);
            sum_rec += u64::from(node.diathermal_recovery_db_x100);
            sum_imm += u64::from(node.adjacent_wire_immunity_ppm);
            sum_t_ns += u64::from(node.quench_arrest_time_ns);
            sum_uv += u64::from(node.peak_normal_zone_uv);
        }

        let count = nodes.len() as u64;
        Ok(SnqsValidatedBatch {
            profile_id,
            epoch,
            evaluated_quenches_count: nodes.len() as u32,
            mean_quench_arrest_speed_ppm: (sum_spd / count) as u32,
            mean_shunt_bypass_efficiency_ppm: (sum_byp / count) as u32,
            mean_diathermal_recovery_db_x100: (sum_rec / count) as u32,
            mean_adjacent_wire_immunity_ppm: (sum_imm / count) as u32,
            mean_quench_arrest_time_ns: (sum_t_ns / count) as u32,
            mean_peak_normal_zone_uv: (sum_uv / count) as u32,
            quench_merkle_root: derive_merkle_root_snqs(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnqsDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnqsValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnqsDescriptor, SnqsError> {
        if execution_latency_ns > MAX_SNQS_LATENCY_NS {
            return Err(SnqsError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNQS_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snqs(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_quenches_count,
            [
                batch.mean_quench_arrest_speed_ppm,
                batch.mean_shunt_bypass_efficiency_ppm,
                batch.mean_diathermal_recovery_db_x100,
                batch.mean_adjacent_wire_immunity_ppm,
                batch.mean_quench_arrest_time_ns,
                batch.mean_peak_normal_zone_uv,
            ],
            execution_latency_ns,
            &batch.quench_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snqs(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.quench_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnqsDescriptor {
            magic: SNQS_MAGIC,
            version: SNQS_WIRE_VERSION,
            flags: SNQS_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_quenches_count: batch.evaluated_quenches_count,
            mean_quench_arrest_speed_ppm: batch.mean_quench_arrest_speed_ppm,
            mean_shunt_bypass_efficiency_ppm: batch.mean_shunt_bypass_efficiency_ppm,
            mean_diathermal_recovery_db_x100: batch.mean_diathermal_recovery_db_x100,
            mean_adjacent_wire_immunity_ppm: batch.mean_adjacent_wire_immunity_ppm,
            mean_quench_arrest_time_ns: batch.mean_quench_arrest_time_ns,
            mean_peak_normal_zone_uv: batch.mean_peak_normal_zone_uv,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            quench_merkle_root: batch.quench_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snqs_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnqsDescriptor,
        nodes: &[SnqsQuenchPropagationNode],
    ) -> Result<[u8; SNQS_DESCRIPTOR_BYTES], SnqsError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnqsError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnqsDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnqsQuenchPropagationNode],
        execution_latency_ns: u64,
    ) -> Result<(SnqsDescriptor, [u8; SNQS_DESCRIPTOR_BYTES]), SnqsError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic normal-zone quench node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snqs_node(index: u32, epoch: u32) -> SnqsQuenchPropagationNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNQSNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnqsQuenchPropagationNode {
        quench_node_id: index + 1,
        quench_arrest_speed_ppm: 998_360 + (index * 19 + epoch * 7) % 1_440,
        shunt_bypass_efficiency_ppm: 997_620 + (index * 21 + epoch * 9) % 2_080,
        diathermal_recovery_db_x100: 4_940 + (index * 53 + epoch * 17) % 1_710,
        adjacent_wire_immunity_ppm: 996_890 + (index * 23 + epoch * 11) % 2_810,
        quench_arrest_time_ns: 38 + (index * 31 + epoch * 13) % 320,
        peak_normal_zone_uv: 24 + (index * 29 + epoch * 17) % 290,
        quench_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnqsQuenchPropagationEngine {
        SnqsQuenchPropagationEngine::new(
            blake3_hash(b"SNQS-UNIT-MAC-KEY"),
            blake3_hash(b"SNQS-UNIT-TX-HGEI"),
            blake3_hash(b"SNQS-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snqs_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnqsDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER,
            PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR,
            PROFILE_FAST_RAMP_CURRENT_FOLD_BACK,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnqsQuenchPropagationNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snqs_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNQS_LATENCY_NS
            } else {
                170_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 391 SNQS latch must succeed");
            assert_eq!(desc.magic, SNQS_MAGIC);
            assert_eq!(desc.version, SNQS_WIRE_VERSION);
            assert_eq!(desc.flags, SNQS_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnqsDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snqs_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snqs_node(0, 1)]),
            Err(SnqsError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[]),
            Err(SnqsError::EmptyQuenchNodeSet)
        ));

        let mut low_spd = vec![make_test_snqs_node(0, 1), make_test_snqs_node(1, 1)];
        low_spd[1].quench_arrest_speed_ppm = MIN_SNQS_QUENCH_ARREST_SPEED_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR, 1, &low_spd, 140_000),
            Err(SnqsError::ThresholdBelowMinimum {
                index: 1,
                field: "quench_arrest_speed_ppm",
                ..
            })
        ));

        let mut low_byp = vec![make_test_snqs_node(0, 1)];
        low_byp[0].shunt_bypass_efficiency_ppm = MIN_SNQS_SHUNT_BYPASS_EFFICIENCY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FAST_RAMP_CURRENT_FOLD_BACK, 1, &low_byp, 140_000),
            Err(SnqsError::ThresholdBelowMinimum {
                field: "shunt_bypass_efficiency_ppm",
                ..
            })
        ));

        let mut high_uv = vec![make_test_snqs_node(0, 1)];
        high_uv[0].peak_normal_zone_uv = 851;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FAST_RAMP_CURRENT_FOLD_BACK, 1, &high_uv, 140_000),
            Err(SnqsError::QuenchOutOfBounds {
                field: "peak_normal_zone_uv",
                ..
            })
        ));

        let good = vec![make_test_snqs_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER,
                1,
                &good,
                MAX_SNQS_LATENCY_NS + 1
            ),
            Err(SnqsError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnqsDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnqsError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snqs_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snqs_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snqs(&single),
            derive_merkle_root_snqs(&single)
        );
        let five: Vec<SnqsQuenchPropagationNode> =
            (0..5).map(|idx| make_test_snqs_node(idx, 3)).collect();
        let eight: Vec<SnqsQuenchPropagationNode> =
            (0..8).map(|idx| make_test_snqs_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snqs(&five);
        let r8 = derive_merkle_root_snqs(&eight);
        assert_ne!(r5, derive_merkle_root_snqs(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snqs(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snqs(&[]),
            blake3_hash(b"SNQS-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snqs_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snqs_node(0, 1);
        n.quench_arrest_speed_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "quench_arrest_speed_ppm",
                ..
            })
        ));

        let mut n = make_test_snqs_node(0, 1);
        n.shunt_bypass_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "shunt_bypass_efficiency_ppm",
                ..
            })
        ));

        let mut n = make_test_snqs_node(0, 1);
        n.diathermal_recovery_db_x100 = MIN_SNQS_DIATHERMAL_RECOVERY_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqsError::ThresholdBelowMinimum {
                field: "diathermal_recovery_db_x100",
                ..
            })
        ));
        n.diathermal_recovery_db_x100 = 7_901;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "diathermal_recovery_db_x100",
                ..
            })
        ));

        let mut n = make_test_snqs_node(0, 1);
        n.adjacent_wire_immunity_ppm = MIN_SNQS_ADJACENT_WIRE_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqsError::ThresholdBelowMinimum {
                field: "adjacent_wire_immunity_ppm",
                ..
            })
        ));
        n.adjacent_wire_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "adjacent_wire_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_snqs_node(0, 1);
        n.quench_arrest_time_ns = 14;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnqsError::QuenchOutOfBounds {
                field: "quench_arrest_time_ns",
                ..
            })
        ));
        n.quench_arrest_time_ns = 951;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "quench_arrest_time_ns",
                ..
            })
        ));

        let mut n = make_test_snqs_node(0, 1);
        n.peak_normal_zone_uv = 7;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ACTIVE_MOSFET_SHUNT_DIVERTER, 1, &[n]),
            Err(SnqsError::QuenchOutOfBounds {
                field: "peak_normal_zone_uv",
                ..
            })
        ));

        let nodes = vec![make_test_snqs_node(0, 1), make_test_snqs_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNQS");
        assert_eq!(wire[4], SNQS_WIRE_VERSION);
        assert_eq!(wire[5], SNQS_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_NB_ALN_PHONON_TRAP_ARRESTOR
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
        assert_eq!(&wire[112..144], &desc.quench_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnqsDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snqs_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnqsQuenchPropagationNode {
            quench_node_id: 1,
            quench_arrest_speed_ppm: MIN_SNQS_QUENCH_ARREST_SPEED_PPM,
            shunt_bypass_efficiency_ppm: MIN_SNQS_SHUNT_BYPASS_EFFICIENCY_PPM,
            diathermal_recovery_db_x100: MIN_SNQS_DIATHERMAL_RECOVERY_DB_X100,
            adjacent_wire_immunity_ppm: MIN_SNQS_ADJACENT_WIRE_IMMUNITY_PPM,
            quench_arrest_time_ns: 15,
            peak_normal_zone_uv: 8,
            quench_telemetry_digest: blake3_hash(b"MIN-QUENCH"),
        };
        let max_node = SnqsQuenchPropagationNode {
            quench_node_id: 2,
            quench_arrest_speed_ppm: 1_000_000,
            shunt_bypass_efficiency_ppm: 1_000_000,
            diathermal_recovery_db_x100: 7_900,
            adjacent_wire_immunity_ppm: 1_000_000,
            quench_arrest_time_ns: 950,
            peak_normal_zone_uv: 850,
            quench_telemetry_digest: blake3_hash(b"MAX-QUENCH"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_FAST_RAMP_CURRENT_FOLD_BACK,
                1,
                &[min_node, max_node],
                MAX_SNQS_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_quench_arrest_speed_ppm, 998_000);
        assert_eq!(desc.mean_shunt_bypass_efficiency_ppm, 997_500);
        assert_eq!(desc.mean_diathermal_recovery_db_x100, 5_925);
        assert_eq!(desc.mean_adjacent_wire_immunity_ppm, 997_000);
        assert_eq!(desc.mean_quench_arrest_time_ns, 482);
        assert_eq!(desc.mean_peak_normal_zone_uv, 429);
    }
}
