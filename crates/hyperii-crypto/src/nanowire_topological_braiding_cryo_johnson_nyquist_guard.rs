#![forbid(unsafe_code)]

//! Stage 385 (`SNJN`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Multiplexed DC Bias RC-Ladder & Johnson-Nyquist
//! Thermal-Noise Shunt Guard Engine (`ADR-616`, `CONF-367`, Chapter 369).
//!
//! Enforces Johnson-Nyquist thermal noise rejection, RC-ladder stage thermalization,
//! DC bias rail stability, shunt phase margin, effective electron noise temperature and
//! RC corner frequency bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire
//! frames authenticated under `HYPERII-V3-SNJN-JOHNSON-NYQUIST-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 385 (`SNJN`).
pub const SNJN_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4A, 0x4E];
/// Wire protocol version for Stage 385 descriptors.
pub const SNJN_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnjnDescriptor`].
pub const SNJN_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 385 descriptors.
pub const SNJN_FLAG_RC_LADDER_THERMALIZED: u8 = 0x01;
pub const SNJN_FLAG_SHUNT_CAP_BYPASSED: u8 = 0x02;
pub const SNJN_FLAG_NYQUIST_FLOOR_LOCKED: u8 = 0x04;
pub const SNJN_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNJN_DEFAULT_FLAGS: u8 = SNJN_FLAG_RC_LADDER_THERMALIZED
    | SNJN_FLAG_SHUNT_CAP_BYPASSED
    | SNJN_FLAG_NYQUIST_FLOOR_LOCKED
    | SNJN_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Johnson-Nyquist shunt & RC-ladder filter profiles.
pub const PROFILE_THREE_STAGE_TAN_THINFILM_RC: u16 = 0x0101;
pub const PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK: u16 = 0x0102;
pub const PROFILE_MULTI_TIER_BIAS_PI_FILTER: u16 = 0x0103;

/// Maximum permitted Johnson-Nyquist shunt guard execution latency (10.00 ms).
pub const MAX_SNJN_LATENCY_NS: u64 = 10_000_000;
/// Minimum required Johnson-Nyquist noise rejection (38.50 dB = 3,850 x100).
pub const MIN_SNJN_NYQUIST_REJECTION_DB_X100: u32 = 3_850;
/// Minimum required RC-ladder thermalization fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNJN_LADDER_THERMALIZATION_PPM: u32 = 996_000;
/// Minimum required DC bias line stability (0.995000 = 995,000 ppm).
pub const MIN_SNJN_BIAS_STABILITY_PPM: u32 = 995_000;
/// Minimum required shunt bypass phase margin (0.994000 = 994,000 ppm).
pub const MIN_SNJN_SHUNT_PHASE_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 385 keyed MACs.
pub const SNJN_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNJN-JOHNSON-NYQUIST-V1";

/// Error variants surfaced by Stage 385 Johnson-Nyquist shunt guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnjnError {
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
    EmptyLadderNodeSet,
    LadderOutOfBounds {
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

impl fmt::Display for SnjnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNJN descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNJN magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNJN wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNJN flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNJN profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNJN non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyLadderNodeSet => {
                write!(
                    f,
                    "SNJN Johnson-Nyquist ladder node slice must not be empty"
                )
            }
            Self::LadderOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNJN ladder node {index} field `{field}` out of bounds: {value}"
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
                    "SNJN ladder node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNJN latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNJN RC-ladder Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNJN telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNJN latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNJN keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnjnError {}

/// Single cryogenic Johnson-Nyquist thermal-noise shunt & RC-ladder telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnjnJohnsonNyquistNode {
    pub ladder_node_id: u32,
    pub nyquist_rejection_db_x100: u32,
    pub ladder_thermalization_ppm: u32,
    pub bias_stability_ppm: u32,
    pub shunt_phase_margin_ppm: u32,
    pub effective_noise_temp_mk: u32,
    pub rc_corner_freq_hz: u32,
    pub nyquist_telemetry_digest: [u8; 32],
}

impl SnjnJohnsonNyquistNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNJNLEAF");
        buf[8..12].copy_from_slice(&self.ladder_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.nyquist_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.ladder_thermalization_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.bias_stability_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.shunt_phase_margin_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.effective_noise_temp_mk.to_le_bytes());
        buf[32..36].copy_from_slice(&self.rc_corner_freq_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.nyquist_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 385 (`SNJN`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnjnDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_ladders_count: u32,
    pub mean_nyquist_rejection_db_x100: u32,
    pub mean_ladder_thermalization_ppm: u32,
    pub mean_bias_stability_ppm: u32,
    pub mean_shunt_phase_margin_ppm: u32,
    pub mean_effective_noise_temp_mk: u32,
    pub mean_rc_corner_freq_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ladder_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnjnDescriptor>() == SNJN_DESCRIPTOR_BYTES);

/// Validated Johnson-Nyquist shunt batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnjnValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_ladders_count: u32,
    pub mean_nyquist_rejection_db_x100: u32,
    pub mean_ladder_thermalization_ppm: u32,
    pub mean_bias_stability_ppm: u32,
    pub mean_shunt_phase_margin_ppm: u32,
    pub mean_effective_noise_temp_mk: u32,
    pub mean_rc_corner_freq_hz: u32,
    pub ladder_merkle_root: [u8; 32],
}

/// Validates whether a Stage 385 Johnson-Nyquist shunt profile identifier is supported.
#[must_use]
pub const fn is_valid_snjn_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_THREE_STAGE_TAN_THINFILM_RC
            | PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK
            | PROFILE_MULTI_TIER_BIAS_PI_FILTER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over RC-ladder nodes.
#[must_use]
pub fn derive_merkle_root_snjn(nodes: &[SnjnJohnsonNyquistNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNJN-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnjnJohnsonNyquistNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNJN");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over RC-ladder means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snjn(
    profile_id: u16,
    epoch: u32,
    evaluated_ladders_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    ladder_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNJN-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_ladders_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(ladder_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snjn(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    ladder_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNJN-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(ladder_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNJN_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snjn_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNJN_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snjn_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnjnError> {
    if value > max_allowed {
        return Err(SnjnError::LadderOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnjnError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnjnDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNJN_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNJN_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_ladders_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_nyquist_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_ladder_thermalization_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_bias_stability_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_shunt_phase_margin_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_effective_noise_temp_mk.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_rc_corner_freq_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ladder_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnjnError> {
        if bytes.len() != SNJN_DESCRIPTOR_BYTES {
            return Err(SnjnError::InvalidLength {
                expected: SNJN_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_ladders_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_nyquist_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_ladder_thermalization_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_bias_stability_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_shunt_phase_margin_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_effective_noise_temp_mk =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_rc_corner_freq_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut ladder_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        ladder_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_ladders_count,
            mean_nyquist_rejection_db_x100,
            mean_ladder_thermalization_ppm,
            mean_bias_stability_ppm,
            mean_shunt_phase_margin_ppm,
            mean_effective_noise_temp_mk,
            mean_rc_corner_freq_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ladder_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 385 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnjnJohnsonNyquistNode]>,
    ) -> Result<Self, SnjnError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNJN_MAGIC {
            return Err(SnjnError::InvalidMagic(desc.magic));
        }
        if desc.version != SNJN_WIRE_VERSION {
            return Err(SnjnError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNJN_DEFAULT_FLAGS {
            return Err(SnjnError::InvalidFlags(desc.flags));
        }
        if !is_valid_snjn_profile(desc.profile_id) {
            return Err(SnjnError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_ladders_count == 0 {
            return Err(SnjnError::EmptyLadderNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNJN_LATENCY_NS {
            return Err(SnjnError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNJN_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_ladders_count as usize {
                return Err(SnjnError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snjn(nodes);
            if desc.ladder_merkle_root != expected_merkle {
                return Err(SnjnError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snjn(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_ladders_count,
            [
                desc.mean_nyquist_rejection_db_x100,
                desc.mean_ladder_thermalization_ppm,
                desc.mean_bias_stability_ppm,
                desc.mean_shunt_phase_margin_ppm,
                desc.mean_effective_noise_temp_mk,
                desc.mean_rc_corner_freq_hz,
            ],
            desc.execution_latency_ns,
            &desc.ladder_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnjnError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snjn(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.ladder_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnjnError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snjn_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnjnError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 385 Johnson-Nyquist Shunt & RC-Ladder Guard.
#[derive(Debug, Clone)]
pub struct SnjnJohnsonNyquistEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnjnJohnsonNyquistEngine {
    /// Initializes a new Johnson-Nyquist shunt guard engine with genesis root `SNJN-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNJN-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, RC-ladder bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnjnJohnsonNyquistNode],
    ) -> Result<SnjnValidatedBatch, SnjnError> {
        if !is_valid_snjn_profile(profile_id) {
            return Err(SnjnError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnjnError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnjnError::EmptyLadderNodeSet);
        }

        let mut sum_nyq: u64 = 0;
        let mut sum_therm: u64 = 0;
        let mut sum_bias: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_freq: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snjn_min_bound(
                index,
                "nyquist_rejection_db_x100",
                node.nyquist_rejection_db_x100,
                MIN_SNJN_NYQUIST_REJECTION_DB_X100,
                7_700,
            )?;
            check_snjn_min_bound(
                index,
                "ladder_thermalization_ppm",
                node.ladder_thermalization_ppm,
                MIN_SNJN_LADDER_THERMALIZATION_PPM,
                1_000_000,
            )?;
            check_snjn_min_bound(
                index,
                "bias_stability_ppm",
                node.bias_stability_ppm,
                MIN_SNJN_BIAS_STABILITY_PPM,
                1_000_000,
            )?;
            check_snjn_min_bound(
                index,
                "shunt_phase_margin_ppm",
                node.shunt_phase_margin_ppm,
                MIN_SNJN_SHUNT_PHASE_MARGIN_PPM,
                1_000_000,
            )?;
            if !(6..=95).contains(&node.effective_noise_temp_mk) {
                return Err(SnjnError::LadderOutOfBounds {
                    index,
                    field: "effective_noise_temp_mk",
                    value: node.effective_noise_temp_mk,
                });
            }
            if !(80..=24_000).contains(&node.rc_corner_freq_hz) {
                return Err(SnjnError::LadderOutOfBounds {
                    index,
                    field: "rc_corner_freq_hz",
                    value: node.rc_corner_freq_hz,
                });
            }

            sum_nyq += u64::from(node.nyquist_rejection_db_x100);
            sum_therm += u64::from(node.ladder_thermalization_ppm);
            sum_bias += u64::from(node.bias_stability_ppm);
            sum_margin += u64::from(node.shunt_phase_margin_ppm);
            sum_temp += u64::from(node.effective_noise_temp_mk);
            sum_freq += u64::from(node.rc_corner_freq_hz);
        }

        let count = nodes.len() as u64;
        Ok(SnjnValidatedBatch {
            profile_id,
            epoch,
            evaluated_ladders_count: nodes.len() as u32,
            mean_nyquist_rejection_db_x100: (sum_nyq / count) as u32,
            mean_ladder_thermalization_ppm: (sum_therm / count) as u32,
            mean_bias_stability_ppm: (sum_bias / count) as u32,
            mean_shunt_phase_margin_ppm: (sum_margin / count) as u32,
            mean_effective_noise_temp_mk: (sum_temp / count) as u32,
            mean_rc_corner_freq_hz: (sum_freq / count) as u32,
            ladder_merkle_root: derive_merkle_root_snjn(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnjnDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnjnValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnjnDescriptor, SnjnError> {
        if execution_latency_ns > MAX_SNJN_LATENCY_NS {
            return Err(SnjnError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNJN_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snjn(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_ladders_count,
            [
                batch.mean_nyquist_rejection_db_x100,
                batch.mean_ladder_thermalization_ppm,
                batch.mean_bias_stability_ppm,
                batch.mean_shunt_phase_margin_ppm,
                batch.mean_effective_noise_temp_mk,
                batch.mean_rc_corner_freq_hz,
            ],
            execution_latency_ns,
            &batch.ladder_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snjn(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.ladder_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnjnDescriptor {
            magic: SNJN_MAGIC,
            version: SNJN_WIRE_VERSION,
            flags: SNJN_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_ladders_count: batch.evaluated_ladders_count,
            mean_nyquist_rejection_db_x100: batch.mean_nyquist_rejection_db_x100,
            mean_ladder_thermalization_ppm: batch.mean_ladder_thermalization_ppm,
            mean_bias_stability_ppm: batch.mean_bias_stability_ppm,
            mean_shunt_phase_margin_ppm: batch.mean_shunt_phase_margin_ppm,
            mean_effective_noise_temp_mk: batch.mean_effective_noise_temp_mk,
            mean_rc_corner_freq_hz: batch.mean_rc_corner_freq_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ladder_merkle_root: batch.ladder_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snjn_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnjnDescriptor,
        nodes: &[SnjnJohnsonNyquistNode],
    ) -> Result<[u8; SNJN_DESCRIPTOR_BYTES], SnjnError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnjnError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnjnDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnjnJohnsonNyquistNode],
        execution_latency_ns: u64,
    ) -> Result<(SnjnDescriptor, [u8; SNJN_DESCRIPTOR_BYTES]), SnjnError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic Johnson-Nyquist RC-ladder node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snjn_node(index: u32, epoch: u32) -> SnjnJohnsonNyquistNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNJNNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnjnJohnsonNyquistNode {
        ladder_node_id: index + 1,
        nyquist_rejection_db_x100: 4_710 + (index * 53 + epoch * 17) % 1_610,
        ladder_thermalization_ppm: 998_410 + (index * 19 + epoch * 7) % 1_400,
        bias_stability_ppm: 997_680 + (index * 21 + epoch * 9) % 2_020,
        shunt_phase_margin_ppm: 996_950 + (index * 23 + epoch * 11) % 2_750,
        effective_noise_temp_mk: 11 + (index * 5 + epoch * 3) % 34,
        rc_corner_freq_hz: 620 + (index * 410 + epoch * 170) % 9_800,
        nyquist_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnjnJohnsonNyquistEngine {
        SnjnJohnsonNyquistEngine::new(
            blake3_hash(b"SNJN-UNIT-MAC-KEY"),
            blake3_hash(b"SNJN-UNIT-TX-HGEI"),
            blake3_hash(b"SNJN-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snjn_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnjnDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_THREE_STAGE_TAN_THINFILM_RC,
            PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK,
            PROFILE_MULTI_TIER_BIAS_PI_FILTER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnjnJohnsonNyquistNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snjn_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNJN_LATENCY_NS
            } else {
                180_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 385 SNJN latch must succeed");
            assert_eq!(desc.magic, SNJN_MAGIC);
            assert_eq!(desc.version, SNJN_WIRE_VERSION);
            assert_eq!(desc.flags, SNJN_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnjnDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snjn_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snjn_node(0, 1)]),
            Err(SnjnError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[]),
            Err(SnjnError::EmptyLadderNodeSet)
        ));

        let mut low_nyq = vec![make_test_snjn_node(0, 1), make_test_snjn_node(1, 1)];
        low_nyq[1].nyquist_rejection_db_x100 = MIN_SNJN_NYQUIST_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK, 1, &low_nyq, 140_000),
            Err(SnjnError::ThresholdBelowMinimum {
                index: 1,
                field: "nyquist_rejection_db_x100",
                ..
            })
        ));

        let mut low_therm = vec![make_test_snjn_node(0, 1)];
        low_therm[0].ladder_thermalization_ppm = MIN_SNJN_LADDER_THERMALIZATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MULTI_TIER_BIAS_PI_FILTER, 1, &low_therm, 140_000),
            Err(SnjnError::ThresholdBelowMinimum {
                field: "ladder_thermalization_ppm",
                ..
            })
        ));

        let mut high_freq = vec![make_test_snjn_node(0, 1)];
        high_freq[0].rc_corner_freq_hz = 24_001;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_MULTI_TIER_BIAS_PI_FILTER, 1, &high_freq, 140_000),
            Err(SnjnError::LadderOutOfBounds {
                field: "rc_corner_freq_hz",
                ..
            })
        ));

        let good = vec![make_test_snjn_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_THREE_STAGE_TAN_THINFILM_RC,
                1,
                &good,
                MAX_SNJN_LATENCY_NS + 1
            ),
            Err(SnjnError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnjnDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnjnError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snjn_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snjn_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snjn(&single),
            derive_merkle_root_snjn(&single)
        );
        let five: Vec<SnjnJohnsonNyquistNode> =
            (0..5).map(|idx| make_test_snjn_node(idx, 3)).collect();
        let eight: Vec<SnjnJohnsonNyquistNode> =
            (0..8).map(|idx| make_test_snjn_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snjn(&five);
        let r8 = derive_merkle_root_snjn(&eight);
        assert_ne!(r5, derive_merkle_root_snjn(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snjn(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snjn(&[]),
            blake3_hash(b"SNJN-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snjn_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snjn_node(0, 1);
        n.nyquist_rejection_db_x100 = 7_701;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "nyquist_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_snjn_node(0, 1);
        n.ladder_thermalization_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "ladder_thermalization_ppm",
                ..
            })
        ));

        let mut n = make_test_snjn_node(0, 1);
        n.bias_stability_ppm = MIN_SNJN_BIAS_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_STAGE_TAN_THINFILM_RC,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjnError::ThresholdBelowMinimum {
                field: "bias_stability_ppm",
                ..
            })
        ));
        n.bias_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "bias_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snjn_node(0, 1);
        n.shunt_phase_margin_ppm = MIN_SNJN_SHUNT_PHASE_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_STAGE_TAN_THINFILM_RC,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjnError::ThresholdBelowMinimum {
                field: "shunt_phase_margin_ppm",
                ..
            })
        ));
        n.shunt_phase_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "shunt_phase_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snjn_node(0, 1);
        n.effective_noise_temp_mk = 5;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_STAGE_TAN_THINFILM_RC,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjnError::LadderOutOfBounds {
                field: "effective_noise_temp_mk",
                ..
            })
        ));
        n.effective_noise_temp_mk = 96;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "effective_noise_temp_mk",
                ..
            })
        ));

        let mut n = make_test_snjn_node(0, 1);
        n.rc_corner_freq_hz = 79;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_STAGE_TAN_THINFILM_RC, 1, &[n]),
            Err(SnjnError::LadderOutOfBounds {
                field: "rc_corner_freq_hz",
                ..
            })
        ));

        let nodes = vec![make_test_snjn_node(0, 1), make_test_snjn_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNJN");
        assert_eq!(wire[4], SNJN_WIRE_VERSION);
        assert_eq!(wire[5], SNJN_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CRYO_NPO_SHUNT_CHILL_BLOCK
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
        assert_eq!(&wire[112..144], &desc.ladder_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnjnDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snjn_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnjnJohnsonNyquistNode {
            ladder_node_id: 1,
            nyquist_rejection_db_x100: MIN_SNJN_NYQUIST_REJECTION_DB_X100,
            ladder_thermalization_ppm: MIN_SNJN_LADDER_THERMALIZATION_PPM,
            bias_stability_ppm: MIN_SNJN_BIAS_STABILITY_PPM,
            shunt_phase_margin_ppm: MIN_SNJN_SHUNT_PHASE_MARGIN_PPM,
            effective_noise_temp_mk: 6,
            rc_corner_freq_hz: 80,
            nyquist_telemetry_digest: blake3_hash(b"MIN-NYQUIST"),
        };
        let max_node = SnjnJohnsonNyquistNode {
            ladder_node_id: 2,
            nyquist_rejection_db_x100: 7_700,
            ladder_thermalization_ppm: 1_000_000,
            bias_stability_ppm: 1_000_000,
            shunt_phase_margin_ppm: 1_000_000,
            effective_noise_temp_mk: 95,
            rc_corner_freq_hz: 24_000,
            nyquist_telemetry_digest: blake3_hash(b"MAX-NYQUIST"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_MULTI_TIER_BIAS_PI_FILTER,
                1,
                &[min_node, max_node],
                MAX_SNJN_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_nyquist_rejection_db_x100, 5_775);
        assert_eq!(desc.mean_ladder_thermalization_ppm, 998_000);
        assert_eq!(desc.mean_bias_stability_ppm, 997_500);
        assert_eq!(desc.mean_shunt_phase_margin_ppm, 997_000);
        assert_eq!(desc.mean_effective_noise_temp_mk, 50);
        assert_eq!(desc.mean_rc_corner_freq_hz, 12_040);
        assert_eq!(desc.execution_latency_ns, MAX_SNJN_LATENCY_NS);
    }
}
