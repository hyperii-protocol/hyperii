#![forbid(unsafe_code)]

//! Stage 347 (`SNHC` — ADR-578 / CONF-329 / Chapter 331):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin HEMT Cryo-Preamplifier Bias & Power-Dissipation Guard Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic HEMT LNA preamplifier stages, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`SNHC`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNHC-HEMT-PREAMP-GUARD-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 347 (`SNHC`).
pub const SNHC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x48, 0x43];
/// Wire protocol version for Stage 347 descriptors.
pub const SNHC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnhcDescriptor`].
pub const SNHC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 347 descriptors.
pub const SNHC_FLAG_HEMT_BIAS_STABILIZED: u8 = 0x01;
pub const SNHC_FLAG_THERMAL_DISSIPATION_CAPPED: u8 = 0x02;
pub const SNHC_FLAG_GAIN_FLATNESS_LOCKED: u8 = 0x04;
pub const SNHC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNHC_DEFAULT_FLAGS: u8 = SNHC_FLAG_HEMT_BIAS_STABILIZED
    | SNHC_FLAG_THERMAL_DISSIPATION_CAPPED
    | SNHC_FLAG_GAIN_FLATNESS_LOCKED
    | SNHC_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin HEMT cryo-preamplifier bias & power-dissipation profiles.
pub const PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE: u16 = 0x0101;
pub const PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA: u16 = 0x0102;
pub const PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP: u16 = 0x0103;

/// Maximum permitted HEMT preamplifier guard execution latency (10.00 ms).
pub const MAX_SNHC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cryogenic HEMT gain flatness (30.00 dB = 3,000 x100).
pub const MIN_SNHC_GAIN_FLATNESS_DB_X100: u32 = 3_000;
/// Minimum required drain-source bias quiescent stability (0.995000 = 995,000 ppm).
pub const MIN_SNHC_DRAIN_BIAS_STABILITY_PPM: u32 = 995_000;
/// Minimum required 4K thermal dissipation headroom margin (0.996000 = 996,000 ppm).
pub const MIN_SNHC_THERMAL_HEADROOM_PPM: u32 = 996_000;
/// Minimum required amplifier noise-temperature immunity (0.994000 = 994,000 ppm).
pub const MIN_SNHC_NOISE_IMMUNITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 347 keyed MACs.
pub const SNHC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNHC-HEMT-PREAMP-GUARD-V1";

/// Error variants surfaced by Stage 347 HEMT preamplifier guard synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnhcError {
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
    EmptyHemtPreampSet,
    PreampOutOfBounds {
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

impl fmt::Display for SnhcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNHC byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNHC magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNHC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNHC flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNHC HEMT preamp profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNHC epoch {provided_epoch} (last latched: {last_epoch})"
            ),
            Self::EmptyHemtPreampSet => write!(f, "empty SNHC HEMT preamplifier node set"),
            Self::PreampOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNHC HEMT preamp node {index} field `{field}` out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNHC HEMT preamp node {index} field `{field}` = {value} below minimum {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNHC latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "invalid SNHC HEMT preamp Merkle root"),
            Self::InvalidTelemetryDigest => write!(f, "invalid SNHC telemetry digest"),
            Self::InvalidPostStateRoot => write!(f, "invalid SNHC latched post-state root"),
            Self::InvalidMac => write!(f, "invalid SNHC keyed BLAKE3 MAC"),
        }
    }
}

impl std::error::Error for SnhcError {}

/// Per-node HEMT cryo-preamplifier bias & power-dissipation telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnhcHemtPreampNode {
    pub hemt_node_id: u32,
    pub cryo_gain_flatness_db_x100: u32,
    pub drain_bias_stability_ppm: u32,
    pub thermal_headroom_margin_ppm: u32,
    pub noise_temperature_immunity_ppm: u32,
    pub lna_dissipation_uw: u32,
    pub hemt_noise_temp_mk: u32,
    pub hemt_telemetry_digest: [u8; 32],
}

impl SnhcHemtPreampNode {
    /// Deterministic BLAKE3 leaf hash representing this HEMT preamplifier node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNHCLEAF");
        buf[8..12].copy_from_slice(&self.hemt_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cryo_gain_flatness_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.drain_bias_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.thermal_headroom_margin_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.noise_temperature_immunity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.lna_dissipation_uw.to_le_bytes());
        buf[32..36].copy_from_slice(&self.hemt_noise_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.hemt_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 347 (`SNHC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnhcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_preamps_count: u32,
    pub mean_cryo_gain_flatness_db_x100: u32,
    pub mean_drain_bias_stability_ppm: u32,
    pub mean_thermal_headroom_margin_ppm: u32,
    pub mean_noise_temperature_immunity_ppm: u32,
    pub mean_lna_dissipation_uw: u32,
    pub mean_hemt_noise_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub preamp_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnhcDescriptor>() == SNHC_DESCRIPTOR_BYTES);

/// Validated HEMT preamplifier batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnhcValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_preamps_count: u32,
    pub mean_cryo_gain_flatness_db_x100: u32,
    pub mean_drain_bias_stability_ppm: u32,
    pub mean_thermal_headroom_margin_ppm: u32,
    pub mean_noise_temperature_immunity_ppm: u32,
    pub mean_lna_dissipation_uw: u32,
    pub mean_hemt_noise_temp_mk: u32,
    pub preamp_merkle_root: [u8; 32],
}

/// Validates whether a Stage 347 HEMT preamplifier profile identifier is supported.
#[must_use]
pub const fn is_valid_snhc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE
            | PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA
            | PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over HEMT preamplifier nodes.
#[must_use]
pub fn derive_merkle_root_snhc(nodes: &[SnhcHemtPreampNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNHC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnhcHemtPreampNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNHC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over HEMT preamplifier means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snhc(
    profile_id: u16,
    epoch: u32,
    evaluated_preamps_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    preamp_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNHC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_preamps_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(preamp_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snhc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    preamp_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNHC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(preamp_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNHC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snhc_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNHC_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snhc_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnhcError> {
    if value > max_allowed {
        return Err(SnhcError::PreampOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnhcError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnhcDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNHC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNHC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_preamps_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cryo_gain_flatness_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_drain_bias_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_thermal_headroom_margin_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_noise_temperature_immunity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_lna_dissipation_uw.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_hemt_noise_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.preamp_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnhcError> {
        if bytes.len() != SNHC_DESCRIPTOR_BYTES {
            return Err(SnhcError::InvalidLength {
                expected: SNHC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_preamps_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_cryo_gain_flatness_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_drain_bias_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_thermal_headroom_margin_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_noise_temperature_immunity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_lna_dissipation_uw =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_hemt_noise_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut preamp_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        preamp_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_preamps_count,
            mean_cryo_gain_flatness_db_x100,
            mean_drain_bias_stability_ppm,
            mean_thermal_headroom_margin_ppm,
            mean_noise_temperature_immunity_ppm,
            mean_lna_dissipation_uw,
            mean_hemt_noise_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            preamp_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 347 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnhcHemtPreampNode]>,
    ) -> Result<Self, SnhcError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNHC_MAGIC {
            return Err(SnhcError::InvalidMagic(desc.magic));
        }
        if desc.version != SNHC_WIRE_VERSION {
            return Err(SnhcError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNHC_DEFAULT_FLAGS {
            return Err(SnhcError::InvalidFlags(desc.flags));
        }
        if !is_valid_snhc_profile(desc.profile_id) {
            return Err(SnhcError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_preamps_count == 0 {
            return Err(SnhcError::EmptyHemtPreampSet);
        }
        if desc.execution_latency_ns > MAX_SNHC_LATENCY_NS {
            return Err(SnhcError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNHC_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_preamps_count as usize {
                return Err(SnhcError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snhc(nodes);
            if desc.preamp_merkle_root != expected_merkle {
                return Err(SnhcError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snhc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_preamps_count,
            [
                desc.mean_cryo_gain_flatness_db_x100,
                desc.mean_drain_bias_stability_ppm,
                desc.mean_thermal_headroom_margin_ppm,
                desc.mean_noise_temperature_immunity_ppm,
                desc.mean_lna_dissipation_uw,
                desc.mean_hemt_noise_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.preamp_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnhcError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snhc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.preamp_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnhcError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snhc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnhcError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 347 HEMT Cryo-Preamplifier Bias & Dissipation Guard.
#[derive(Debug, Clone)]
pub struct SnhcHemtPreampEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnhcHemtPreampEngine {
    /// Initializes a new HEMT preamplifier guard engine with genesis root `SNHC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNHC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, HEMT preamp bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnhcHemtPreampNode],
    ) -> Result<SnhcValidatedBatch, SnhcError> {
        if !is_valid_snhc_profile(profile_id) {
            return Err(SnhcError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnhcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnhcError::EmptyHemtPreampSet);
        }

        let mut sum_gain: u64 = 0;
        let mut sum_bias: u64 = 0;
        let mut sum_headroom: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_diss: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snhc_min_bound(
                index,
                "cryo_gain_flatness_db_x100",
                node.cryo_gain_flatness_db_x100,
                MIN_SNHC_GAIN_FLATNESS_DB_X100,
                5_500,
            )?;
            check_snhc_min_bound(
                index,
                "drain_bias_stability_ppm",
                node.drain_bias_stability_ppm,
                MIN_SNHC_DRAIN_BIAS_STABILITY_PPM,
                1_000_000,
            )?;
            check_snhc_min_bound(
                index,
                "thermal_headroom_margin_ppm",
                node.thermal_headroom_margin_ppm,
                MIN_SNHC_THERMAL_HEADROOM_PPM,
                1_000_000,
            )?;
            check_snhc_min_bound(
                index,
                "noise_temperature_immunity_ppm",
                node.noise_temperature_immunity_ppm,
                MIN_SNHC_NOISE_IMMUNITY_PPM,
                1_000_000,
            )?;
            if !(50..=4_500).contains(&node.lna_dissipation_uw) {
                return Err(SnhcError::PreampOutOfBounds {
                    index,
                    field: "lna_dissipation_uw",
                    value: node.lna_dissipation_uw,
                });
            }
            if !(900..=4_800).contains(&node.hemt_noise_temp_mk) {
                return Err(SnhcError::PreampOutOfBounds {
                    index,
                    field: "hemt_noise_temp_mk",
                    value: node.hemt_noise_temp_mk,
                });
            }

            sum_gain += u64::from(node.cryo_gain_flatness_db_x100);
            sum_bias += u64::from(node.drain_bias_stability_ppm);
            sum_headroom += u64::from(node.thermal_headroom_margin_ppm);
            sum_noise += u64::from(node.noise_temperature_immunity_ppm);
            sum_diss += u64::from(node.lna_dissipation_uw);
            sum_temp += u64::from(node.hemt_noise_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnhcValidatedBatch {
            profile_id,
            epoch,
            evaluated_preamps_count: nodes.len() as u32,
            mean_cryo_gain_flatness_db_x100: (sum_gain / count) as u32,
            mean_drain_bias_stability_ppm: (sum_bias / count) as u32,
            mean_thermal_headroom_margin_ppm: (sum_headroom / count) as u32,
            mean_noise_temperature_immunity_ppm: (sum_noise / count) as u32,
            mean_lna_dissipation_uw: (sum_diss / count) as u32,
            mean_hemt_noise_temp_mk: (sum_temp / count) as u32,
            preamp_merkle_root: derive_merkle_root_snhc(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnhcDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnhcValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnhcDescriptor, SnhcError> {
        if execution_latency_ns > MAX_SNHC_LATENCY_NS {
            return Err(SnhcError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNHC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snhc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_preamps_count,
            [
                batch.mean_cryo_gain_flatness_db_x100,
                batch.mean_drain_bias_stability_ppm,
                batch.mean_thermal_headroom_margin_ppm,
                batch.mean_noise_temperature_immunity_ppm,
                batch.mean_lna_dissipation_uw,
                batch.mean_hemt_noise_temp_mk,
            ],
            execution_latency_ns,
            &batch.preamp_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snhc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.preamp_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnhcDescriptor {
            magic: SNHC_MAGIC,
            version: SNHC_WIRE_VERSION,
            flags: SNHC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_preamps_count: batch.evaluated_preamps_count,
            mean_cryo_gain_flatness_db_x100: batch.mean_cryo_gain_flatness_db_x100,
            mean_drain_bias_stability_ppm: batch.mean_drain_bias_stability_ppm,
            mean_thermal_headroom_margin_ppm: batch.mean_thermal_headroom_margin_ppm,
            mean_noise_temperature_immunity_ppm: batch.mean_noise_temperature_immunity_ppm,
            mean_lna_dissipation_uw: batch.mean_lna_dissipation_uw,
            mean_hemt_noise_temp_mk: batch.mean_hemt_noise_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            preamp_merkle_root: batch.preamp_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snhc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnhcDescriptor,
        nodes: &[SnhcHemtPreampNode],
    ) -> Result<[u8; SNHC_DESCRIPTOR_BYTES], SnhcError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnhcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnhcDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnhcHemtPreampNode],
        execution_latency_ns: u64,
    ) -> Result<(SnhcDescriptor, [u8; SNHC_DESCRIPTOR_BYTES]), SnhcError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a HEMT preamplifier node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snhc_node(index: u32, epoch: u32) -> SnhcHemtPreampNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNHCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnhcHemtPreampNode {
        hemt_node_id: index + 1,
        cryo_gain_flatness_db_x100: 3_620 + (index * 47 + epoch * 19) % 1_200,
        drain_bias_stability_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        thermal_headroom_margin_ppm: 998_250 + (index * 17 + epoch * 5) % 1_650,
        noise_temperature_immunity_ppm: 996_900 + (index * 23 + epoch * 11) % 2_850,
        lna_dissipation_uw: 320 + (index * 95 + epoch * 35) % 1_650,
        hemt_noise_temp_mk: 1_450 + (index * 110 + epoch * 45) % 1_800,
        hemt_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnhcHemtPreampEngine {
        SnhcHemtPreampEngine::new(
            blake3_hash(b"SNHC-UNIT-MAC-KEY"),
            blake3_hash(b"SNHC-UNIT-TX-HGEI"),
            blake3_hash(b"SNHC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snhc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnhcDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
            PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA,
            PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnhcHemtPreampNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snhc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNHC_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 347 SNHC latch must succeed");
            assert_eq!(desc.magic, SNHC_MAGIC);
            assert_eq!(desc.version, SNHC_WIRE_VERSION);
            assert_eq!(desc.flags, SNHC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnhcDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snhc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snhc_node(0, 1)]),
            Err(SnhcError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE, 1, &[]),
            Err(SnhcError::EmptyHemtPreampSet)
        ));

        let mut low_gain = vec![make_test_snhc_node(0, 1), make_test_snhc_node(1, 1)];
        low_gain[1].cryo_gain_flatness_db_x100 = MIN_SNHC_GAIN_FLATNESS_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA, 1, &low_gain, 140_000),
            Err(SnhcError::ThresholdBelowMinimum {
                index: 1,
                field: "cryo_gain_flatness_db_x100",
                ..
            })
        ));

        let mut low_bias = vec![make_test_snhc_node(0, 1)];
        low_bias[0].drain_bias_stability_ppm = MIN_SNHC_DRAIN_BIAS_STABILITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP,
                1,
                &low_bias,
                140_000
            ),
            Err(SnhcError::ThresholdBelowMinimum {
                field: "drain_bias_stability_ppm",
                ..
            })
        ));

        let mut high_temp = vec![make_test_snhc_node(0, 1)];
        high_temp[0].hemt_noise_temp_mk = 4_801;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP,
                1,
                &high_temp,
                140_000
            ),
            Err(SnhcError::PreampOutOfBounds {
                field: "hemt_noise_temp_mk",
                ..
            })
        ));

        let good = vec![make_test_snhc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                &good,
                MAX_SNHC_LATENCY_NS + 1
            ),
            Err(SnhcError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnhcDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnhcError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snhc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snhc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snhc(&single),
            derive_merkle_root_snhc(&single)
        );
        let five: Vec<SnhcHemtPreampNode> = (0..5).map(|idx| make_test_snhc_node(idx, 3)).collect();
        let eight: Vec<SnhcHemtPreampNode> =
            (0..8).map(|idx| make_test_snhc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snhc(&five);
        let r8 = derive_merkle_root_snhc(&eight);
        assert_ne!(r5, derive_merkle_root_snhc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snhc(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snhc(&[]),
            blake3_hash(b"SNHC-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snhc_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snhc_node(0, 1);
        n.cryo_gain_flatness_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE, 1, &[n]),
            Err(SnhcError::PreampOutOfBounds {
                field: "cryo_gain_flatness_db_x100",
                ..
            })
        ));

        let mut n = make_test_snhc_node(0, 1);
        n.drain_bias_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE, 1, &[n]),
            Err(SnhcError::PreampOutOfBounds {
                field: "drain_bias_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snhc_node(0, 1);
        n.thermal_headroom_margin_ppm = MIN_SNHC_THERMAL_HEADROOM_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::ThresholdBelowMinimum {
                field: "thermal_headroom_margin_ppm",
                ..
            })
        ));
        n.thermal_headroom_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::PreampOutOfBounds {
                field: "thermal_headroom_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snhc_node(0, 1);
        n.noise_temperature_immunity_ppm = MIN_SNHC_NOISE_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::ThresholdBelowMinimum {
                field: "noise_temperature_immunity_ppm",
                ..
            })
        ));
        n.noise_temperature_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::PreampOutOfBounds {
                field: "noise_temperature_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_snhc_node(0, 1);
        n.lna_dissipation_uw = 49;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::PreampOutOfBounds {
                field: "lna_dissipation_uw",
                ..
            })
        ));
        n.lna_dissipation_uw = 4_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnhcError::PreampOutOfBounds {
                field: "lna_dissipation_uw",
                ..
            })
        ));

        let mut n = make_test_snhc_node(0, 1);
        n.hemt_noise_temp_mk = 899;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_LOW_NOISE_INGAAS_HEMT_STAGE, 1, &[n]),
            Err(SnhcError::PreampOutOfBounds {
                field: "hemt_noise_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snhc_node(0, 1), make_test_snhc_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA, 1, &nodes, 240_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNHC");
        assert_eq!(wire[4], SNHC_WIRE_VERSION);
        assert_eq!(wire[5], SNHC_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_PULSED_DUTY_CYCLED_CRYO_LNA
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
        assert_eq!(&wire[112..144], &desc.preamp_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnhcDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snhc_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnhcHemtPreampNode {
            hemt_node_id: 1,
            cryo_gain_flatness_db_x100: MIN_SNHC_GAIN_FLATNESS_DB_X100,
            drain_bias_stability_ppm: MIN_SNHC_DRAIN_BIAS_STABILITY_PPM,
            thermal_headroom_margin_ppm: MIN_SNHC_THERMAL_HEADROOM_PPM,
            noise_temperature_immunity_ppm: MIN_SNHC_NOISE_IMMUNITY_PPM,
            lna_dissipation_uw: 50,
            hemt_noise_temp_mk: 900,
            hemt_telemetry_digest: blake3_hash(b"MIN-HEMT-PREAMP"),
        };
        let max_node = SnhcHemtPreampNode {
            hemt_node_id: 2,
            cryo_gain_flatness_db_x100: 5_500,
            drain_bias_stability_ppm: 1_000_000,
            thermal_headroom_margin_ppm: 1_000_000,
            noise_temperature_immunity_ppm: 1_000_000,
            lna_dissipation_uw: 4_500,
            hemt_noise_temp_mk: 4_800,
            hemt_telemetry_digest: blake3_hash(b"MAX-HEMT-PREAMP"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ZERO_BACKACTION_FOUR_KELVIN_PREAMP,
                1,
                &[min_node, max_node],
                MAX_SNHC_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_cryo_gain_flatness_db_x100, 4_250);
        assert_eq!(desc.mean_drain_bias_stability_ppm, 997_500);
        assert_eq!(desc.mean_thermal_headroom_margin_ppm, 998_000);
        assert_eq!(desc.mean_noise_temperature_immunity_ppm, 997_000);
        assert_eq!(desc.mean_lna_dissipation_uw, 2_275);
        assert_eq!(desc.mean_hemt_noise_temp_mk, 2_850);
        assert_eq!(desc.execution_latency_ns, MAX_SNHC_LATENCY_NS);
    }
}
