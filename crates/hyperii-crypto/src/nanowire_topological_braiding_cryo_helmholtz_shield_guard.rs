#![forbid(unsafe_code)]

//! Stage 359 (`SNMH`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding NbTi Helmholtz Active-Cancellation & Mu-Metal Flux-Shield Guard
//! Engine (`ADR-590`, `CONF-341`, Chapter 343).
//!
//! Enforces sub-kelvin active flux cancellation, cryoperm mu-metal attenuation stability,
//! DC/AC magnetic shielding factor, vortex-drift immunity, residual stray-flux bounds,
//! and `< 10.00 ms` execution latency SLOs over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNMH-HELMHOLTZ-SHIELD-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 359 (`SNMH`).
pub const SNMH_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x48];
/// Wire protocol version for Stage 359 descriptors.
pub const SNMH_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnmhDescriptor`].
pub const SNMH_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 359 descriptors.
pub const SNMH_FLAG_HELMHOLTZ_NULL_LOCKED: u8 = 0x01;
pub const SNMH_FLAG_MUMETAL_SHIELD_SEALED: u8 = 0x02;
pub const SNMH_FLAG_PERSISTENT_COIL_ACTIVE: u8 = 0x04;
pub const SNMH_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNMH_DEFAULT_FLAGS: u8 = SNMH_FLAG_HELMHOLTZ_NULL_LOCKED
    | SNMH_FLAG_MUMETAL_SHIELD_SEALED
    | SNMH_FLAG_PERSISTENT_COIL_ACTIVE
    | SNMH_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Helmholtz & mu-metal flux-shield profiles.
pub const PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP: u16 = 0x0101;
pub const PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL: u16 = 0x0102;
pub const PROFILE_SUPERCONDUCTING_PERSISTENT_COIL: u16 = 0x0103;

/// Maximum permitted Helmholtz shield guard engine execution latency (10.00 ms).
pub const MAX_SNMH_LATENCY_NS: u64 = 10_000_000;
/// Minimum required active flux cancellation ratio (0.995000 = 995,000 ppm).
pub const MIN_SNMH_FLUX_CANCELLATION_PPM: u32 = 995_000;
/// Minimum required mu-metal barrel attenuation stability (0.996000 = 996,000 ppm).
pub const MIN_SNMH_MUMETAL_ATTENUATION_STABILITY_PPM: u32 = 996_000;
/// Minimum required DC/AC magnetic shielding factor (35.00 dB = 3,500 x100).
pub const MIN_SNMH_DC_AC_SHIELD_FACTOR_DB_X100: u32 = 3_500;
/// Minimum required Abrikosov vortex-drift immunity (0.994000 = 994,000 ppm).
pub const MIN_SNMH_VORTEX_DRIFT_IMMUNITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 359 keyed MACs.
pub const SNMH_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNMH-HELMHOLTZ-SHIELD-V1";

/// Error variants surfaced by Stage 359 Helmholtz & mu-metal shield engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmhError {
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
    EmptyShieldNodeSet,
    ShieldOutOfBounds {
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

impl fmt::Display for SnmhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNMH descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNMH magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMH wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNMH flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNMH profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNMH non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyShieldNodeSet => write!(f, "SNMH shield node slice must not be empty"),
            Self::ShieldOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNMH shield node {index} field `{field}` out of bounds: {value}"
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
                    "SNMH shield node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNMH latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNMH shield Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNMH telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNMH latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNMH keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnmhError {}

/// Single cryogenic Helmholtz coil & mu-metal shield telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmhHelmholtzShieldNode {
    pub shield_node_id: u32,
    pub flux_cancellation_ppm: u32,
    pub mumetal_attenuation_stability_ppm: u32,
    pub dc_ac_shield_factor_db_x100: u32,
    pub vortex_drift_immunity_ppm: u32,
    pub residual_stray_flux_nt: u32,
    pub helmholtz_servo_bandwidth_hz: u32,
    pub shield_telemetry_digest: [u8; 32],
}

impl SnmhHelmholtzShieldNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNMHLEAF");
        buf[8..12].copy_from_slice(&self.shield_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flux_cancellation_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mumetal_attenuation_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.dc_ac_shield_factor_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.vortex_drift_immunity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_stray_flux_nt.to_le_bytes());
        buf[32..36].copy_from_slice(&self.helmholtz_servo_bandwidth_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.shield_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 359 (`SNMH`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmhDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_shields_count: u32,
    pub mean_flux_cancellation_ppm: u32,
    pub mean_mumetal_attenuation_stability_ppm: u32,
    pub mean_dc_ac_shield_factor_db_x100: u32,
    pub mean_vortex_drift_immunity_ppm: u32,
    pub mean_residual_stray_flux_nt: u32,
    pub mean_helmholtz_servo_bandwidth_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub shield_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmhDescriptor>() == SNMH_DESCRIPTOR_BYTES);

/// Validated Helmholtz shield batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmhValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_shields_count: u32,
    pub mean_flux_cancellation_ppm: u32,
    pub mean_mumetal_attenuation_stability_ppm: u32,
    pub mean_dc_ac_shield_factor_db_x100: u32,
    pub mean_vortex_drift_immunity_ppm: u32,
    pub mean_residual_stray_flux_nt: u32,
    pub mean_helmholtz_servo_bandwidth_hz: u32,
    pub shield_merkle_root: [u8; 32],
}

/// Validates whether a Stage 359 Helmholtz shield profile identifier is supported.
#[must_use]
pub const fn is_valid_snmh_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP
            | PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL
            | PROFILE_SUPERCONDUCTING_PERSISTENT_COIL
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over shield nodes.
#[must_use]
pub fn derive_merkle_root_snmh(nodes: &[SnmhHelmholtzShieldNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNMH-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnmhHelmholtzShieldNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNMH");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over shield means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snmh(
    profile_id: u16,
    epoch: u32,
    evaluated_shields_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    shield_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNMH-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_shields_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(shield_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snmh(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    shield_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNMH-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(shield_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNMH_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snmh_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNMH_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snmh_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnmhError> {
    if value > max_allowed {
        return Err(SnmhError::ShieldOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnmhError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnmhDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNMH_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNMH_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_shields_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_flux_cancellation_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_mumetal_attenuation_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_dc_ac_shield_factor_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_vortex_drift_immunity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_stray_flux_nt.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_helmholtz_servo_bandwidth_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.shield_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnmhError> {
        if bytes.len() != SNMH_DESCRIPTOR_BYTES {
            return Err(SnmhError::InvalidLength {
                expected: SNMH_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_shields_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_flux_cancellation_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_mumetal_attenuation_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_dc_ac_shield_factor_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_vortex_drift_immunity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_stray_flux_nt =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_helmholtz_servo_bandwidth_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut shield_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        shield_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_shields_count,
            mean_flux_cancellation_ppm,
            mean_mumetal_attenuation_stability_ppm,
            mean_dc_ac_shield_factor_db_x100,
            mean_vortex_drift_immunity_ppm,
            mean_residual_stray_flux_nt,
            mean_helmholtz_servo_bandwidth_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            shield_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 359 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnmhHelmholtzShieldNode]>,
    ) -> Result<Self, SnmhError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNMH_MAGIC {
            return Err(SnmhError::InvalidMagic(desc.magic));
        }
        if desc.version != SNMH_WIRE_VERSION {
            return Err(SnmhError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNMH_DEFAULT_FLAGS {
            return Err(SnmhError::InvalidFlags(desc.flags));
        }
        if !is_valid_snmh_profile(desc.profile_id) {
            return Err(SnmhError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_shields_count == 0 {
            return Err(SnmhError::EmptyShieldNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNMH_LATENCY_NS {
            return Err(SnmhError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNMH_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_shields_count as usize {
                return Err(SnmhError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snmh(nodes);
            if desc.shield_merkle_root != expected_merkle {
                return Err(SnmhError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snmh(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_shields_count,
            [
                desc.mean_flux_cancellation_ppm,
                desc.mean_mumetal_attenuation_stability_ppm,
                desc.mean_dc_ac_shield_factor_db_x100,
                desc.mean_vortex_drift_immunity_ppm,
                desc.mean_residual_stray_flux_nt,
                desc.mean_helmholtz_servo_bandwidth_hz,
            ],
            desc.execution_latency_ns,
            &desc.shield_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnmhError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snmh(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.shield_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnmhError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snmh_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnmhError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 359 Helmholtz Active-Cancellation & Mu-Metal Shield.
#[derive(Debug, Clone)]
pub struct SnmhHelmholtzShieldEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnmhHelmholtzShieldEngine {
    /// Initializes a new Helmholtz shield guard engine with genesis root `SNMH-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNMH-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, shield bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnmhHelmholtzShieldNode],
    ) -> Result<SnmhValidatedBatch, SnmhError> {
        if !is_valid_snmh_profile(profile_id) {
            return Err(SnmhError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnmhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnmhError::EmptyShieldNodeSet);
        }

        let mut sum_cancel: u64 = 0;
        let mut sum_mu: u64 = 0;
        let mut sum_factor: u64 = 0;
        let mut sum_vortex: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_bw: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snmh_min_bound(
                index,
                "flux_cancellation_ppm",
                node.flux_cancellation_ppm,
                MIN_SNMH_FLUX_CANCELLATION_PPM,
                1_000_000,
            )?;
            check_snmh_min_bound(
                index,
                "mumetal_attenuation_stability_ppm",
                node.mumetal_attenuation_stability_ppm,
                MIN_SNMH_MUMETAL_ATTENUATION_STABILITY_PPM,
                1_000_000,
            )?;
            check_snmh_min_bound(
                index,
                "dc_ac_shield_factor_db_x100",
                node.dc_ac_shield_factor_db_x100,
                MIN_SNMH_DC_AC_SHIELD_FACTOR_DB_X100,
                6_500,
            )?;
            check_snmh_min_bound(
                index,
                "vortex_drift_immunity_ppm",
                node.vortex_drift_immunity_ppm,
                MIN_SNMH_VORTEX_DRIFT_IMMUNITY_PPM,
                1_000_000,
            )?;
            if !(1..=1_400).contains(&node.residual_stray_flux_nt) {
                return Err(SnmhError::ShieldOutOfBounds {
                    index,
                    field: "residual_stray_flux_nt",
                    value: node.residual_stray_flux_nt,
                });
            }
            if !(20..=2_800).contains(&node.helmholtz_servo_bandwidth_hz) {
                return Err(SnmhError::ShieldOutOfBounds {
                    index,
                    field: "helmholtz_servo_bandwidth_hz",
                    value: node.helmholtz_servo_bandwidth_hz,
                });
            }

            sum_cancel += u64::from(node.flux_cancellation_ppm);
            sum_mu += u64::from(node.mumetal_attenuation_stability_ppm);
            sum_factor += u64::from(node.dc_ac_shield_factor_db_x100);
            sum_vortex += u64::from(node.vortex_drift_immunity_ppm);
            sum_flux += u64::from(node.residual_stray_flux_nt);
            sum_bw += u64::from(node.helmholtz_servo_bandwidth_hz);
        }

        let count = nodes.len() as u64;
        Ok(SnmhValidatedBatch {
            profile_id,
            epoch,
            evaluated_shields_count: nodes.len() as u32,
            mean_flux_cancellation_ppm: (sum_cancel / count) as u32,
            mean_mumetal_attenuation_stability_ppm: (sum_mu / count) as u32,
            mean_dc_ac_shield_factor_db_x100: (sum_factor / count) as u32,
            mean_vortex_drift_immunity_ppm: (sum_vortex / count) as u32,
            mean_residual_stray_flux_nt: (sum_flux / count) as u32,
            mean_helmholtz_servo_bandwidth_hz: (sum_bw / count) as u32,
            shield_merkle_root: derive_merkle_root_snmh(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnmhDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnmhValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnmhDescriptor, SnmhError> {
        if execution_latency_ns > MAX_SNMH_LATENCY_NS {
            return Err(SnmhError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNMH_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snmh(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_shields_count,
            [
                batch.mean_flux_cancellation_ppm,
                batch.mean_mumetal_attenuation_stability_ppm,
                batch.mean_dc_ac_shield_factor_db_x100,
                batch.mean_vortex_drift_immunity_ppm,
                batch.mean_residual_stray_flux_nt,
                batch.mean_helmholtz_servo_bandwidth_hz,
            ],
            execution_latency_ns,
            &batch.shield_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snmh(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.shield_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnmhDescriptor {
            magic: SNMH_MAGIC,
            version: SNMH_WIRE_VERSION,
            flags: SNMH_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_shields_count: batch.evaluated_shields_count,
            mean_flux_cancellation_ppm: batch.mean_flux_cancellation_ppm,
            mean_mumetal_attenuation_stability_ppm: batch.mean_mumetal_attenuation_stability_ppm,
            mean_dc_ac_shield_factor_db_x100: batch.mean_dc_ac_shield_factor_db_x100,
            mean_vortex_drift_immunity_ppm: batch.mean_vortex_drift_immunity_ppm,
            mean_residual_stray_flux_nt: batch.mean_residual_stray_flux_nt,
            mean_helmholtz_servo_bandwidth_hz: batch.mean_helmholtz_servo_bandwidth_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            shield_merkle_root: batch.shield_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snmh_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnmhDescriptor,
        nodes: &[SnmhHelmholtzShieldNode],
    ) -> Result<[u8; SNMH_DESCRIPTOR_BYTES], SnmhError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnmhError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnmhDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnmhHelmholtzShieldNode],
        execution_latency_ns: u64,
    ) -> Result<(SnmhDescriptor, [u8; SNMH_DESCRIPTOR_BYTES]), SnmhError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Helmholtz shield telemetry node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snmh_node(index: u32, epoch: u32) -> SnmhHelmholtzShieldNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNMHNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnmhHelmholtzShieldNode {
        shield_node_id: index + 1,
        flux_cancellation_ppm: 997_650 + (index * 19 + epoch * 7) % 2_150,
        mumetal_attenuation_stability_ppm: 998_300 + (index * 17 + epoch * 5) % 1_550,
        dc_ac_shield_factor_db_x100: 4_120 + (index * 51 + epoch * 21) % 1_450,
        vortex_drift_immunity_ppm: 996_850 + (index * 23 + epoch * 11) % 2_900,
        residual_stray_flux_nt: 35 + (index * 29 + epoch * 13) % 680,
        helmholtz_servo_bandwidth_hz: 180 + (index * 55 + epoch * 20) % 1_250,
        shield_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnmhHelmholtzShieldEngine {
        SnmhHelmholtzShieldEngine::new(
            blake3_hash(b"SNMH-UNIT-MAC-KEY"),
            blake3_hash(b"SNMH-UNIT-TX-HGEI"),
            blake3_hash(b"SNMH-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snmh_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnmhDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP,
            PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL,
            PROFILE_SUPERCONDUCTING_PERSISTENT_COIL,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnmhHelmholtzShieldNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snmh_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNMH_LATENCY_NS
            } else {
                210_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 359 SNMH latch must succeed");
            assert_eq!(desc.magic, SNMH_MAGIC);
            assert_eq!(desc.version, SNMH_WIRE_VERSION);
            assert_eq!(desc.flags, SNMH_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnmhDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snmh_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snmh_node(0, 1)]),
            Err(SnmhError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[]),
            Err(SnmhError::EmptyShieldNodeSet)
        ));

        let mut low_cancel = vec![make_test_snmh_node(0, 1), make_test_snmh_node(1, 1)];
        low_cancel[1].flux_cancellation_ppm = MIN_SNMH_FLUX_CANCELLATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL,
                1,
                &low_cancel,
                140_000
            ),
            Err(SnmhError::ThresholdBelowMinimum {
                index: 1,
                field: "flux_cancellation_ppm",
                ..
            })
        ));

        let mut low_factor = vec![make_test_snmh_node(0, 1)];
        low_factor[0].dc_ac_shield_factor_db_x100 = MIN_SNMH_DC_AC_SHIELD_FACTOR_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_PERSISTENT_COIL,
                1,
                &low_factor,
                140_000
            ),
            Err(SnmhError::ThresholdBelowMinimum {
                field: "dc_ac_shield_factor_db_x100",
                ..
            })
        ));

        let mut high_bw = vec![make_test_snmh_node(0, 1)];
        high_bw[0].helmholtz_servo_bandwidth_hz = 2_801;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUPERCONDUCTING_PERSISTENT_COIL,
                1,
                &high_bw,
                140_000
            ),
            Err(SnmhError::ShieldOutOfBounds {
                field: "helmholtz_servo_bandwidth_hz",
                ..
            })
        ));

        let good = vec![make_test_snmh_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP,
                1,
                &good,
                MAX_SNMH_LATENCY_NS + 1
            ),
            Err(SnmhError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnmhDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnmhError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snmh_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snmh_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snmh(&single),
            derive_merkle_root_snmh(&single)
        );
        let five: Vec<SnmhHelmholtzShieldNode> =
            (0..5).map(|idx| make_test_snmh_node(idx, 3)).collect();
        let eight: Vec<SnmhHelmholtzShieldNode> =
            (0..8).map(|idx| make_test_snmh_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snmh(&five);
        let r8 = derive_merkle_root_snmh(&eight);
        assert_ne!(r5, derive_merkle_root_snmh(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snmh(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snmh(&[]),
            blake3_hash(b"SNMH-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snmh_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snmh_node(0, 1);
        n.flux_cancellation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "flux_cancellation_ppm",
                ..
            })
        ));

        let mut n = make_test_snmh_node(0, 1);
        n.mumetal_attenuation_stability_ppm = MIN_SNMH_MUMETAL_ATTENUATION_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnmhError::ThresholdBelowMinimum {
                field: "mumetal_attenuation_stability_ppm",
                ..
            })
        ));
        n.mumetal_attenuation_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "mumetal_attenuation_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snmh_node(0, 1);
        n.dc_ac_shield_factor_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "dc_ac_shield_factor_db_x100",
                ..
            })
        ));

        let mut n = make_test_snmh_node(0, 1);
        n.vortex_drift_immunity_ppm = MIN_SNMH_VORTEX_DRIFT_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnmhError::ThresholdBelowMinimum {
                field: "vortex_drift_immunity_ppm",
                ..
            })
        ));
        n.vortex_drift_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "vortex_drift_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_snmh_node(0, 1);
        n.residual_stray_flux_nt = 0;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnmhError::ShieldOutOfBounds {
                field: "residual_stray_flux_nt",
                ..
            })
        ));
        n.residual_stray_flux_nt = 1_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "residual_stray_flux_nt",
                ..
            })
        ));

        let mut n = make_test_snmh_node(0, 1);
        n.helmholtz_servo_bandwidth_hz = 19;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_THREE_AXIS_NBTI_HELMHOLTZ_LOOP, 1, &[n]),
            Err(SnmhError::ShieldOutOfBounds {
                field: "helmholtz_servo_bandwidth_hz",
                ..
            })
        ));

        let nodes = vec![make_test_snmh_node(0, 1), make_test_snmh_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNMH");
        assert_eq!(wire[4], SNMH_WIRE_VERSION);
        assert_eq!(wire[5], SNMH_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CRYOPERM_MUMETAL_NESTED_BARREL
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
            230_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.shield_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnmhDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snmh_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnmhHelmholtzShieldNode {
            shield_node_id: 1,
            flux_cancellation_ppm: MIN_SNMH_FLUX_CANCELLATION_PPM,
            mumetal_attenuation_stability_ppm: MIN_SNMH_MUMETAL_ATTENUATION_STABILITY_PPM,
            dc_ac_shield_factor_db_x100: MIN_SNMH_DC_AC_SHIELD_FACTOR_DB_X100,
            vortex_drift_immunity_ppm: MIN_SNMH_VORTEX_DRIFT_IMMUNITY_PPM,
            residual_stray_flux_nt: 1,
            helmholtz_servo_bandwidth_hz: 20,
            shield_telemetry_digest: blake3_hash(b"MIN-HELMHOLTZ-SHIELD"),
        };
        let max_node = SnmhHelmholtzShieldNode {
            shield_node_id: 2,
            flux_cancellation_ppm: 1_000_000,
            mumetal_attenuation_stability_ppm: 1_000_000,
            dc_ac_shield_factor_db_x100: 6_500,
            vortex_drift_immunity_ppm: 1_000_000,
            residual_stray_flux_nt: 1_400,
            helmholtz_servo_bandwidth_hz: 2_800,
            shield_telemetry_digest: blake3_hash(b"MAX-HELMHOLTZ-SHIELD"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SUPERCONDUCTING_PERSISTENT_COIL,
                1,
                &[min_node, max_node],
                MAX_SNMH_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_flux_cancellation_ppm, 997_500);
        assert_eq!(desc.mean_mumetal_attenuation_stability_ppm, 998_000);
        assert_eq!(desc.mean_dc_ac_shield_factor_db_x100, 5_000);
        assert_eq!(desc.mean_vortex_drift_immunity_ppm, 997_000);
        assert_eq!(desc.mean_residual_stray_flux_nt, 700);
        assert_eq!(desc.mean_helmholtz_servo_bandwidth_hz, 1_410);
        assert_eq!(desc.execution_latency_ns, MAX_SNMH_LATENCY_NS);
    }
}
