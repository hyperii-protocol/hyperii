#![forbid(unsafe_code)]

//! Stage 389 (`SNTB`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Polyimide Cryo-Flex Coax Triboelectric Charge-Discharge
//! & Stick-Slip Crackle Guard Engine (`ADR-620`, `CONF-371`, Chapter 373).
//!
//! Enforces triboelectric charge-bleed rejection, mechanical stick-slip damping, false
//! nanowire latch immunity, conductive-jacket bleed uniformity, residual spike rate and
//! cable flex strain bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire
//! frames authenticated under `HYPERII-V3-SNTB-TRIBOELECTRIC-GUARD-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 389 (`SNTB`).
pub const SNTB_MAGIC: [u8; 4] = [0x53, 0x4E, 0x54, 0x42];
/// Wire protocol version for Stage 389 descriptors.
pub const SNTB_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SntbDescriptor`].
pub const SNTB_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 389 descriptors.
pub const SNTB_FLAG_CHARGE_DISSIPATED: u8 = 0x01;
pub const SNTB_FLAG_STICK_SLIP_DAMPED: u8 = 0x02;
pub const SNTB_FLAG_CRACKLE_SUPPRESSED: u8 = 0x04;
pub const SNTB_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNTB_DEFAULT_FLAGS: u8 = SNTB_FLAG_CHARGE_DISSIPATED
    | SNTB_FLAG_STICK_SLIP_DAMPED
    | SNTB_FLAG_CRACKLE_SUPPRESSED
    | SNTB_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic triboelectric charge-discharge & stick-slip guard profiles.
pub const PROFILE_GRAPHITE_JACKET_ESD_BLEED: u16 = 0x0101;
pub const PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP: u16 = 0x0102;
pub const PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD: u16 = 0x0103;

/// Maximum permitted triboelectric crackle guard execution latency (10.00 ms).
pub const MAX_SNTB_LATENCY_NS: u64 = 10_000_000;
/// Minimum required charge-bleed spike rejection (39.20 dB = 3,920 x100).
pub const MIN_SNTB_CHARGE_BLEED_REJECTION_DB_X100: u32 = 3_920;
/// Minimum required stick-slip mechanical damping (0.996000 = 996,000 ppm).
pub const MIN_SNTB_STICK_SLIP_DAMPING_PPM: u32 = 996_000;
/// Minimum required false-latch spike immunity (0.995000 = 995,000 ppm).
pub const MIN_SNTB_FALSE_LATCH_IMMUNITY_PPM: u32 = 995_000;
/// Minimum required conductive-jacket bleed uniformity (0.994000 = 994,000 ppm).
pub const MIN_SNTB_DIELECTRIC_BLEED_UNIFORMITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 389 keyed MACs.
pub const SNTB_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNTB-TRIBOELECTRIC-GUARD-V1";

/// Error variants surfaced by Stage 389 triboelectric crackle guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntbError {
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
    EmptyFlexNodeSet,
    FlexOutOfBounds {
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

impl fmt::Display for SntbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNTB descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNTB magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNTB wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNTB flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNTB profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNTB non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyFlexNodeSet => {
                write!(f, "SNTB triboelectric flex node slice must not be empty")
            }
            Self::FlexOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNTB flex node {index} field `{field}` out of bounds: {value}"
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
                    "SNTB flex node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNTB latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNTB cryo-flex Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNTB telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNTB latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNTB keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SntbError {}

/// Single cryogenic triboelectric charge-discharge & stick-slip telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntbTriboelectricNode {
    pub flex_node_id: u32,
    pub charge_bleed_rejection_db_x100: u32,
    pub stick_slip_damping_ppm: u32,
    pub false_latch_immunity_ppm: u32,
    pub dielectric_bleed_uniformity_ppm: u32,
    pub residual_spike_rate_mhz: u32,
    pub cable_flex_strain_ue: u32,
    pub tribo_telemetry_digest: [u8; 32],
}

impl SntbTriboelectricNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNTBLEAF");
        buf[8..12].copy_from_slice(&self.flex_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.charge_bleed_rejection_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.stick_slip_damping_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.false_latch_immunity_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.dielectric_bleed_uniformity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_spike_rate_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cable_flex_strain_ue.to_le_bytes());
        buf[36..68].copy_from_slice(&self.tribo_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 389 (`SNTB`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntbDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_flex_count: u32,
    pub mean_charge_bleed_rejection_db_x100: u32,
    pub mean_stick_slip_damping_ppm: u32,
    pub mean_false_latch_immunity_ppm: u32,
    pub mean_dielectric_bleed_uniformity_ppm: u32,
    pub mean_residual_spike_rate_mhz: u32,
    pub mean_cable_flex_strain_ue: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub flex_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SntbDescriptor>() == SNTB_DESCRIPTOR_BYTES);

/// Validated triboelectric crackle guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntbValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_flex_count: u32,
    pub mean_charge_bleed_rejection_db_x100: u32,
    pub mean_stick_slip_damping_ppm: u32,
    pub mean_false_latch_immunity_ppm: u32,
    pub mean_dielectric_bleed_uniformity_ppm: u32,
    pub mean_residual_spike_rate_mhz: u32,
    pub mean_cable_flex_strain_ue: u32,
    pub flex_merkle_root: [u8; 32],
}

/// Validates whether a Stage 389 triboelectric guard profile identifier is supported.
#[must_use]
pub const fn is_valid_sntb_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_GRAPHITE_JACKET_ESD_BLEED
            | PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP
            | PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over cryo-flex nodes.
#[must_use]
pub fn derive_merkle_root_sntb(nodes: &[SntbTriboelectricNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNTB-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SntbTriboelectricNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNTB");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over cryo-flex means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sntb(
    profile_id: u16,
    epoch: u32,
    evaluated_flex_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    flex_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNTB-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_flex_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(flex_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sntb(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    flex_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNTB-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(flex_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNTB_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sntb_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNTB_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sntb_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SntbError> {
    if value > max_allowed {
        return Err(SntbError::FlexOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SntbError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SntbDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNTB_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNTB_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_flex_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_charge_bleed_rejection_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_stick_slip_damping_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_false_latch_immunity_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_dielectric_bleed_uniformity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_spike_rate_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cable_flex_strain_ue.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.flex_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SntbError> {
        if bytes.len() != SNTB_DESCRIPTOR_BYTES {
            return Err(SntbError::InvalidLength {
                expected: SNTB_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_flex_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_charge_bleed_rejection_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_stick_slip_damping_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_false_latch_immunity_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_dielectric_bleed_uniformity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_spike_rate_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_cable_flex_strain_ue =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut flex_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        flex_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_flex_count,
            mean_charge_bleed_rejection_db_x100,
            mean_stick_slip_damping_ppm,
            mean_false_latch_immunity_ppm,
            mean_dielectric_bleed_uniformity_ppm,
            mean_residual_spike_rate_mhz,
            mean_cable_flex_strain_ue,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            flex_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 389 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SntbTriboelectricNode]>,
    ) -> Result<Self, SntbError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNTB_MAGIC {
            return Err(SntbError::InvalidMagic(desc.magic));
        }
        if desc.version != SNTB_WIRE_VERSION {
            return Err(SntbError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNTB_DEFAULT_FLAGS {
            return Err(SntbError::InvalidFlags(desc.flags));
        }
        if !is_valid_sntb_profile(desc.profile_id) {
            return Err(SntbError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_flex_count == 0 {
            return Err(SntbError::EmptyFlexNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNTB_LATENCY_NS {
            return Err(SntbError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNTB_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_flex_count as usize {
                return Err(SntbError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sntb(nodes);
            if desc.flex_merkle_root != expected_merkle {
                return Err(SntbError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sntb(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_flex_count,
            [
                desc.mean_charge_bleed_rejection_db_x100,
                desc.mean_stick_slip_damping_ppm,
                desc.mean_false_latch_immunity_ppm,
                desc.mean_dielectric_bleed_uniformity_ppm,
                desc.mean_residual_spike_rate_mhz,
                desc.mean_cable_flex_strain_ue,
            ],
            desc.execution_latency_ns,
            &desc.flex_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SntbError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sntb(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.flex_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SntbError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sntb_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SntbError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 389 Triboelectric Charge-Discharge & Stick-Slip Guard.
#[derive(Debug, Clone)]
pub struct SntbTriboelectricEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SntbTriboelectricEngine {
    /// Initializes a new triboelectric guard engine with genesis root `SNTB-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNTB-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, flex bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SntbTriboelectricNode],
    ) -> Result<SntbValidatedBatch, SntbError> {
        if !is_valid_sntb_profile(profile_id) {
            return Err(SntbError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SntbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SntbError::EmptyFlexNodeSet);
        }

        let mut sum_rej: u64 = 0;
        let mut sum_damp: u64 = 0;
        let mut sum_imm: u64 = 0;
        let mut sum_unif: u64 = 0;
        let mut sum_spk: u64 = 0;
        let mut sum_str: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sntb_min_bound(
                index,
                "charge_bleed_rejection_db_x100",
                node.charge_bleed_rejection_db_x100,
                MIN_SNTB_CHARGE_BLEED_REJECTION_DB_X100,
                7_850,
            )?;
            check_sntb_min_bound(
                index,
                "stick_slip_damping_ppm",
                node.stick_slip_damping_ppm,
                MIN_SNTB_STICK_SLIP_DAMPING_PPM,
                1_000_000,
            )?;
            check_sntb_min_bound(
                index,
                "false_latch_immunity_ppm",
                node.false_latch_immunity_ppm,
                MIN_SNTB_FALSE_LATCH_IMMUNITY_PPM,
                1_000_000,
            )?;
            check_sntb_min_bound(
                index,
                "dielectric_bleed_uniformity_ppm",
                node.dielectric_bleed_uniformity_ppm,
                MIN_SNTB_DIELECTRIC_BLEED_UNIFORMITY_PPM,
                1_000_000,
            )?;
            if !(4..=360).contains(&node.residual_spike_rate_mhz) {
                return Err(SntbError::FlexOutOfBounds {
                    index,
                    field: "residual_spike_rate_mhz",
                    value: node.residual_spike_rate_mhz,
                });
            }
            if !(8..=480).contains(&node.cable_flex_strain_ue) {
                return Err(SntbError::FlexOutOfBounds {
                    index,
                    field: "cable_flex_strain_ue",
                    value: node.cable_flex_strain_ue,
                });
            }

            sum_rej += u64::from(node.charge_bleed_rejection_db_x100);
            sum_damp += u64::from(node.stick_slip_damping_ppm);
            sum_imm += u64::from(node.false_latch_immunity_ppm);
            sum_unif += u64::from(node.dielectric_bleed_uniformity_ppm);
            sum_spk += u64::from(node.residual_spike_rate_mhz);
            sum_str += u64::from(node.cable_flex_strain_ue);
        }

        let count = nodes.len() as u64;
        Ok(SntbValidatedBatch {
            profile_id,
            epoch,
            evaluated_flex_count: nodes.len() as u32,
            mean_charge_bleed_rejection_db_x100: (sum_rej / count) as u32,
            mean_stick_slip_damping_ppm: (sum_damp / count) as u32,
            mean_false_latch_immunity_ppm: (sum_imm / count) as u32,
            mean_dielectric_bleed_uniformity_ppm: (sum_unif / count) as u32,
            mean_residual_spike_rate_mhz: (sum_spk / count) as u32,
            mean_cable_flex_strain_ue: (sum_str / count) as u32,
            flex_merkle_root: derive_merkle_root_sntb(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SntbDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SntbValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SntbDescriptor, SntbError> {
        if execution_latency_ns > MAX_SNTB_LATENCY_NS {
            return Err(SntbError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNTB_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sntb(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_flex_count,
            [
                batch.mean_charge_bleed_rejection_db_x100,
                batch.mean_stick_slip_damping_ppm,
                batch.mean_false_latch_immunity_ppm,
                batch.mean_dielectric_bleed_uniformity_ppm,
                batch.mean_residual_spike_rate_mhz,
                batch.mean_cable_flex_strain_ue,
            ],
            execution_latency_ns,
            &batch.flex_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sntb(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.flex_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SntbDescriptor {
            magic: SNTB_MAGIC,
            version: SNTB_WIRE_VERSION,
            flags: SNTB_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_flex_count: batch.evaluated_flex_count,
            mean_charge_bleed_rejection_db_x100: batch.mean_charge_bleed_rejection_db_x100,
            mean_stick_slip_damping_ppm: batch.mean_stick_slip_damping_ppm,
            mean_false_latch_immunity_ppm: batch.mean_false_latch_immunity_ppm,
            mean_dielectric_bleed_uniformity_ppm: batch.mean_dielectric_bleed_uniformity_ppm,
            mean_residual_spike_rate_mhz: batch.mean_residual_spike_rate_mhz,
            mean_cable_flex_strain_ue: batch.mean_cable_flex_strain_ue,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            flex_merkle_root: batch.flex_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sntb_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SntbDescriptor,
        nodes: &[SntbTriboelectricNode],
    ) -> Result<[u8; SNTB_DESCRIPTOR_BYTES], SntbError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SntbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SntbDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SntbTriboelectricNode],
        execution_latency_ns: u64,
    ) -> Result<(SntbDescriptor, [u8; SNTB_DESCRIPTOR_BYTES]), SntbError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic triboelectric flex node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sntb_node(index: u32, epoch: u32) -> SntbTriboelectricNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNTBNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SntbTriboelectricNode {
        flex_node_id: index + 1,
        charge_bleed_rejection_db_x100: 4_890 + (index * 53 + epoch * 17) % 1_680,
        stick_slip_damping_ppm: 998_380 + (index * 19 + epoch * 7) % 1_420,
        false_latch_immunity_ppm: 997_640 + (index * 21 + epoch * 9) % 2_060,
        dielectric_bleed_uniformity_ppm: 996_910 + (index * 23 + epoch * 11) % 2_790,
        residual_spike_rate_mhz: 12 + (index * 13 + epoch * 7) % 140,
        cable_flex_strain_ue: 18 + (index * 19 + epoch * 11) % 180,
        tribo_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SntbTriboelectricEngine {
        SntbTriboelectricEngine::new(
            blake3_hash(b"SNTB-UNIT-MAC-KEY"),
            blake3_hash(b"SNTB-UNIT-TX-HGEI"),
            blake3_hash(b"SNTB-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sntb_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SntbDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_GRAPHITE_JACKET_ESD_BLEED,
            PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP,
            PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SntbTriboelectricNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sntb_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNTB_LATENCY_NS
            } else {
                170_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 389 SNTB latch must succeed");
            assert_eq!(desc.magic, SNTB_MAGIC);
            assert_eq!(desc.version, SNTB_WIRE_VERSION);
            assert_eq!(desc.flags, SNTB_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SntbDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sntb_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sntb_node(0, 1)]),
            Err(SntbError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[]),
            Err(SntbError::EmptyFlexNodeSet)
        ));

        let mut low_rej = vec![make_test_sntb_node(0, 1), make_test_sntb_node(1, 1)];
        low_rej[1].charge_bleed_rejection_db_x100 = MIN_SNTB_CHARGE_BLEED_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP, 1, &low_rej, 140_000),
            Err(SntbError::ThresholdBelowMinimum {
                index: 1,
                field: "charge_bleed_rejection_db_x100",
                ..
            })
        ));

        let mut low_damp = vec![make_test_sntb_node(0, 1)];
        low_damp[0].stick_slip_damping_ppm = MIN_SNTB_STICK_SLIP_DAMPING_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD, 1, &low_damp, 140_000),
            Err(SntbError::ThresholdBelowMinimum {
                field: "stick_slip_damping_ppm",
                ..
            })
        ));

        let mut high_str = vec![make_test_sntb_node(0, 1)];
        high_str[0].cable_flex_strain_ue = 481;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD, 1, &high_str, 140_000),
            Err(SntbError::FlexOutOfBounds {
                field: "cable_flex_strain_ue",
                ..
            })
        ));

        let good = vec![make_test_sntb_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_GRAPHITE_JACKET_ESD_BLEED,
                1,
                &good,
                MAX_SNTB_LATENCY_NS + 1
            ),
            Err(SntbError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SntbDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SntbError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sntb_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sntb_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sntb(&single),
            derive_merkle_root_sntb(&single)
        );
        let five: Vec<SntbTriboelectricNode> =
            (0..5).map(|idx| make_test_sntb_node(idx, 3)).collect();
        let eight: Vec<SntbTriboelectricNode> =
            (0..8).map(|idx| make_test_sntb_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sntb(&five);
        let r8 = derive_merkle_root_sntb(&eight);
        assert_ne!(r5, derive_merkle_root_sntb(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sntb(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sntb(&[]),
            blake3_hash(b"SNTB-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sntb_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sntb_node(0, 1);
        n.charge_bleed_rejection_db_x100 = 7_851;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "charge_bleed_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_sntb_node(0, 1);
        n.stick_slip_damping_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "stick_slip_damping_ppm",
                ..
            })
        ));

        let mut n = make_test_sntb_node(0, 1);
        n.false_latch_immunity_ppm = MIN_SNTB_FALSE_LATCH_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GRAPHITE_JACKET_ESD_BLEED,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntbError::ThresholdBelowMinimum {
                field: "false_latch_immunity_ppm",
                ..
            })
        ));
        n.false_latch_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "false_latch_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_sntb_node(0, 1);
        n.dielectric_bleed_uniformity_ppm = MIN_SNTB_DIELECTRIC_BLEED_UNIFORMITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GRAPHITE_JACKET_ESD_BLEED,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntbError::ThresholdBelowMinimum {
                field: "dielectric_bleed_uniformity_ppm",
                ..
            })
        ));
        n.dielectric_bleed_uniformity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "dielectric_bleed_uniformity_ppm",
                ..
            })
        ));

        let mut n = make_test_sntb_node(0, 1);
        n.residual_spike_rate_mhz = 3;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_GRAPHITE_JACKET_ESD_BLEED,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntbError::FlexOutOfBounds {
                field: "residual_spike_rate_mhz",
                ..
            })
        ));
        n.residual_spike_rate_mhz = 361;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "residual_spike_rate_mhz",
                ..
            })
        ));

        let mut n = make_test_sntb_node(0, 1);
        n.cable_flex_strain_ue = 7;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GRAPHITE_JACKET_ESD_BLEED, 1, &[n]),
            Err(SntbError::FlexOutOfBounds {
                field: "cable_flex_strain_ue",
                ..
            })
        ));

        let nodes = vec![make_test_sntb_node(0, 1), make_test_sntb_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNTB");
        assert_eq!(wire[4], SNTB_WIRE_VERSION);
        assert_eq!(wire[5], SNTB_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_POLYIMIDE_TENSION_ANCHOR_CLIP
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
        assert_eq!(&wire[112..144], &desc.flex_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SntbDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sntb_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SntbTriboelectricNode {
            flex_node_id: 1,
            charge_bleed_rejection_db_x100: MIN_SNTB_CHARGE_BLEED_REJECTION_DB_X100,
            stick_slip_damping_ppm: MIN_SNTB_STICK_SLIP_DAMPING_PPM,
            false_latch_immunity_ppm: MIN_SNTB_FALSE_LATCH_IMMUNITY_PPM,
            dielectric_bleed_uniformity_ppm: MIN_SNTB_DIELECTRIC_BLEED_UNIFORMITY_PPM,
            residual_spike_rate_mhz: 4,
            cable_flex_strain_ue: 8,
            tribo_telemetry_digest: blake3_hash(b"MIN-TRIBO"),
        };
        let max_node = SntbTriboelectricNode {
            flex_node_id: 2,
            charge_bleed_rejection_db_x100: 7_850,
            stick_slip_damping_ppm: 1_000_000,
            false_latch_immunity_ppm: 1_000_000,
            dielectric_bleed_uniformity_ppm: 1_000_000,
            residual_spike_rate_mhz: 360,
            cable_flex_strain_ue: 480,
            tribo_telemetry_digest: blake3_hash(b"MAX-TRIBO"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SEMI_CONDUCTIVE_PTFE_SHIELD,
                1,
                &[min_node, max_node],
                MAX_SNTB_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_charge_bleed_rejection_db_x100, 5_885);
        assert_eq!(desc.mean_stick_slip_damping_ppm, 998_000);
        assert_eq!(desc.mean_false_latch_immunity_ppm, 997_500);
        assert_eq!(desc.mean_dielectric_bleed_uniformity_ppm, 997_000);
        assert_eq!(desc.mean_residual_spike_rate_mhz, 182);
        assert_eq!(desc.mean_cable_flex_strain_ue, 244);
    }
}
