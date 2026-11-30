#![forbid(unsafe_code)]

//! Stage 371 (`SNCP`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Copper-Powder & Eccosorb GHz-THz Cavity Filter Guard Engine
//! (`ADR-602`, `CONF-353`, Chapter 355).
//!
//! Enforces GHz-THz thermal photon absorption attenuation, Cooper pair-breaking photon
//! rejection, cryogenic thermalization efficiency, passband insertion stability, cutoff
//! rolloff and stray THz leakage bounds, and `< 10.00 ms` SLO gates over canonical 240-byte
//! wire frames authenticated under `HYPERII-V3-SNCP-COPPER-POWDER-FILTER-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 371 (`SNCP`).
pub const SNCP_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x50];
/// Wire protocol version for Stage 371 descriptors.
pub const SNCP_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SncpDescriptor`].
pub const SNCP_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 371 descriptors.
pub const SNCP_FLAG_COPPER_POWDER_FILLED: u8 = 0x01;
pub const SNCP_FLAG_ECCOSORB_THZ_DAMPED: u8 = 0x02;
pub const SNCP_FLAG_PAIR_BREAKING_NULLED: u8 = 0x04;
pub const SNCP_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCP_DEFAULT_FLAGS: u8 = SNCP_FLAG_COPPER_POWDER_FILLED
    | SNCP_FLAG_ECCOSORB_THZ_DAMPED
    | SNCP_FLAG_PAIR_BREAKING_NULLED
    | SNCP_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic copper-powder & Eccosorb GHz-THz cavity filter profiles.
pub const PROFILE_SINTERED_CU_POWDER_MATRIX: u16 = 0x0101;
pub const PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE: u16 = 0x0102;
pub const PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP: u16 = 0x0103;

/// Maximum permitted copper-powder cavity filter guard execution latency (10.00 ms).
pub const MAX_SNCP_LATENCY_NS: u64 = 10_000_000;
/// Minimum required GHz-THz photon absorption attenuation (38.00 dB = 3,800 x100).
pub const MIN_SNCP_THZ_ABSORPTION_DB_X100: u32 = 3_800;
/// Minimum required pair-breaking photon rejection ratio (0.996000 = 996,000 ppm).
pub const MIN_SNCP_PAIR_BREAKING_REJECTION_PPM: u32 = 996_000;
/// Minimum required filter-to-stage thermalization efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNCP_CRYO_THERMALIZATION_PPM: u32 = 995_000;
/// Minimum required baseband passband insertion stability (0.994000 = 994,000 ppm).
pub const MIN_SNCP_PASSBAND_INSTABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 371 keyed MACs.
pub const SNCP_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCP-COPPER-POWDER-FILTER-V1";

/// Error variants surfaced by Stage 371 copper-powder & Eccosorb cavity filter engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SncpError {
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
    EmptyFilterNodeSet,
    FilterOutOfBounds {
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

impl fmt::Display for SncpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCP descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNCP magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCP wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNCP flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNCP profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNCP non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyFilterNodeSet => {
                write!(f, "SNCP cavity filter node slice must not be empty")
            }
            Self::FilterOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNCP filter node {index} field `{field}` out of bounds: {value}"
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
                    "SNCP filter node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCP latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNCP filter Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNCP telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNCP latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNCP keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SncpError {}

/// Single cryogenic copper-powder & Eccosorb GHz-THz cavity filter telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncpCopperPowderNode {
    pub filter_node_id: u32,
    pub thz_absorption_db_x100: u32,
    pub pair_breaking_rejection_ppm: u32,
    pub cryo_thermalization_ppm: u32,
    pub passband_insertion_stability_ppm: u32,
    pub cutoff_rolloff_ghz: u32,
    pub stray_thz_leakage_pw: u32,
    pub filter_telemetry_digest: [u8; 32],
}

impl SncpCopperPowderNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCPLEAF");
        buf[8..12].copy_from_slice(&self.filter_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.thz_absorption_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pair_breaking_rejection_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cryo_thermalization_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.passband_insertion_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cutoff_rolloff_ghz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.stray_thz_leakage_pw.to_le_bytes());
        buf[36..68].copy_from_slice(&self.filter_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 371 (`SNCP`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_filters_count: u32,
    pub mean_thz_absorption_db_x100: u32,
    pub mean_pair_breaking_rejection_ppm: u32,
    pub mean_cryo_thermalization_ppm: u32,
    pub mean_passband_insertion_stability_ppm: u32,
    pub mean_cutoff_rolloff_ghz: u32,
    pub mean_stray_thz_leakage_pw: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub filter_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SncpDescriptor>() == SNCP_DESCRIPTOR_BYTES);

/// Validated copper-powder filter guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SncpValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_filters_count: u32,
    pub mean_thz_absorption_db_x100: u32,
    pub mean_pair_breaking_rejection_ppm: u32,
    pub mean_cryo_thermalization_ppm: u32,
    pub mean_passband_insertion_stability_ppm: u32,
    pub mean_cutoff_rolloff_ghz: u32,
    pub mean_stray_thz_leakage_pw: u32,
    pub filter_merkle_root: [u8; 32],
}

/// Validates whether a Stage 371 copper-powder filter profile identifier is supported.
#[must_use]
pub const fn is_valid_sncp_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SINTERED_CU_POWDER_MATRIX
            | PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE
            | PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over filter nodes.
#[must_use]
pub fn derive_merkle_root_sncp(nodes: &[SncpCopperPowderNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCP-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SncpCopperPowderNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCP");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over filter means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sncp(
    profile_id: u16,
    epoch: u32,
    evaluated_filters_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    filter_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCP-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_filters_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(filter_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sncp(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    filter_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCP-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(filter_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCP_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sncp_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCP_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sncp_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SncpError> {
    if value > max_allowed {
        return Err(SncpError::FilterOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SncpError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SncpDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCP_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCP_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_filters_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_thz_absorption_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_pair_breaking_rejection_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cryo_thermalization_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_passband_insertion_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_cutoff_rolloff_ghz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_stray_thz_leakage_pw.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.filter_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SncpError> {
        if bytes.len() != SNCP_DESCRIPTOR_BYTES {
            return Err(SncpError::InvalidLength {
                expected: SNCP_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_filters_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_thz_absorption_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_pair_breaking_rejection_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cryo_thermalization_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_passband_insertion_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_cutoff_rolloff_ghz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_stray_thz_leakage_pw =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut filter_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        filter_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_filters_count,
            mean_thz_absorption_db_x100,
            mean_pair_breaking_rejection_ppm,
            mean_cryo_thermalization_ppm,
            mean_passband_insertion_stability_ppm,
            mean_cutoff_rolloff_ghz,
            mean_stray_thz_leakage_pw,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            filter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 371 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SncpCopperPowderNode]>,
    ) -> Result<Self, SncpError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNCP_MAGIC {
            return Err(SncpError::InvalidMagic(desc.magic));
        }
        if desc.version != SNCP_WIRE_VERSION {
            return Err(SncpError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNCP_DEFAULT_FLAGS {
            return Err(SncpError::InvalidFlags(desc.flags));
        }
        if !is_valid_sncp_profile(desc.profile_id) {
            return Err(SncpError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_filters_count == 0 {
            return Err(SncpError::EmptyFilterNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNCP_LATENCY_NS {
            return Err(SncpError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNCP_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_filters_count as usize {
                return Err(SncpError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sncp(nodes);
            if desc.filter_merkle_root != expected_merkle {
                return Err(SncpError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sncp(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_filters_count,
            [
                desc.mean_thz_absorption_db_x100,
                desc.mean_pair_breaking_rejection_ppm,
                desc.mean_cryo_thermalization_ppm,
                desc.mean_passband_insertion_stability_ppm,
                desc.mean_cutoff_rolloff_ghz,
                desc.mean_stray_thz_leakage_pw,
            ],
            desc.execution_latency_ns,
            &desc.filter_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SncpError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sncp(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.filter_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SncpError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sncp_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SncpError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 371 Copper-Powder & Eccosorb Cavity Filter Guard.
#[derive(Debug, Clone)]
pub struct SncpCopperPowderFilterEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SncpCopperPowderFilterEngine {
    /// Initializes a new copper-powder cavity filter guard engine with genesis root `SNCP-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCP-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, cavity filter bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncpCopperPowderNode],
    ) -> Result<SncpValidatedBatch, SncpError> {
        if !is_valid_sncp_profile(profile_id) {
            return Err(SncpError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SncpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SncpError::EmptyFilterNodeSet);
        }

        let mut sum_abs: u64 = 0;
        let mut sum_pb: u64 = 0;
        let mut sum_therm: u64 = 0;
        let mut sum_pass: u64 = 0;
        let mut sum_cut: u64 = 0;
        let mut sum_leak: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sncp_min_bound(
                index,
                "thz_absorption_db_x100",
                node.thz_absorption_db_x100,
                MIN_SNCP_THZ_ABSORPTION_DB_X100,
                7_500,
            )?;
            check_sncp_min_bound(
                index,
                "pair_breaking_rejection_ppm",
                node.pair_breaking_rejection_ppm,
                MIN_SNCP_PAIR_BREAKING_REJECTION_PPM,
                1_000_000,
            )?;
            check_sncp_min_bound(
                index,
                "cryo_thermalization_ppm",
                node.cryo_thermalization_ppm,
                MIN_SNCP_CRYO_THERMALIZATION_PPM,
                1_000_000,
            )?;
            check_sncp_min_bound(
                index,
                "passband_insertion_stability_ppm",
                node.passband_insertion_stability_ppm,
                MIN_SNCP_PASSBAND_INSTABILITY_PPM,
                1_000_000,
            )?;
            if !(1..=1_200).contains(&node.cutoff_rolloff_ghz) {
                return Err(SncpError::FilterOutOfBounds {
                    index,
                    field: "cutoff_rolloff_ghz",
                    value: node.cutoff_rolloff_ghz,
                });
            }
            if !(1..=500).contains(&node.stray_thz_leakage_pw) {
                return Err(SncpError::FilterOutOfBounds {
                    index,
                    field: "stray_thz_leakage_pw",
                    value: node.stray_thz_leakage_pw,
                });
            }

            sum_abs += u64::from(node.thz_absorption_db_x100);
            sum_pb += u64::from(node.pair_breaking_rejection_ppm);
            sum_therm += u64::from(node.cryo_thermalization_ppm);
            sum_pass += u64::from(node.passband_insertion_stability_ppm);
            sum_cut += u64::from(node.cutoff_rolloff_ghz);
            sum_leak += u64::from(node.stray_thz_leakage_pw);
        }

        let count = nodes.len() as u64;
        Ok(SncpValidatedBatch {
            profile_id,
            epoch,
            evaluated_filters_count: nodes.len() as u32,
            mean_thz_absorption_db_x100: (sum_abs / count) as u32,
            mean_pair_breaking_rejection_ppm: (sum_pb / count) as u32,
            mean_cryo_thermalization_ppm: (sum_therm / count) as u32,
            mean_passband_insertion_stability_ppm: (sum_pass / count) as u32,
            mean_cutoff_rolloff_ghz: (sum_cut / count) as u32,
            mean_stray_thz_leakage_pw: (sum_leak / count) as u32,
            filter_merkle_root: derive_merkle_root_sncp(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SncpDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SncpValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SncpDescriptor, SncpError> {
        if execution_latency_ns > MAX_SNCP_LATENCY_NS {
            return Err(SncpError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCP_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sncp(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_filters_count,
            [
                batch.mean_thz_absorption_db_x100,
                batch.mean_pair_breaking_rejection_ppm,
                batch.mean_cryo_thermalization_ppm,
                batch.mean_passband_insertion_stability_ppm,
                batch.mean_cutoff_rolloff_ghz,
                batch.mean_stray_thz_leakage_pw,
            ],
            execution_latency_ns,
            &batch.filter_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sncp(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.filter_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SncpDescriptor {
            magic: SNCP_MAGIC,
            version: SNCP_WIRE_VERSION,
            flags: SNCP_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_filters_count: batch.evaluated_filters_count,
            mean_thz_absorption_db_x100: batch.mean_thz_absorption_db_x100,
            mean_pair_breaking_rejection_ppm: batch.mean_pair_breaking_rejection_ppm,
            mean_cryo_thermalization_ppm: batch.mean_cryo_thermalization_ppm,
            mean_passband_insertion_stability_ppm: batch.mean_passband_insertion_stability_ppm,
            mean_cutoff_rolloff_ghz: batch.mean_cutoff_rolloff_ghz,
            mean_stray_thz_leakage_pw: batch.mean_stray_thz_leakage_pw,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            filter_merkle_root: batch.filter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sncp_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SncpDescriptor,
        nodes: &[SncpCopperPowderNode],
    ) -> Result<[u8; SNCP_DESCRIPTOR_BYTES], SncpError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SncpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SncpDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SncpCopperPowderNode],
        execution_latency_ns: u64,
    ) -> Result<(SncpDescriptor, [u8; SNCP_DESCRIPTOR_BYTES]), SncpError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic copper-powder cavity filter node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sncp_node(index: u32, epoch: u32) -> SncpCopperPowderNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNCPNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SncpCopperPowderNode {
        filter_node_id: index + 1,
        thz_absorption_db_x100: 4_560 + (index * 53 + epoch * 17) % 1_550,
        pair_breaking_rejection_ppm: 998_440 + (index * 19 + epoch * 7) % 1_400,
        cryo_thermalization_ppm: 997_720 + (index * 21 + epoch * 9) % 2_010,
        passband_insertion_stability_ppm: 996_950 + (index * 23 + epoch * 11) % 2_780,
        cutoff_rolloff_ghz: 45 + (index * 37 + epoch * 13) % 420,
        stray_thz_leakage_pw: 18 + (index * 19 + epoch * 7) % 190,
        filter_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SncpCopperPowderFilterEngine {
        SncpCopperPowderFilterEngine::new(
            blake3_hash(b"SNCP-UNIT-MAC-KEY"),
            blake3_hash(b"SNCP-UNIT-TX-HGEI"),
            blake3_hash(b"SNCP-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sncp_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SncpDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SINTERED_CU_POWDER_MATRIX,
            PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE,
            PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SncpCopperPowderNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sncp_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNCP_LATENCY_NS
            } else {
                190_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 371 SNCP latch must succeed");
            assert_eq!(desc.magic, SNCP_MAGIC);
            assert_eq!(desc.version, SNCP_WIRE_VERSION);
            assert_eq!(desc.flags, SNCP_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SncpDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sncp_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sncp_node(0, 1)]),
            Err(SncpError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[]),
            Err(SncpError::EmptyFilterNodeSet)
        ));

        let mut low_abs = vec![make_test_sncp_node(0, 1), make_test_sncp_node(1, 1)];
        low_abs[1].thz_absorption_db_x100 = MIN_SNCP_THZ_ABSORPTION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE, 1, &low_abs, 140_000),
            Err(SncpError::ThresholdBelowMinimum {
                index: 1,
                field: "thz_absorption_db_x100",
                ..
            })
        ));

        let mut low_therm = vec![make_test_sncp_node(0, 1)];
        low_therm[0].cryo_thermalization_ppm = MIN_SNCP_CRYO_THERMALIZATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP,
                1,
                &low_therm,
                140_000
            ),
            Err(SncpError::ThresholdBelowMinimum {
                field: "cryo_thermalization_ppm",
                ..
            })
        ));

        let mut high_leak = vec![make_test_sncp_node(0, 1)];
        high_leak[0].stray_thz_leakage_pw = 501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP,
                1,
                &high_leak,
                140_000
            ),
            Err(SncpError::FilterOutOfBounds {
                field: "stray_thz_leakage_pw",
                ..
            })
        ));

        let good = vec![make_test_sncp_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SINTERED_CU_POWDER_MATRIX,
                1,
                &good,
                MAX_SNCP_LATENCY_NS + 1
            ),
            Err(SncpError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SncpDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SncpError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sncp_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sncp_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sncp(&single),
            derive_merkle_root_sncp(&single)
        );
        let five: Vec<SncpCopperPowderNode> =
            (0..5).map(|idx| make_test_sncp_node(idx, 3)).collect();
        let eight: Vec<SncpCopperPowderNode> =
            (0..8).map(|idx| make_test_sncp_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sncp(&five);
        let r8 = derive_merkle_root_sncp(&eight);
        assert_ne!(r5, derive_merkle_root_sncp(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sncp(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sncp(&[]),
            blake3_hash(b"SNCP-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sncp_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sncp_node(0, 1);
        n.thz_absorption_db_x100 = 7_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "thz_absorption_db_x100",
                ..
            })
        ));

        let mut n = make_test_sncp_node(0, 1);
        n.pair_breaking_rejection_ppm = MIN_SNCP_PAIR_BREAKING_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_POWDER_MATRIX,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncpError::ThresholdBelowMinimum {
                field: "pair_breaking_rejection_ppm",
                ..
            })
        ));
        n.pair_breaking_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "pair_breaking_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_sncp_node(0, 1);
        n.cryo_thermalization_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "cryo_thermalization_ppm",
                ..
            })
        ));

        let mut n = make_test_sncp_node(0, 1);
        n.passband_insertion_stability_ppm = MIN_SNCP_PASSBAND_INSTABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_POWDER_MATRIX,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncpError::ThresholdBelowMinimum {
                field: "passband_insertion_stability_ppm",
                ..
            })
        ));
        n.passband_insertion_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "passband_insertion_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sncp_node(0, 1);
        n.cutoff_rolloff_ghz = 0;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SINTERED_CU_POWDER_MATRIX,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SncpError::FilterOutOfBounds {
                field: "cutoff_rolloff_ghz",
                ..
            })
        ));
        n.cutoff_rolloff_ghz = 1_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "cutoff_rolloff_ghz",
                ..
            })
        ));

        let mut n = make_test_sncp_node(0, 1);
        n.stray_thz_leakage_pw = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SINTERED_CU_POWDER_MATRIX, 1, &[n]),
            Err(SncpError::FilterOutOfBounds {
                field: "stray_thz_leakage_pw",
                ..
            })
        ));

        let nodes = vec![make_test_sncp_node(0, 1), make_test_sncp_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNCP");
        assert_eq!(wire[4], SNCP_WIRE_VERSION);
        assert_eq!(wire[5], SNCP_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_ECCOSORB_LOSSY_SLEEVE_CHOKE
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
        assert_eq!(&wire[112..144], &desc.filter_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SncpDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sncp_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SncpCopperPowderNode {
            filter_node_id: 1,
            thz_absorption_db_x100: MIN_SNCP_THZ_ABSORPTION_DB_X100,
            pair_breaking_rejection_ppm: MIN_SNCP_PAIR_BREAKING_REJECTION_PPM,
            cryo_thermalization_ppm: MIN_SNCP_CRYO_THERMALIZATION_PPM,
            passband_insertion_stability_ppm: MIN_SNCP_PASSBAND_INSTABILITY_PPM,
            cutoff_rolloff_ghz: 1,
            stray_thz_leakage_pw: 1,
            filter_telemetry_digest: blake3_hash(b"MIN-FILTER"),
        };
        let max_node = SncpCopperPowderNode {
            filter_node_id: 2,
            thz_absorption_db_x100: 7_500,
            pair_breaking_rejection_ppm: 1_000_000,
            cryo_thermalization_ppm: 1_000_000,
            passband_insertion_stability_ppm: 1_000_000,
            cutoff_rolloff_ghz: 1_200,
            stray_thz_leakage_pw: 500,
            filter_telemetry_digest: blake3_hash(b"MAX-FILTER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_COAX_HELIX_THZ_BLACKBODY_TRAP,
                1,
                &[min_node, max_node],
                MAX_SNCP_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_thz_absorption_db_x100, 5_650);
        assert_eq!(desc.mean_pair_breaking_rejection_ppm, 998_000);
        assert_eq!(desc.mean_cryo_thermalization_ppm, 997_500);
        assert_eq!(desc.mean_passband_insertion_stability_ppm, 997_000);
        assert_eq!(desc.mean_cutoff_rolloff_ghz, 600);
        assert_eq!(desc.mean_stray_thz_leakage_pw, 250);
        assert_eq!(desc.execution_latency_ns, MAX_SNCP_LATENCY_NS);
    }
}
