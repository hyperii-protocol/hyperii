#![forbid(unsafe_code)]

//! Stage 339 (`SNPC` — ADR-570 / CONF-321 / Chapter 323):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin Purcell-Filter Cavity & Fast Qubit-Reset Discrimination Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across Purcell-filter resonator cavities, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNPC`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNPC-PURCELL-FILTER-CAVITY-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 339 (`SNPC`).
pub const SNPC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x50, 0x43];
/// Wire protocol version for Stage 339 descriptors.
pub const SNPC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnpcDescriptor`].
pub const SNPC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 339 descriptors.
pub const SNPC_FLAG_PURCELL_CAVITY_LOCKED: u8 = 0x01;
pub const SNPC_FLAG_SPONTANEOUS_DECAY_SUPPRESSED: u8 = 0x02;
pub const SNPC_FLAG_FAST_RESET_ENABLED: u8 = 0x04;
pub const SNPC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNPC_DEFAULT_FLAGS: u8 = SNPC_FLAG_PURCELL_CAVITY_LOCKED
    | SNPC_FLAG_SPONTANEOUS_DECAY_SUPPRESSED
    | SNPC_FLAG_FAST_RESET_ENABLED
    | SNPC_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin Purcell-filter cavity & fast qubit-reset profiles.
pub const PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER: u16 = 0x0101;
pub const PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY: u16 = 0x0102;
pub const PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR: u16 = 0x0103;

/// Maximum permitted Purcell-filter engine execution latency (10.00 ms).
pub const MAX_SNPC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required Purcell spontaneous decay suppression (32.00 dB = 3,200 x100).
pub const MIN_SNPC_PURCELL_SUPPRESSION_DB_X100: u32 = 3_200;
/// Minimum required unconditional fast qubit-reset fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNPC_FAST_RESET_FIDELITY_PPM: u32 = 995_000;
/// Minimum required single-shot dispersive readout discrimination (0.996000 = 996,000 ppm).
pub const MIN_SNPC_READOUT_DISCRIMINATION_PPM: u32 = 996_000;
/// Minimum required filter cavity quality-factor stability (0.994000 = 994,000 ppm).
pub const MIN_SNPC_CAVITY_Q_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 339 keyed MACs.
pub const SNPC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNPC-PURCELL-FILTER-CAVITY-V1";

/// Error variants surfaced by Stage 339 Purcell-filter cavity synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpcError {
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
    EmptyPurcellCavitySet,
    CavityOutOfBounds {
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

impl fmt::Display for SnpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNPC byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNPC magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNPC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNPC flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNPC Purcell-filter profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNPC epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyPurcellCavitySet => {
                write!(f, "SNPC Purcell-filter cavity set cannot be empty")
            }
            Self::CavityOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNPC cavity[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNPC cavity[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNPC execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNPC Purcell cavity Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNPC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNPC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNPC keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnpcError {}

/// Per-node Purcell-filter cavity & fast qubit-reset telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpcPurcellCavityNode {
    pub cavity_node_id: u32,
    pub purcell_decay_suppression_db_x100: u32,
    pub fast_reset_fidelity_ppm: u32,
    pub readout_discrimination_ppm: u32,
    pub cavity_q_stability_ppm: u32,
    pub filter_passband_mhz: u32,
    pub depletion_reset_time_ns: u32,
    pub cavity_telemetry_digest: [u8; 32],
}

impl SnpcPurcellCavityNode {
    /// Deterministic BLAKE3 leaf hash representing this Purcell-filter cavity node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNPCLEAF");
        buf[8..12].copy_from_slice(&self.cavity_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.purcell_decay_suppression_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.fast_reset_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.readout_discrimination_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cavity_q_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.filter_passband_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.depletion_reset_time_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.cavity_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 339 (`SNPC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_cavities_count: u32,
    pub mean_purcell_decay_suppression_db_x100: u32,
    pub mean_fast_reset_fidelity_ppm: u32,
    pub mean_readout_discrimination_ppm: u32,
    pub mean_cavity_q_stability_ppm: u32,
    pub mean_filter_passband_mhz: u32,
    pub mean_depletion_reset_time_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cavity_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnpcDescriptor>() == SNPC_DESCRIPTOR_BYTES);

/// Validated Purcell cavity batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpcValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_cavities_count: u32,
    pub mean_purcell_decay_suppression_db_x100: u32,
    pub mean_fast_reset_fidelity_ppm: u32,
    pub mean_readout_discrimination_ppm: u32,
    pub mean_cavity_q_stability_ppm: u32,
    pub mean_filter_passband_mhz: u32,
    pub mean_depletion_reset_time_ns: u32,
    pub cavity_merkle_root: [u8; 32],
}

/// Validates whether a Stage 339 Purcell-filter profile identifier is supported.
#[must_use]
pub const fn is_valid_snpc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER
            | PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY
            | PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over Purcell cavity nodes.
#[must_use]
pub fn derive_merkle_root_snpc(nodes: &[SnpcPurcellCavityNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNPC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnpcPurcellCavityNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNPC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over Purcell cavity means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snpc(
    profile_id: u16,
    epoch: u32,
    evaluated_cavities_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    cavity_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNPC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_cavities_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(cavity_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snpc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    cavity_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNPC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(cavity_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNPC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snpc_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNPC_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snpc_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnpcError> {
    if value > max_allowed {
        return Err(SnpcError::CavityOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnpcError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnpcDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNPC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNPC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_cavities_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_purcell_decay_suppression_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_fast_reset_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_readout_discrimination_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cavity_q_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_filter_passband_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_depletion_reset_time_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.cavity_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnpcError> {
        if bytes.len() != SNPC_DESCRIPTOR_BYTES {
            return Err(SnpcError::InvalidLength {
                expected: SNPC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_cavities_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_purcell_decay_suppression_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_fast_reset_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_readout_discrimination_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cavity_q_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_filter_passband_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_depletion_reset_time_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut cavity_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        cavity_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_cavities_count,
            mean_purcell_decay_suppression_db_x100,
            mean_fast_reset_fidelity_ppm,
            mean_readout_discrimination_ppm,
            mean_cavity_q_stability_ppm,
            mean_filter_passband_mhz,
            mean_depletion_reset_time_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cavity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 339 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnpcPurcellCavityNode]>,
    ) -> Result<Self, SnpcError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNPC_MAGIC {
            return Err(SnpcError::InvalidMagic(desc.magic));
        }
        if desc.version != SNPC_WIRE_VERSION {
            return Err(SnpcError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNPC_DEFAULT_FLAGS {
            return Err(SnpcError::InvalidFlags(desc.flags));
        }
        if !is_valid_snpc_profile(desc.profile_id) {
            return Err(SnpcError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_cavities_count == 0 {
            return Err(SnpcError::EmptyPurcellCavitySet);
        }
        if desc.execution_latency_ns > MAX_SNPC_LATENCY_NS {
            return Err(SnpcError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNPC_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_cavities_count as usize {
                return Err(SnpcError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snpc(nodes);
            if desc.cavity_merkle_root != expected_merkle {
                return Err(SnpcError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snpc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_cavities_count,
            [
                desc.mean_purcell_decay_suppression_db_x100,
                desc.mean_fast_reset_fidelity_ppm,
                desc.mean_readout_discrimination_ppm,
                desc.mean_cavity_q_stability_ppm,
                desc.mean_filter_passband_mhz,
                desc.mean_depletion_reset_time_ns,
            ],
            desc.execution_latency_ns,
            &desc.cavity_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnpcError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snpc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.cavity_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnpcError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snpc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnpcError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 339 Purcell-Filter Cavity & Fast Qubit-Reset Engine.
#[derive(Debug, Clone)]
pub struct SnpcPurcellFilterCavityEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnpcPurcellFilterCavityEngine {
    /// Initializes a new Purcell-filter cavity engine with genesis root `SNPC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNPC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, Purcell cavity bounds, and means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnpcPurcellCavityNode],
    ) -> Result<SnpcValidatedBatch, SnpcError> {
        if !is_valid_snpc_profile(profile_id) {
            return Err(SnpcError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnpcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnpcError::EmptyPurcellCavitySet);
        }

        let mut sum_supp: u64 = 0;
        let mut sum_reset: u64 = 0;
        let mut sum_discrim: u64 = 0;
        let mut sum_q_stab: u64 = 0;
        let mut sum_passband: u64 = 0;
        let mut sum_depletion: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snpc_min_bound(
                index,
                "purcell_decay_suppression_db_x100",
                node.purcell_decay_suppression_db_x100,
                MIN_SNPC_PURCELL_SUPPRESSION_DB_X100,
                7_500,
            )?;
            check_snpc_min_bound(
                index,
                "fast_reset_fidelity_ppm",
                node.fast_reset_fidelity_ppm,
                MIN_SNPC_FAST_RESET_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snpc_min_bound(
                index,
                "readout_discrimination_ppm",
                node.readout_discrimination_ppm,
                MIN_SNPC_READOUT_DISCRIMINATION_PPM,
                1_000_000,
            )?;
            check_snpc_min_bound(
                index,
                "cavity_q_stability_ppm",
                node.cavity_q_stability_ppm,
                MIN_SNPC_CAVITY_Q_STABILITY_PPM,
                1_000_000,
            )?;
            if !(40..=1_500).contains(&node.filter_passband_mhz) {
                return Err(SnpcError::CavityOutOfBounds {
                    index,
                    field: "filter_passband_mhz",
                    value: node.filter_passband_mhz,
                });
            }
            if !(20..=1_200).contains(&node.depletion_reset_time_ns) {
                return Err(SnpcError::CavityOutOfBounds {
                    index,
                    field: "depletion_reset_time_ns",
                    value: node.depletion_reset_time_ns,
                });
            }

            sum_supp += u64::from(node.purcell_decay_suppression_db_x100);
            sum_reset += u64::from(node.fast_reset_fidelity_ppm);
            sum_discrim += u64::from(node.readout_discrimination_ppm);
            sum_q_stab += u64::from(node.cavity_q_stability_ppm);
            sum_passband += u64::from(node.filter_passband_mhz);
            sum_depletion += u64::from(node.depletion_reset_time_ns);
        }

        let count = nodes.len() as u64;
        Ok(SnpcValidatedBatch {
            profile_id,
            epoch,
            evaluated_cavities_count: nodes.len() as u32,
            mean_purcell_decay_suppression_db_x100: (sum_supp / count) as u32,
            mean_fast_reset_fidelity_ppm: (sum_reset / count) as u32,
            mean_readout_discrimination_ppm: (sum_discrim / count) as u32,
            mean_cavity_q_stability_ppm: (sum_q_stab / count) as u32,
            mean_filter_passband_mhz: (sum_passband / count) as u32,
            mean_depletion_reset_time_ns: (sum_depletion / count) as u32,
            cavity_merkle_root: derive_merkle_root_snpc(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnpcDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnpcValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnpcDescriptor, SnpcError> {
        if execution_latency_ns > MAX_SNPC_LATENCY_NS {
            return Err(SnpcError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNPC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snpc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_cavities_count,
            [
                batch.mean_purcell_decay_suppression_db_x100,
                batch.mean_fast_reset_fidelity_ppm,
                batch.mean_readout_discrimination_ppm,
                batch.mean_cavity_q_stability_ppm,
                batch.mean_filter_passband_mhz,
                batch.mean_depletion_reset_time_ns,
            ],
            execution_latency_ns,
            &batch.cavity_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snpc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.cavity_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnpcDescriptor {
            magic: SNPC_MAGIC,
            version: SNPC_WIRE_VERSION,
            flags: SNPC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_cavities_count: batch.evaluated_cavities_count,
            mean_purcell_decay_suppression_db_x100: batch.mean_purcell_decay_suppression_db_x100,
            mean_fast_reset_fidelity_ppm: batch.mean_fast_reset_fidelity_ppm,
            mean_readout_discrimination_ppm: batch.mean_readout_discrimination_ppm,
            mean_cavity_q_stability_ppm: batch.mean_cavity_q_stability_ppm,
            mean_filter_passband_mhz: batch.mean_filter_passband_mhz,
            mean_depletion_reset_time_ns: batch.mean_depletion_reset_time_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cavity_merkle_root: batch.cavity_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snpc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnpcDescriptor,
        nodes: &[SnpcPurcellCavityNode],
    ) -> Result<[u8; SNPC_DESCRIPTOR_BYTES], SnpcError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnpcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnpcDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnpcPurcellCavityNode],
        execution_latency_ns: u64,
    ) -> Result<(SnpcDescriptor, [u8; SNPC_DESCRIPTOR_BYTES]), SnpcError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Purcell cavity node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snpc_node(index: u32, epoch: u32) -> SnpcPurcellCavityNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNPCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnpcPurcellCavityNode {
        cavity_node_id: index + 1,
        purcell_decay_suppression_db_x100: 3_790 + (index * 47 + epoch * 19) % 1_310,
        fast_reset_fidelity_ppm: 997_500 + (index * 19 + epoch * 7) % 2_300,
        readout_discrimination_ppm: 998_200 + (index * 17 + epoch * 5) % 1_700,
        cavity_q_stability_ppm: 996_800 + (index * 23 + epoch * 11) % 3_000,
        filter_passband_mhz: 280 + (index * 45 + epoch * 15) % 620,
        depletion_reset_time_ns: 95 + (index * 29 + epoch * 13) % 320,
        cavity_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnpcPurcellFilterCavityEngine {
        SnpcPurcellFilterCavityEngine::new(
            blake3_hash(b"SNPC-UNIT-MAC-KEY"),
            blake3_hash(b"SNPC-UNIT-TX-HGEI"),
            blake3_hash(b"SNPC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snpc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnpcDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
            PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY,
            PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnpcPurcellCavityNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snpc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNPC_LATENCY_NS
            } else {
                230_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 339 SNPC latch must succeed");
            assert_eq!(desc.magic, SNPC_MAGIC);
            assert_eq!(desc.version, SNPC_WIRE_VERSION);
            assert_eq!(desc.flags, SNPC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnpcDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snpc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snpc_node(0, 1)]),
            Err(SnpcError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER, 1, &[]),
            Err(SnpcError::EmptyPurcellCavitySet)
        ));

        let mut low_supp = vec![make_test_snpc_node(0, 1), make_test_snpc_node(1, 1)];
        low_supp[1].purcell_decay_suppression_db_x100 = MIN_SNPC_PURCELL_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY,
                1,
                &low_supp,
                140_000
            ),
            Err(SnpcError::ThresholdBelowMinimum {
                index: 1,
                field: "purcell_decay_suppression_db_x100",
                ..
            })
        ));

        let mut low_rst = vec![make_test_snpc_node(0, 1)];
        low_rst[0].fast_reset_fidelity_ppm = MIN_SNPC_FAST_RESET_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR,
                1,
                &low_rst,
                140_000
            ),
            Err(SnpcError::ThresholdBelowMinimum {
                field: "fast_reset_fidelity_ppm",
                ..
            })
        ));

        let mut high_dep = vec![make_test_snpc_node(0, 1)];
        high_dep[0].depletion_reset_time_ns = 1_201;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR,
                1,
                &high_dep,
                140_000
            ),
            Err(SnpcError::CavityOutOfBounds {
                field: "depletion_reset_time_ns",
                ..
            })
        ));

        let good = vec![make_test_snpc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                &good,
                MAX_SNPC_LATENCY_NS + 1
            ),
            Err(SnpcError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnpcDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnpcError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snpc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snpc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snpc(&single),
            derive_merkle_root_snpc(&single)
        );
        let five: Vec<SnpcPurcellCavityNode> =
            (0..5).map(|idx| make_test_snpc_node(idx, 3)).collect();
        let eight: Vec<SnpcPurcellCavityNode> =
            (0..8).map(|idx| make_test_snpc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snpc(&five);
        let r8 = derive_merkle_root_snpc(&eight);
        assert_ne!(r5, derive_merkle_root_snpc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snpc(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snpc(&[]),
            blake3_hash(b"SNPC-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snpc_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snpc_node(0, 1);
        n.purcell_decay_suppression_db_x100 = 7_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER, 1, &[n]),
            Err(SnpcError::CavityOutOfBounds {
                field: "purcell_decay_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_snpc_node(0, 1);
        n.fast_reset_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER, 1, &[n]),
            Err(SnpcError::CavityOutOfBounds {
                field: "fast_reset_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snpc_node(0, 1);
        n.readout_discrimination_ppm = MIN_SNPC_READOUT_DISCRIMINATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::ThresholdBelowMinimum {
                field: "readout_discrimination_ppm",
                ..
            })
        ));
        n.readout_discrimination_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::CavityOutOfBounds {
                field: "readout_discrimination_ppm",
                ..
            })
        ));

        let mut n = make_test_snpc_node(0, 1);
        n.cavity_q_stability_ppm = MIN_SNPC_CAVITY_Q_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::ThresholdBelowMinimum {
                field: "cavity_q_stability_ppm",
                ..
            })
        ));
        n.cavity_q_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::CavityOutOfBounds {
                field: "cavity_q_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snpc_node(0, 1);
        n.filter_passband_mhz = 39;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::CavityOutOfBounds {
                field: "filter_passband_mhz",
                ..
            })
        ));
        n.filter_passband_mhz = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpcError::CavityOutOfBounds {
                field: "filter_passband_mhz",
                ..
            })
        ));

        let mut n = make_test_snpc_node(0, 1);
        n.depletion_reset_time_ns = 19;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_QUARTER_WAVE_BANDPASS_PURCELL_FILTER, 1, &[n]),
            Err(SnpcError::CavityOutOfBounds {
                field: "depletion_reset_time_ns",
                ..
            })
        ));

        let nodes = vec![make_test_snpc_node(0, 1), make_test_snpc_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY, 1, &nodes, 220_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNPC");
        assert_eq!(wire[4], SNPC_WIRE_VERSION);
        assert_eq!(wire[5], SNPC_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MULTI_MODE_QUBIT_DETUNED_CAVITY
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
        assert_eq!(&wire[112..144], &desc.cavity_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnpcDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snpc_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnpcPurcellCavityNode {
            cavity_node_id: 1,
            purcell_decay_suppression_db_x100: MIN_SNPC_PURCELL_SUPPRESSION_DB_X100,
            fast_reset_fidelity_ppm: MIN_SNPC_FAST_RESET_FIDELITY_PPM,
            readout_discrimination_ppm: MIN_SNPC_READOUT_DISCRIMINATION_PPM,
            cavity_q_stability_ppm: MIN_SNPC_CAVITY_Q_STABILITY_PPM,
            filter_passband_mhz: 40,
            depletion_reset_time_ns: 20,
            cavity_telemetry_digest: blake3_hash(b"MIN-PURCELL-CAVITY"),
        };
        let max_node = SnpcPurcellCavityNode {
            cavity_node_id: 2,
            purcell_decay_suppression_db_x100: 7_500,
            fast_reset_fidelity_ppm: 1_000_000,
            readout_discrimination_ppm: 1_000_000,
            cavity_q_stability_ppm: 1_000_000,
            filter_passband_mhz: 1_500,
            depletion_reset_time_ns: 1_200,
            cavity_telemetry_digest: blake3_hash(b"MAX-PURCELL-CAVITY"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_UNCONDITIONAL_FAST_RESET_RESONATOR,
                1,
                &[min_node, max_node],
                MAX_SNPC_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_purcell_decay_suppression_db_x100, 5_350);
        assert_eq!(desc.mean_fast_reset_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_readout_discrimination_ppm, 998_000);
        assert_eq!(desc.mean_cavity_q_stability_ppm, 997_000);
        assert_eq!(desc.mean_filter_passband_mhz, 770);
        assert_eq!(desc.mean_depletion_reset_time_ns, 610);
        assert_eq!(desc.execution_latency_ns, MAX_SNPC_LATENCY_NS);
    }
}
