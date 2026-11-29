#![forbid(unsafe_code)]

//! Stage 357 (`SNQP`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Millikelvin Quasiparticle-Trap & Normal-Metal Phonon-Sink Guard
//! Engine (`ADR-588`, `CONF-339`, Chapter 341).
//!
//! Enforces sub-kelvin quasiparticle trap capture efficiency, normal-metal phonon-sink
//! attenuation stability, quasiparticle poisoning suppression, coherence recovery,
//! quasiparticle density bounds, and `< 10.00 ms` execution latency SLOs over canonical
//! 240-byte wire frames authenticated under `HYPERII-V3-SNQP-QUASIPARTICLE-TRAP-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 357 (`SNQP`).
pub const SNQP_MAGIC: [u8; 4] = [0x53, 0x4E, 0x51, 0x50];
/// Wire protocol version for Stage 357 descriptors.
pub const SNQP_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnqpDescriptor`].
pub const SNQP_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 357 descriptors.
pub const SNQP_FLAG_TRAP_DRAIN_LOCKED: u8 = 0x01;
pub const SNQP_FLAG_PHONON_SINK_ACTIVE: u8 = 0x02;
pub const SNQP_FLAG_GAP_BARRIER_GUARDED: u8 = 0x04;
pub const SNQP_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNQP_DEFAULT_FLAGS: u8 = SNQP_FLAG_TRAP_DRAIN_LOCKED
    | SNQP_FLAG_PHONON_SINK_ACTIVE
    | SNQP_FLAG_GAP_BARRIER_GUARDED
    | SNQP_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic quasiparticle-trap & normal-metal phonon-sink profiles.
pub const PROFILE_GOLD_PAD_PHONON_SINK: u16 = 0x0101;
pub const PROFILE_VORTEX_PINNED_GAP_TRAP: u16 = 0x0102;
pub const PROFILE_SUBSTRATE_PHONON_TRENCH: u16 = 0x0103;

/// Maximum permitted quasiparticle-trap guard engine execution latency (10.00 ms).
pub const MAX_SNQP_LATENCY_NS: u64 = 10_000_000;
/// Minimum required quasiparticle trap capture efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNQP_TRAP_CAPTURE_EFFICIENCY_PPM: u32 = 995_000;
/// Minimum required normal-metal phonon attenuation stability (0.996000 = 996,000 ppm).
pub const MIN_SNQP_PHONON_ATTENUATION_STABILITY_PPM: u32 = 996_000;
/// Minimum required quasiparticle poisoning suppression (34.00 dB = 3,400 x100).
pub const MIN_SNQP_QUASIPARTICLE_SUPPRESSION_DB_X100: u32 = 3_400;
/// Minimum required coherence recovery after trap drain (0.994000 = 994,000 ppm).
pub const MIN_SNQP_COHERENCE_RECOVERY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 357 keyed MACs.
pub const SNQP_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNQP-QUASIPARTICLE-TRAP-V1";

/// Error variants surfaced by Stage 357 quasiparticle-trap guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnqpError {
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
    EmptyTrapNodeSet,
    TrapOutOfBounds {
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

impl fmt::Display for SnqpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNQP descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNQP magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNQP wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNQP flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNQP profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNQP non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyTrapNodeSet => write!(f, "SNQP trap node slice must not be empty"),
            Self::TrapOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNQP trap node {index} field `{field}` out of bounds: {value}"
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
                    "SNQP trap node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNQP latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNQP trap Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNQP telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNQP latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNQP keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnqpError {}

/// Single cryogenic quasiparticle-trap & phonon-sink telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqpQuasiparticleTrapNode {
    pub trap_node_id: u32,
    pub trap_capture_efficiency_ppm: u32,
    pub phonon_attenuation_stability_ppm: u32,
    pub quasiparticle_suppression_db_x100: u32,
    pub coherence_recovery_ppm: u32,
    pub quasiparticle_density_inv_um3: u32,
    pub phonon_relaxation_delay_ns: u32,
    pub trap_telemetry_digest: [u8; 32],
}

impl SnqpQuasiparticleTrapNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNQPLEAF");
        buf[8..12].copy_from_slice(&self.trap_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.trap_capture_efficiency_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.phonon_attenuation_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.quasiparticle_suppression_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.coherence_recovery_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.quasiparticle_density_inv_um3.to_le_bytes());
        buf[32..36].copy_from_slice(&self.phonon_relaxation_delay_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.trap_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 357 (`SNQP`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnqpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_traps_count: u32,
    pub mean_trap_capture_efficiency_ppm: u32,
    pub mean_phonon_attenuation_stability_ppm: u32,
    pub mean_quasiparticle_suppression_db_x100: u32,
    pub mean_coherence_recovery_ppm: u32,
    pub mean_quasiparticle_density_inv_um3: u32,
    pub mean_phonon_relaxation_delay_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub trap_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnqpDescriptor>() == SNQP_DESCRIPTOR_BYTES);

/// Validated quasiparticle-trap batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnqpValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_traps_count: u32,
    pub mean_trap_capture_efficiency_ppm: u32,
    pub mean_phonon_attenuation_stability_ppm: u32,
    pub mean_quasiparticle_suppression_db_x100: u32,
    pub mean_coherence_recovery_ppm: u32,
    pub mean_quasiparticle_density_inv_um3: u32,
    pub mean_phonon_relaxation_delay_ns: u32,
    pub trap_merkle_root: [u8; 32],
}

/// Validates whether a Stage 357 quasiparticle-trap profile identifier is supported.
#[must_use]
pub const fn is_valid_snqp_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_GOLD_PAD_PHONON_SINK
            | PROFILE_VORTEX_PINNED_GAP_TRAP
            | PROFILE_SUBSTRATE_PHONON_TRENCH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over trap nodes.
#[must_use]
pub fn derive_merkle_root_snqp(nodes: &[SnqpQuasiparticleTrapNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNQP-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnqpQuasiparticleTrapNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNQP");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over trap means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snqp(
    profile_id: u16,
    epoch: u32,
    evaluated_traps_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    trap_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNQP-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_traps_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(trap_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snqp(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    trap_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNQP-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(trap_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNQP_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snqp_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNQP_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snqp_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnqpError> {
    if value > max_allowed {
        return Err(SnqpError::TrapOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnqpError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnqpDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNQP_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNQP_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_traps_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_trap_capture_efficiency_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_phonon_attenuation_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_quasiparticle_suppression_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_coherence_recovery_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_quasiparticle_density_inv_um3.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_phonon_relaxation_delay_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.trap_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnqpError> {
        if bytes.len() != SNQP_DESCRIPTOR_BYTES {
            return Err(SnqpError::InvalidLength {
                expected: SNQP_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_traps_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_trap_capture_efficiency_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_phonon_attenuation_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_quasiparticle_suppression_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_coherence_recovery_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_quasiparticle_density_inv_um3 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_phonon_relaxation_delay_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut trap_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        trap_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_traps_count,
            mean_trap_capture_efficiency_ppm,
            mean_phonon_attenuation_stability_ppm,
            mean_quasiparticle_suppression_db_x100,
            mean_coherence_recovery_ppm,
            mean_quasiparticle_density_inv_um3,
            mean_phonon_relaxation_delay_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            trap_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 357 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnqpQuasiparticleTrapNode]>,
    ) -> Result<Self, SnqpError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNQP_MAGIC {
            return Err(SnqpError::InvalidMagic(desc.magic));
        }
        if desc.version != SNQP_WIRE_VERSION {
            return Err(SnqpError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNQP_DEFAULT_FLAGS {
            return Err(SnqpError::InvalidFlags(desc.flags));
        }
        if !is_valid_snqp_profile(desc.profile_id) {
            return Err(SnqpError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_traps_count == 0 {
            return Err(SnqpError::EmptyTrapNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNQP_LATENCY_NS {
            return Err(SnqpError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNQP_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_traps_count as usize {
                return Err(SnqpError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snqp(nodes);
            if desc.trap_merkle_root != expected_merkle {
                return Err(SnqpError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snqp(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_traps_count,
            [
                desc.mean_trap_capture_efficiency_ppm,
                desc.mean_phonon_attenuation_stability_ppm,
                desc.mean_quasiparticle_suppression_db_x100,
                desc.mean_coherence_recovery_ppm,
                desc.mean_quasiparticle_density_inv_um3,
                desc.mean_phonon_relaxation_delay_ns,
            ],
            desc.execution_latency_ns,
            &desc.trap_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnqpError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snqp(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.trap_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnqpError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snqp_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnqpError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 357 Quasiparticle-Trap & Phonon-Sink Guard.
#[derive(Debug, Clone)]
pub struct SnqpQuasiparticleTrapEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnqpQuasiparticleTrapEngine {
    /// Initializes a new quasiparticle-trap guard engine with genesis root `SNQP-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNQP-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, trap bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnqpQuasiparticleTrapNode],
    ) -> Result<SnqpValidatedBatch, SnqpError> {
        if !is_valid_snqp_profile(profile_id) {
            return Err(SnqpError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnqpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnqpError::EmptyTrapNodeSet);
        }

        let mut sum_cap: u64 = 0;
        let mut sum_att: u64 = 0;
        let mut sum_sup: u64 = 0;
        let mut sum_rec: u64 = 0;
        let mut sum_den: u64 = 0;
        let mut sum_del: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snqp_min_bound(
                index,
                "trap_capture_efficiency_ppm",
                node.trap_capture_efficiency_ppm,
                MIN_SNQP_TRAP_CAPTURE_EFFICIENCY_PPM,
                1_000_000,
            )?;
            check_snqp_min_bound(
                index,
                "phonon_attenuation_stability_ppm",
                node.phonon_attenuation_stability_ppm,
                MIN_SNQP_PHONON_ATTENUATION_STABILITY_PPM,
                1_000_000,
            )?;
            check_snqp_min_bound(
                index,
                "quasiparticle_suppression_db_x100",
                node.quasiparticle_suppression_db_x100,
                MIN_SNQP_QUASIPARTICLE_SUPPRESSION_DB_X100,
                6_400,
            )?;
            check_snqp_min_bound(
                index,
                "coherence_recovery_ppm",
                node.coherence_recovery_ppm,
                MIN_SNQP_COHERENCE_RECOVERY_PPM,
                1_000_000,
            )?;
            if !(1..=1_500).contains(&node.quasiparticle_density_inv_um3) {
                return Err(SnqpError::TrapOutOfBounds {
                    index,
                    field: "quasiparticle_density_inv_um3",
                    value: node.quasiparticle_density_inv_um3,
                });
            }
            if !(10..=2_200).contains(&node.phonon_relaxation_delay_ns) {
                return Err(SnqpError::TrapOutOfBounds {
                    index,
                    field: "phonon_relaxation_delay_ns",
                    value: node.phonon_relaxation_delay_ns,
                });
            }

            sum_cap += u64::from(node.trap_capture_efficiency_ppm);
            sum_att += u64::from(node.phonon_attenuation_stability_ppm);
            sum_sup += u64::from(node.quasiparticle_suppression_db_x100);
            sum_rec += u64::from(node.coherence_recovery_ppm);
            sum_den += u64::from(node.quasiparticle_density_inv_um3);
            sum_del += u64::from(node.phonon_relaxation_delay_ns);
        }

        let count = nodes.len() as u64;
        Ok(SnqpValidatedBatch {
            profile_id,
            epoch,
            evaluated_traps_count: nodes.len() as u32,
            mean_trap_capture_efficiency_ppm: (sum_cap / count) as u32,
            mean_phonon_attenuation_stability_ppm: (sum_att / count) as u32,
            mean_quasiparticle_suppression_db_x100: (sum_sup / count) as u32,
            mean_coherence_recovery_ppm: (sum_rec / count) as u32,
            mean_quasiparticle_density_inv_um3: (sum_den / count) as u32,
            mean_phonon_relaxation_delay_ns: (sum_del / count) as u32,
            trap_merkle_root: derive_merkle_root_snqp(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnqpDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnqpValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnqpDescriptor, SnqpError> {
        if execution_latency_ns > MAX_SNQP_LATENCY_NS {
            return Err(SnqpError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNQP_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snqp(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_traps_count,
            [
                batch.mean_trap_capture_efficiency_ppm,
                batch.mean_phonon_attenuation_stability_ppm,
                batch.mean_quasiparticle_suppression_db_x100,
                batch.mean_coherence_recovery_ppm,
                batch.mean_quasiparticle_density_inv_um3,
                batch.mean_phonon_relaxation_delay_ns,
            ],
            execution_latency_ns,
            &batch.trap_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snqp(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.trap_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnqpDescriptor {
            magic: SNQP_MAGIC,
            version: SNQP_WIRE_VERSION,
            flags: SNQP_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_traps_count: batch.evaluated_traps_count,
            mean_trap_capture_efficiency_ppm: batch.mean_trap_capture_efficiency_ppm,
            mean_phonon_attenuation_stability_ppm: batch.mean_phonon_attenuation_stability_ppm,
            mean_quasiparticle_suppression_db_x100: batch.mean_quasiparticle_suppression_db_x100,
            mean_coherence_recovery_ppm: batch.mean_coherence_recovery_ppm,
            mean_quasiparticle_density_inv_um3: batch.mean_quasiparticle_density_inv_um3,
            mean_phonon_relaxation_delay_ns: batch.mean_phonon_relaxation_delay_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            trap_merkle_root: batch.trap_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snqp_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnqpDescriptor,
        nodes: &[SnqpQuasiparticleTrapNode],
    ) -> Result<[u8; SNQP_DESCRIPTOR_BYTES], SnqpError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnqpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnqpDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnqpQuasiparticleTrapNode],
        execution_latency_ns: u64,
    ) -> Result<(SnqpDescriptor, [u8; SNQP_DESCRIPTOR_BYTES]), SnqpError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a quasiparticle-trap telemetry node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snqp_node(index: u32, epoch: u32) -> SnqpQuasiparticleTrapNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNQPNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnqpQuasiparticleTrapNode {
        trap_node_id: index + 1,
        trap_capture_efficiency_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        phonon_attenuation_stability_ppm: 998_250 + (index * 17 + epoch * 5) % 1_600,
        quasiparticle_suppression_db_x100: 4_050 + (index * 49 + epoch * 21) % 1_450,
        coherence_recovery_ppm: 996_800 + (index * 23 + epoch * 11) % 2_950,
        quasiparticle_density_inv_um3: 45 + (index * 31 + epoch * 13) % 720,
        phonon_relaxation_delay_ns: 120 + (index * 45 + epoch * 15) % 980,
        trap_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnqpQuasiparticleTrapEngine {
        SnqpQuasiparticleTrapEngine::new(
            blake3_hash(b"SNQP-UNIT-MAC-KEY"),
            blake3_hash(b"SNQP-UNIT-TX-HGEI"),
            blake3_hash(b"SNQP-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snqp_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnqpDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_GOLD_PAD_PHONON_SINK,
            PROFILE_VORTEX_PINNED_GAP_TRAP,
            PROFILE_SUBSTRATE_PHONON_TRENCH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnqpQuasiparticleTrapNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snqp_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNQP_LATENCY_NS
            } else {
                215_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 357 SNQP latch must succeed");
            assert_eq!(desc.magic, SNQP_MAGIC);
            assert_eq!(desc.version, SNQP_WIRE_VERSION);
            assert_eq!(desc.flags, SNQP_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnqpDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snqp_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snqp_node(0, 1)]),
            Err(SnqpError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[]),
            Err(SnqpError::EmptyTrapNodeSet)
        ));

        let mut low_cap = vec![make_test_snqp_node(0, 1), make_test_snqp_node(1, 1)];
        low_cap[1].trap_capture_efficiency_ppm = MIN_SNQP_TRAP_CAPTURE_EFFICIENCY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_VORTEX_PINNED_GAP_TRAP, 1, &low_cap, 140_000),
            Err(SnqpError::ThresholdBelowMinimum {
                index: 1,
                field: "trap_capture_efficiency_ppm",
                ..
            })
        ));

        let mut low_sup = vec![make_test_snqp_node(0, 1)];
        low_sup[0].quasiparticle_suppression_db_x100 =
            MIN_SNQP_QUASIPARTICLE_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SUBSTRATE_PHONON_TRENCH, 1, &low_sup, 140_000),
            Err(SnqpError::ThresholdBelowMinimum {
                field: "quasiparticle_suppression_db_x100",
                ..
            })
        ));

        let mut high_del = vec![make_test_snqp_node(0, 1)];
        high_del[0].phonon_relaxation_delay_ns = 2_201;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SUBSTRATE_PHONON_TRENCH, 1, &high_del, 140_000),
            Err(SnqpError::TrapOutOfBounds {
                field: "phonon_relaxation_delay_ns",
                ..
            })
        ));

        let good = vec![make_test_snqp_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_GOLD_PAD_PHONON_SINK,
                1,
                &good,
                MAX_SNQP_LATENCY_NS + 1
            ),
            Err(SnqpError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnqpDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnqpError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snqp_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snqp_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snqp(&single),
            derive_merkle_root_snqp(&single)
        );
        let five: Vec<SnqpQuasiparticleTrapNode> =
            (0..5).map(|idx| make_test_snqp_node(idx, 3)).collect();
        let eight: Vec<SnqpQuasiparticleTrapNode> =
            (0..8).map(|idx| make_test_snqp_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snqp(&five);
        let r8 = derive_merkle_root_snqp(&eight);
        assert_ne!(r5, derive_merkle_root_snqp(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snqp(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snqp(&[]),
            blake3_hash(b"SNQP-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snqp_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snqp_node(0, 1);
        n.trap_capture_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "trap_capture_efficiency_ppm",
                ..
            })
        ));

        let mut n = make_test_snqp_node(0, 1);
        n.phonon_attenuation_stability_ppm = MIN_SNQP_PHONON_ATTENUATION_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, core::slice::from_ref(&n)),
            Err(SnqpError::ThresholdBelowMinimum {
                field: "phonon_attenuation_stability_ppm",
                ..
            })
        ));
        n.phonon_attenuation_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "phonon_attenuation_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snqp_node(0, 1);
        n.quasiparticle_suppression_db_x100 = 6_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "quasiparticle_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_snqp_node(0, 1);
        n.coherence_recovery_ppm = MIN_SNQP_COHERENCE_RECOVERY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, core::slice::from_ref(&n)),
            Err(SnqpError::ThresholdBelowMinimum {
                field: "coherence_recovery_ppm",
                ..
            })
        ));
        n.coherence_recovery_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "coherence_recovery_ppm",
                ..
            })
        ));

        let mut n = make_test_snqp_node(0, 1);
        n.quasiparticle_density_inv_um3 = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, core::slice::from_ref(&n)),
            Err(SnqpError::TrapOutOfBounds {
                field: "quasiparticle_density_inv_um3",
                ..
            })
        ));
        n.quasiparticle_density_inv_um3 = 1_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "quasiparticle_density_inv_um3",
                ..
            })
        ));

        let mut n = make_test_snqp_node(0, 1);
        n.phonon_relaxation_delay_ns = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GOLD_PAD_PHONON_SINK, 1, &[n]),
            Err(SnqpError::TrapOutOfBounds {
                field: "phonon_relaxation_delay_ns",
                ..
            })
        ));

        let nodes = vec![make_test_snqp_node(0, 1), make_test_snqp_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_VORTEX_PINNED_GAP_TRAP, 1, &nodes, 230_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNQP");
        assert_eq!(wire[4], SNQP_WIRE_VERSION);
        assert_eq!(wire[5], SNQP_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_VORTEX_PINNED_GAP_TRAP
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
        assert_eq!(&wire[112..144], &desc.trap_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnqpDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snqp_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnqpQuasiparticleTrapNode {
            trap_node_id: 1,
            trap_capture_efficiency_ppm: MIN_SNQP_TRAP_CAPTURE_EFFICIENCY_PPM,
            phonon_attenuation_stability_ppm: MIN_SNQP_PHONON_ATTENUATION_STABILITY_PPM,
            quasiparticle_suppression_db_x100: MIN_SNQP_QUASIPARTICLE_SUPPRESSION_DB_X100,
            coherence_recovery_ppm: MIN_SNQP_COHERENCE_RECOVERY_PPM,
            quasiparticle_density_inv_um3: 1,
            phonon_relaxation_delay_ns: 10,
            trap_telemetry_digest: blake3_hash(b"MIN-TRAP-NODE"),
        };
        let max_node = SnqpQuasiparticleTrapNode {
            trap_node_id: 2,
            trap_capture_efficiency_ppm: 1_000_000,
            phonon_attenuation_stability_ppm: 1_000_000,
            quasiparticle_suppression_db_x100: 6_400,
            coherence_recovery_ppm: 1_000_000,
            quasiparticle_density_inv_um3: 1_500,
            phonon_relaxation_delay_ns: 2_200,
            trap_telemetry_digest: blake3_hash(b"MAX-TRAP-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SUBSTRATE_PHONON_TRENCH,
                1,
                &[min_node, max_node],
                MAX_SNQP_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_trap_capture_efficiency_ppm, 997_500);
        assert_eq!(desc.mean_phonon_attenuation_stability_ppm, 998_000);
        assert_eq!(desc.mean_quasiparticle_suppression_db_x100, 4_900);
        assert_eq!(desc.mean_coherence_recovery_ppm, 997_000);
        assert_eq!(desc.mean_quasiparticle_density_inv_um3, 750);
        assert_eq!(desc.mean_phonon_relaxation_delay_ns, 1_105);
        assert_eq!(desc.execution_latency_ns, MAX_SNQP_LATENCY_NS);
    }
}
