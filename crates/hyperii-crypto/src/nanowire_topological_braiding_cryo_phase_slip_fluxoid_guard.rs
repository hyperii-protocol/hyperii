#![forbid(unsafe_code)]

//! Stage 349 (`SNPF`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Coherent Quantum Phase-Slip Junction & Fluxoid Quench-Recovery Engine
//! (`ADR-580`, `CONF-331`, Chapter 333).
//!
//! Enforces strict sub-kelvin NbTiN nanowire constriction phase-slip coherence, fluxoid pinning
//! stability, quench-suppression headroom, recovery latch margins, and `< 10.00 ms` execution
//! latency SLOs over canonical 240-byte zero-padding wire frames authenticated with keyed BLAKE3
//! MACs bound to `HYPERII-V3-SNPF-PHASE-SLIP-FLUXOID-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 349 (`SNPF`).
pub const SNPF_MAGIC: [u8; 4] = [0x53, 0x4E, 0x50, 0x46];
/// Wire protocol version for Stage 349 descriptors.
pub const SNPF_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnpfDescriptor`].
pub const SNPF_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 349 descriptors.
pub const SNPF_FLAG_FLUXOID_QUENCH_LOCKED: u8 = 0x01;
pub const SNPF_FLAG_PHASE_SLIP_COHERENT: u8 = 0x02;
pub const SNPF_FLAG_RECOVERY_TIMING_GUARDED: u8 = 0x04;
pub const SNPF_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNPF_DEFAULT_FLAGS: u8 = SNPF_FLAG_FLUXOID_QUENCH_LOCKED
    | SNPF_FLAG_PHASE_SLIP_COHERENT
    | SNPF_FLAG_RECOVERY_TIMING_GUARDED
    | SNPF_FLAG_PQ_AUTHENTICATED;

/// Supported coherent quantum phase-slip & fluxoid quench-recovery hardware profiles.
pub const PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP: u16 = 0x0101;
pub const PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR: u16 = 0x0102;
pub const PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE: u16 = 0x0103;

/// Maximum permitted phase-slip & fluxoid quench-recovery execution latency (10.00 ms).
pub const MAX_SNPF_LATENCY_NS: u64 = 10_000_000;
/// Minimum required coherent quantum phase-slip fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNPF_PHASE_SLIP_COHERENCE_PPM: u32 = 995_000;
/// Minimum required fluxoid pinning stability (0.996000 = 996,000 ppm).
pub const MIN_SNPF_FLUXOID_PINNING_PPM: u32 = 996_000;
/// Minimum required quench suppression margin (32.00 dB = 3,200 x100).
pub const MIN_SNPF_QUENCH_SUPPRESSION_DB_X100: u32 = 3_200;
/// Minimum required recovery latch margin (0.994000 = 994,000 ppm).
pub const MIN_SNPF_RECOVERY_LATCH_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 349 keyed MACs.
pub const SNPF_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNPF-PHASE-SLIP-FLUXOID-V1";

/// Error variants surfaced by Stage 349 phase-slip & fluxoid quench-recovery engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnpfError {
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
    EmptyPhaseSlipNodeSet,
    JunctionOutOfBounds {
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

impl fmt::Display for SnpfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNPF descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNPF magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNPF wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNPF flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNPF profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNPF non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyPhaseSlipNodeSet => write!(f, "SNPF junction node slice must not be empty"),
            Self::JunctionOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNPF junction node {index} field `{field}` out of bounds: {value}"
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
                    "SNPF junction node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNPF latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNPF junction Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNPF telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNPF latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNPF keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnpfError {}

/// Single cryogenic quantum phase-slip junction & fluxoid guard telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpfPhaseSlipNode {
    pub junction_node_id: u32,
    pub phase_slip_coherence_ppm: u32,
    pub fluxoid_pinning_stability_ppm: u32,
    pub quench_suppression_db_x100: u32,
    pub recovery_latch_margin_ppm: u32,
    pub critical_current_ua: u32,
    pub quench_recovery_time_ns: u32,
    pub junction_telemetry_digest: [u8; 32],
}

impl SnpfPhaseSlipNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNPFLEAF");
        buf[8..12].copy_from_slice(&self.junction_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.phase_slip_coherence_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.fluxoid_pinning_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.quench_suppression_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.recovery_latch_margin_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.critical_current_ua.to_le_bytes());
        buf[32..36].copy_from_slice(&self.quench_recovery_time_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.junction_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 349 (`SNPF`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnpfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_junctions_count: u32,
    pub mean_phase_slip_coherence_ppm: u32,
    pub mean_fluxoid_pinning_stability_ppm: u32,
    pub mean_quench_suppression_db_x100: u32,
    pub mean_recovery_latch_margin_ppm: u32,
    pub mean_critical_current_ua: u32,
    pub mean_quench_recovery_time_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub junction_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnpfDescriptor>() == SNPF_DESCRIPTOR_BYTES);

/// Validated quantum phase-slip junction batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnpfValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_junctions_count: u32,
    pub mean_phase_slip_coherence_ppm: u32,
    pub mean_fluxoid_pinning_stability_ppm: u32,
    pub mean_quench_suppression_db_x100: u32,
    pub mean_recovery_latch_margin_ppm: u32,
    pub mean_critical_current_ua: u32,
    pub mean_quench_recovery_time_ns: u32,
    pub junction_merkle_root: [u8; 32],
}

/// Validates whether a Stage 349 phase-slip & fluxoid profile identifier is supported.
#[must_use]
pub const fn is_valid_snpf_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP
            | PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR
            | PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over junction nodes.
#[must_use]
pub fn derive_merkle_root_snpf(nodes: &[SnpfPhaseSlipNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNPF-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnpfPhaseSlipNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNPF");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over phase-slip means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snpf(
    profile_id: u16,
    epoch: u32,
    evaluated_junctions_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    junction_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNPF-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_junctions_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(junction_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snpf(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    junction_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNPF-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(junction_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNPF_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snpf_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNPF_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snpf_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnpfError> {
    if value > max_allowed {
        return Err(SnpfError::JunctionOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnpfError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnpfDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNPF_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNPF_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_junctions_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_phase_slip_coherence_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_fluxoid_pinning_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_quench_suppression_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_recovery_latch_margin_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_critical_current_ua.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_quench_recovery_time_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.junction_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnpfError> {
        if bytes.len() != SNPF_DESCRIPTOR_BYTES {
            return Err(SnpfError::InvalidLength {
                expected: SNPF_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_junctions_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_phase_slip_coherence_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_fluxoid_pinning_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_quench_suppression_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_recovery_latch_margin_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_critical_current_ua =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_quench_recovery_time_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut junction_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        junction_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_junctions_count,
            mean_phase_slip_coherence_ppm,
            mean_fluxoid_pinning_stability_ppm,
            mean_quench_suppression_db_x100,
            mean_recovery_latch_margin_ppm,
            mean_critical_current_ua,
            mean_quench_recovery_time_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            junction_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 349 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnpfPhaseSlipNode]>,
    ) -> Result<Self, SnpfError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNPF_MAGIC {
            return Err(SnpfError::InvalidMagic(desc.magic));
        }
        if desc.version != SNPF_WIRE_VERSION {
            return Err(SnpfError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNPF_DEFAULT_FLAGS {
            return Err(SnpfError::InvalidFlags(desc.flags));
        }
        if !is_valid_snpf_profile(desc.profile_id) {
            return Err(SnpfError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_junctions_count == 0 {
            return Err(SnpfError::EmptyPhaseSlipNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNPF_LATENCY_NS {
            return Err(SnpfError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNPF_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_junctions_count as usize {
                return Err(SnpfError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snpf(nodes);
            if desc.junction_merkle_root != expected_merkle {
                return Err(SnpfError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snpf(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_junctions_count,
            [
                desc.mean_phase_slip_coherence_ppm,
                desc.mean_fluxoid_pinning_stability_ppm,
                desc.mean_quench_suppression_db_x100,
                desc.mean_recovery_latch_margin_ppm,
                desc.mean_critical_current_ua,
                desc.mean_quench_recovery_time_ns,
            ],
            desc.execution_latency_ns,
            &desc.junction_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnpfError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snpf(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.junction_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnpfError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snpf_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnpfError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 349 Coherent Quantum Phase-Slip & Fluxoid Guard.
#[derive(Debug, Clone)]
pub struct SnpfPhaseSlipGuardEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnpfPhaseSlipGuardEngine {
    /// Initializes a new phase-slip & fluxoid guard engine with genesis root `SNPF-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNPF-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, junction bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnpfPhaseSlipNode],
    ) -> Result<SnpfValidatedBatch, SnpfError> {
        if !is_valid_snpf_profile(profile_id) {
            return Err(SnpfError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnpfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnpfError::EmptyPhaseSlipNodeSet);
        }

        let mut sum_slip: u64 = 0;
        let mut sum_pin: u64 = 0;
        let mut sum_quench: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_curr: u64 = 0;
        let mut sum_rec_ns: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snpf_min_bound(
                index,
                "phase_slip_coherence_ppm",
                node.phase_slip_coherence_ppm,
                MIN_SNPF_PHASE_SLIP_COHERENCE_PPM,
                1_000_000,
            )?;
            check_snpf_min_bound(
                index,
                "fluxoid_pinning_stability_ppm",
                node.fluxoid_pinning_stability_ppm,
                MIN_SNPF_FLUXOID_PINNING_PPM,
                1_000_000,
            )?;
            check_snpf_min_bound(
                index,
                "quench_suppression_db_x100",
                node.quench_suppression_db_x100,
                MIN_SNPF_QUENCH_SUPPRESSION_DB_X100,
                6_000,
            )?;
            check_snpf_min_bound(
                index,
                "recovery_latch_margin_ppm",
                node.recovery_latch_margin_ppm,
                MIN_SNPF_RECOVERY_LATCH_MARGIN_PPM,
                1_000_000,
            )?;
            if !(20..=2_200).contains(&node.critical_current_ua) {
                return Err(SnpfError::JunctionOutOfBounds {
                    index,
                    field: "critical_current_ua",
                    value: node.critical_current_ua,
                });
            }
            if !(15..=650).contains(&node.quench_recovery_time_ns) {
                return Err(SnpfError::JunctionOutOfBounds {
                    index,
                    field: "quench_recovery_time_ns",
                    value: node.quench_recovery_time_ns,
                });
            }

            sum_slip += u64::from(node.phase_slip_coherence_ppm);
            sum_pin += u64::from(node.fluxoid_pinning_stability_ppm);
            sum_quench += u64::from(node.quench_suppression_db_x100);
            sum_margin += u64::from(node.recovery_latch_margin_ppm);
            sum_curr += u64::from(node.critical_current_ua);
            sum_rec_ns += u64::from(node.quench_recovery_time_ns);
        }

        let count = nodes.len() as u64;
        Ok(SnpfValidatedBatch {
            profile_id,
            epoch,
            evaluated_junctions_count: nodes.len() as u32,
            mean_phase_slip_coherence_ppm: (sum_slip / count) as u32,
            mean_fluxoid_pinning_stability_ppm: (sum_pin / count) as u32,
            mean_quench_suppression_db_x100: (sum_quench / count) as u32,
            mean_recovery_latch_margin_ppm: (sum_margin / count) as u32,
            mean_critical_current_ua: (sum_curr / count) as u32,
            mean_quench_recovery_time_ns: (sum_rec_ns / count) as u32,
            junction_merkle_root: derive_merkle_root_snpf(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnpfDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnpfValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnpfDescriptor, SnpfError> {
        if execution_latency_ns > MAX_SNPF_LATENCY_NS {
            return Err(SnpfError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNPF_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snpf(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_junctions_count,
            [
                batch.mean_phase_slip_coherence_ppm,
                batch.mean_fluxoid_pinning_stability_ppm,
                batch.mean_quench_suppression_db_x100,
                batch.mean_recovery_latch_margin_ppm,
                batch.mean_critical_current_ua,
                batch.mean_quench_recovery_time_ns,
            ],
            execution_latency_ns,
            &batch.junction_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snpf(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.junction_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnpfDescriptor {
            magic: SNPF_MAGIC,
            version: SNPF_WIRE_VERSION,
            flags: SNPF_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_junctions_count: batch.evaluated_junctions_count,
            mean_phase_slip_coherence_ppm: batch.mean_phase_slip_coherence_ppm,
            mean_fluxoid_pinning_stability_ppm: batch.mean_fluxoid_pinning_stability_ppm,
            mean_quench_suppression_db_x100: batch.mean_quench_suppression_db_x100,
            mean_recovery_latch_margin_ppm: batch.mean_recovery_latch_margin_ppm,
            mean_critical_current_ua: batch.mean_critical_current_ua,
            mean_quench_recovery_time_ns: batch.mean_quench_recovery_time_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            junction_merkle_root: batch.junction_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snpf_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnpfDescriptor,
        nodes: &[SnpfPhaseSlipNode],
    ) -> Result<[u8; SNPF_DESCRIPTOR_BYTES], SnpfError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnpfError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnpfDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnpfPhaseSlipNode],
        execution_latency_ns: u64,
    ) -> Result<(SnpfDescriptor, [u8; SNPF_DESCRIPTOR_BYTES]), SnpfError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a phase-slip junction node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snpf_node(index: u32, epoch: u32) -> SnpfPhaseSlipNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNPFNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnpfPhaseSlipNode {
        junction_node_id: index + 1,
        phase_slip_coherence_ppm: 997_400 + (index * 21 + epoch * 9) % 2_400,
        fluxoid_pinning_stability_ppm: 998_100 + (index * 17 + epoch * 7) % 1_750,
        quench_suppression_db_x100: 3_780 + (index * 53 + epoch * 23) % 1_450,
        recovery_latch_margin_ppm: 996_800 + (index * 29 + epoch * 11) % 2_900,
        critical_current_ua: 140 + (index * 65 + epoch * 25) % 1_250,
        quench_recovery_time_ns: 60 + (index * 19 + epoch * 13) % 320,
        junction_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnpfPhaseSlipGuardEngine {
        SnpfPhaseSlipGuardEngine::new(
            blake3_hash(b"SNPF-UNIT-MAC-KEY"),
            blake3_hash(b"SNPF-UNIT-TX-HGEI"),
            blake3_hash(b"SNPF-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snpf_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnpfDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP,
            PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR,
            PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnpfPhaseSlipNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snpf_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNPF_LATENCY_NS
            } else {
                215_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 349 SNPF latch must succeed");
            assert_eq!(desc.magic, SNPF_MAGIC);
            assert_eq!(desc.version, SNPF_WIRE_VERSION);
            assert_eq!(desc.flags, SNPF_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnpfDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snpf_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snpf_node(0, 1)]),
            Err(SnpfError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[]),
            Err(SnpfError::EmptyPhaseSlipNodeSet)
        ));

        let mut low_slip = vec![make_test_snpf_node(0, 1), make_test_snpf_node(1, 1)];
        low_slip[1].phase_slip_coherence_ppm = MIN_SNPF_PHASE_SLIP_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR,
                1,
                &low_slip,
                140_000
            ),
            Err(SnpfError::ThresholdBelowMinimum {
                index: 1,
                field: "phase_slip_coherence_ppm",
                ..
            })
        ));

        let mut low_quench = vec![make_test_snpf_node(0, 1)];
        low_quench[0].quench_suppression_db_x100 = MIN_SNPF_QUENCH_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE,
                1,
                &low_quench,
                140_000
            ),
            Err(SnpfError::ThresholdBelowMinimum {
                field: "quench_suppression_db_x100",
                ..
            })
        ));

        let mut high_rec = vec![make_test_snpf_node(0, 1)];
        high_rec[0].quench_recovery_time_ns = 651;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE,
                1,
                &high_rec,
                140_000
            ),
            Err(SnpfError::JunctionOutOfBounds {
                field: "quench_recovery_time_ns",
                ..
            })
        ));

        let good = vec![make_test_snpf_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP,
                1,
                &good,
                MAX_SNPF_LATENCY_NS + 1
            ),
            Err(SnpfError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnpfDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnpfError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snpf_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snpf_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snpf(&single),
            derive_merkle_root_snpf(&single)
        );
        let five: Vec<SnpfPhaseSlipNode> = (0..5).map(|idx| make_test_snpf_node(idx, 3)).collect();
        let eight: Vec<SnpfPhaseSlipNode> = (0..8).map(|idx| make_test_snpf_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snpf(&five);
        let r8 = derive_merkle_root_snpf(&eight);
        assert_ne!(r5, derive_merkle_root_snpf(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snpf(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snpf(&[]),
            blake3_hash(b"SNPF-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snpf_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snpf_node(0, 1);
        n.phase_slip_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "phase_slip_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_snpf_node(0, 1);
        n.fluxoid_pinning_stability_ppm = MIN_SNPF_FLUXOID_PINNING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpfError::ThresholdBelowMinimum {
                field: "fluxoid_pinning_stability_ppm",
                ..
            })
        ));
        n.fluxoid_pinning_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "fluxoid_pinning_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snpf_node(0, 1);
        n.quench_suppression_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "quench_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_snpf_node(0, 1);
        n.recovery_latch_margin_ppm = MIN_SNPF_RECOVERY_LATCH_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpfError::ThresholdBelowMinimum {
                field: "recovery_latch_margin_ppm",
                ..
            })
        ));
        n.recovery_latch_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "recovery_latch_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snpf_node(0, 1);
        n.critical_current_ua = 19;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnpfError::JunctionOutOfBounds {
                field: "critical_current_ua",
                ..
            })
        ));
        n.critical_current_ua = 2_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "critical_current_ua",
                ..
            })
        ));

        let mut n = make_test_snpf_node(0, 1);
        n.quench_recovery_time_ns = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_NB_TI_N_CONSTRICTION_PHASE_SLIP, 1, &[n]),
            Err(SnpfError::JunctionOutOfBounds {
                field: "quench_recovery_time_ns",
                ..
            })
        ));

        let nodes = vec![make_test_snpf_node(0, 1), make_test_snpf_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR,
                1,
                &nodes,
                235_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNPF");
        assert_eq!(wire[4], SNPF_WIRE_VERSION);
        assert_eq!(wire[5], SNPF_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_COHERENT_FLUXOID_COUPLED_RESONATOR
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
            235_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.junction_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnpfDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snpf_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnpfPhaseSlipNode {
            junction_node_id: 1,
            phase_slip_coherence_ppm: MIN_SNPF_PHASE_SLIP_COHERENCE_PPM,
            fluxoid_pinning_stability_ppm: MIN_SNPF_FLUXOID_PINNING_PPM,
            quench_suppression_db_x100: MIN_SNPF_QUENCH_SUPPRESSION_DB_X100,
            recovery_latch_margin_ppm: MIN_SNPF_RECOVERY_LATCH_MARGIN_PPM,
            critical_current_ua: 20,
            quench_recovery_time_ns: 15,
            junction_telemetry_digest: blake3_hash(b"MIN-PHASE-SLIP-NODE"),
        };
        let max_node = SnpfPhaseSlipNode {
            junction_node_id: 2,
            phase_slip_coherence_ppm: 1_000_000,
            fluxoid_pinning_stability_ppm: 1_000_000,
            quench_suppression_db_x100: 6_000,
            recovery_latch_margin_ppm: 1_000_000,
            critical_current_ua: 2_200,
            quench_recovery_time_ns: 650,
            junction_telemetry_digest: blake3_hash(b"MAX-PHASE-SLIP-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_SHUNTED_QUENCH_FREE_NANOBRIDGE,
                1,
                &[min_node, max_node],
                MAX_SNPF_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_phase_slip_coherence_ppm, 997_500);
        assert_eq!(desc.mean_fluxoid_pinning_stability_ppm, 998_000);
        assert_eq!(desc.mean_quench_suppression_db_x100, 4_600);
        assert_eq!(desc.mean_recovery_latch_margin_ppm, 997_000);
        assert_eq!(desc.mean_critical_current_ua, 1_110);
        assert_eq!(desc.mean_quench_recovery_time_ns, 332);
        assert_eq!(desc.execution_latency_ns, MAX_SNPF_LATENCY_NS);
    }
}
