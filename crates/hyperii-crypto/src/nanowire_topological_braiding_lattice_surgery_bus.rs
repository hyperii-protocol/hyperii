#![forbid(unsafe_code)]

//! Stage 315 (`SNLC` — ADR-546 / CONF-297 / Chapter 299):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Logical-Qubit Inter-Patch Lattice Surgery & Transversal Gate Bus
//! Scheduler Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic resonator bus segments, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNLC`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-SNLC-LATTICE-SURGERY-BUS-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 315 (`SNLC`).
pub const SNLC_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4C, 0x43];
/// Wire protocol version for Stage 315 descriptors.
pub const SNLC_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnlcDescriptor`].
pub const SNLC_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 315 descriptors.
pub const SNLC_FLAG_SURGERY_ROUTED: u8 = 0x01;
pub const SNLC_FLAG_BUS_CONTENTION_FREE: u8 = 0x02;
pub const SNLC_FLAG_T_INJECTION_VERIFIED: u8 = 0x04;
pub const SNLC_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNLC_DEFAULT_FLAGS: u8 = SNLC_FLAG_SURGERY_ROUTED
    | SNLC_FLAG_BUS_CONTENTION_FREE
    | SNLC_FLAG_T_INJECTION_VERIFIED
    | SNLC_FLAG_PQ_AUTHENTICATED;

/// Supported inter-patch lattice surgery & transversal gate bus profiles.
pub const PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT: u16 = 0x0101;
pub const PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS: u16 = 0x0102;
pub const PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER: u16 = 0x0103;

/// Maximum permitted lattice surgery bus scheduling latency (10.00 ms).
pub const MAX_SNLC_LATENCY_NS: u64 = 10_000_000;
/// Minimum required transversal CNOT logical gate fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNLC_CNOT_FIDELITY_PPM: u32 = 995_000;
/// Minimum required cryogenic resonator bus isolation (30.00 dB = 3,000 x100).
pub const MIN_SNLC_BUS_ISOLATION_DB_X100: u32 = 3_000;
/// Minimum required flag-qubit post-selection yield (0.993000 = 993,000 ppm).
pub const MIN_SNLC_POST_SELECT_YIELD_PPM: u32 = 993_000;
/// Minimum required magic-state T-injection alignment fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNLC_T_INJECTION_PPM: u32 = 994_000;
/// Minimum required inter-bus crosstalk suppression (26.00 dB = 2,600 x100).
pub const MIN_SNLC_XTALK_SUPPRESSION_DB_X100: u32 = 2_600;

/// Cryptographic domain separation string for Stage 315 keyed MACs.
pub const SNLC_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNLC-LATTICE-SURGERY-BUS-V1";

/// Error variants surfaced by Stage 315 lattice surgery bus compilation and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnlcError {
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
    EmptySurgeryBusSet,
    BusSegmentOutOfBounds {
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

impl fmt::Display for SnlcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNLC byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNLC magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNLC wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNLC flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNLC surgery bus profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNLC epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptySurgeryBusSet => write!(f, "SNLC bus segment set cannot be empty"),
            Self::BusSegmentOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNLC bus[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNLC bus[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNLC execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNLC surgery bus Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNLC telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNLC latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNLC keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnlcError {}

/// Per-segment inter-patch lattice surgery & transversal gate bus telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnlcSurgeryBusNode {
    pub bus_segment_id: u32,
    pub transversal_cnot_fidelity_ppm: u32,
    pub resonator_bus_isolation_db_x100: u32,
    pub merge_split_cycle_time_ns: u32,
    pub flag_post_selection_yield_ppm: u32,
    pub t_injection_alignment_ppm: u32,
    pub bus_crosstalk_suppression_db_x100: u32,
    pub surgery_schedule_digest: [u8; 32],
}

impl SnlcSurgeryBusNode {
    /// Deterministic BLAKE3 leaf hash representing this lattice surgery bus segment.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNLCLEAF");
        buf[8..12].copy_from_slice(&self.bus_segment_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.transversal_cnot_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.resonator_bus_isolation_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.merge_split_cycle_time_ns.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flag_post_selection_yield_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.t_injection_alignment_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.bus_crosstalk_suppression_db_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.surgery_schedule_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 315 (`SNLC`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnlcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_segments_count: u32,
    pub mean_transversal_cnot_fidelity_ppm: u32,
    pub mean_resonator_bus_isolation_db_x100: u32,
    pub mean_merge_split_cycle_time_ns: u32,
    pub mean_flag_post_selection_yield_ppm: u32,
    pub mean_t_injection_alignment_ppm: u32,
    pub mean_bus_crosstalk_suppression_db_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub bus_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnlcDescriptor>() == SNLC_DESCRIPTOR_BYTES);

/// Validated surgery bus batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnlcValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_segments_count: u32,
    pub mean_transversal_cnot_fidelity_ppm: u32,
    pub mean_resonator_bus_isolation_db_x100: u32,
    pub mean_merge_split_cycle_time_ns: u32,
    pub mean_flag_post_selection_yield_ppm: u32,
    pub mean_t_injection_alignment_ppm: u32,
    pub mean_bus_crosstalk_suppression_db_x100: u32,
    pub bus_merkle_root: [u8; 32],
}

/// Validates whether a Stage 315 lattice surgery bus profile identifier is supported.
#[must_use]
pub const fn is_valid_snlc_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT
            | PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS
            | PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over surgery bus segments.
#[must_use]
pub fn derive_merkle_root_snlc(segments: &[SnlcSurgeryBusNode]) -> [u8; 32] {
    if segments.is_empty() {
        return blake3_hash(b"SNLC-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = segments.iter().map(SnlcSurgeryBusNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNLC");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over surgery bus means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snlc(
    profile_id: u16,
    epoch: u32,
    evaluated_segments_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    bus_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNLC-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_segments_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(bus_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snlc(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    bus_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNLC-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(bus_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNLC_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snlc_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(SNLC_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(SNLC_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_snlc_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), SnlcError> {
    if value > max_bound {
        return Err(SnlcError::BusSegmentOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnlcError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnlcDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNLC_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNLC_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_segments_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_transversal_cnot_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_resonator_bus_isolation_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_merge_split_cycle_time_ns.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_flag_post_selection_yield_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_t_injection_alignment_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_bus_crosstalk_suppression_db_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.bus_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnlcError> {
        if bytes.len() != SNLC_DESCRIPTOR_BYTES {
            return Err(SnlcError::InvalidLength {
                expected: SNLC_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_segments_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_transversal_cnot_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_resonator_bus_isolation_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_merge_split_cycle_time_ns =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_flag_post_selection_yield_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_t_injection_alignment_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_bus_crosstalk_suppression_db_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut bus_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        bus_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_segments_count,
            mean_transversal_cnot_fidelity_ppm,
            mean_resonator_bus_isolation_db_x100,
            mean_merge_split_cycle_time_ns,
            mean_flag_post_selection_yield_ppm,
            mean_t_injection_alignment_ppm,
            mean_bus_crosstalk_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            bus_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 315 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_segments: Option<&[SnlcSurgeryBusNode]>,
    ) -> Result<Self, SnlcError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNLC_MAGIC {
            return Err(SnlcError::InvalidMagic(desc.magic));
        }
        if desc.version != SNLC_WIRE_VERSION {
            return Err(SnlcError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNLC_DEFAULT_FLAGS {
            return Err(SnlcError::InvalidFlags(desc.flags));
        }
        if !is_valid_snlc_profile(desc.profile_id) {
            return Err(SnlcError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_segments_count == 0 {
            return Err(SnlcError::EmptySurgeryBusSet);
        }
        if desc.execution_latency_ns > MAX_SNLC_LATENCY_NS {
            return Err(SnlcError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNLC_LATENCY_NS,
            });
        }

        if let Some(segments) = expected_segments {
            if segments.len() != desc.evaluated_segments_count as usize {
                return Err(SnlcError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snlc(segments);
            if desc.bus_merkle_root != expected_merkle {
                return Err(SnlcError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snlc(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_segments_count,
            [
                desc.mean_transversal_cnot_fidelity_ppm,
                desc.mean_resonator_bus_isolation_db_x100,
                desc.mean_merge_split_cycle_time_ns,
                desc.mean_flag_post_selection_yield_ppm,
                desc.mean_t_injection_alignment_ppm,
                desc.mean_bus_crosstalk_suppression_db_x100,
            ],
            desc.execution_latency_ns,
            &desc.bus_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnlcError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snlc(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.bus_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnlcError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snlc_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnlcError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 315 Lattice Surgery & Transversal Gate Bus Scheduling.
#[derive(Debug, Clone)]
pub struct SnlcLatticeSurgeryBusEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnlcLatticeSurgeryBusEngine {
    /// Initializes a new lattice surgery bus engine with genesis root `SNLC-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNLC-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, bus segment thresholds, and aggregates means.
    pub fn step1_validate_segments(
        &self,
        profile_id: u16,
        epoch: u32,
        segments: &[SnlcSurgeryBusNode],
    ) -> Result<SnlcValidatedBatch, SnlcError> {
        if !is_valid_snlc_profile(profile_id) {
            return Err(SnlcError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnlcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if segments.is_empty() {
            return Err(SnlcError::EmptySurgeryBusSet);
        }

        let mut sum_cnot: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_cycle: u64 = 0;
        let mut sum_yield: u64 = 0;
        let mut sum_tinj: u64 = 0;
        let mut sum_xtalk: u64 = 0;

        for (index, seg) in segments.iter().enumerate() {
            check_snlc_min_bound(
                index,
                "transversal_cnot_fidelity_ppm",
                seg.transversal_cnot_fidelity_ppm,
                MIN_SNLC_CNOT_FIDELITY_PPM,
                1_000_000,
            )?;
            check_snlc_min_bound(
                index,
                "resonator_bus_isolation_db_x100",
                seg.resonator_bus_isolation_db_x100,
                MIN_SNLC_BUS_ISOLATION_DB_X100,
                8_500,
            )?;
            if !(50..=4_000).contains(&seg.merge_split_cycle_time_ns) {
                return Err(SnlcError::BusSegmentOutOfBounds {
                    index,
                    field: "merge_split_cycle_time_ns",
                    value: seg.merge_split_cycle_time_ns,
                });
            }
            check_snlc_min_bound(
                index,
                "flag_post_selection_yield_ppm",
                seg.flag_post_selection_yield_ppm,
                MIN_SNLC_POST_SELECT_YIELD_PPM,
                1_000_000,
            )?;
            check_snlc_min_bound(
                index,
                "t_injection_alignment_ppm",
                seg.t_injection_alignment_ppm,
                MIN_SNLC_T_INJECTION_PPM,
                1_000_000,
            )?;
            check_snlc_min_bound(
                index,
                "bus_crosstalk_suppression_db_x100",
                seg.bus_crosstalk_suppression_db_x100,
                MIN_SNLC_XTALK_SUPPRESSION_DB_X100,
                8_000,
            )?;

            sum_cnot += u64::from(seg.transversal_cnot_fidelity_ppm);
            sum_iso += u64::from(seg.resonator_bus_isolation_db_x100);
            sum_cycle += u64::from(seg.merge_split_cycle_time_ns);
            sum_yield += u64::from(seg.flag_post_selection_yield_ppm);
            sum_tinj += u64::from(seg.t_injection_alignment_ppm);
            sum_xtalk += u64::from(seg.bus_crosstalk_suppression_db_x100);
        }

        let count = segments.len() as u64;
        Ok(SnlcValidatedBatch {
            profile_id,
            epoch,
            evaluated_segments_count: segments.len() as u32,
            mean_transversal_cnot_fidelity_ppm: (sum_cnot / count) as u32,
            mean_resonator_bus_isolation_db_x100: (sum_iso / count) as u32,
            mean_merge_split_cycle_time_ns: (sum_cycle / count) as u32,
            mean_flag_post_selection_yield_ppm: (sum_yield / count) as u32,
            mean_t_injection_alignment_ppm: (sum_tinj / count) as u32,
            mean_bus_crosstalk_suppression_db_x100: (sum_xtalk / count) as u32,
            bus_merkle_root: derive_merkle_root_snlc(segments),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnlcDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnlcValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnlcDescriptor, SnlcError> {
        if execution_latency_ns > MAX_SNLC_LATENCY_NS {
            return Err(SnlcError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNLC_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snlc(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_segments_count,
            [
                batch.mean_transversal_cnot_fidelity_ppm,
                batch.mean_resonator_bus_isolation_db_x100,
                batch.mean_merge_split_cycle_time_ns,
                batch.mean_flag_post_selection_yield_ppm,
                batch.mean_t_injection_alignment_ppm,
                batch.mean_bus_crosstalk_suppression_db_x100,
            ],
            execution_latency_ns,
            &batch.bus_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snlc(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.bus_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnlcDescriptor {
            magic: SNLC_MAGIC,
            version: SNLC_WIRE_VERSION,
            flags: SNLC_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_segments_count: batch.evaluated_segments_count,
            mean_transversal_cnot_fidelity_ppm: batch.mean_transversal_cnot_fidelity_ppm,
            mean_resonator_bus_isolation_db_x100: batch.mean_resonator_bus_isolation_db_x100,
            mean_merge_split_cycle_time_ns: batch.mean_merge_split_cycle_time_ns,
            mean_flag_post_selection_yield_ppm: batch.mean_flag_post_selection_yield_ppm,
            mean_t_injection_alignment_ppm: batch.mean_t_injection_alignment_ppm,
            mean_bus_crosstalk_suppression_db_x100: batch.mean_bus_crosstalk_suppression_db_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            bus_merkle_root: batch.bus_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snlc_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnlcDescriptor,
        segments: &[SnlcSurgeryBusNode],
    ) -> Result<[u8; SNLC_DESCRIPTOR_BYTES], SnlcError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnlcError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnlcDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(segments),
        )?;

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
        segments: &[SnlcSurgeryBusNode],
        execution_latency_ns: u64,
    ) -> Result<(SnlcDescriptor, [u8; SNLC_DESCRIPTOR_BYTES]), SnlcError> {
        let batch = self.step1_validate_segments(profile_id, epoch, segments)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, segments)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a surgery bus segment node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snlc_node(index: u32, epoch: u32) -> SnlcSurgeryBusNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNLCNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnlcSurgeryBusNode {
        bus_segment_id: index + 1,
        transversal_cnot_fidelity_ppm: 997_800 + (index * 17 + epoch * 7) % 2_000,
        resonator_bus_isolation_db_x100: 3_850 + (index * 47 + epoch * 19) % 950,
        merge_split_cycle_time_ns: 410 + (index * 23 + epoch * 11) % 340,
        flag_post_selection_yield_ppm: 996_900 + (index * 19 + epoch * 7) % 2_800,
        t_injection_alignment_ppm: 997_500 + (index * 13 + epoch * 5) % 2_200,
        bus_crosstalk_suppression_db_x100: 3_400 + (index * 41 + epoch * 17) % 850,
        surgery_schedule_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnlcLatticeSurgeryBusEngine {
        SnlcLatticeSurgeryBusEngine::new(
            blake3_hash(b"SNLC-UNIT-MAC-KEY"),
            blake3_hash(b"SNLC-UNIT-TX-HGEI"),
            blake3_hash(b"SNLC-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snlc_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnlcDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT,
            PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS,
            PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let segments: Vec<SnlcSurgeryBusNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snlc_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNLC_LATENCY_NS
            } else {
                325_000 + (step as u64) * 35_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &segments, latency)
                .expect("valid Stage 315 SNLC latch must succeed");
            assert_eq!(desc.magic, SNLC_MAGIC);
            assert_eq!(desc.version, SNLC_WIRE_VERSION);
            assert_eq!(desc.flags, SNLC_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnlcDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&segments))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snlc_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_segments(0x8888, 1, &[make_test_snlc_node(0, 1)]),
            Err(SnlcError::UnknownProfile(0x8888))
        ));
        assert!(matches!(
            engine.step1_validate_segments(PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT, 1, &[]),
            Err(SnlcError::EmptySurgeryBusSet)
        ));

        let mut low_cnot = vec![make_test_snlc_node(0, 1), make_test_snlc_node(1, 1)];
        low_cnot[1].transversal_cnot_fidelity_ppm = MIN_SNLC_CNOT_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_BELL_MEDIATED_TRANSVERSAL_BUS, 1, &low_cnot, 145_000),
            Err(SnlcError::ThresholdBelowMinimum {
                index: 1,
                field: "transversal_cnot_fidelity_ppm",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snlc_node(0, 1)];
        low_iso[0].resonator_bus_isolation_db_x100 = MIN_SNLC_BUS_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
                1,
                &low_iso,
                145_000
            ),
            Err(SnlcError::ThresholdBelowMinimum {
                field: "resonator_bus_isolation_db_x100",
                ..
            })
        ));

        let mut high_cycle = vec![make_test_snlc_node(0, 1)];
        high_cycle[0].merge_split_cycle_time_ns = 4_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_MAGIC_STATE_T_INJECTION_SCHEDULER,
                1,
                &high_cycle,
                145_000
            ),
            Err(SnlcError::BusSegmentOutOfBounds {
                field: "merge_split_cycle_time_ns",
                ..
            })
        ));

        let good = vec![make_test_snlc_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTER_PATCH_LATTICE_SURGERY_CNOT,
                1,
                &good,
                MAX_SNLC_LATENCY_NS + 1
            ),
            Err(SnlcError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnlcDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnlcError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snlc_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snlc_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snlc(&single),
            derive_merkle_root_snlc(&single)
        );
        let five: Vec<SnlcSurgeryBusNode> = (0..5).map(|idx| make_test_snlc_node(idx, 3)).collect();
        let eight: Vec<SnlcSurgeryBusNode> =
            (0..8).map(|idx| make_test_snlc_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snlc(&five);
        let r8 = derive_merkle_root_snlc(&eight);
        assert_ne!(r5, derive_merkle_root_snlc(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
