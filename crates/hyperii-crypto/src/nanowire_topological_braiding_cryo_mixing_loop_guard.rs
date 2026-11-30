#![forbid(unsafe_code)]

//! Stage 399 (`SNCM`): Cryogenic Multi-Channel Superconducting Nanowire Topological Anyonic
//! Braiding Sub-Kelvin Dilution-Refrigerator Phase-Separator Mixing-Loop & Capillary-Impedance
//! Autotune Governor Engine (`ADR-630`, `CONF-381`, Chapter 383).
//!
//! Enforces He-3/He-4 phase-boundary stability, capillary-impedance balance, osmotic-loop
//! thermal isolation, braiding autotune convergence, He-3 circulation flow rate and mixing
//! chamber base temperature bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire
//! frames authenticated under `HYPERII-V3-SNCM-MIXING-LOOP-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 399 (`SNCM`).
pub const SNCM_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x4D];
/// Wire protocol version for Stage 399 descriptors.
pub const SNCM_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SncmDescriptor`].
pub const SNCM_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 399 descriptors.
pub const SNCM_FLAG_PHASE_BOUNDARY_LOCKED: u8 = 0x01;
pub const SNCM_FLAG_CAPILLARY_BALANCED: u8 = 0x02;
pub const SNCM_FLAG_OSMOTIC_HEAD_REGULATED: u8 = 0x04;
pub const SNCM_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCM_DEFAULT_FLAGS: u8 = SNCM_FLAG_PHASE_BOUNDARY_LOCKED
    | SNCM_FLAG_CAPILLARY_BALANCED
    | SNCM_FLAG_OSMOTIC_HEAD_REGULATED
    | SNCM_FLAG_PQ_AUTHENTICATED;

/// Supported dilution-refrigerator phase-separator mixing-loop profiles.
pub const PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK: u16 = 0x0101;
pub const PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE: u16 = 0x0102;
pub const PROFILE_STILL_HEATER_CIRCULATION_PID: u16 = 0x0103;

/// Maximum permitted mixing-loop autotune governor execution latency (10.00 ms).
pub const MAX_SNCM_LATENCY_NS: u64 = 10_000_000;
/// Minimum required He-3/He-4 phase-boundary stability (0.996000 = 996,000 ppm).
pub const MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM: u32 = 996_000;
/// Minimum required capillary-impedance balance fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNCM_CAPILLARY_IMPEDANCE_BALANCE_PPM: u32 = 995_000;
/// Minimum required osmotic-loop isolation margin (41.00 dB = 4,100 x100).
pub const MIN_SNCM_OSMOTIC_LOOP_ISOLATION_DB_X100: u32 = 4_100;
/// Minimum required braiding autotune convergence fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNCM_BRAIDING_AUTOTUNE_CONVERGENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 399 keyed MACs.
pub const SNCM_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCM-MIXING-LOOP-V1";

/// Error variants surfaced by Stage 399 mixing-loop & autotune governor engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SncmError {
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
    EmptyMixingNodeSet,
    MixingOutOfBounds {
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

impl fmt::Display for SncmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCM descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNCM magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCM wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid SNCM descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => write!(f, "unknown SNCM mixing-loop profile: 0x{id:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNCM epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyMixingNodeSet => write!(f, "SNCM mixing-loop node batch cannot be empty"),
            Self::MixingOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNCM node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNCM node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCM latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNCM mixing-loop Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNCM telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNCM latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNCM keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SncmError {}

/// Single cryogenic dilution-refrigerator phase-separator mixing-loop telemetry record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncmMixingLoopNode {
    pub loop_node_id: u32,
    pub phase_boundary_stability_ppm: u32,
    pub capillary_impedance_balance_ppm: u32,
    pub osmotic_loop_isolation_db_x100: u32,
    pub braiding_autotune_convergence_ppm: u32,
    pub he3_circulation_flow_umol_s: u32,
    pub mixing_chamber_base_uk: u32,
    pub mixing_telemetry_digest: [u8; 32],
}

impl SncmMixingLoopNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf digest.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCMLEAF");
        buf[8..12].copy_from_slice(&self.loop_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.phase_boundary_stability_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.capillary_impedance_balance_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.osmotic_loop_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.braiding_autotune_convergence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.he3_circulation_flow_umol_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.mixing_chamber_base_uk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.mixing_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 399 (`SNCM`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SncmDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_loops_count: u32,
    pub mean_phase_boundary_stability_ppm: u32,
    pub mean_capillary_impedance_balance_ppm: u32,
    pub mean_osmotic_loop_isolation_db_x100: u32,
    pub mean_braiding_autotune_convergence_ppm: u32,
    pub mean_he3_circulation_flow_umol_s: u32,
    pub mean_mixing_chamber_base_uk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub mixing_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SncmDescriptor>() == SNCM_DESCRIPTOR_BYTES);

/// Validated mixing-loop & autotune governor batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SncmValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_loops_count: u32,
    pub mean_phase_boundary_stability_ppm: u32,
    pub mean_capillary_impedance_balance_ppm: u32,
    pub mean_osmotic_loop_isolation_db_x100: u32,
    pub mean_braiding_autotune_convergence_ppm: u32,
    pub mean_he3_circulation_flow_umol_s: u32,
    pub mean_mixing_chamber_base_uk: u32,
    pub mixing_merkle_root: [u8; 32],
}

/// Validates whether a Stage 399 mixing-loop profile identifier is supported.
#[must_use]
pub const fn is_valid_sncm_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK
            | PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE
            | PROFILE_STILL_HEATER_CIRCULATION_PID
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over mixing-loop nodes.
#[must_use]
pub fn derive_merkle_root_sncm(nodes: &[SncmMixingLoopNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCM-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SncmMixingLoopNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCM");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over mixing-loop means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sncm(
    profile_id: u16,
    epoch: u32,
    evaluated_loops_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    mixing_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCM-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_loops_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(mixing_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sncm(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    mixing_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCM-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(mixing_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCM_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sncm_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCM_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sncm_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SncmError> {
    if value > max_allowed {
        return Err(SncmError::MixingOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SncmError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_sncm_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), SncmError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(SncmError::MixingOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl SncmDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCM_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCM_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_loops_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_phase_boundary_stability_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_capillary_impedance_balance_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_osmotic_loop_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_braiding_autotune_convergence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_he3_circulation_flow_umol_s.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_mixing_chamber_base_uk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.mixing_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 399 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SncmMixingLoopNode]>,
    ) -> Result<Self, SncmError> {
        if bytes.len() != SNCM_DESCRIPTOR_BYTES {
            return Err(SncmError::InvalidLength {
                expected: SNCM_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNCM_MAGIC {
            return Err(SncmError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SNCM_WIRE_VERSION {
            return Err(SncmError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != SNCM_DEFAULT_FLAGS {
            return Err(SncmError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_sncm_profile(profile_id) {
            return Err(SncmError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_loops_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_loops_count == 0 {
            return Err(SncmError::EmptyMixingNodeSet);
        }

        let mean_phase_boundary_stability_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_capillary_impedance_balance_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_osmotic_loop_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_braiding_autotune_convergence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_he3_circulation_flow_umol_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_mixing_chamber_base_uk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNCM_LATENCY_NS {
            return Err(SncmError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCM_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut mixing_merkle_root = [0u8; 32];
        mixing_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_loops_count,
            mean_phase_boundary_stability_ppm,
            mean_capillary_impedance_balance_ppm,
            mean_osmotic_loop_isolation_db_x100,
            mean_braiding_autotune_convergence_ppm,
            mean_he3_circulation_flow_umol_s,
            mean_mixing_chamber_base_uk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            mixing_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_loops_count as usize {
                return Err(SncmError::InvalidMerkleRoot);
            }
            if derive_merkle_root_sncm(nodes) != desc.mixing_merkle_root {
                return Err(SncmError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sncm(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_loops_count,
            [
                desc.mean_phase_boundary_stability_ppm,
                desc.mean_capillary_impedance_balance_ppm,
                desc.mean_osmotic_loop_isolation_db_x100,
                desc.mean_braiding_autotune_convergence_ppm,
                desc.mean_he3_circulation_flow_umol_s,
                desc.mean_mixing_chamber_base_uk,
            ],
            desc.execution_latency_ns,
            &desc.mixing_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SncmError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sncm(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.mixing_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SncmError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sncm_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SncmError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 399 Phase-Separator Mixing-Loop Autotune Governor.
#[derive(Debug, Clone)]
pub struct SncmMixingLoopEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SncmMixingLoopEngine {
    /// Initializes a new mixing-loop autotune engine with genesis root `SNCM-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCM-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, mixing-loop bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncmMixingLoopNode],
    ) -> Result<SncmValidatedBatch, SncmError> {
        if !is_valid_sncm_profile(profile_id) {
            return Err(SncmError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SncmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SncmError::EmptyMixingNodeSet);
        }

        let mut sum_phase: u64 = 0;
        let mut sum_cap: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_conv: u64 = 0;
        let mut sum_flow: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sncm_min_bound(
                index,
                "phase_boundary_stability_ppm",
                node.phase_boundary_stability_ppm,
                MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM,
                1_000_000,
            )?;
            check_sncm_min_bound(
                index,
                "capillary_impedance_balance_ppm",
                node.capillary_impedance_balance_ppm,
                MIN_SNCM_CAPILLARY_IMPEDANCE_BALANCE_PPM,
                1_000_000,
            )?;
            check_sncm_min_bound(
                index,
                "osmotic_loop_isolation_db_x100",
                node.osmotic_loop_isolation_db_x100,
                MIN_SNCM_OSMOTIC_LOOP_ISOLATION_DB_X100,
                8_700,
            )?;
            check_sncm_min_bound(
                index,
                "braiding_autotune_convergence_ppm",
                node.braiding_autotune_convergence_ppm,
                MIN_SNCM_BRAIDING_AUTOTUNE_CONVERGENCE_PPM,
                1_000_000,
            )?;
            check_sncm_range_bound(
                index,
                "he3_circulation_flow_umol_s",
                node.he3_circulation_flow_umol_s,
                120,
                1_450,
            )?;
            check_sncm_range_bound(
                index,
                "mixing_chamber_base_uk",
                node.mixing_chamber_base_uk,
                4_500,
                18_000,
            )?;

            sum_phase += u64::from(node.phase_boundary_stability_ppm);
            sum_cap += u64::from(node.capillary_impedance_balance_ppm);
            sum_iso += u64::from(node.osmotic_loop_isolation_db_x100);
            sum_conv += u64::from(node.braiding_autotune_convergence_ppm);
            sum_flow += u64::from(node.he3_circulation_flow_umol_s);
            sum_temp += u64::from(node.mixing_chamber_base_uk);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_loops_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let mixing_merkle_root = derive_merkle_root_sncm(nodes);

        Ok(SncmValidatedBatch {
            profile_id,
            epoch,
            evaluated_loops_count,
            mean_phase_boundary_stability_ppm: (sum_phase / count_u64) as u32,
            mean_capillary_impedance_balance_ppm: (sum_cap / count_u64) as u32,
            mean_osmotic_loop_isolation_db_x100: (sum_iso / count_u64) as u32,
            mean_braiding_autotune_convergence_ppm: (sum_conv / count_u64) as u32,
            mean_he3_circulation_flow_umol_s: (sum_flow / count_u64) as u32,
            mean_mixing_chamber_base_uk: (sum_temp / count_u64) as u32,
            mixing_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SncmValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SncmDescriptor, SncmError> {
        if execution_latency_ns > MAX_SNCM_LATENCY_NS {
            return Err(SncmError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCM_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sncm(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_loops_count,
            [
                batch.mean_phase_boundary_stability_ppm,
                batch.mean_capillary_impedance_balance_ppm,
                batch.mean_osmotic_loop_isolation_db_x100,
                batch.mean_braiding_autotune_convergence_ppm,
                batch.mean_he3_circulation_flow_umol_s,
                batch.mean_mixing_chamber_base_uk,
            ],
            execution_latency_ns,
            &batch.mixing_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sncm(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.mixing_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SncmDescriptor {
            magic: SNCM_MAGIC,
            version: SNCM_WIRE_VERSION,
            flags: SNCM_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_loops_count: batch.evaluated_loops_count,
            mean_phase_boundary_stability_ppm: batch.mean_phase_boundary_stability_ppm,
            mean_capillary_impedance_balance_ppm: batch.mean_capillary_impedance_balance_ppm,
            mean_osmotic_loop_isolation_db_x100: batch.mean_osmotic_loop_isolation_db_x100,
            mean_braiding_autotune_convergence_ppm: batch.mean_braiding_autotune_convergence_ppm,
            mean_he3_circulation_flow_umol_s: batch.mean_he3_circulation_flow_umol_s,
            mean_mixing_chamber_base_uk: batch.mean_mixing_chamber_base_uk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            mixing_merkle_root: batch.mixing_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sncm_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &SncmDescriptor,
        nodes: &[SncmMixingLoopNode],
    ) -> Result<[u8; SNCM_DESCRIPTOR_BYTES], SncmError> {
        if desc.epoch <= self.last_epoch {
            return Err(SncmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(SncmError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            SncmDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically and returns the descriptor and wire frame.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SncmMixingLoopNode],
        execution_latency_ns: u64,
    ) -> Result<(SncmDescriptor, [u8; SNCM_DESCRIPTOR_BYTES]), SncmError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`SncmMixingLoopNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_sncm_node(index: u32, epoch: u32) -> SncmMixingLoopNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"SNCM-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    SncmMixingLoopNode {
        loop_node_id: 39_900 + i,
        phase_boundary_stability_ppm: 997_490 + (i * 19 + e * 7) % 2_300,
        capillary_impedance_balance_ppm: 996_920 + (i * 17 + e * 5) % 2_880,
        osmotic_loop_isolation_db_x100: 4_850 + (i * 47 + e * 23) % 2_250,
        braiding_autotune_convergence_ppm: 995_940 + (i * 29 + e * 11) % 3_760,
        he3_circulation_flow_umol_s: 280 + (i * 43 + e * 17) % 680,
        mixing_chamber_base_uk: 5_800 + (i * 97 + e * 37) % 5_400,
        mixing_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SncmMixingLoopEngine {
        SncmMixingLoopEngine::new(
            blake3_hash(b"SNCM-UNIT-MAC-KEY"),
            blake3_hash(b"SNCM-UNIT-TX-HGEI"),
            blake3_hash(b"SNCM-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sncm_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<SncmDescriptor>(), 240);
        assert!(is_valid_sncm_profile(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK));
        assert!(is_valid_sncm_profile(
            PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE
        ));
        assert!(is_valid_sncm_profile(PROFILE_STILL_HEATER_CIRCULATION_PID));
        assert!(!is_valid_sncm_profile(0x0199));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK,
            PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE,
            PROFILE_STILL_HEATER_CIRCULATION_PID,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SncmMixingLoopNode> =
                (0..6).map(|i| make_test_sncm_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 235_000 + (idx as u64 * 10_000))
                .expect("valid SNCM profile latch must succeed");
            assert_eq!(wire.len(), SNCM_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, SNCM_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                SncmDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized SNCM descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn sncm_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<SncmMixingLoopNode> =
            (0..4).map(|i| make_test_sncm_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x01FF, 1, &valid_nodes, 160_000),
            Err(SncmError::UnknownProfile(0x01FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &[], 160_000),
            Err(SncmError::EmptyMixingNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK,
                1,
                &valid_nodes,
                MAX_SNCM_LATENCY_NS + 1,
            ),
            Err(SncmError::LatencySloExceeded {
                latency_ns: MAX_SNCM_LATENCY_NS + 1,
                max_ns: MAX_SNCM_LATENCY_NS,
            })
        );

        let mut low_phase = valid_nodes.clone();
        low_phase[1].phase_boundary_stability_ppm = MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &low_phase, 160_000),
            Err(SncmError::ThresholdBelowMinimum {
                index: 1,
                field: "phase_boundary_stability_ppm",
                value: MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM - 1,
                minimum: MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM,
            })
        );

        let mut high_flow = valid_nodes.clone();
        high_flow[2].he3_circulation_flow_umol_s = 1_451;
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE,
                1,
                &high_flow,
                160_000
            ),
            Err(SncmError::MixingOutOfBounds {
                index: 2,
                field: "he3_circulation_flow_umol_s",
                value: 1_451,
            })
        );

        let mut low_temp = valid_nodes;
        low_temp[0].mixing_chamber_base_uk = 4_499;
        assert_eq!(
            engine.execute_and_latch(PROFILE_STILL_HEATER_CIRCULATION_PID, 1, &low_temp, 160_000),
            Err(SncmError::MixingOutOfBounds {
                index: 0,
                field: "mixing_chamber_base_uk",
                value: 4_499,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn sncm_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_sncm(&[]);
        assert_eq!(empty_root, blake3_hash(b"SNCM-EMPTY-MERKLE"));

        let single: Vec<SncmMixingLoopNode> = vec![make_test_sncm_node(0, 1)];
        let single_root = derive_merkle_root_sncm(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<SncmMixingLoopNode> = (0..5).map(|i| make_test_sncm_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_sncm(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_sncm(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_sncm(&odd5_rev));

        let even8: Vec<SncmMixingLoopNode> = (0..8).map(|i| make_test_sncm_node(i, 3)).collect();
        let even8_root = derive_merkle_root_sncm(&even8);
        assert_eq!(even8_root, derive_merkle_root_sncm(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn sncm_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<SncmMixingLoopNode> = (0..3).map(|i| make_test_sncm_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].phase_boundary_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "phase_boundary_stability_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].capillary_impedance_balance_ppm = MIN_SNCM_CAPILLARY_IMPEDANCE_BALANCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::ThresholdBelowMinimum {
                field: "capillary_impedance_balance_ppm",
                ..
            })
        ));
        bad[0].capillary_impedance_balance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "capillary_impedance_balance_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].osmotic_loop_isolation_db_x100 = MIN_SNCM_OSMOTIC_LOOP_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::ThresholdBelowMinimum {
                field: "osmotic_loop_isolation_db_x100",
                ..
            })
        ));
        bad[0].osmotic_loop_isolation_db_x100 = 8_701;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "osmotic_loop_isolation_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].braiding_autotune_convergence_ppm = MIN_SNCM_BRAIDING_AUTOTUNE_CONVERGENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::ThresholdBelowMinimum {
                field: "braiding_autotune_convergence_ppm",
                ..
            })
        ));
        bad[0].braiding_autotune_convergence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "braiding_autotune_convergence_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].he3_circulation_flow_umol_s = 119;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "he3_circulation_flow_umol_s",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].mixing_chamber_base_uk = 18_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_HE3_HE4_PHASE_SEPARATOR_LOCK, 1, &bad),
            Err(SncmError::MixingOutOfBounds {
                field: "mixing_chamber_base_uk",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_STILL_HEATER_CIRCULATION_PID, 4, &valid, 255_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &SNCM_MAGIC);
        assert_eq!(wire[4], SNCM_WIRE_VERSION);
        assert_eq!(wire[5], SNCM_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_STILL_HEATER_CIRCULATION_PID
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            4
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().expect("8-byte latency")),
            desc.execution_latency_ns
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.mixing_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            SncmDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn sncm_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = SncmMixingLoopNode {
            loop_node_id: 1,
            phase_boundary_stability_ppm: MIN_SNCM_PHASE_BOUNDARY_STABILITY_PPM,
            capillary_impedance_balance_ppm: MIN_SNCM_CAPILLARY_IMPEDANCE_BALANCE_PPM,
            osmotic_loop_isolation_db_x100: MIN_SNCM_OSMOTIC_LOOP_ISOLATION_DB_X100,
            braiding_autotune_convergence_ppm: MIN_SNCM_BRAIDING_AUTOTUNE_CONVERGENCE_PPM,
            he3_circulation_flow_umol_s: 120,
            mixing_chamber_base_uk: 4_500,
            mixing_telemetry_digest: blake3_hash(b"SNCM-MIN-BOUNDARY"),
        };
        let max_node = SncmMixingLoopNode {
            loop_node_id: 2,
            phase_boundary_stability_ppm: 1_000_000,
            capillary_impedance_balance_ppm: 1_000_000,
            osmotic_loop_isolation_db_x100: 8_700,
            braiding_autotune_convergence_ppm: 1_000_000,
            he3_circulation_flow_umol_s: 1_450,
            mixing_chamber_base_uk: 18_000,
            mixing_telemetry_digest: blake3_hash(b"SNCM-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_CRIMPED_CAPILLARY_IMPEDANCE_TUNE,
                1,
                &nodes,
                MAX_SNCM_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_loops_count, 2);
        assert_eq!(desc.mean_phase_boundary_stability_ppm, 998_000);
        assert_eq!(desc.mean_capillary_impedance_balance_ppm, 997_500);
        assert_eq!(desc.mean_osmotic_loop_isolation_db_x100, 6_400);
        assert_eq!(desc.mean_braiding_autotune_convergence_ppm, 997_000);
        assert_eq!(desc.mean_he3_circulation_flow_umol_s, 785);
        assert_eq!(desc.mean_mixing_chamber_base_uk, 11_250);
        assert_eq!(desc.execution_latency_ns, MAX_SNCM_LATENCY_NS);

        assert_eq!(
            SncmDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
