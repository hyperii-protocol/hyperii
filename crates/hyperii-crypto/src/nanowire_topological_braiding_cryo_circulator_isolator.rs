#![forbid(unsafe_code)]

//! Stage 325 (`SNCI` — ADR-556 / CONF-307 / Chapter 309):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Non-Reciprocal Josephson Circulator & Cryo-Isolator Protection Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic circulator/isolator protection stages, a fixed
//! 240-byte zero-padding `#[repr(C)]` wire descriptor (`SNCI`), keyed BLAKE3
//! authentication bound to `HYPERII-V3-SNCI-CRYO-CIRCULATOR-ISOLATOR-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 325 (`SNCI`).
pub const SNCI_MAGIC: [u8; 4] = [0x53, 0x4E, 0x43, 0x49];
/// Wire protocol version for Stage 325 descriptors.
pub const SNCI_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnciDescriptor`].
pub const SNCI_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 325 descriptors.
pub const SNCI_FLAG_NON_RECIPROCAL_LOCKED: u8 = 0x01;
pub const SNCI_FLAG_BACKREFLECTION_ISOLATED: u8 = 0x02;
pub const SNCI_FLAG_FLUX_QUENCH_GUARDED: u8 = 0x04;
pub const SNCI_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNCI_DEFAULT_FLAGS: u8 = SNCI_FLAG_NON_RECIPROCAL_LOCKED
    | SNCI_FLAG_BACKREFLECTION_ISOLATED
    | SNCI_FLAG_FLUX_QUENCH_GUARDED
    | SNCI_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic non-reciprocal circulator & cryo-isolator profiles.
pub const PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR: u16 = 0x0101;
pub const PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR: u16 = 0x0102;
pub const PROFILE_FLUX_BIASED_BACKACTION_GUARD: u16 = 0x0103;

/// Maximum permitted cryo-circulator execution latency (10.00 ms).
pub const MAX_SNCI_LATENCY_NS: u64 = 10_000_000;
/// Minimum required reverse backreflection isolation (30.00 dB = 3,000 x100).
pub const MIN_SNCI_REVERSE_ISOLATION_DB_X100: u32 = 3_000;
/// Minimum required forward signal transmission (0.994000 = 994,000 ppm).
pub const MIN_SNCI_FORWARD_TRANSMISSION_PPM: u32 = 994_000;
/// Minimum required parametric pump-leakage rejection (28.00 dB = 2,800 x100).
pub const MIN_SNCI_PUMP_REJECTION_DB_X100: u32 = 2_800;
/// Minimum required flux-quench immunity margin (0.995000 = 995,000 ppm).
pub const MIN_SNCI_QUENCH_IMMUNITY_PPM: u32 = 995_000;

/// Cryptographic domain separation string for Stage 325 keyed MACs.
pub const SNCI_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNCI-CRYO-CIRCULATOR-ISOLATOR-V1";

/// Error variants surfaced by Stage 325 cryo-circulator synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnciError {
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
    EmptyCirculatorNodeSet,
    NodeOutOfBounds {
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

impl fmt::Display for SnciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNCI byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNCI magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNCI wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNCI flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNCI circulator profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNCI epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCirculatorNodeSet => {
                write!(f, "SNCI circulator node set cannot be empty")
            }
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNCI node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNCI node[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNCI execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNCI circulator Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNCI telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNCI latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNCI keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnciError {}

/// Per-node non-reciprocal Josephson circulator & cryo-isolator telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnciCirculatorIsolatorNode {
    pub circulator_node_id: u32,
    pub reverse_isolation_db_x100: u32,
    pub forward_transmission_ppm: u32,
    pub pump_rejection_db_x100: u32,
    pub quench_immunity_ppm: u32,
    pub circulation_bandwidth_mhz: u32,
    pub cryo_thermal_dissipation_nw: u32,
    pub isolator_state_digest: [u8; 32],
}

impl SnciCirculatorIsolatorNode {
    /// Deterministic BLAKE3 leaf hash representing this cryogenic circulator/isolator node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNCILEAF");
        buf[8..12].copy_from_slice(&self.circulator_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.reverse_isolation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.forward_transmission_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.pump_rejection_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.quench_immunity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.circulation_bandwidth_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cryo_thermal_dissipation_nw.to_le_bytes());
        buf[36..68].copy_from_slice(&self.isolator_state_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 325 (`SNCI`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnciDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_circulators_count: u32,
    pub mean_reverse_isolation_db_x100: u32,
    pub mean_forward_transmission_ppm: u32,
    pub mean_pump_rejection_db_x100: u32,
    pub mean_quench_immunity_ppm: u32,
    pub mean_circulation_bandwidth_mhz: u32,
    pub mean_cryo_thermal_dissipation_nw: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub circulator_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnciDescriptor>() == SNCI_DESCRIPTOR_BYTES);

/// Validated cryo-circulator batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnciValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_circulators_count: u32,
    pub mean_reverse_isolation_db_x100: u32,
    pub mean_forward_transmission_ppm: u32,
    pub mean_pump_rejection_db_x100: u32,
    pub mean_quench_immunity_ppm: u32,
    pub mean_circulation_bandwidth_mhz: u32,
    pub mean_cryo_thermal_dissipation_nw: u32,
    pub circulator_merkle_root: [u8; 32],
}

/// Validates whether a Stage 325 cryo-circulator profile identifier is supported.
#[must_use]
pub const fn is_valid_snci_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR
            | PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR
            | PROFILE_FLUX_BIASED_BACKACTION_GUARD
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over circulator nodes.
#[must_use]
pub fn derive_merkle_root_snci(nodes: &[SnciCirculatorIsolatorNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNCI-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnciCirculatorIsolatorNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNCI");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over circulator/isolator means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snci(
    profile_id: u16,
    epoch: u32,
    evaluated_circulators_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    circulator_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNCI-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_circulators_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(circulator_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snci(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    circulator_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNCI-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(circulator_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNCI_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snci_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNCI_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snci_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnciError> {
    if value > max_allowed {
        return Err(SnciError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnciError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnciDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNCI_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNCI_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_circulators_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_reverse_isolation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_forward_transmission_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_pump_rejection_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quench_immunity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_circulation_bandwidth_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cryo_thermal_dissipation_nw.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.circulator_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnciError> {
        if bytes.len() != SNCI_DESCRIPTOR_BYTES {
            return Err(SnciError::InvalidLength {
                expected: SNCI_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_circulators_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_reverse_isolation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_forward_transmission_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_pump_rejection_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_quench_immunity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_circulation_bandwidth_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_cryo_thermal_dissipation_nw =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut circulator_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        circulator_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_circulators_count,
            mean_reverse_isolation_db_x100,
            mean_forward_transmission_ppm,
            mean_pump_rejection_db_x100,
            mean_quench_immunity_ppm,
            mean_circulation_bandwidth_mhz,
            mean_cryo_thermal_dissipation_nw,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            circulator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 325 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnciCirculatorIsolatorNode]>,
    ) -> Result<Self, SnciError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNCI_MAGIC {
            return Err(SnciError::InvalidMagic(desc.magic));
        }
        if desc.version != SNCI_WIRE_VERSION {
            return Err(SnciError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNCI_DEFAULT_FLAGS {
            return Err(SnciError::InvalidFlags(desc.flags));
        }
        if !is_valid_snci_profile(desc.profile_id) {
            return Err(SnciError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_circulators_count == 0 {
            return Err(SnciError::EmptyCirculatorNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNCI_LATENCY_NS {
            return Err(SnciError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNCI_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_circulators_count as usize {
                return Err(SnciError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snci(nodes);
            if desc.circulator_merkle_root != expected_merkle {
                return Err(SnciError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snci(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_circulators_count,
            [
                desc.mean_reverse_isolation_db_x100,
                desc.mean_forward_transmission_ppm,
                desc.mean_pump_rejection_db_x100,
                desc.mean_quench_immunity_ppm,
                desc.mean_circulation_bandwidth_mhz,
                desc.mean_cryo_thermal_dissipation_nw,
            ],
            desc.execution_latency_ns,
            &desc.circulator_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnciError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snci(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.circulator_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnciError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snci_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnciError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 325 Non-Reciprocal Josephson Circulator & Cryo-Isolator.
#[derive(Debug, Clone)]
pub struct SnciCryoCirculatorIsolatorEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnciCryoCirculatorIsolatorEngine {
    /// Initializes a new cryo-circulator engine with genesis root `SNCI-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNCI-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, circulator node bounds, and aggregates means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnciCirculatorIsolatorNode],
    ) -> Result<SnciValidatedBatch, SnciError> {
        if !is_valid_snci_profile(profile_id) {
            return Err(SnciError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnciError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnciError::EmptyCirculatorNodeSet);
        }

        let mut sum_rev_iso: u64 = 0;
        let mut sum_fwd_tx: u64 = 0;
        let mut sum_pump_rej: u64 = 0;
        let mut sum_quench: u64 = 0;
        let mut sum_bw: u64 = 0;
        let mut sum_dissip: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snci_min_bound(
                index,
                "reverse_isolation_db_x100",
                node.reverse_isolation_db_x100,
                MIN_SNCI_REVERSE_ISOLATION_DB_X100,
                6_500,
            )?;
            check_snci_min_bound(
                index,
                "forward_transmission_ppm",
                node.forward_transmission_ppm,
                MIN_SNCI_FORWARD_TRANSMISSION_PPM,
                1_000_000,
            )?;
            check_snci_min_bound(
                index,
                "pump_rejection_db_x100",
                node.pump_rejection_db_x100,
                MIN_SNCI_PUMP_REJECTION_DB_X100,
                6_000,
            )?;
            check_snci_min_bound(
                index,
                "quench_immunity_ppm",
                node.quench_immunity_ppm,
                MIN_SNCI_QUENCH_IMMUNITY_PPM,
                1_000_000,
            )?;
            if !(1_500..=60_000).contains(&node.circulation_bandwidth_mhz) {
                return Err(SnciError::NodeOutOfBounds {
                    index,
                    field: "circulation_bandwidth_mhz",
                    value: node.circulation_bandwidth_mhz,
                });
            }
            if !(10..=2_500).contains(&node.cryo_thermal_dissipation_nw) {
                return Err(SnciError::NodeOutOfBounds {
                    index,
                    field: "cryo_thermal_dissipation_nw",
                    value: node.cryo_thermal_dissipation_nw,
                });
            }

            sum_rev_iso += u64::from(node.reverse_isolation_db_x100);
            sum_fwd_tx += u64::from(node.forward_transmission_ppm);
            sum_pump_rej += u64::from(node.pump_rejection_db_x100);
            sum_quench += u64::from(node.quench_immunity_ppm);
            sum_bw += u64::from(node.circulation_bandwidth_mhz);
            sum_dissip += u64::from(node.cryo_thermal_dissipation_nw);
        }

        let count = nodes.len() as u64;
        Ok(SnciValidatedBatch {
            profile_id,
            epoch,
            evaluated_circulators_count: nodes.len() as u32,
            mean_reverse_isolation_db_x100: (sum_rev_iso / count) as u32,
            mean_forward_transmission_ppm: (sum_fwd_tx / count) as u32,
            mean_pump_rejection_db_x100: (sum_pump_rej / count) as u32,
            mean_quench_immunity_ppm: (sum_quench / count) as u32,
            mean_circulation_bandwidth_mhz: (sum_bw / count) as u32,
            mean_cryo_thermal_dissipation_nw: (sum_dissip / count) as u32,
            circulator_merkle_root: derive_merkle_root_snci(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnciDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnciValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnciDescriptor, SnciError> {
        if execution_latency_ns > MAX_SNCI_LATENCY_NS {
            return Err(SnciError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNCI_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snci(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_circulators_count,
            [
                batch.mean_reverse_isolation_db_x100,
                batch.mean_forward_transmission_ppm,
                batch.mean_pump_rejection_db_x100,
                batch.mean_quench_immunity_ppm,
                batch.mean_circulation_bandwidth_mhz,
                batch.mean_cryo_thermal_dissipation_nw,
            ],
            execution_latency_ns,
            &batch.circulator_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snci(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.circulator_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnciDescriptor {
            magic: SNCI_MAGIC,
            version: SNCI_WIRE_VERSION,
            flags: SNCI_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_circulators_count: batch.evaluated_circulators_count,
            mean_reverse_isolation_db_x100: batch.mean_reverse_isolation_db_x100,
            mean_forward_transmission_ppm: batch.mean_forward_transmission_ppm,
            mean_pump_rejection_db_x100: batch.mean_pump_rejection_db_x100,
            mean_quench_immunity_ppm: batch.mean_quench_immunity_ppm,
            mean_circulation_bandwidth_mhz: batch.mean_circulation_bandwidth_mhz,
            mean_cryo_thermal_dissipation_nw: batch.mean_cryo_thermal_dissipation_nw,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            circulator_merkle_root: batch.circulator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snci_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnciDescriptor,
        nodes: &[SnciCirculatorIsolatorNode],
    ) -> Result<[u8; SNCI_DESCRIPTOR_BYTES], SnciError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnciError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnciDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnciCirculatorIsolatorNode],
        execution_latency_ns: u64,
    ) -> Result<(SnciDescriptor, [u8; SNCI_DESCRIPTOR_BYTES]), SnciError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryo-circulator/isolator node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snci_node(index: u32, epoch: u32) -> SnciCirculatorIsolatorNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNCINODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnciCirculatorIsolatorNode {
        circulator_node_id: index + 1,
        reverse_isolation_db_x100: 3_480 + (index * 43 + epoch * 17) % 1_020,
        forward_transmission_ppm: 997_100 + (index * 19 + epoch * 7) % 2_700,
        pump_rejection_db_x100: 3_190 + (index * 41 + epoch * 13) % 910,
        quench_immunity_ppm: 997_600 + (index * 17 + epoch * 5) % 2_200,
        circulation_bandwidth_mhz: 12_500 + (index * 950 + epoch * 320) % 18_500,
        cryo_thermal_dissipation_nw: 110 + (index * 23 + epoch * 11) % 340,
        isolator_state_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnciCryoCirculatorIsolatorEngine {
        SnciCryoCirculatorIsolatorEngine::new(
            blake3_hash(b"SNCI-UNIT-MAC-KEY"),
            blake3_hash(b"SNCI-UNIT-TX-HGEI"),
            blake3_hash(b"SNCI-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snci_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnciDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
            PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR,
            PROFILE_FLUX_BIASED_BACKACTION_GUARD,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnciCirculatorIsolatorNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snci_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNCI_LATENCY_NS
            } else {
                260_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 325 SNCI latch must succeed");
            assert_eq!(desc.magic, SNCI_MAGIC);
            assert_eq!(desc.version, SNCI_WIRE_VERSION);
            assert_eq!(desc.flags, SNCI_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnciDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snci_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snci_node(0, 1)]),
            Err(SnciError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR, 1, &[]),
            Err(SnciError::EmptyCirculatorNodeSet)
        ));

        let mut low_iso = vec![make_test_snci_node(0, 1), make_test_snci_node(1, 1)];
        low_iso[1].reverse_isolation_db_x100 = MIN_SNCI_REVERSE_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR,
                1,
                &low_iso,
                140_000
            ),
            Err(SnciError::ThresholdBelowMinimum {
                index: 1,
                field: "reverse_isolation_db_x100",
                ..
            })
        ));

        let mut low_fwd = vec![make_test_snci_node(0, 1)];
        low_fwd[0].forward_transmission_ppm = MIN_SNCI_FORWARD_TRANSMISSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FLUX_BIASED_BACKACTION_GUARD, 1, &low_fwd, 140_000),
            Err(SnciError::ThresholdBelowMinimum {
                field: "forward_transmission_ppm",
                ..
            })
        ));

        let mut high_dissip = vec![make_test_snci_node(0, 1)];
        high_dissip[0].cryo_thermal_dissipation_nw = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FLUX_BIASED_BACKACTION_GUARD,
                1,
                &high_dissip,
                140_000
            ),
            Err(SnciError::NodeOutOfBounds {
                field: "cryo_thermal_dissipation_nw",
                ..
            })
        ));

        let good = vec![make_test_snci_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                &good,
                MAX_SNCI_LATENCY_NS + 1
            ),
            Err(SnciError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnciDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnciError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snci_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snci_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snci(&single),
            derive_merkle_root_snci(&single)
        );
        let five: Vec<SnciCirculatorIsolatorNode> =
            (0..5).map(|idx| make_test_snci_node(idx, 3)).collect();
        let eight: Vec<SnciCirculatorIsolatorNode> =
            (0..8).map(|idx| make_test_snci_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snci(&five);
        let r8 = derive_merkle_root_snci(&eight);
        assert_ne!(r5, derive_merkle_root_snci(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snci(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snci(&[]),
            blake3_hash(b"SNCI-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snci_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snci_node(0, 1);
        n.reverse_isolation_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR, 1, &[n]),
            Err(SnciError::NodeOutOfBounds {
                field: "reverse_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snci_node(0, 1);
        n.forward_transmission_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR, 1, &[n]),
            Err(SnciError::NodeOutOfBounds {
                field: "forward_transmission_ppm",
                ..
            })
        ));

        let mut n = make_test_snci_node(0, 1);
        n.pump_rejection_db_x100 = MIN_SNCI_PUMP_REJECTION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::ThresholdBelowMinimum {
                field: "pump_rejection_db_x100",
                ..
            })
        ));
        n.pump_rejection_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::NodeOutOfBounds {
                field: "pump_rejection_db_x100",
                ..
            })
        ));

        let mut n = make_test_snci_node(0, 1);
        n.quench_immunity_ppm = MIN_SNCI_QUENCH_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::ThresholdBelowMinimum {
                field: "quench_immunity_ppm",
                ..
            })
        ));
        n.quench_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::NodeOutOfBounds {
                field: "quench_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_snci_node(0, 1);
        n.circulation_bandwidth_mhz = 1_499;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::NodeOutOfBounds {
                field: "circulation_bandwidth_mhz",
                ..
            })
        ));
        n.circulation_bandwidth_mhz = 60_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnciError::NodeOutOfBounds {
                field: "circulation_bandwidth_mhz",
                ..
            })
        ));

        let mut n = make_test_snci_node(0, 1);
        n.cryo_thermal_dissipation_nw = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOSEPHSON_TRAVELLING_WAVE_CIRCULATOR, 1, &[n]),
            Err(SnciError::NodeOutOfBounds {
                field: "cryo_thermal_dissipation_nw",
                ..
            })
        ));

        let nodes = vec![make_test_snci_node(0, 1), make_test_snci_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR,
                1,
                &nodes,
                255_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNCI");
        assert_eq!(wire[4], SNCI_WIRE_VERSION);
        assert_eq!(wire[5], SNCI_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_THREE_PORT_NON_RECIPROCAL_ISOLATOR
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
            255_000
        );
        assert_eq!(&wire[112..144], &desc.circulator_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnciDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }
}
