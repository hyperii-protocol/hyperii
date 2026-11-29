#![forbid(unsafe_code)]

//! Stage 337 (`SNSL` — ADR-568 / CONF-319 / Chapter 321):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Sub-Kelvin Stripline Resonator Load & Cryo-Attenuator Thermalization Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across sub-kelvin stripline resonator loads, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNSL`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNSL-STRIPLINE-ATTENUATOR-LOAD-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 337 (`SNSL`).
pub const SNSL_MAGIC: [u8; 4] = [0x53, 0x4E, 0x53, 0x4C];
/// Wire protocol version for Stage 337 descriptors.
pub const SNSL_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnslDescriptor`].
pub const SNSL_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 337 descriptors.
pub const SNSL_FLAG_STRIPLINE_IMPEDANCE_LOCKED: u8 = 0x01;
pub const SNSL_FLAG_CRYO_ATTENUATOR_THERMALIZED: u8 = 0x02;
pub const SNSL_FLAG_PHOTON_NOISE_SUPPRESSED: u8 = 0x04;
pub const SNSL_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNSL_DEFAULT_FLAGS: u8 = SNSL_FLAG_STRIPLINE_IMPEDANCE_LOCKED
    | SNSL_FLAG_CRYO_ATTENUATOR_THERMALIZED
    | SNSL_FLAG_PHOTON_NOISE_SUPPRESSED
    | SNSL_FLAG_PQ_AUTHENTICATED;

/// Supported sub-kelvin stripline resonator load & cryo-attenuator profiles.
pub const PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD: u16 = 0x0101;
pub const PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER: u16 = 0x0102;
pub const PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION: u16 = 0x0103;

/// Maximum permitted cryo-attenuator execution latency (10.00 ms).
pub const MAX_SNSL_LATENCY_NS: u64 = 10_000_000;
/// Minimum required stripline return-loss isolation (31.00 dB = 3,100 x100).
pub const MIN_SNSL_RETURN_LOSS_DB_X100: u32 = 3_100;
/// Minimum required cryo-attenuator thermalization efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNSL_THERMALIZATION_PPM: u32 = 995_000;
/// Minimum required thermal-photon noise rejection (0.996000 = 996,000 ppm).
pub const MIN_SNSL_PHOTON_REJECTION_PPM: u32 = 996_000;
/// Minimum required 50-ohm stripline impedance match stability (0.994000 = 994,000 ppm).
pub const MIN_SNSL_IMPEDANCE_MATCH_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 337 keyed MACs.
pub const SNSL_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNSL-STRIPLINE-ATTENUATOR-LOAD-V1";

/// Error variants surfaced by Stage 337 stripline load synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnslError {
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
    EmptyStriplineLoadSet,
    LoadOutOfBounds {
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

impl fmt::Display for SnslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNSL byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNSL magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNSL wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNSL flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNSL stripline profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNSL epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyStriplineLoadSet => {
                write!(f, "SNSL stripline load node set cannot be empty")
            }
            Self::LoadOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNSL load[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNSL load[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNSL execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNSL stripline load Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNSL telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNSL latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNSL keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for SnslError {}

/// Per-node sub-kelvin stripline resonator load & cryo-attenuator telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnslStriplineLoadNode {
    pub load_node_id: u32,
    pub return_loss_isolation_db_x100: u32,
    pub attenuator_thermalization_ppm: u32,
    pub thermal_photon_rejection_ppm: u32,
    pub impedance_match_stability_ppm: u32,
    pub stripline_cut_bandwidth_ghz: u32,
    pub stage_hot_electron_excess_mk: u32,
    pub load_telemetry_digest: [u8; 32],
}

impl SnslStriplineLoadNode {
    /// Deterministic BLAKE3 leaf hash representing this sub-kelvin stripline load node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNSLLEAF");
        buf[8..12].copy_from_slice(&self.load_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.return_loss_isolation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.attenuator_thermalization_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.thermal_photon_rejection_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.impedance_match_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.stripline_cut_bandwidth_ghz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.stage_hot_electron_excess_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.load_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 337 (`SNSL`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnslDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_loads_count: u32,
    pub mean_return_loss_isolation_db_x100: u32,
    pub mean_attenuator_thermalization_ppm: u32,
    pub mean_thermal_photon_rejection_ppm: u32,
    pub mean_impedance_match_stability_ppm: u32,
    pub mean_stripline_cut_bandwidth_ghz: u32,
    pub mean_stage_hot_electron_excess_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub load_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnslDescriptor>() == SNSL_DESCRIPTOR_BYTES);

/// Validated stripline load batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnslValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_loads_count: u32,
    pub mean_return_loss_isolation_db_x100: u32,
    pub mean_attenuator_thermalization_ppm: u32,
    pub mean_thermal_photon_rejection_ppm: u32,
    pub mean_impedance_match_stability_ppm: u32,
    pub mean_stripline_cut_bandwidth_ghz: u32,
    pub mean_stage_hot_electron_excess_mk: u32,
    pub load_merkle_root: [u8; 32],
}

/// Validates whether a Stage 337 stripline load profile identifier is supported.
#[must_use]
pub const fn is_valid_snsl_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD
            | PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER
            | PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over stripline load nodes.
#[must_use]
pub fn derive_merkle_root_snsl(nodes: &[SnslStriplineLoadNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNSL-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnslStriplineLoadNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNSL");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over stripline load means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snsl(
    profile_id: u16,
    epoch: u32,
    evaluated_loads_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    load_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNSL-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_loads_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(load_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snsl(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    load_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNSL-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(load_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNSL_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snsl_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNSL_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snsl_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnslError> {
    if value > max_allowed {
        return Err(SnslError::LoadOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnslError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnslDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNSL_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNSL_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_loads_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_return_loss_isolation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_attenuator_thermalization_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_thermal_photon_rejection_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_impedance_match_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_stripline_cut_bandwidth_ghz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_stage_hot_electron_excess_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.load_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnslError> {
        if bytes.len() != SNSL_DESCRIPTOR_BYTES {
            return Err(SnslError::InvalidLength {
                expected: SNSL_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_loads_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_return_loss_isolation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_attenuator_thermalization_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_thermal_photon_rejection_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_impedance_match_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_stripline_cut_bandwidth_ghz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_stage_hot_electron_excess_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut load_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        load_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_loads_count,
            mean_return_loss_isolation_db_x100,
            mean_attenuator_thermalization_ppm,
            mean_thermal_photon_rejection_ppm,
            mean_impedance_match_stability_ppm,
            mean_stripline_cut_bandwidth_ghz,
            mean_stage_hot_electron_excess_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            load_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 337 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnslStriplineLoadNode]>,
    ) -> Result<Self, SnslError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNSL_MAGIC {
            return Err(SnslError::InvalidMagic(desc.magic));
        }
        if desc.version != SNSL_WIRE_VERSION {
            return Err(SnslError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNSL_DEFAULT_FLAGS {
            return Err(SnslError::InvalidFlags(desc.flags));
        }
        if !is_valid_snsl_profile(desc.profile_id) {
            return Err(SnslError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_loads_count == 0 {
            return Err(SnslError::EmptyStriplineLoadSet);
        }
        if desc.execution_latency_ns > MAX_SNSL_LATENCY_NS {
            return Err(SnslError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNSL_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_loads_count as usize {
                return Err(SnslError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snsl(nodes);
            if desc.load_merkle_root != expected_merkle {
                return Err(SnslError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snsl(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_loads_count,
            [
                desc.mean_return_loss_isolation_db_x100,
                desc.mean_attenuator_thermalization_ppm,
                desc.mean_thermal_photon_rejection_ppm,
                desc.mean_impedance_match_stability_ppm,
                desc.mean_stripline_cut_bandwidth_ghz,
                desc.mean_stage_hot_electron_excess_mk,
            ],
            desc.execution_latency_ns,
            &desc.load_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnslError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snsl(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.load_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnslError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snsl_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnslError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 337 Stripline Resonator Load & Cryo-Attenuator Engine.
#[derive(Debug, Clone)]
pub struct SnslStriplineAttenuatorLoadEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnslStriplineAttenuatorLoadEngine {
    /// Initializes a new stripline load engine with genesis root `SNSL-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNSL-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, stripline load bounds, and means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnslStriplineLoadNode],
    ) -> Result<SnslValidatedBatch, SnslError> {
        if !is_valid_snsl_profile(profile_id) {
            return Err(SnslError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnslError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnslError::EmptyStriplineLoadSet);
        }

        let mut sum_return_loss: u64 = 0;
        let mut sum_thermal: u64 = 0;
        let mut sum_photon: u64 = 0;
        let mut sum_impedance: u64 = 0;
        let mut sum_bw: u64 = 0;
        let mut sum_excess: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snsl_min_bound(
                index,
                "return_loss_isolation_db_x100",
                node.return_loss_isolation_db_x100,
                MIN_SNSL_RETURN_LOSS_DB_X100,
                7_000,
            )?;
            check_snsl_min_bound(
                index,
                "attenuator_thermalization_ppm",
                node.attenuator_thermalization_ppm,
                MIN_SNSL_THERMALIZATION_PPM,
                1_000_000,
            )?;
            check_snsl_min_bound(
                index,
                "thermal_photon_rejection_ppm",
                node.thermal_photon_rejection_ppm,
                MIN_SNSL_PHOTON_REJECTION_PPM,
                1_000_000,
            )?;
            check_snsl_min_bound(
                index,
                "impedance_match_stability_ppm",
                node.impedance_match_stability_ppm,
                MIN_SNSL_IMPEDANCE_MATCH_PPM,
                1_000_000,
            )?;
            if !(4..=40).contains(&node.stripline_cut_bandwidth_ghz) {
                return Err(SnslError::LoadOutOfBounds {
                    index,
                    field: "stripline_cut_bandwidth_ghz",
                    value: node.stripline_cut_bandwidth_ghz,
                });
            }
            if !(2..=350).contains(&node.stage_hot_electron_excess_mk) {
                return Err(SnslError::LoadOutOfBounds {
                    index,
                    field: "stage_hot_electron_excess_mk",
                    value: node.stage_hot_electron_excess_mk,
                });
            }

            sum_return_loss += u64::from(node.return_loss_isolation_db_x100);
            sum_thermal += u64::from(node.attenuator_thermalization_ppm);
            sum_photon += u64::from(node.thermal_photon_rejection_ppm);
            sum_impedance += u64::from(node.impedance_match_stability_ppm);
            sum_bw += u64::from(node.stripline_cut_bandwidth_ghz);
            sum_excess += u64::from(node.stage_hot_electron_excess_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnslValidatedBatch {
            profile_id,
            epoch,
            evaluated_loads_count: nodes.len() as u32,
            mean_return_loss_isolation_db_x100: (sum_return_loss / count) as u32,
            mean_attenuator_thermalization_ppm: (sum_thermal / count) as u32,
            mean_thermal_photon_rejection_ppm: (sum_photon / count) as u32,
            mean_impedance_match_stability_ppm: (sum_impedance / count) as u32,
            mean_stripline_cut_bandwidth_ghz: (sum_bw / count) as u32,
            mean_stage_hot_electron_excess_mk: (sum_excess / count) as u32,
            load_merkle_root: derive_merkle_root_snsl(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnslDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnslValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnslDescriptor, SnslError> {
        if execution_latency_ns > MAX_SNSL_LATENCY_NS {
            return Err(SnslError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNSL_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snsl(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_loads_count,
            [
                batch.mean_return_loss_isolation_db_x100,
                batch.mean_attenuator_thermalization_ppm,
                batch.mean_thermal_photon_rejection_ppm,
                batch.mean_impedance_match_stability_ppm,
                batch.mean_stripline_cut_bandwidth_ghz,
                batch.mean_stage_hot_electron_excess_mk,
            ],
            execution_latency_ns,
            &batch.load_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snsl(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.load_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnslDescriptor {
            magic: SNSL_MAGIC,
            version: SNSL_WIRE_VERSION,
            flags: SNSL_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_loads_count: batch.evaluated_loads_count,
            mean_return_loss_isolation_db_x100: batch.mean_return_loss_isolation_db_x100,
            mean_attenuator_thermalization_ppm: batch.mean_attenuator_thermalization_ppm,
            mean_thermal_photon_rejection_ppm: batch.mean_thermal_photon_rejection_ppm,
            mean_impedance_match_stability_ppm: batch.mean_impedance_match_stability_ppm,
            mean_stripline_cut_bandwidth_ghz: batch.mean_stripline_cut_bandwidth_ghz,
            mean_stage_hot_electron_excess_mk: batch.mean_stage_hot_electron_excess_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            load_merkle_root: batch.load_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snsl_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnslDescriptor,
        nodes: &[SnslStriplineLoadNode],
    ) -> Result<[u8; SNSL_DESCRIPTOR_BYTES], SnslError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnslError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnslDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnslStriplineLoadNode],
        execution_latency_ns: u64,
    ) -> Result<(SnslDescriptor, [u8; SNSL_DESCRIPTOR_BYTES]), SnslError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a stripline load node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snsl_node(index: u32, epoch: u32) -> SnslStriplineLoadNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNSLNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnslStriplineLoadNode {
        load_node_id: index + 1,
        return_loss_isolation_db_x100: 3_620 + (index * 47 + epoch * 19) % 1_280,
        attenuator_thermalization_ppm: 997_400 + (index * 19 + epoch * 7) % 2_400,
        thermal_photon_rejection_ppm: 998_100 + (index * 17 + epoch * 5) % 1_800,
        impedance_match_stability_ppm: 996_900 + (index * 23 + epoch * 11) % 2_900,
        stripline_cut_bandwidth_ghz: 12 + (index * 3 + epoch) % 20,
        stage_hot_electron_excess_mk: 18 + (index * 13 + epoch * 7) % 90,
        load_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnslStriplineAttenuatorLoadEngine {
        SnslStriplineAttenuatorLoadEngine::new(
            blake3_hash(b"SNSL-UNIT-MAC-KEY"),
            blake3_hash(b"SNSL-UNIT-TX-HGEI"),
            blake3_hash(b"SNSL-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snsl_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnslDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
            PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER,
            PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnslStriplineLoadNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snsl_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNSL_LATENCY_NS
            } else {
                235_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 337 SNSL latch must succeed");
            assert_eq!(desc.magic, SNSL_MAGIC);
            assert_eq!(desc.version, SNSL_WIRE_VERSION);
            assert_eq!(desc.flags, SNSL_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnslDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snsl_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snsl_node(0, 1)]),
            Err(SnslError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD, 1, &[]),
            Err(SnslError::EmptyStriplineLoadSet)
        ));

        let mut low_rl = vec![make_test_snsl_node(0, 1), make_test_snsl_node(1, 1)];
        low_rl[1].return_loss_isolation_db_x100 = MIN_SNSL_RETURN_LOSS_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER,
                1,
                &low_rl,
                140_000
            ),
            Err(SnslError::ThresholdBelowMinimum {
                index: 1,
                field: "return_loss_isolation_db_x100",
                ..
            })
        ));

        let mut low_th = vec![make_test_snsl_node(0, 1)];
        low_th[0].attenuator_thermalization_ppm = MIN_SNSL_THERMALIZATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION,
                1,
                &low_th,
                140_000
            ),
            Err(SnslError::ThresholdBelowMinimum {
                field: "attenuator_thermalization_ppm",
                ..
            })
        ));

        let mut high_excess = vec![make_test_snsl_node(0, 1)];
        high_excess[0].stage_hot_electron_excess_mk = 351;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION,
                1,
                &high_excess,
                140_000
            ),
            Err(SnslError::LoadOutOfBounds {
                field: "stage_hot_electron_excess_mk",
                ..
            })
        ));

        let good = vec![make_test_snsl_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                &good,
                MAX_SNSL_LATENCY_NS + 1
            ),
            Err(SnslError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnslDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnslError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snsl_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snsl_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snsl(&single),
            derive_merkle_root_snsl(&single)
        );
        let five: Vec<SnslStriplineLoadNode> =
            (0..5).map(|idx| make_test_snsl_node(idx, 3)).collect();
        let eight: Vec<SnslStriplineLoadNode> =
            (0..8).map(|idx| make_test_snsl_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snsl(&five);
        let r8 = derive_merkle_root_snsl(&eight);
        assert_ne!(r5, derive_merkle_root_snsl(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snsl(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snsl(&[]),
            blake3_hash(b"SNSL-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snsl_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snsl_node(0, 1);
        n.return_loss_isolation_db_x100 = 7_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD, 1, &[n]),
            Err(SnslError::LoadOutOfBounds {
                field: "return_loss_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snsl_node(0, 1);
        n.attenuator_thermalization_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD, 1, &[n]),
            Err(SnslError::LoadOutOfBounds {
                field: "attenuator_thermalization_ppm",
                ..
            })
        ));

        let mut n = make_test_snsl_node(0, 1);
        n.thermal_photon_rejection_ppm = MIN_SNSL_PHOTON_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::ThresholdBelowMinimum {
                field: "thermal_photon_rejection_ppm",
                ..
            })
        ));
        n.thermal_photon_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::LoadOutOfBounds {
                field: "thermal_photon_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_snsl_node(0, 1);
        n.impedance_match_stability_ppm = MIN_SNSL_IMPEDANCE_MATCH_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::ThresholdBelowMinimum {
                field: "impedance_match_stability_ppm",
                ..
            })
        ));
        n.impedance_match_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::LoadOutOfBounds {
                field: "impedance_match_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snsl_node(0, 1);
        n.stripline_cut_bandwidth_ghz = 3;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::LoadOutOfBounds {
                field: "stripline_cut_bandwidth_ghz",
                ..
            })
        ));
        n.stripline_cut_bandwidth_ghz = 41;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnslError::LoadOutOfBounds {
                field: "stripline_cut_bandwidth_ghz",
                ..
            })
        ));

        let mut n = make_test_snsl_node(0, 1);
        n.stage_hot_electron_excess_mk = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COPLANAR_STRIPLINE_LOAD, 1, &[n]),
            Err(SnslError::LoadOutOfBounds {
                field: "stage_hot_electron_excess_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snsl_node(0, 1), make_test_snsl_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER,
                1,
                &nodes,
                225_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNSL");
        assert_eq!(wire[4], SNSL_WIRE_VERSION);
        assert_eq!(wire[5], SNSL_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_DISTRIBUTED_ECCOSORB_ATTENUATOR_LADDER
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
            225_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.load_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnslDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snsl_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnslStriplineLoadNode {
            load_node_id: 1,
            return_loss_isolation_db_x100: MIN_SNSL_RETURN_LOSS_DB_X100,
            attenuator_thermalization_ppm: MIN_SNSL_THERMALIZATION_PPM,
            thermal_photon_rejection_ppm: MIN_SNSL_PHOTON_REJECTION_PPM,
            impedance_match_stability_ppm: MIN_SNSL_IMPEDANCE_MATCH_PPM,
            stripline_cut_bandwidth_ghz: 4,
            stage_hot_electron_excess_mk: 2,
            load_telemetry_digest: blake3_hash(b"MIN-STRIPLINE-LOAD"),
        };
        let max_node = SnslStriplineLoadNode {
            load_node_id: 2,
            return_loss_isolation_db_x100: 7_000,
            attenuator_thermalization_ppm: 1_000_000,
            thermal_photon_rejection_ppm: 1_000_000,
            impedance_match_stability_ppm: 1_000_000,
            stripline_cut_bandwidth_ghz: 40,
            stage_hot_electron_excess_mk: 350,
            load_telemetry_digest: blake3_hash(b"MAX-STRIPLINE-LOAD"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ZERO_REFLECTION_THERMALIZED_TERMINATION,
                1,
                &[min_node, max_node],
                MAX_SNSL_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_return_loss_isolation_db_x100, 5_050);
        assert_eq!(desc.mean_attenuator_thermalization_ppm, 997_500);
        assert_eq!(desc.mean_thermal_photon_rejection_ppm, 998_000);
        assert_eq!(desc.mean_impedance_match_stability_ppm, 997_000);
        assert_eq!(desc.mean_stripline_cut_bandwidth_ghz, 22);
        assert_eq!(desc.mean_stage_hot_electron_excess_mk, 176);
        assert_eq!(desc.execution_latency_ns, MAX_SNSL_LATENCY_NS);
    }
}
