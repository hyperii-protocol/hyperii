#![forbid(unsafe_code)]

//! Stage 363 (`SNGY`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Non-Reciprocal Josephson Gyrator & Parametric Isolation Guard Engine
//! (`ADR-594`, `CONF-345`, Chapter 347).
//!
//! Enforces forward/reverse S21 isolation ratio, differential pi-gyration non-reciprocity,
//! multi-port impedance matching, parametric flux-bias coherence, insertion-loss and
//! bandwidth bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNGY-JOSEPHSON-GYRATOR-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 363 (`SNGY`).
pub const SNGY_MAGIC: [u8; 4] = [0x53, 0x4E, 0x47, 0x59];
/// Wire protocol version for Stage 363 descriptors.
pub const SNGY_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SngyDescriptor`].
pub const SNGY_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 363 descriptors.
pub const SNGY_FLAG_NONRECIPROCAL_LOCKED: u8 = 0x01;
pub const SNGY_FLAG_QUARTER_WAVE_SHUNTED: u8 = 0x02;
pub const SNGY_FLAG_PUMP_ISOLATION_ACTIVE: u8 = 0x04;
pub const SNGY_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNGY_DEFAULT_FLAGS: u8 = SNGY_FLAG_NONRECIPROCAL_LOCKED
    | SNGY_FLAG_QUARTER_WAVE_SHUNTED
    | SNGY_FLAG_PUMP_ISOLATION_ACTIVE
    | SNGY_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic non-reciprocal Josephson gyrator & isolation profiles.
pub const PROFILE_SQUID_RING_PI_SHIFT_GYRATOR: u16 = 0x0101;
pub const PROFILE_KINETIC_NONRECIPROCAL_BRIDGE: u16 = 0x0102;
pub const PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR: u16 = 0x0103;

/// Maximum permitted Josephson gyrator guard engine execution latency (10.00 ms).
pub const MAX_SNGY_LATENCY_NS: u64 = 10_000_000;
/// Minimum required reverse microwave isolation (36.00 dB = 3,600 x100).
pub const MIN_SNGY_REVERSE_ISOLATION_DB_X100: u32 = 3_600;
/// Minimum required differential pi-phase non-reciprocity stability (0.996000 = 996,000 ppm).
pub const MIN_SNGY_PHASE_NONRECIPROCITY_PPM: u32 = 996_000;
/// Minimum required multi-port impedance match ratio (0.995000 = 995,000 ppm).
pub const MIN_SNGY_IMPEDANCE_PORT_MATCH_PPM: u32 = 995_000;
/// Minimum required parametric flux-bias coherence (0.994000 = 994,000 ppm).
pub const MIN_SNGY_FLUX_BIAS_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 363 keyed MACs.
pub const SNGY_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNGY-JOSEPHSON-GYRATOR-V1";

/// Error variants surfaced by Stage 363 Josephson gyrator & isolation guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SngyError {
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
    EmptyGyratorNodeSet,
    GyratorOutOfBounds {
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

impl fmt::Display for SngyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNGY descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNGY magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNGY wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNGY flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNGY profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNGY non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyGyratorNodeSet => write!(f, "SNGY gyrator node slice must not be empty"),
            Self::GyratorOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNGY gyrator node {index} field `{field}` out of bounds: {value}"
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
                    "SNGY gyrator node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNGY latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNGY gyrator Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNGY telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNGY latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNGY keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SngyError {}

/// Single cryogenic Josephson gyrator & parametric isolation telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SngyJosephsonGyratorNode {
    pub gyrator_node_id: u32,
    pub reverse_isolation_db_x100: u32,
    pub phase_nonreciprocity_ppm: u32,
    pub impedance_port_match_ppm: u32,
    pub flux_bias_coherence_ppm: u32,
    pub insertion_loss_mdb: u32,
    pub gyration_bandwidth_mhz: u32,
    pub gyrator_telemetry_digest: [u8; 32],
}

impl SngyJosephsonGyratorNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNGYLEAF");
        buf[8..12].copy_from_slice(&self.gyrator_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.reverse_isolation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.phase_nonreciprocity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.impedance_port_match_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flux_bias_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.insertion_loss_mdb.to_le_bytes());
        buf[32..36].copy_from_slice(&self.gyration_bandwidth_mhz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.gyrator_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 363 (`SNGY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SngyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_gyrators_count: u32,
    pub mean_reverse_isolation_db_x100: u32,
    pub mean_phase_nonreciprocity_ppm: u32,
    pub mean_impedance_port_match_ppm: u32,
    pub mean_flux_bias_coherence_ppm: u32,
    pub mean_insertion_loss_mdb: u32,
    pub mean_gyration_bandwidth_mhz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub gyrator_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SngyDescriptor>() == SNGY_DESCRIPTOR_BYTES);

/// Validated Josephson gyrator batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SngyValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_gyrators_count: u32,
    pub mean_reverse_isolation_db_x100: u32,
    pub mean_phase_nonreciprocity_ppm: u32,
    pub mean_impedance_port_match_ppm: u32,
    pub mean_flux_bias_coherence_ppm: u32,
    pub mean_insertion_loss_mdb: u32,
    pub mean_gyration_bandwidth_mhz: u32,
    pub gyrator_merkle_root: [u8; 32],
}

/// Validates whether a Stage 363 Josephson gyrator profile identifier is supported.
#[must_use]
pub const fn is_valid_sngy_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SQUID_RING_PI_SHIFT_GYRATOR
            | PROFILE_KINETIC_NONRECIPROCAL_BRIDGE
            | PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over gyrator nodes.
#[must_use]
pub fn derive_merkle_root_sngy(nodes: &[SngyJosephsonGyratorNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNGY-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SngyJosephsonGyratorNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNGY");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over gyrator means and metadata.
#[must_use]
pub fn derive_telemetry_digest_sngy(
    profile_id: u16,
    epoch: u32,
    evaluated_gyrators_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    gyrator_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNGY-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_gyrators_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(gyrator_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_sngy(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    gyrator_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNGY-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(gyrator_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNGY_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_sngy_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNGY_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_sngy_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SngyError> {
    if value > max_allowed {
        return Err(SngyError::GyratorOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SngyError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SngyDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNGY_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNGY_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_gyrators_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_reverse_isolation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_phase_nonreciprocity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_impedance_port_match_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_flux_bias_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_insertion_loss_mdb.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_gyration_bandwidth_mhz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.gyrator_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SngyError> {
        if bytes.len() != SNGY_DESCRIPTOR_BYTES {
            return Err(SngyError::InvalidLength {
                expected: SNGY_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_gyrators_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_reverse_isolation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_phase_nonreciprocity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_impedance_port_match_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_flux_bias_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_insertion_loss_mdb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_gyration_bandwidth_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut gyrator_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        gyrator_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_gyrators_count,
            mean_reverse_isolation_db_x100,
            mean_phase_nonreciprocity_ppm,
            mean_impedance_port_match_ppm,
            mean_flux_bias_coherence_ppm,
            mean_insertion_loss_mdb,
            mean_gyration_bandwidth_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            gyrator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 363 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SngyJosephsonGyratorNode]>,
    ) -> Result<Self, SngyError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNGY_MAGIC {
            return Err(SngyError::InvalidMagic(desc.magic));
        }
        if desc.version != SNGY_WIRE_VERSION {
            return Err(SngyError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNGY_DEFAULT_FLAGS {
            return Err(SngyError::InvalidFlags(desc.flags));
        }
        if !is_valid_sngy_profile(desc.profile_id) {
            return Err(SngyError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_gyrators_count == 0 {
            return Err(SngyError::EmptyGyratorNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNGY_LATENCY_NS {
            return Err(SngyError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNGY_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_gyrators_count as usize {
                return Err(SngyError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sngy(nodes);
            if desc.gyrator_merkle_root != expected_merkle {
                return Err(SngyError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sngy(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_gyrators_count,
            [
                desc.mean_reverse_isolation_db_x100,
                desc.mean_phase_nonreciprocity_ppm,
                desc.mean_impedance_port_match_ppm,
                desc.mean_flux_bias_coherence_ppm,
                desc.mean_insertion_loss_mdb,
                desc.mean_gyration_bandwidth_mhz,
            ],
            desc.execution_latency_ns,
            &desc.gyrator_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SngyError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sngy(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.gyrator_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SngyError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sngy_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SngyError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 363 Josephson Gyrator & Parametric Isolation Guard.
#[derive(Debug, Clone)]
pub struct SngyJosephsonGyratorEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SngyJosephsonGyratorEngine {
    /// Initializes a new Josephson gyrator guard engine with genesis root `SNGY-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNGY-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, gyrator bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SngyJosephsonGyratorNode],
    ) -> Result<SngyValidatedBatch, SngyError> {
        if !is_valid_sngy_profile(profile_id) {
            return Err(SngyError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SngyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SngyError::EmptyGyratorNodeSet);
        }

        let mut sum_iso: u64 = 0;
        let mut sum_phase: u64 = 0;
        let mut sum_match: u64 = 0;
        let mut sum_bias: u64 = 0;
        let mut sum_loss: u64 = 0;
        let mut sum_bw: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_sngy_min_bound(
                index,
                "reverse_isolation_db_x100",
                node.reverse_isolation_db_x100,
                MIN_SNGY_REVERSE_ISOLATION_DB_X100,
                6_800,
            )?;
            check_sngy_min_bound(
                index,
                "phase_nonreciprocity_ppm",
                node.phase_nonreciprocity_ppm,
                MIN_SNGY_PHASE_NONRECIPROCITY_PPM,
                1_000_000,
            )?;
            check_sngy_min_bound(
                index,
                "impedance_port_match_ppm",
                node.impedance_port_match_ppm,
                MIN_SNGY_IMPEDANCE_PORT_MATCH_PPM,
                1_000_000,
            )?;
            check_sngy_min_bound(
                index,
                "flux_bias_coherence_ppm",
                node.flux_bias_coherence_ppm,
                MIN_SNGY_FLUX_BIAS_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(1..=150).contains(&node.insertion_loss_mdb) {
                return Err(SngyError::GyratorOutOfBounds {
                    index,
                    field: "insertion_loss_mdb",
                    value: node.insertion_loss_mdb,
                });
            }
            if !(40..=1_800).contains(&node.gyration_bandwidth_mhz) {
                return Err(SngyError::GyratorOutOfBounds {
                    index,
                    field: "gyration_bandwidth_mhz",
                    value: node.gyration_bandwidth_mhz,
                });
            }

            sum_iso += u64::from(node.reverse_isolation_db_x100);
            sum_phase += u64::from(node.phase_nonreciprocity_ppm);
            sum_match += u64::from(node.impedance_port_match_ppm);
            sum_bias += u64::from(node.flux_bias_coherence_ppm);
            sum_loss += u64::from(node.insertion_loss_mdb);
            sum_bw += u64::from(node.gyration_bandwidth_mhz);
        }

        let count = nodes.len() as u64;
        Ok(SngyValidatedBatch {
            profile_id,
            epoch,
            evaluated_gyrators_count: nodes.len() as u32,
            mean_reverse_isolation_db_x100: (sum_iso / count) as u32,
            mean_phase_nonreciprocity_ppm: (sum_phase / count) as u32,
            mean_impedance_port_match_ppm: (sum_match / count) as u32,
            mean_flux_bias_coherence_ppm: (sum_bias / count) as u32,
            mean_insertion_loss_mdb: (sum_loss / count) as u32,
            mean_gyration_bandwidth_mhz: (sum_bw / count) as u32,
            gyrator_merkle_root: derive_merkle_root_sngy(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SngyDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SngyValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SngyDescriptor, SngyError> {
        if execution_latency_ns > MAX_SNGY_LATENCY_NS {
            return Err(SngyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNGY_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sngy(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_gyrators_count,
            [
                batch.mean_reverse_isolation_db_x100,
                batch.mean_phase_nonreciprocity_ppm,
                batch.mean_impedance_port_match_ppm,
                batch.mean_flux_bias_coherence_ppm,
                batch.mean_insertion_loss_mdb,
                batch.mean_gyration_bandwidth_mhz,
            ],
            execution_latency_ns,
            &batch.gyrator_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sngy(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.gyrator_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SngyDescriptor {
            magic: SNGY_MAGIC,
            version: SNGY_WIRE_VERSION,
            flags: SNGY_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_gyrators_count: batch.evaluated_gyrators_count,
            mean_reverse_isolation_db_x100: batch.mean_reverse_isolation_db_x100,
            mean_phase_nonreciprocity_ppm: batch.mean_phase_nonreciprocity_ppm,
            mean_impedance_port_match_ppm: batch.mean_impedance_port_match_ppm,
            mean_flux_bias_coherence_ppm: batch.mean_flux_bias_coherence_ppm,
            mean_insertion_loss_mdb: batch.mean_insertion_loss_mdb,
            mean_gyration_bandwidth_mhz: batch.mean_gyration_bandwidth_mhz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            gyrator_merkle_root: batch.gyrator_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sngy_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SngyDescriptor,
        nodes: &[SngyJosephsonGyratorNode],
    ) -> Result<[u8; SNGY_DESCRIPTOR_BYTES], SngyError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SngyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SngyDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SngyJosephsonGyratorNode],
        execution_latency_ns: u64,
    ) -> Result<(SngyDescriptor, [u8; SNGY_DESCRIPTOR_BYTES]), SngyError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Josephson gyrator telemetry node for tests and CLI sweeps.
#[must_use]
pub fn make_test_sngy_node(index: u32, epoch: u32) -> SngyJosephsonGyratorNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNGYNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SngyJosephsonGyratorNode {
        gyrator_node_id: index + 1,
        reverse_isolation_db_x100: 4_320 + (index * 53 + epoch * 19) % 1_500,
        phase_nonreciprocity_ppm: 998_350 + (index * 17 + epoch * 7) % 1_500,
        impedance_port_match_ppm: 997_650 + (index * 21 + epoch * 9) % 2_100,
        flux_bias_coherence_ppm: 996_900 + (index * 23 + epoch * 11) % 2_850,
        insertion_loss_mdb: 18 + (index * 5 + epoch * 3) % 62,
        gyration_bandwidth_mhz: 260 + (index * 45 + epoch * 20) % 900,
        gyrator_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SngyJosephsonGyratorEngine {
        SngyJosephsonGyratorEngine::new(
            blake3_hash(b"SNGY-UNIT-MAC-KEY"),
            blake3_hash(b"SNGY-UNIT-TX-HGEI"),
            blake3_hash(b"SNGY-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sngy_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SngyDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_SQUID_RING_PI_SHIFT_GYRATOR,
            PROFILE_KINETIC_NONRECIPROCAL_BRIDGE,
            PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SngyJosephsonGyratorNode> = (0..(3 + step as u32))
                .map(|idx| make_test_sngy_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNGY_LATENCY_NS
            } else {
                210_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 363 SNGY latch must succeed");
            assert_eq!(desc.magic, SNGY_MAGIC);
            assert_eq!(desc.version, SNGY_WIRE_VERSION);
            assert_eq!(desc.flags, SNGY_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SngyDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn sngy_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sngy_node(0, 1)]),
            Err(SngyError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[]),
            Err(SngyError::EmptyGyratorNodeSet)
        ));

        let mut low_iso = vec![make_test_sngy_node(0, 1), make_test_sngy_node(1, 1)];
        low_iso[1].reverse_isolation_db_x100 = MIN_SNGY_REVERSE_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_KINETIC_NONRECIPROCAL_BRIDGE, 1, &low_iso, 140_000),
            Err(SngyError::ThresholdBelowMinimum {
                index: 1,
                field: "reverse_isolation_db_x100",
                ..
            })
        ));

        let mut low_match = vec![make_test_sngy_node(0, 1)];
        low_match[0].impedance_port_match_ppm = MIN_SNGY_IMPEDANCE_PORT_MATCH_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR, 1, &low_match, 140_000),
            Err(SngyError::ThresholdBelowMinimum {
                field: "impedance_port_match_ppm",
                ..
            })
        ));

        let mut high_loss = vec![make_test_sngy_node(0, 1)];
        high_loss[0].insertion_loss_mdb = 151;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR, 1, &high_loss, 140_000),
            Err(SngyError::GyratorOutOfBounds {
                field: "insertion_loss_mdb",
                ..
            })
        ));

        let good = vec![make_test_sngy_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_SQUID_RING_PI_SHIFT_GYRATOR,
                1,
                &good,
                MAX_SNGY_LATENCY_NS + 1
            ),
            Err(SngyError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SngyDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SngyError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn sngy_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_sngy_node(0, 3)];
        assert_eq!(
            derive_merkle_root_sngy(&single),
            derive_merkle_root_sngy(&single)
        );
        let five: Vec<SngyJosephsonGyratorNode> =
            (0..5).map(|idx| make_test_sngy_node(idx, 3)).collect();
        let eight: Vec<SngyJosephsonGyratorNode> =
            (0..8).map(|idx| make_test_sngy_node(idx, 3)).collect();
        let r5 = derive_merkle_root_sngy(&five);
        let r8 = derive_merkle_root_sngy(&eight);
        assert_ne!(r5, derive_merkle_root_sngy(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_sngy(&reversed), r5);
        assert_eq!(
            derive_merkle_root_sngy(&[]),
            blake3_hash(b"SNGY-EMPTY-MERKLE")
        );
    }

    #[test]
    fn sngy_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sngy_node(0, 1);
        n.reverse_isolation_db_x100 = 6_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "reverse_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_sngy_node(0, 1);
        n.phase_nonreciprocity_ppm = MIN_SNGY_PHASE_NONRECIPROCITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SQUID_RING_PI_SHIFT_GYRATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SngyError::ThresholdBelowMinimum {
                field: "phase_nonreciprocity_ppm",
                ..
            })
        ));
        n.phase_nonreciprocity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "phase_nonreciprocity_ppm",
                ..
            })
        ));

        let mut n = make_test_sngy_node(0, 1);
        n.impedance_port_match_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "impedance_port_match_ppm",
                ..
            })
        ));

        let mut n = make_test_sngy_node(0, 1);
        n.flux_bias_coherence_ppm = MIN_SNGY_FLUX_BIAS_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SQUID_RING_PI_SHIFT_GYRATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SngyError::ThresholdBelowMinimum {
                field: "flux_bias_coherence_ppm",
                ..
            })
        ));
        n.flux_bias_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "flux_bias_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_sngy_node(0, 1);
        n.insertion_loss_mdb = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "insertion_loss_mdb",
                ..
            })
        ));

        let mut n = make_test_sngy_node(0, 1);
        n.gyration_bandwidth_mhz = 39;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SQUID_RING_PI_SHIFT_GYRATOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SngyError::GyratorOutOfBounds {
                field: "gyration_bandwidth_mhz",
                ..
            })
        ));
        n.gyration_bandwidth_mhz = 1_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SQUID_RING_PI_SHIFT_GYRATOR, 1, &[n]),
            Err(SngyError::GyratorOutOfBounds {
                field: "gyration_bandwidth_mhz",
                ..
            })
        ));

        let nodes = vec![make_test_sngy_node(0, 1), make_test_sngy_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_KINETIC_NONRECIPROCAL_BRIDGE, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNGY");
        assert_eq!(wire[4], SNGY_WIRE_VERSION);
        assert_eq!(wire[5], SNGY_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_KINETIC_NONRECIPROCAL_BRIDGE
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
        assert_eq!(&wire[112..144], &desc.gyrator_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SngyDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn sngy_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SngyJosephsonGyratorNode {
            gyrator_node_id: 1,
            reverse_isolation_db_x100: MIN_SNGY_REVERSE_ISOLATION_DB_X100,
            phase_nonreciprocity_ppm: MIN_SNGY_PHASE_NONRECIPROCITY_PPM,
            impedance_port_match_ppm: MIN_SNGY_IMPEDANCE_PORT_MATCH_PPM,
            flux_bias_coherence_ppm: MIN_SNGY_FLUX_BIAS_COHERENCE_PPM,
            insertion_loss_mdb: 1,
            gyration_bandwidth_mhz: 40,
            gyrator_telemetry_digest: blake3_hash(b"MIN-JOSEPHSON-GYRATOR"),
        };
        let max_node = SngyJosephsonGyratorNode {
            gyrator_node_id: 2,
            reverse_isolation_db_x100: 6_800,
            phase_nonreciprocity_ppm: 1_000_000,
            impedance_port_match_ppm: 1_000_000,
            flux_bias_coherence_ppm: 1_000_000,
            insertion_loss_mdb: 150,
            gyration_bandwidth_mhz: 1_800,
            gyrator_telemetry_digest: blake3_hash(b"MAX-JOSEPHSON-GYRATOR"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DUAL_PUMP_PARAMETRIC_GYRATOR,
                1,
                &[min_node, max_node],
                MAX_SNGY_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_reverse_isolation_db_x100, 5_200);
        assert_eq!(desc.mean_phase_nonreciprocity_ppm, 998_000);
        assert_eq!(desc.mean_impedance_port_match_ppm, 997_500);
        assert_eq!(desc.mean_flux_bias_coherence_ppm, 997_000);
        assert_eq!(desc.mean_insertion_loss_mdb, 75);
        assert_eq!(desc.mean_gyration_bandwidth_mhz, 920);
        assert_eq!(desc.execution_latency_ns, MAX_SNGY_LATENCY_NS);
    }
}
