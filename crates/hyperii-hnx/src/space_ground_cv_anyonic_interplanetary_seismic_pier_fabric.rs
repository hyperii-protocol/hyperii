#![forbid(unsafe_code)]

//! Stage 394 (`HAOS`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Ground-Terminal Seismic Micro-Tremor,
//! Bedrock-Tilt Drift & Active Hexapod Pier-Isolation Mesh Fabric (`ADR-625`, `CONF-376`,
//! Chapter 378).
//!
//! Enforces hexapod pier stabilization, bedrock-tilt drift compensation, seismic
//! isolation link margin, hexapod phase lock, bedrock peak acceleration and residual
//! pier jitter bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-HAOS-SEISMIC-PIER-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 394 (`HAOS`).
pub const HAOS_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x53];
/// Wire protocol version for Stage 394 descriptors.
pub const HAOS_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaosDescriptor`].
pub const HAOS_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 394 descriptors.
pub const HAOS_FLAG_HEXAPOD_COUNTER_ACTUATED: u8 = 0x01;
pub const HAOS_FLAG_MICROSEISM_NOTCHED: u8 = 0x02;
pub const HAOS_FLAG_BEDROCK_TILT_LOCKED: u8 = 0x04;
pub const HAOS_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOS_DEFAULT_FLAGS: u8 = HAOS_FLAG_HEXAPOD_COUNTER_ACTUATED
    | HAOS_FLAG_MICROSEISM_NOTCHED
    | HAOS_FLAG_BEDROCK_TILT_LOCKED
    | HAOS_FLAG_PQ_AUTHENTICATED;

/// Supported ground-terminal seismic micro-tremor & active hexapod pier-isolation profiles.
pub const PROFILE_PIEZO_HEXAPOD_FEEDFORWARD: u16 = 0x0201;
pub const PROFILE_GEOPHONE_MICROSEISM_VETO: u16 = 0x0202;
pub const PROFILE_INVAR_PIER_TILT_SERVOLOOP: u16 = 0x0203;

/// Maximum permitted seismic pier-isolation fabric execution latency (10.00 ms).
pub const MAX_HAOS_LATENCY_NS: u64 = 10_000_000;
/// Minimum required hexapod pier stabilization (0.995000 = 995,000 ppm).
pub const MIN_HAOS_PIER_STABILIZATION_PPM: u32 = 995_000;
/// Minimum required bedrock-tilt drift compensation (0.996000 = 996,000 ppm).
pub const MIN_HAOS_TILT_DRIFT_COMPENSATION_PPM: u32 = 996_000;
/// Minimum required seismic isolation link margin (33.00 dB = 3,300 x100).
pub const MIN_HAOS_ISOLATION_LINK_MARGIN_DB_X100: u32 = 3_300;
/// Minimum required hexapod servo phase lock (0.994000 = 994,000 ppm).
pub const MIN_HAOS_HEXAPOD_PHASE_LOCK_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 394 keyed MACs.
pub const HAOS_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOS-SEISMIC-PIER-V1";

/// Error variants surfaced by Stage 394 seismic pier-isolation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaosError {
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
    EmptySeismicNodeSet,
    SeismicOutOfBounds {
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

impl fmt::Display for HaosError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOS descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOS magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOS wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid HAOS descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => write!(f, "unknown HAOS seismic pier profile: 0x{id:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAOS epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptySeismicNodeSet => write!(f, "HAOS seismic pier node batch cannot be empty"),
            Self::SeismicOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAOS node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAOS node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOS latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOS seismic pier Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOS telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOS latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOS keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HaosError {}

/// Ground-terminal seismic micro-tremor, bedrock-tilt & hexapod pier node telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaosSeismicPierNode {
    pub terminal_node_id: u32,
    pub pier_stabilization_ppm: u32,
    pub tilt_drift_compensation_ppm: u32,
    pub isolation_link_margin_db_x100: u32,
    pub hexapod_phase_lock_ppm: u32,
    pub bedrock_peak_accel_ug: u32,
    pub pier_residual_jitter_nrad: u32,
    pub seismic_telemetry_digest: [u8; 32],
}

impl HaosSeismicPierNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf hash.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOSLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pier_stabilization_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.tilt_drift_compensation_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.isolation_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.hexapod_phase_lock_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.bedrock_peak_accel_ug.to_le_bytes());
        buf[32..36].copy_from_slice(&self.pier_residual_jitter_nrad.to_le_bytes());
        buf[36..68].copy_from_slice(&self.seismic_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 394 (`HAOS`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaosDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_pier_stabilization_ppm: u32,
    pub mean_tilt_drift_compensation_ppm: u32,
    pub mean_isolation_link_margin_db_x100: u32,
    pub mean_hexapod_phase_lock_ppm: u32,
    pub mean_bedrock_peak_accel_ug: u32,
    pub mean_pier_residual_jitter_nrad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub seismic_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaosDescriptor>() == HAOS_DESCRIPTOR_BYTES);

/// Validated seismic pier-isolation batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaosValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_pier_stabilization_ppm: u32,
    pub mean_tilt_drift_compensation_ppm: u32,
    pub mean_isolation_link_margin_db_x100: u32,
    pub mean_hexapod_phase_lock_ppm: u32,
    pub mean_bedrock_peak_accel_ug: u32,
    pub mean_pier_residual_jitter_nrad: u32,
    pub seismic_merkle_root: [u8; 32],
}

/// Validates whether a Stage 394 seismic pier-isolation profile identifier is supported.
#[must_use]
pub const fn is_valid_haos_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_PIEZO_HEXAPOD_FEEDFORWARD
            | PROFILE_GEOPHONE_MICROSEISM_VETO
            | PROFILE_INVAR_PIER_TILT_SERVOLOOP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over seismic pier nodes.
#[must_use]
pub fn derive_merkle_root_haos(nodes: &[HaosSeismicPierNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOS-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaosSeismicPierNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOS");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over seismic pier means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haos(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    seismic_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOS-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(seismic_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haos(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    seismic_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOS-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(seismic_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOS_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haos_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOS_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haos_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaosError> {
    if value > max_allowed {
        return Err(HaosError::SeismicOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaosError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_haos_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), HaosError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(HaosError::SeismicOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl HaosDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOS_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOS_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_pier_stabilization_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_tilt_drift_compensation_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_isolation_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_hexapod_phase_lock_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_bedrock_peak_accel_ug.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_pier_residual_jitter_nrad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.seismic_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 394 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaosSeismicPierNode]>,
    ) -> Result<Self, HaosError> {
        if bytes.len() != HAOS_DESCRIPTOR_BYTES {
            return Err(HaosError::InvalidLength {
                expected: HAOS_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAOS_MAGIC {
            return Err(HaosError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != HAOS_WIRE_VERSION {
            return Err(HaosError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != HAOS_DEFAULT_FLAGS {
            return Err(HaosError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_haos_profile(profile_id) {
            return Err(HaosError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_nodes_count == 0 {
            return Err(HaosError::EmptySeismicNodeSet);
        }

        let mean_pier_stabilization_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_tilt_drift_compensation_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_isolation_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_hexapod_phase_lock_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_bedrock_peak_accel_ug =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_pier_residual_jitter_nrad =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAOS_LATENCY_NS {
            return Err(HaosError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOS_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut seismic_merkle_root = [0u8; 32];
        seismic_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_nodes_count,
            mean_pier_stabilization_ppm,
            mean_tilt_drift_compensation_ppm,
            mean_isolation_link_margin_db_x100,
            mean_hexapod_phase_lock_ppm,
            mean_bedrock_peak_accel_ug,
            mean_pier_residual_jitter_nrad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            seismic_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_nodes_count as usize {
                return Err(HaosError::InvalidMerkleRoot);
            }
            if derive_merkle_root_haos(nodes) != desc.seismic_merkle_root {
                return Err(HaosError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haos(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_pier_stabilization_ppm,
                desc.mean_tilt_drift_compensation_ppm,
                desc.mean_isolation_link_margin_db_x100,
                desc.mean_hexapod_phase_lock_ppm,
                desc.mean_bedrock_peak_accel_ug,
                desc.mean_pier_residual_jitter_nrad,
            ],
            desc.execution_latency_ns,
            &desc.seismic_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaosError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haos(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.seismic_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaosError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haos_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaosError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 394 Ground-Terminal Seismic Pier-Isolation Fabric.
#[derive(Debug, Clone)]
pub struct HaosSeismicPierEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaosSeismicPierEngine {
    /// Initializes a new seismic pier engine with genesis root `HAOS-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOS-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, seismic pier bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaosSeismicPierNode],
    ) -> Result<HaosValidatedBatch, HaosError> {
        if !is_valid_haos_profile(profile_id) {
            return Err(HaosError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaosError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaosError::EmptySeismicNodeSet);
        }

        let mut sum_stab: u64 = 0;
        let mut sum_tilt: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_phase: u64 = 0;
        let mut sum_accel: u64 = 0;
        let mut sum_jitter: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haos_min_bound(
                index,
                "pier_stabilization_ppm",
                node.pier_stabilization_ppm,
                MIN_HAOS_PIER_STABILIZATION_PPM,
                1_000_000,
            )?;
            check_haos_min_bound(
                index,
                "tilt_drift_compensation_ppm",
                node.tilt_drift_compensation_ppm,
                MIN_HAOS_TILT_DRIFT_COMPENSATION_PPM,
                1_000_000,
            )?;
            check_haos_min_bound(
                index,
                "isolation_link_margin_db_x100",
                node.isolation_link_margin_db_x100,
                MIN_HAOS_ISOLATION_LINK_MARGIN_DB_X100,
                7_850,
            )?;
            check_haos_min_bound(
                index,
                "hexapod_phase_lock_ppm",
                node.hexapod_phase_lock_ppm,
                MIN_HAOS_HEXAPOD_PHASE_LOCK_PPM,
                1_000_000,
            )?;
            check_haos_range_bound(
                index,
                "bedrock_peak_accel_ug",
                node.bedrock_peak_accel_ug,
                2,
                850,
            )?;
            check_haos_range_bound(
                index,
                "pier_residual_jitter_nrad",
                node.pier_residual_jitter_nrad,
                5,
                620,
            )?;

            sum_stab += u64::from(node.pier_stabilization_ppm);
            sum_tilt += u64::from(node.tilt_drift_compensation_ppm);
            sum_margin += u64::from(node.isolation_link_margin_db_x100);
            sum_phase += u64::from(node.hexapod_phase_lock_ppm);
            sum_accel += u64::from(node.bedrock_peak_accel_ug);
            sum_jitter += u64::from(node.pier_residual_jitter_nrad);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_nodes_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let seismic_merkle_root = derive_merkle_root_haos(nodes);

        Ok(HaosValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_pier_stabilization_ppm: (sum_stab / count_u64) as u32,
            mean_tilt_drift_compensation_ppm: (sum_tilt / count_u64) as u32,
            mean_isolation_link_margin_db_x100: (sum_margin / count_u64) as u32,
            mean_hexapod_phase_lock_ppm: (sum_phase / count_u64) as u32,
            mean_bedrock_peak_accel_ug: (sum_accel / count_u64) as u32,
            mean_pier_residual_jitter_nrad: (sum_jitter / count_u64) as u32,
            seismic_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaosValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaosDescriptor, HaosError> {
        if execution_latency_ns > MAX_HAOS_LATENCY_NS {
            return Err(HaosError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOS_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haos(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_pier_stabilization_ppm,
                batch.mean_tilt_drift_compensation_ppm,
                batch.mean_isolation_link_margin_db_x100,
                batch.mean_hexapod_phase_lock_ppm,
                batch.mean_bedrock_peak_accel_ug,
                batch.mean_pier_residual_jitter_nrad,
            ],
            execution_latency_ns,
            &batch.seismic_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haos(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.seismic_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaosDescriptor {
            magic: HAOS_MAGIC,
            version: HAOS_WIRE_VERSION,
            flags: HAOS_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_pier_stabilization_ppm: batch.mean_pier_stabilization_ppm,
            mean_tilt_drift_compensation_ppm: batch.mean_tilt_drift_compensation_ppm,
            mean_isolation_link_margin_db_x100: batch.mean_isolation_link_margin_db_x100,
            mean_hexapod_phase_lock_ppm: batch.mean_hexapod_phase_lock_ppm,
            mean_bedrock_peak_accel_ug: batch.mean_bedrock_peak_accel_ug,
            mean_pier_residual_jitter_nrad: batch.mean_pier_residual_jitter_nrad,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            seismic_merkle_root: batch.seismic_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haos_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &HaosDescriptor,
        nodes: &[HaosSeismicPierNode],
    ) -> Result<[u8; HAOS_DESCRIPTOR_BYTES], HaosError> {
        if desc.epoch <= self.last_epoch {
            return Err(HaosError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(HaosError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            HaosDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaosSeismicPierNode],
        execution_latency_ns: u64,
    ) -> Result<(HaosDescriptor, [u8; HAOS_DESCRIPTOR_BYTES]), HaosError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`HaosSeismicPierNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_haos_node(index: u32, epoch: u32) -> HaosSeismicPierNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"HAOS-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    HaosSeismicPierNode {
        terminal_node_id: 39_400 + i,
        pier_stabilization_ppm: 997_640 + (i * 19 + e * 7) % 2_160,
        tilt_drift_compensation_ppm: 998_320 + (i * 17 + e * 5) % 1_480,
        isolation_link_margin_db_x100: 4_310 + (i * 49 + e * 23) % 1_850,
        hexapod_phase_lock_ppm: 996_810 + (i * 23 + e * 11) % 2_890,
        bedrock_peak_accel_ug: 18 + (i * 37 + e * 13) % 340,
        pier_residual_jitter_nrad: 28 + (i * 31 + e * 17) % 260,
        seismic_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaosSeismicPierEngine {
        HaosSeismicPierEngine::new(
            blake3_hash(b"HAOS-UNIT-MAC-KEY"),
            blake3_hash(b"HAOS-UNIT-TX-HGEI"),
            blake3_hash(b"HAOS-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haos_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<HaosDescriptor>(), 240);
        assert!(is_valid_haos_profile(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD));
        assert!(is_valid_haos_profile(PROFILE_GEOPHONE_MICROSEISM_VETO));
        assert!(is_valid_haos_profile(PROFILE_INVAR_PIER_TILT_SERVOLOOP));
        assert!(!is_valid_haos_profile(0x0299));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_PIEZO_HEXAPOD_FEEDFORWARD,
            PROFILE_GEOPHONE_MICROSEISM_VETO,
            PROFILE_INVAR_PIER_TILT_SERVOLOOP,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaosSeismicPierNode> =
                (0..6).map(|i| make_test_haos_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 215_000 + (idx as u64 * 10_000))
                .expect("valid profile latch must succeed");
            assert_eq!(wire.len(), HAOS_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, HAOS_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                HaosDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized HAOS descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn haos_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<HaosSeismicPierNode> =
            (0..4).map(|i| make_test_haos_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x02FF, 1, &valid_nodes, 150_000),
            Err(HaosError::UnknownProfile(0x02FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &[], 150_000),
            Err(HaosError::EmptySeismicNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_PIEZO_HEXAPOD_FEEDFORWARD,
                1,
                &valid_nodes,
                MAX_HAOS_LATENCY_NS + 1,
            ),
            Err(HaosError::LatencySloExceeded {
                latency_ns: MAX_HAOS_LATENCY_NS + 1,
                max_ns: MAX_HAOS_LATENCY_NS,
            })
        );

        let mut low_stab = valid_nodes.clone();
        low_stab[1].pier_stabilization_ppm = MIN_HAOS_PIER_STABILIZATION_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &low_stab, 150_000),
            Err(HaosError::ThresholdBelowMinimum {
                index: 1,
                field: "pier_stabilization_ppm",
                value: MIN_HAOS_PIER_STABILIZATION_PPM - 1,
                minimum: MIN_HAOS_PIER_STABILIZATION_PPM,
            })
        );

        let mut high_accel = valid_nodes.clone();
        high_accel[2].bedrock_peak_accel_ug = 851;
        assert_eq!(
            engine.execute_and_latch(PROFILE_GEOPHONE_MICROSEISM_VETO, 1, &high_accel, 150_000),
            Err(HaosError::SeismicOutOfBounds {
                index: 2,
                field: "bedrock_peak_accel_ug",
                value: 851,
            })
        );

        let mut low_jitter = valid_nodes;
        low_jitter[0].pier_residual_jitter_nrad = 4;
        assert_eq!(
            engine.execute_and_latch(PROFILE_INVAR_PIER_TILT_SERVOLOOP, 1, &low_jitter, 150_000),
            Err(HaosError::SeismicOutOfBounds {
                index: 0,
                field: "pier_residual_jitter_nrad",
                value: 4,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn haos_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_haos(&[]);
        assert_eq!(empty_root, blake3_hash(b"HAOS-EMPTY-MERKLE"));

        let single: Vec<HaosSeismicPierNode> = vec![make_test_haos_node(0, 1)];
        let single_root = derive_merkle_root_haos(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<HaosSeismicPierNode> = (0..5).map(|i| make_test_haos_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_haos(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_haos(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_haos(&odd5_rev));

        let even8: Vec<HaosSeismicPierNode> = (0..8).map(|i| make_test_haos_node(i, 3)).collect();
        let even8_root = derive_merkle_root_haos(&even8);
        assert_eq!(even8_root, derive_merkle_root_haos(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn haos_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<HaosSeismicPierNode> = (0..3).map(|i| make_test_haos_node(i, 1)).collect();

        // Test every metric upper & lower rejection systematically
        let mut bad = valid.clone();
        bad[0].pier_stabilization_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "pier_stabilization_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].tilt_drift_compensation_ppm = MIN_HAOS_TILT_DRIFT_COMPENSATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::ThresholdBelowMinimum {
                field: "tilt_drift_compensation_ppm",
                ..
            })
        ));
        bad[0].tilt_drift_compensation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "tilt_drift_compensation_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].isolation_link_margin_db_x100 = MIN_HAOS_ISOLATION_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::ThresholdBelowMinimum {
                field: "isolation_link_margin_db_x100",
                ..
            })
        ));
        bad[0].isolation_link_margin_db_x100 = 7_851;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "isolation_link_margin_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].hexapod_phase_lock_ppm = MIN_HAOS_HEXAPOD_PHASE_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::ThresholdBelowMinimum {
                field: "hexapod_phase_lock_ppm",
                ..
            })
        ));
        bad[0].hexapod_phase_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "hexapod_phase_lock_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].bedrock_peak_accel_ug = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "bedrock_peak_accel_ug",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].pier_residual_jitter_nrad = 621;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PIEZO_HEXAPOD_FEEDFORWARD, 1, &bad),
            Err(HaosError::SeismicOutOfBounds {
                field: "pier_residual_jitter_nrad",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_INVAR_PIER_TILT_SERVOLOOP, 4, &valid, 240_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &HAOS_MAGIC);
        assert_eq!(wire[4], HAOS_WIRE_VERSION);
        assert_eq!(wire[5], HAOS_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_INVAR_PIER_TILT_SERVOLOOP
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
        assert_eq!(&wire[112..144], &desc.seismic_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            HaosDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn haos_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = HaosSeismicPierNode {
            terminal_node_id: 1,
            pier_stabilization_ppm: MIN_HAOS_PIER_STABILIZATION_PPM,
            tilt_drift_compensation_ppm: MIN_HAOS_TILT_DRIFT_COMPENSATION_PPM,
            isolation_link_margin_db_x100: MIN_HAOS_ISOLATION_LINK_MARGIN_DB_X100,
            hexapod_phase_lock_ppm: MIN_HAOS_HEXAPOD_PHASE_LOCK_PPM,
            bedrock_peak_accel_ug: 2,
            pier_residual_jitter_nrad: 5,
            seismic_telemetry_digest: blake3_hash(b"HAOS-MIN-BOUNDARY"),
        };
        let max_node = HaosSeismicPierNode {
            terminal_node_id: 2,
            pier_stabilization_ppm: 1_000_000,
            tilt_drift_compensation_ppm: 1_000_000,
            isolation_link_margin_db_x100: 7_850,
            hexapod_phase_lock_ppm: 1_000_000,
            bedrock_peak_accel_ug: 850,
            pier_residual_jitter_nrad: 620,
            seismic_telemetry_digest: blake3_hash(b"HAOS-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_GEOPHONE_MICROSEISM_VETO,
                1,
                &nodes,
                MAX_HAOS_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_pier_stabilization_ppm, 997_500);
        assert_eq!(desc.mean_tilt_drift_compensation_ppm, 998_000);
        assert_eq!(desc.mean_isolation_link_margin_db_x100, 5_575);
        assert_eq!(desc.mean_hexapod_phase_lock_ppm, 997_000);
        assert_eq!(desc.mean_bedrock_peak_accel_ug, 426);
        assert_eq!(desc.mean_pier_residual_jitter_nrad, 312);
        assert_eq!(desc.execution_latency_ns, MAX_HAOS_LATENCY_NS);

        assert_eq!(
            HaosDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
