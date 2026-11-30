#![forbid(unsafe_code)]

//! Stage 376 (`HAOJ`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Reaction-Wheel & Gimbal Micro-Vibration
//! Jitter Feedforward Fabric (`ADR-607`, `CONF-358`, Chapter 360).
//!
//! Enforces wheel harmonic jitter suppression, pointing Strehl retention, gimbal isolation
//! margin, feedforward phase coherence, residual jitter and notch tracking bandwidth bounds,
//! and `< 10.00 ms` SLO gates over canonical 240-byte wire frames authenticated with keyed
//! BLAKE3 MACs under `HYPERII-V3-HAOJ-REACTION-WHEEL-JITTER-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 376 (`HAOJ`).
pub const HAOJ_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4A];
/// Wire protocol version for Stage 376 descriptors.
pub const HAOJ_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaojDescriptor`].
pub const HAOJ_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 376 descriptors.
pub const HAOJ_FLAG_WHEEL_HARMONIC_NULLED: u8 = 0x01;
pub const HAOJ_FLAG_FSM_FEEDFORWARD_LOCK: u8 = 0x02;
pub const HAOJ_FLAG_GIMBAL_NOTCH_ARMED: u8 = 0x04;
pub const HAOJ_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOJ_DEFAULT_FLAGS: u8 = HAOJ_FLAG_WHEEL_HARMONIC_NULLED
    | HAOJ_FLAG_FSM_FEEDFORWARD_LOCK
    | HAOJ_FLAG_GIMBAL_NOTCH_ARMED
    | HAOJ_FLAG_PQ_AUTHENTICATED;

/// Supported reaction-wheel & gimbal micro-vibration jitter feedforward profiles.
pub const PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF: u16 = 0x0201;
pub const PROFILE_COUPLED_SADA_FLEX_DAMPING: u16 = 0x0202;
pub const PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP: u16 = 0x0203;

/// Maximum permitted reaction-wheel jitter fabric execution latency (10.00 ms).
pub const MAX_HAOJ_LATENCY_NS: u64 = 10_000_000;
/// Minimum required harmonic jitter suppression efficiency (0.996000 = 996,000 ppm).
pub const MIN_HAOJ_HARMONIC_SUPPRESSION_PPM: u32 = 996_000;
/// Minimum required pointing Strehl ratio retention (0.995000 = 995,000 ppm).
pub const MIN_HAOJ_STREHL_RETENTION_PPM: u32 = 995_000;
/// Minimum required gimbal micro-vibration isolation margin (28.50 dB = 2,850 x100).
pub const MIN_HAOJ_ISOLATION_MARGIN_DB_X100: u32 = 2_850;
/// Minimum required accelerometer-FSM feedforward phase coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOJ_FEEDFORWARD_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 376 keyed MACs.
pub const HAOJ_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOJ-REACTION-WHEEL-JITTER-V1";

/// Error variants surfaced by Stage 376 reaction-wheel jitter feedforward engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaojError {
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
    EmptyJitterNodeSet,
    JitterOutOfBounds {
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

impl fmt::Display for HaojError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOJ descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOJ magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOJ wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOJ flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOJ profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOJ non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyJitterNodeSet => {
                write!(f, "HAOJ reaction-wheel jitter node slice must not be empty")
            }
            Self::JitterOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOJ jitter node {index} field `{field}` out of bounds: {value}"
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
                    "HAOJ jitter node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOJ latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOJ reaction-wheel Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOJ telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOJ latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOJ keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaojError {}

/// Single optical reaction-wheel & gimbal micro-vibration jitter telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaojReactionWheelNode {
    pub terminal_node_id: u32,
    pub harmonic_jitter_suppression_ppm: u32,
    pub pointing_strehl_retention_ppm: u32,
    pub gimbal_isolation_margin_db_x100: u32,
    pub feedforward_phase_coherence_ppm: u32,
    pub residual_wheel_jitter_nrad: u32,
    pub notch_tracking_bw_hz: u32,
    pub jitter_telemetry_digest: [u8; 32],
}

impl HaojReactionWheelNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOJLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.harmonic_jitter_suppression_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.pointing_strehl_retention_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.gimbal_isolation_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.feedforward_phase_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_wheel_jitter_nrad.to_le_bytes());
        buf[32..36].copy_from_slice(&self.notch_tracking_bw_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.jitter_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 376 (`HAOJ`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaojDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_harmonic_jitter_suppression_ppm: u32,
    pub mean_pointing_strehl_retention_ppm: u32,
    pub mean_gimbal_isolation_margin_db_x100: u32,
    pub mean_feedforward_phase_coherence_ppm: u32,
    pub mean_residual_wheel_jitter_nrad: u32,
    pub mean_notch_tracking_bw_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub jitter_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaojDescriptor>() == HAOJ_DESCRIPTOR_BYTES);

/// Validated reaction-wheel jitter feedforward batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaojValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_harmonic_jitter_suppression_ppm: u32,
    pub mean_pointing_strehl_retention_ppm: u32,
    pub mean_gimbal_isolation_margin_db_x100: u32,
    pub mean_feedforward_phase_coherence_ppm: u32,
    pub mean_residual_wheel_jitter_nrad: u32,
    pub mean_notch_tracking_bw_hz: u32,
    pub jitter_merkle_root: [u8; 32],
}

/// Validates whether a Stage 376 reaction-wheel jitter profile identifier is supported.
#[must_use]
pub const fn is_valid_haoj_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF
            | PROFILE_COUPLED_SADA_FLEX_DAMPING
            | PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over reaction-wheel nodes.
#[must_use]
pub fn derive_merkle_root_haoj(nodes: &[HaojReactionWheelNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOJ-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaojReactionWheelNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOJ");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over reaction-wheel jitter means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haoj(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    jitter_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOJ-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(jitter_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haoj(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    jitter_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOJ-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(jitter_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOJ_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haoj_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOJ_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haoj_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaojError> {
    if value > max_allowed {
        return Err(HaojError::JitterOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaojError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaojDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOJ_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOJ_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_harmonic_jitter_suppression_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_pointing_strehl_retention_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_gimbal_isolation_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_feedforward_phase_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_wheel_jitter_nrad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_notch_tracking_bw_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.jitter_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaojError> {
        if bytes.len() != HAOJ_DESCRIPTOR_BYTES {
            return Err(HaojError::InvalidLength {
                expected: HAOJ_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_harmonic_jitter_suppression_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_pointing_strehl_retention_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_gimbal_isolation_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_feedforward_phase_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_wheel_jitter_nrad =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_notch_tracking_bw_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut jitter_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        jitter_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_harmonic_jitter_suppression_ppm,
            mean_pointing_strehl_retention_ppm,
            mean_gimbal_isolation_margin_db_x100,
            mean_feedforward_phase_coherence_ppm,
            mean_residual_wheel_jitter_nrad,
            mean_notch_tracking_bw_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            jitter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 376 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaojReactionWheelNode]>,
    ) -> Result<Self, HaojError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOJ_MAGIC {
            return Err(HaojError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOJ_WIRE_VERSION {
            return Err(HaojError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOJ_DEFAULT_FLAGS {
            return Err(HaojError::InvalidFlags(desc.flags));
        }
        if !is_valid_haoj_profile(desc.profile_id) {
            return Err(HaojError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaojError::EmptyJitterNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOJ_LATENCY_NS {
            return Err(HaojError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOJ_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaojError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haoj(nodes);
            if desc.jitter_merkle_root != expected_merkle {
                return Err(HaojError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haoj(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_harmonic_jitter_suppression_ppm,
                desc.mean_pointing_strehl_retention_ppm,
                desc.mean_gimbal_isolation_margin_db_x100,
                desc.mean_feedforward_phase_coherence_ppm,
                desc.mean_residual_wheel_jitter_nrad,
                desc.mean_notch_tracking_bw_hz,
            ],
            desc.execution_latency_ns,
            &desc.jitter_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaojError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haoj(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.jitter_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaojError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haoj_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaojError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 376 Reaction-Wheel & Gimbal Jitter Feedforward Mesh.
#[derive(Debug, Clone)]
pub struct HaojReactionWheelJitterEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaojReactionWheelJitterEngine {
    /// Initializes a new reaction-wheel jitter engine with genesis root `HAOJ-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOJ-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, reaction-wheel jitter bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaojReactionWheelNode],
    ) -> Result<HaojValidatedBatch, HaojError> {
        if !is_valid_haoj_profile(profile_id) {
            return Err(HaojError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaojError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaojError::EmptyJitterNodeSet);
        }

        let mut sum_supp: u64 = 0;
        let mut sum_strehl: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_coh: u64 = 0;
        let mut sum_jit: u64 = 0;
        let mut sum_bw: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haoj_min_bound(
                index,
                "harmonic_jitter_suppression_ppm",
                node.harmonic_jitter_suppression_ppm,
                MIN_HAOJ_HARMONIC_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_haoj_min_bound(
                index,
                "pointing_strehl_retention_ppm",
                node.pointing_strehl_retention_ppm,
                MIN_HAOJ_STREHL_RETENTION_PPM,
                1_000_000,
            )?;
            check_haoj_min_bound(
                index,
                "gimbal_isolation_margin_db_x100",
                node.gimbal_isolation_margin_db_x100,
                MIN_HAOJ_ISOLATION_MARGIN_DB_X100,
                7_000,
            )?;
            check_haoj_min_bound(
                index,
                "feedforward_phase_coherence_ppm",
                node.feedforward_phase_coherence_ppm,
                MIN_HAOJ_FEEDFORWARD_COHERENCE_PPM,
                1_000_000,
            )?;
            if !(15..=1_400).contains(&node.residual_wheel_jitter_nrad) {
                return Err(HaojError::JitterOutOfBounds {
                    index,
                    field: "residual_wheel_jitter_nrad",
                    value: node.residual_wheel_jitter_nrad,
                });
            }
            if !(50..=4_800).contains(&node.notch_tracking_bw_hz) {
                return Err(HaojError::JitterOutOfBounds {
                    index,
                    field: "notch_tracking_bw_hz",
                    value: node.notch_tracking_bw_hz,
                });
            }

            sum_supp += u64::from(node.harmonic_jitter_suppression_ppm);
            sum_strehl += u64::from(node.pointing_strehl_retention_ppm);
            sum_margin += u64::from(node.gimbal_isolation_margin_db_x100);
            sum_coh += u64::from(node.feedforward_phase_coherence_ppm);
            sum_jit += u64::from(node.residual_wheel_jitter_nrad);
            sum_bw += u64::from(node.notch_tracking_bw_hz);
        }

        let count = nodes.len() as u64;
        Ok(HaojValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_harmonic_jitter_suppression_ppm: (sum_supp / count) as u32,
            mean_pointing_strehl_retention_ppm: (sum_strehl / count) as u32,
            mean_gimbal_isolation_margin_db_x100: (sum_margin / count) as u32,
            mean_feedforward_phase_coherence_ppm: (sum_coh / count) as u32,
            mean_residual_wheel_jitter_nrad: (sum_jit / count) as u32,
            mean_notch_tracking_bw_hz: (sum_bw / count) as u32,
            jitter_merkle_root: derive_merkle_root_haoj(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaojDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaojValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaojDescriptor, HaojError> {
        if execution_latency_ns > MAX_HAOJ_LATENCY_NS {
            return Err(HaojError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOJ_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haoj(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_harmonic_jitter_suppression_ppm,
                batch.mean_pointing_strehl_retention_ppm,
                batch.mean_gimbal_isolation_margin_db_x100,
                batch.mean_feedforward_phase_coherence_ppm,
                batch.mean_residual_wheel_jitter_nrad,
                batch.mean_notch_tracking_bw_hz,
            ],
            execution_latency_ns,
            &batch.jitter_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haoj(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.jitter_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaojDescriptor {
            magic: HAOJ_MAGIC,
            version: HAOJ_WIRE_VERSION,
            flags: HAOJ_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_harmonic_jitter_suppression_ppm: batch.mean_harmonic_jitter_suppression_ppm,
            mean_pointing_strehl_retention_ppm: batch.mean_pointing_strehl_retention_ppm,
            mean_gimbal_isolation_margin_db_x100: batch.mean_gimbal_isolation_margin_db_x100,
            mean_feedforward_phase_coherence_ppm: batch.mean_feedforward_phase_coherence_ppm,
            mean_residual_wheel_jitter_nrad: batch.mean_residual_wheel_jitter_nrad,
            mean_notch_tracking_bw_hz: batch.mean_notch_tracking_bw_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            jitter_merkle_root: batch.jitter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haoj_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaojDescriptor,
        nodes: &[HaojReactionWheelNode],
    ) -> Result<[u8; HAOJ_DESCRIPTOR_BYTES], HaojError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaojError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaojDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaojReactionWheelNode],
        execution_latency_ns: u64,
    ) -> Result<(HaojDescriptor, [u8; HAOJ_DESCRIPTOR_BYTES]), HaojError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a reaction-wheel jitter optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haoj_node(index: u32, epoch: u32) -> HaojReactionWheelNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOJNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaojReactionWheelNode {
        terminal_node_id: index + 1,
        harmonic_jitter_suppression_ppm: 998_380 + (index * 19 + epoch * 7) % 1_440,
        pointing_strehl_retention_ppm: 997_780 + (index * 23 + epoch * 9) % 1_960,
        gimbal_isolation_margin_db_x100: 3_820 + (index * 53 + epoch * 17) % 1_840,
        feedforward_phase_coherence_ppm: 996_900 + (index * 21 + epoch * 11) % 2_800,
        residual_wheel_jitter_nrad: 55 + (index * 29 + epoch * 13) % 520,
        notch_tracking_bw_hz: 320 + (index * 47 + epoch * 23) % 2_100,
        jitter_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaojReactionWheelJitterEngine {
        HaojReactionWheelJitterEngine::new(
            blake3_hash(b"HAOJ-UNIT-MAC-KEY"),
            blake3_hash(b"HAOJ-UNIT-TX-HGEI"),
            blake3_hash(b"HAOJ-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haoj_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaojDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF,
            PROFILE_COUPLED_SADA_FLEX_DAMPING,
            PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaojReactionWheelNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haoj_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOJ_LATENCY_NS
            } else {
                210_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 376 HAOJ latch must succeed");
            assert_eq!(desc.magic, HAOJ_MAGIC);
            assert_eq!(desc.version, HAOJ_WIRE_VERSION);
            assert_eq!(desc.flags, HAOJ_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaojDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haoj_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haoj_node(0, 1)]),
            Err(HaojError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[]),
            Err(HaojError::EmptyJitterNodeSet)
        ));

        let mut low_supp = vec![make_test_haoj_node(0, 1), make_test_haoj_node(1, 1)];
        low_supp[1].harmonic_jitter_suppression_ppm = MIN_HAOJ_HARMONIC_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_COUPLED_SADA_FLEX_DAMPING, 1, &low_supp, 150_000),
            Err(HaojError::ThresholdBelowMinimum {
                index: 1,
                field: "harmonic_jitter_suppression_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haoj_node(0, 1)];
        low_margin[0].gimbal_isolation_margin_db_x100 = MIN_HAOJ_ISOLATION_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP,
                1,
                &low_margin,
                150_000
            ),
            Err(HaojError::ThresholdBelowMinimum {
                field: "gimbal_isolation_margin_db_x100",
                ..
            })
        ));

        let mut high_jit = vec![make_test_haoj_node(0, 1)];
        high_jit[0].residual_wheel_jitter_nrad = 1_401;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP, 1, &high_jit, 150_000),
            Err(HaojError::JitterOutOfBounds {
                field: "residual_wheel_jitter_nrad",
                ..
            })
        ));

        let good = vec![make_test_haoj_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF,
                1,
                &good,
                MAX_HAOJ_LATENCY_NS + 1
            ),
            Err(HaojError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaojDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaojError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haoj_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haoj_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haoj(&single),
            derive_merkle_root_haoj(&single)
        );
        let five: Vec<HaojReactionWheelNode> =
            (0..5).map(|idx| make_test_haoj_node(idx, 3)).collect();
        let eight: Vec<HaojReactionWheelNode> =
            (0..8).map(|idx| make_test_haoj_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haoj(&five);
        let r8 = derive_merkle_root_haoj(&eight);
        assert_ne!(r5, derive_merkle_root_haoj(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haoj(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haoj(&[]),
            blake3_hash(b"HAOJ-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haoj_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haoj_node(0, 1);
        n.harmonic_jitter_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "harmonic_jitter_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_haoj_node(0, 1);
        n.pointing_strehl_retention_ppm = MIN_HAOJ_STREHL_RETENTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaojError::ThresholdBelowMinimum {
                field: "pointing_strehl_retention_ppm",
                ..
            })
        ));
        n.pointing_strehl_retention_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "pointing_strehl_retention_ppm",
                ..
            })
        ));

        let mut n = make_test_haoj_node(0, 1);
        n.gimbal_isolation_margin_db_x100 = 7_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "gimbal_isolation_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haoj_node(0, 1);
        n.feedforward_phase_coherence_ppm = MIN_HAOJ_FEEDFORWARD_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaojError::ThresholdBelowMinimum {
                field: "feedforward_phase_coherence_ppm",
                ..
            })
        ));
        n.feedforward_phase_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "feedforward_phase_coherence_ppm",
                ..
            })
        ));

        let mut n = make_test_haoj_node(0, 1);
        n.residual_wheel_jitter_nrad = 14;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "residual_wheel_jitter_nrad",
                ..
            })
        ));

        let mut n = make_test_haoj_node(0, 1);
        n.notch_tracking_bw_hz = 49;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaojError::JitterOutOfBounds {
                field: "notch_tracking_bw_hz",
                ..
            })
        ));
        n.notch_tracking_bw_hz = 4_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ADAPTIVE_HARMONIC_NOTCH_FF, 1, &[n]),
            Err(HaojError::JitterOutOfBounds {
                field: "notch_tracking_bw_hz",
                ..
            })
        ));

        let nodes = vec![make_test_haoj_node(0, 1), make_test_haoj_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_COUPLED_SADA_FLEX_DAMPING, 1, &nodes, 225_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOJ");
        assert_eq!(wire[4], HAOJ_WIRE_VERSION);
        assert_eq!(wire[5], HAOJ_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_COUPLED_SADA_FLEX_DAMPING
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
        assert_eq!(&wire[112..144], &desc.jitter_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaojDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haoj_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaojReactionWheelNode {
            terminal_node_id: 1,
            harmonic_jitter_suppression_ppm: MIN_HAOJ_HARMONIC_SUPPRESSION_PPM,
            pointing_strehl_retention_ppm: MIN_HAOJ_STREHL_RETENTION_PPM,
            gimbal_isolation_margin_db_x100: MIN_HAOJ_ISOLATION_MARGIN_DB_X100,
            feedforward_phase_coherence_ppm: MIN_HAOJ_FEEDFORWARD_COHERENCE_PPM,
            residual_wheel_jitter_nrad: 15,
            notch_tracking_bw_hz: 50,
            jitter_telemetry_digest: blake3_hash(b"MIN-JITTER"),
        };
        let max_node = HaojReactionWheelNode {
            terminal_node_id: 2,
            harmonic_jitter_suppression_ppm: 1_000_000,
            pointing_strehl_retention_ppm: 1_000_000,
            gimbal_isolation_margin_db_x100: 7_000,
            feedforward_phase_coherence_ppm: 1_000_000,
            residual_wheel_jitter_nrad: 1_400,
            notch_tracking_bw_hz: 4_800,
            jitter_telemetry_digest: blake3_hash(b"MAX-JITTER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_CRYOCOOLER_COMBAT_SERVO_LOOP,
                1,
                &[min_node, max_node],
                MAX_HAOJ_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_harmonic_jitter_suppression_ppm, 998_000);
        assert_eq!(desc.mean_pointing_strehl_retention_ppm, 997_500);
        assert_eq!(desc.mean_gimbal_isolation_margin_db_x100, 4_925);
        assert_eq!(desc.mean_feedforward_phase_coherence_ppm, 997_000);
        assert_eq!(desc.mean_residual_wheel_jitter_nrad, 707);
        assert_eq!(desc.mean_notch_tracking_bw_hz, 2_425);
        assert_eq!(desc.execution_latency_ns, MAX_HAOJ_LATENCY_NS);
    }
}
