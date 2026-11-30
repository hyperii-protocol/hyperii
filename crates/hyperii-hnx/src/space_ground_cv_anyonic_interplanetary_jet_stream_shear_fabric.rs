#![forbid(unsafe_code)]

//! Stage 382 (`HAOM`): Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable
//! Topological Anyonic Inter-Planetary Autonomous Jet-Stream Wind-Shear & Taylor
//! Frozen-Flow Optical Phase Compensation Mesh Fabric (`ADR-613`, `CONF-364`,
//! Chapter 366).
//!
//! Enforces frozen-flow wavefront prediction fidelity, Greenwood phase-locking,
//! tropopause turbulence link margins, adaptive servo-lag immunity, jet-stream wind
//! speed and Greenwood frequency bounds, and `< 10.00 ms` SLO gates over canonical
//! 240-byte wire frames authenticated with keyed BLAKE3 MACs under
//! `HYPERII-V3-HAOM-JET-STREAM-SHEAR-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 382 (`HAOM`).
pub const HAOM_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x4D];
/// Wire protocol version for Stage 382 descriptors.
pub const HAOM_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaomDescriptor`].
pub const HAOM_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 382 descriptors.
pub const HAOM_FLAG_FROZEN_FLOW_PREDICTED: u8 = 0x01;
pub const HAOM_FLAG_SHEAR_SLOPE_COMPENSATED: u8 = 0x02;
pub const HAOM_FLAG_GREENWOOD_FREQ_LOCKED: u8 = 0x04;
pub const HAOM_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOM_DEFAULT_FLAGS: u8 = HAOM_FLAG_FROZEN_FLOW_PREDICTED
    | HAOM_FLAG_SHEAR_SLOPE_COMPENSATED
    | HAOM_FLAG_GREENWOOD_FREQ_LOCKED
    | HAOM_FLAG_PQ_AUTHENTICATED;

/// Supported jet-stream wind-shear & Taylor frozen-flow compensation profiles.
pub const PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR: u16 = 0x0201;
pub const PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD: u16 = 0x0202;
pub const PROFILE_DUAL_LAYER_BOILING_COHERENCE: u16 = 0x0203;

/// Maximum permitted jet-stream wind-shear fabric execution latency (10.00 ms).
pub const MAX_HAOM_LATENCY_NS: u64 = 10_000_000;
/// Minimum required frozen-flow prediction fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOM_SHEAR_PREDICTION_FIDELITY_PPM: u32 = 995_000;
/// Minimum required Greenwood phase-lock coherence (0.996000 = 996,000 ppm).
pub const MIN_HAOM_GREENWOOD_PHASE_LOCK_PPM: u32 = 996_000;
/// Minimum required turbulence-compensated link margin (30.00 dB = 3,000 x100).
pub const MIN_HAOM_TURBULENCE_MARGIN_DB_X100: u32 = 3_000;
/// Minimum required AO servo-lag immunity (0.994000 = 994,000 ppm).
pub const MIN_HAOM_SERVO_LAG_IMMUNITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 382 keyed MACs.
pub const HAOM_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOM-JET-STREAM-SHEAR-V1";

/// Error variants surfaced by Stage 382 jet-stream wind-shear compensation engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaomError {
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
    EmptyShearNodeSet,
    ShearOutOfBounds {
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

impl fmt::Display for HaomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOM descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOM magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOM wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAOM flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown HAOM profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "HAOM non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyShearNodeSet => {
                write!(f, "HAOM jet-stream shear node slice must not be empty")
            }
            Self::ShearOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "HAOM shear node {index} field `{field}` out of bounds: {value}"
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
                    "HAOM shear node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOM latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOM jet-stream shear Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOM telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOM latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOM keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for HaomError {}

/// Single jet-stream wind-shear & Taylor frozen-flow optical relay telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaomJetStreamShearNode {
    pub terminal_node_id: u32,
    pub shear_prediction_fidelity_ppm: u32,
    pub greenwood_phase_lock_ppm: u32,
    pub turbulence_margin_db_x100: u32,
    pub servo_lag_immunity_ppm: u32,
    pub jet_stream_velocity_dm_s: u32,
    pub greenwood_frequency_hz: u32,
    pub shear_telemetry_digest: [u8; 32],
}

impl HaomJetStreamShearNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOMLEAF");
        buf[8..12].copy_from_slice(&self.terminal_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.shear_prediction_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.greenwood_phase_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.turbulence_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.servo_lag_immunity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.jet_stream_velocity_dm_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.greenwood_frequency_hz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.shear_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 382 (`HAOM`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaomDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_shear_prediction_fidelity_ppm: u32,
    pub mean_greenwood_phase_lock_ppm: u32,
    pub mean_turbulence_margin_db_x100: u32,
    pub mean_servo_lag_immunity_ppm: u32,
    pub mean_jet_stream_velocity_dm_s: u32,
    pub mean_greenwood_frequency_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub shear_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaomDescriptor>() == HAOM_DESCRIPTOR_BYTES);

/// Validated jet-stream wind-shear batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaomValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_shear_prediction_fidelity_ppm: u32,
    pub mean_greenwood_phase_lock_ppm: u32,
    pub mean_turbulence_margin_db_x100: u32,
    pub mean_servo_lag_immunity_ppm: u32,
    pub mean_jet_stream_velocity_dm_s: u32,
    pub mean_greenwood_frequency_hz: u32,
    pub shear_merkle_root: [u8; 32],
}

/// Validates whether a Stage 382 jet-stream wind-shear profile identifier is supported.
#[must_use]
pub const fn is_valid_haom_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR
            | PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD
            | PROFILE_DUAL_LAYER_BOILING_COHERENCE
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over shear nodes.
#[must_use]
pub fn derive_merkle_root_haom(nodes: &[HaomJetStreamShearNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOM-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(HaomJetStreamShearNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOM");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over jet-stream shear means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haom(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    shear_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOM-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(shear_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haom(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    shear_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOM-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(shear_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOM_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haom_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOM_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haom_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaomError> {
    if value > max_allowed {
        return Err(HaomError::ShearOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaomError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HaomDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOM_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOM_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_shear_prediction_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_greenwood_phase_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_turbulence_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_servo_lag_immunity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_jet_stream_velocity_dm_s.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_greenwood_frequency_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.shear_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HaomError> {
        if bytes.len() != HAOM_DESCRIPTOR_BYTES {
            return Err(HaomError::InvalidLength {
                expected: HAOM_DESCRIPTOR_BYTES,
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
        let mean_shear_prediction_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_greenwood_phase_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_turbulence_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_servo_lag_immunity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_jet_stream_velocity_dm_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_greenwood_frequency_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut shear_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        shear_merkle_root.copy_from_slice(&bytes[112..144]);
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
            mean_shear_prediction_fidelity_ppm,
            mean_greenwood_phase_lock_ppm,
            mean_turbulence_margin_db_x100,
            mean_servo_lag_immunity_ppm,
            mean_jet_stream_velocity_dm_s,
            mean_greenwood_frequency_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            shear_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 382 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaomJetStreamShearNode]>,
    ) -> Result<Self, HaomError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAOM_MAGIC {
            return Err(HaomError::InvalidMagic(desc.magic));
        }
        if desc.version != HAOM_WIRE_VERSION {
            return Err(HaomError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAOM_DEFAULT_FLAGS {
            return Err(HaomError::InvalidFlags(desc.flags));
        }
        if !is_valid_haom_profile(desc.profile_id) {
            return Err(HaomError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(HaomError::EmptyShearNodeSet);
        }
        if desc.execution_latency_ns > MAX_HAOM_LATENCY_NS {
            return Err(HaomError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAOM_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(HaomError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_haom(nodes);
            if desc.shear_merkle_root != expected_merkle {
                return Err(HaomError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haom(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_shear_prediction_fidelity_ppm,
                desc.mean_greenwood_phase_lock_ppm,
                desc.mean_turbulence_margin_db_x100,
                desc.mean_servo_lag_immunity_ppm,
                desc.mean_jet_stream_velocity_dm_s,
                desc.mean_greenwood_frequency_hz,
            ],
            desc.execution_latency_ns,
            &desc.shear_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaomError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haom(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.shear_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaomError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haom_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaomError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 382 Jet-Stream Wind-Shear Compensation Fabric.
#[derive(Debug, Clone)]
pub struct HaomJetStreamShearEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaomJetStreamShearEngine {
    /// Initializes a new jet-stream shear engine with genesis root `HAOM-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOM-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, shear bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaomJetStreamShearNode],
    ) -> Result<HaomValidatedBatch, HaomError> {
        if !is_valid_haom_profile(profile_id) {
            return Err(HaomError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaomError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaomError::EmptyShearNodeSet);
        }

        let mut sum_pred: u64 = 0;
        let mut sum_green: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_servo: u64 = 0;
        let mut sum_vel: u64 = 0;
        let mut sum_freq: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haom_min_bound(
                index,
                "shear_prediction_fidelity_ppm",
                node.shear_prediction_fidelity_ppm,
                MIN_HAOM_SHEAR_PREDICTION_FIDELITY_PPM,
                1_000_000,
            )?;
            check_haom_min_bound(
                index,
                "greenwood_phase_lock_ppm",
                node.greenwood_phase_lock_ppm,
                MIN_HAOM_GREENWOOD_PHASE_LOCK_PPM,
                1_000_000,
            )?;
            check_haom_min_bound(
                index,
                "turbulence_margin_db_x100",
                node.turbulence_margin_db_x100,
                MIN_HAOM_TURBULENCE_MARGIN_DB_X100,
                7_300,
            )?;
            check_haom_min_bound(
                index,
                "servo_lag_immunity_ppm",
                node.servo_lag_immunity_ppm,
                MIN_HAOM_SERVO_LAG_IMMUNITY_PPM,
                1_000_000,
            )?;
            if !(20..=1_350).contains(&node.jet_stream_velocity_dm_s) {
                return Err(HaomError::ShearOutOfBounds {
                    index,
                    field: "jet_stream_velocity_dm_s",
                    value: node.jet_stream_velocity_dm_s,
                });
            }
            if !(15..=2_800).contains(&node.greenwood_frequency_hz) {
                return Err(HaomError::ShearOutOfBounds {
                    index,
                    field: "greenwood_frequency_hz",
                    value: node.greenwood_frequency_hz,
                });
            }

            sum_pred += u64::from(node.shear_prediction_fidelity_ppm);
            sum_green += u64::from(node.greenwood_phase_lock_ppm);
            sum_margin += u64::from(node.turbulence_margin_db_x100);
            sum_servo += u64::from(node.servo_lag_immunity_ppm);
            sum_vel += u64::from(node.jet_stream_velocity_dm_s);
            sum_freq += u64::from(node.greenwood_frequency_hz);
        }

        let count = nodes.len() as u64;
        Ok(HaomValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_shear_prediction_fidelity_ppm: (sum_pred / count) as u32,
            mean_greenwood_phase_lock_ppm: (sum_green / count) as u32,
            mean_turbulence_margin_db_x100: (sum_margin / count) as u32,
            mean_servo_lag_immunity_ppm: (sum_servo / count) as u32,
            mean_jet_stream_velocity_dm_s: (sum_vel / count) as u32,
            mean_greenwood_frequency_hz: (sum_freq / count) as u32,
            shear_merkle_root: derive_merkle_root_haom(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HaomDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaomValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaomDescriptor, HaomError> {
        if execution_latency_ns > MAX_HAOM_LATENCY_NS {
            return Err(HaomError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOM_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haom(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_shear_prediction_fidelity_ppm,
                batch.mean_greenwood_phase_lock_ppm,
                batch.mean_turbulence_margin_db_x100,
                batch.mean_servo_lag_immunity_ppm,
                batch.mean_jet_stream_velocity_dm_s,
                batch.mean_greenwood_frequency_hz,
            ],
            execution_latency_ns,
            &batch.shear_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haom(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.shear_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaomDescriptor {
            magic: HAOM_MAGIC,
            version: HAOM_WIRE_VERSION,
            flags: HAOM_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_shear_prediction_fidelity_ppm: batch.mean_shear_prediction_fidelity_ppm,
            mean_greenwood_phase_lock_ppm: batch.mean_greenwood_phase_lock_ppm,
            mean_turbulence_margin_db_x100: batch.mean_turbulence_margin_db_x100,
            mean_servo_lag_immunity_ppm: batch.mean_servo_lag_immunity_ppm,
            mean_jet_stream_velocity_dm_s: batch.mean_jet_stream_velocity_dm_s,
            mean_greenwood_frequency_hz: batch.mean_greenwood_frequency_hz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            shear_merkle_root: batch.shear_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haom_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HaomDescriptor,
        nodes: &[HaomJetStreamShearNode],
    ) -> Result<[u8; HAOM_DESCRIPTOR_BYTES], HaomError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HaomError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HaomDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[HaomJetStreamShearNode],
        execution_latency_ns: u64,
    ) -> Result<(HaomDescriptor, [u8; HAOM_DESCRIPTOR_BYTES]), HaomError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a jet-stream wind-shear optical node for tests and CLI sweeps.
#[must_use]
pub fn make_test_haom_node(index: u32, epoch: u32) -> HaomJetStreamShearNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAOMNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HaomJetStreamShearNode {
        terminal_node_id: index + 1,
        shear_prediction_fidelity_ppm: 997_810 + (index * 23 + epoch * 9) % 1_940,
        greenwood_phase_lock_ppm: 998_450 + (index * 19 + epoch * 7) % 1_380,
        turbulence_margin_db_x100: 3_960 + (index * 53 + epoch * 17) % 1_900,
        servo_lag_immunity_ppm: 996_930 + (index * 21 + epoch * 11) % 2_770,
        jet_stream_velocity_dm_s: 260 + (index * 47 + epoch * 19) % 580,
        greenwood_frequency_hz: 65 + (index * 31 + epoch * 13) % 620,
        shear_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaomJetStreamShearEngine {
        HaomJetStreamShearEngine::new(
            blake3_hash(b"HAOM-UNIT-MAC-KEY"),
            blake3_hash(b"HAOM-UNIT-TX-HGEI"),
            blake3_hash(b"HAOM-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haom_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HaomDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR,
            PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD,
            PROFILE_DUAL_LAYER_BOILING_COHERENCE,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaomJetStreamShearNode> = (0..(3 + step as u32))
                .map(|idx| make_test_haom_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAOM_LATENCY_NS
            } else {
                210_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 382 HAOM latch must succeed");
            assert_eq!(desc.magic, HAOM_MAGIC);
            assert_eq!(desc.version, HAOM_WIRE_VERSION);
            assert_eq!(desc.flags, HAOM_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HaomDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn haom_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_haom_node(0, 1)]),
            Err(HaomError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[]),
            Err(HaomError::EmptyShearNodeSet)
        ));

        let mut low_pred = vec![make_test_haom_node(0, 1), make_test_haom_node(1, 1)];
        low_pred[1].shear_prediction_fidelity_ppm = MIN_HAOM_SHEAR_PREDICTION_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD, 1, &low_pred, 150_000),
            Err(HaomError::ThresholdBelowMinimum {
                index: 1,
                field: "shear_prediction_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_haom_node(0, 1)];
        low_margin[0].turbulence_margin_db_x100 = MIN_HAOM_TURBULENCE_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_LAYER_BOILING_COHERENCE,
                1,
                &low_margin,
                150_000
            ),
            Err(HaomError::ThresholdBelowMinimum {
                field: "turbulence_margin_db_x100",
                ..
            })
        ));

        let mut high_vel = vec![make_test_haom_node(0, 1)];
        high_vel[0].jet_stream_velocity_dm_s = 1_351;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_DUAL_LAYER_BOILING_COHERENCE, 1, &high_vel, 150_000),
            Err(HaomError::ShearOutOfBounds {
                field: "jet_stream_velocity_dm_s",
                ..
            })
        ));

        let good = vec![make_test_haom_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR,
                1,
                &good,
                MAX_HAOM_LATENCY_NS + 1
            ),
            Err(HaomError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HaomDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HaomError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn haom_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_haom_node(0, 3)];
        assert_eq!(
            derive_merkle_root_haom(&single),
            derive_merkle_root_haom(&single)
        );
        let five: Vec<HaomJetStreamShearNode> =
            (0..5).map(|idx| make_test_haom_node(idx, 3)).collect();
        let eight: Vec<HaomJetStreamShearNode> =
            (0..8).map(|idx| make_test_haom_node(idx, 3)).collect();
        let r5 = derive_merkle_root_haom(&five);
        let r8 = derive_merkle_root_haom(&eight);
        assert_ne!(r5, derive_merkle_root_haom(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_haom(&reversed), r5);
        assert_eq!(
            derive_merkle_root_haom(&[]),
            blake3_hash(b"HAOM-EMPTY-MERKLE")
        );
    }

    #[test]
    fn haom_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_haom_node(0, 1);
        n.shear_prediction_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "shear_prediction_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_haom_node(0, 1);
        n.greenwood_phase_lock_ppm = MIN_HAOM_GREENWOOD_PHASE_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaomError::ThresholdBelowMinimum {
                field: "greenwood_phase_lock_ppm",
                ..
            })
        ));
        n.greenwood_phase_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "greenwood_phase_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_haom_node(0, 1);
        n.turbulence_margin_db_x100 = 7_301;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "turbulence_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_haom_node(0, 1);
        n.servo_lag_immunity_ppm = MIN_HAOM_SERVO_LAG_IMMUNITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaomError::ThresholdBelowMinimum {
                field: "servo_lag_immunity_ppm",
                ..
            })
        ));
        n.servo_lag_immunity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "servo_lag_immunity_ppm",
                ..
            })
        ));

        let mut n = make_test_haom_node(0, 1);
        n.jet_stream_velocity_dm_s = 19;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "jet_stream_velocity_dm_s",
                ..
            })
        ));

        let mut n = make_test_haom_node(0, 1);
        n.greenwood_frequency_hz = 14;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HaomError::ShearOutOfBounds {
                field: "greenwood_frequency_hz",
                ..
            })
        ));
        n.greenwood_frequency_hz = 2_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_TAYLOR_FROZEN_FLOW_PREDICTOR, 1, &[n]),
            Err(HaomError::ShearOutOfBounds {
                field: "greenwood_frequency_hz",
                ..
            })
        ));

        let nodes = vec![make_test_haom_node(0, 1), make_test_haom_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD, 1, &nodes, 215_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HAOM");
        assert_eq!(wire[4], HAOM_WIRE_VERSION);
        assert_eq!(wire[5], HAOM_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_TROPOPAUSE_SHEAR_FEEDFORWARD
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
            215_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.shear_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HaomDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn haom_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HaomJetStreamShearNode {
            terminal_node_id: 1,
            shear_prediction_fidelity_ppm: MIN_HAOM_SHEAR_PREDICTION_FIDELITY_PPM,
            greenwood_phase_lock_ppm: MIN_HAOM_GREENWOOD_PHASE_LOCK_PPM,
            turbulence_margin_db_x100: MIN_HAOM_TURBULENCE_MARGIN_DB_X100,
            servo_lag_immunity_ppm: MIN_HAOM_SERVO_LAG_IMMUNITY_PPM,
            jet_stream_velocity_dm_s: 20,
            greenwood_frequency_hz: 15,
            shear_telemetry_digest: blake3_hash(b"MIN-SHEAR"),
        };
        let max_node = HaomJetStreamShearNode {
            terminal_node_id: 2,
            shear_prediction_fidelity_ppm: 1_000_000,
            greenwood_phase_lock_ppm: 1_000_000,
            turbulence_margin_db_x100: 7_300,
            servo_lag_immunity_ppm: 1_000_000,
            jet_stream_velocity_dm_s: 1_350,
            greenwood_frequency_hz: 2_800,
            shear_telemetry_digest: blake3_hash(b"MAX-SHEAR"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_DUAL_LAYER_BOILING_COHERENCE,
                1,
                &[min_node, max_node],
                MAX_HAOM_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_shear_prediction_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_greenwood_phase_lock_ppm, 998_000);
        assert_eq!(desc.mean_turbulence_margin_db_x100, 5_150);
        assert_eq!(desc.mean_servo_lag_immunity_ppm, 997_000);
        assert_eq!(desc.mean_jet_stream_velocity_dm_s, 685);
        assert_eq!(desc.mean_greenwood_frequency_hz, 1_407);
        assert_eq!(desc.execution_latency_ns, MAX_HAOM_LATENCY_NS);
    }
}
