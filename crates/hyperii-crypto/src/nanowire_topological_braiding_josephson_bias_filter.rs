#![forbid(unsafe_code)]

//! Stage 327 (`SNJB` — ADR-558 / CONF-309 / Chapter 311):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Josephson Flux-Bias Line Low-Pass Filtering & Sub-Kelvin Coax
//! Thermalization Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic bias-filter nodes, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`SNJB`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-SNJB-JOSEPHSON-BIAS-FILTER-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 327 (`SNJB`).
pub const SNJB_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4A, 0x42];
/// Wire protocol version for Stage 327 descriptors.
pub const SNJB_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnjbDescriptor`].
pub const SNJB_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 327 descriptors.
pub const SNJB_FLAG_COAX_THERMALIZED: u8 = 0x01;
pub const SNJB_FLAG_BIAS_LOWPASS_LOCKED: u8 = 0x02;
pub const SNJB_FLAG_JOHNSON_NOISE_SUPPRESSED: u8 = 0x04;
pub const SNJB_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNJB_DEFAULT_FLAGS: u8 = SNJB_FLAG_COAX_THERMALIZED
    | SNJB_FLAG_BIAS_LOWPASS_LOCKED
    | SNJB_FLAG_JOHNSON_NOISE_SUPPRESSED
    | SNJB_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic Josephson flux-bias filter & sub-kelvin coax thermalization profiles.
pub const PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE: u16 = 0x0101;
pub const PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER: u16 = 0x0102;
pub const PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS: u16 = 0x0103;

/// Maximum permitted cryo bias-filter execution latency (10.00 ms).
pub const MAX_SNJB_LATENCY_NS: u64 = 10_000_000;
/// Minimum required IR/microwave photon attenuation (40.00 dB = 4,000 x100).
pub const MIN_SNJB_IR_ATTENUATION_DB_X100: u32 = 4_000;
/// Minimum required DC flux-bias stability (0.995000 = 995,000 ppm).
pub const MIN_SNJB_BIAS_STABILITY_PPM: u32 = 995_000;
/// Minimum required Johnson-Nyquist thermal noise suppression (0.994000 = 994,000 ppm).
pub const MIN_SNJB_JOHNSON_SUPPRESSION_PPM: u32 = 994_000;
/// Minimum required return ground-loop isolation margin (32.00 dB = 3,200 x100).
pub const MIN_SNJB_GROUND_ISOLATION_DB_X100: u32 = 3_200;

/// Cryptographic domain separation string for Stage 327 keyed MACs.
pub const SNJB_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNJB-JOSEPHSON-BIAS-FILTER-V1";

/// Error variants surfaced by Stage 327 cryo bias-filter synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnjbError {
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
    EmptyBiasFilterNodeSet,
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

impl fmt::Display for SnjbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNJB byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNJB magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNJB wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNJB header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNJB filter profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNJB epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyBiasFilterNodeSet => write!(f, "empty SNJB bias-filter node set"),
            Self::NodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNJB node {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNJB node {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNJB latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNJB Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "SNJB telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "SNJB post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "SNJB keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for SnjbError {}

/// Per-node cryogenic Josephson flux-bias filter & coax thermalization telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnjbBiasFilterNode {
    pub node_id: u32,
    pub ir_photon_attenuation_db_x100: u32,
    pub flux_bias_stability_ppm: u32,
    pub johnson_noise_suppression_ppm: u32,
    pub ground_loop_isolation_db_x100: u32,
    pub lowpass_cutoff_freq_mhz: u32,
    pub thermalized_stage_temp_mk: u32,
    pub bias_filter_calibration_digest: [u8; 32],
}

impl SnjbBiasFilterNode {
    /// Deterministic BLAKE3 leaf hash representing this cryo bias-filter node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNJBLEAF");
        buf[8..12].copy_from_slice(&self.node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.ir_photon_attenuation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.flux_bias_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.johnson_noise_suppression_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ground_loop_isolation_db_x100.to_le_bytes());
        buf[28..32].copy_from_slice(&self.lowpass_cutoff_freq_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.thermalized_stage_temp_mk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.bias_filter_calibration_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 327 (`SNJB`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnjbDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_ir_photon_attenuation_db_x100: u32,
    pub mean_flux_bias_stability_ppm: u32,
    pub mean_johnson_noise_suppression_ppm: u32,
    pub mean_ground_loop_isolation_db_x100: u32,
    pub mean_lowpass_cutoff_freq_mhz: u32,
    pub mean_thermalized_stage_temp_mk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub filter_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnjbDescriptor>() == SNJB_DESCRIPTOR_BYTES);

/// Validated cryo bias-filter batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnjbValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_ir_photon_attenuation_db_x100: u32,
    pub mean_flux_bias_stability_ppm: u32,
    pub mean_johnson_noise_suppression_ppm: u32,
    pub mean_ground_loop_isolation_db_x100: u32,
    pub mean_lowpass_cutoff_freq_mhz: u32,
    pub mean_thermalized_stage_temp_mk: u32,
    pub filter_merkle_root: [u8; 32],
}

/// Validates whether a Stage 327 bias-filter profile identifier is supported.
#[must_use]
pub const fn is_valid_snjb_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE
            | PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER
            | PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over bias-filter nodes.
#[must_use]
pub fn derive_merkle_root_snjb(nodes: &[SnjbBiasFilterNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNJB-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnjbBiasFilterNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"SNJBNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated filter metrics.
#[must_use]
pub fn derive_telemetry_digest_snjb(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    filter_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"SNJB-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_nodes_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(filter_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 327 epochs.
#[must_use]
pub fn derive_post_state_root_snjb(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    filter_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"SNJB-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(filter_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 327 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_snjb_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(SNJB_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(SNJB_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl SnjbDescriptor {
    /// Serializes the Stage 327 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNJB_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNJB_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_ir_photon_attenuation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_flux_bias_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_johnson_noise_suppression_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ground_loop_isolation_db_x100.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_lowpass_cutoff_freq_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_thermalized_stage_temp_mk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.filter_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnjbError> {
        if bytes.len() != SNJB_DESCRIPTOR_BYTES {
            return Err(SnjbError::InvalidLength {
                expected: SNJB_DESCRIPTOR_BYTES,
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
        let mean_ir_photon_attenuation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_flux_bias_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_johnson_noise_suppression_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ground_loop_isolation_db_x100 =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_lowpass_cutoff_freq_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_thermalized_stage_temp_mk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut filter_merkle_root = [0u8; 32];
        filter_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_ir_photon_attenuation_db_x100,
            mean_flux_bias_stability_ppm,
            mean_johnson_noise_suppression_ppm,
            mean_ground_loop_isolation_db_x100,
            mean_lowpass_cutoff_freq_mhz,
            mean_thermalized_stage_temp_mk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            filter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 327 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnjbBiasFilterNode]>,
    ) -> Result<Self, SnjbError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNJB_MAGIC {
            return Err(SnjbError::InvalidMagic(desc.magic));
        }
        if desc.version != SNJB_WIRE_VERSION {
            return Err(SnjbError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNJB_DEFAULT_FLAGS {
            return Err(SnjbError::InvalidFlags(desc.flags));
        }
        if !is_valid_snjb_profile(desc.profile_id) {
            return Err(SnjbError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_nodes_count == 0 {
            return Err(SnjbError::EmptyBiasFilterNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNJB_LATENCY_NS {
            return Err(SnjbError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNJB_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_nodes_count as usize {
                return Err(SnjbError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snjb(nodes);
            if desc.filter_merkle_root != expected_merkle {
                return Err(SnjbError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snjb(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_ir_photon_attenuation_db_x100,
                desc.mean_flux_bias_stability_ppm,
                desc.mean_johnson_noise_suppression_ppm,
                desc.mean_ground_loop_isolation_db_x100,
                desc.mean_lowpass_cutoff_freq_mhz,
                desc.mean_thermalized_stage_temp_mk,
            ],
            desc.execution_latency_ns,
            &desc.filter_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnjbError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snjb(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.filter_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnjbError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snjb_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnjbError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 327 (`SNJB`).
#[derive(Debug, Clone)]
pub struct SnjbJosephsonBiasFilterEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl SnjbJosephsonBiasFilterEngine {
    /// Creates a new Stage 327 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"SNJB-GENESIS");
        init_buf[12..44].copy_from_slice(&tx_master_hgei);
        init_buf[44..76].copy_from_slice(&rx_target_hgei);
        Self {
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
            last_epoch: 0,
            last_state_root: blake3_hash(&init_buf),
            total_latched_operations: 0,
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

    /// Step 1: Validate profile, monotonic epoch, and cryogenic bias-filter safety thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnjbBiasFilterNode],
    ) -> Result<SnjbValidatedBatch, SnjbError> {
        if !is_valid_snjb_profile(profile_id) {
            return Err(SnjbError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnjbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnjbError::EmptyBiasFilterNodeSet);
        }

        let mut sum_ir: u64 = 0;
        let mut sum_bias: u64 = 0;
        let mut sum_johnson: u64 = 0;
        let mut sum_ground: u64 = 0;
        let mut sum_cutoff: u64 = 0;
        let mut sum_temp: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snjb_bound(
                index,
                "ir_photon_attenuation_db_x100",
                node.ir_photon_attenuation_db_x100,
                MIN_SNJB_IR_ATTENUATION_DB_X100,
                9_000,
            )?;
            check_snjb_bound(
                index,
                "flux_bias_stability_ppm",
                node.flux_bias_stability_ppm,
                MIN_SNJB_BIAS_STABILITY_PPM,
                1_000_000,
            )?;
            check_snjb_bound(
                index,
                "johnson_noise_suppression_ppm",
                node.johnson_noise_suppression_ppm,
                MIN_SNJB_JOHNSON_SUPPRESSION_PPM,
                1_000_000,
            )?;
            check_snjb_bound(
                index,
                "ground_loop_isolation_db_x100",
                node.ground_loop_isolation_db_x100,
                MIN_SNJB_GROUND_ISOLATION_DB_X100,
                7_000,
            )?;
            if !(10..=2_500).contains(&node.lowpass_cutoff_freq_mhz) {
                return Err(SnjbError::NodeOutOfBounds {
                    index,
                    field: "lowpass_cutoff_freq_mhz",
                    value: node.lowpass_cutoff_freq_mhz,
                });
            }
            if !(5..=120).contains(&node.thermalized_stage_temp_mk) {
                return Err(SnjbError::NodeOutOfBounds {
                    index,
                    field: "thermalized_stage_temp_mk",
                    value: node.thermalized_stage_temp_mk,
                });
            }

            sum_ir += u64::from(node.ir_photon_attenuation_db_x100);
            sum_bias += u64::from(node.flux_bias_stability_ppm);
            sum_johnson += u64::from(node.johnson_noise_suppression_ppm);
            sum_ground += u64::from(node.ground_loop_isolation_db_x100);
            sum_cutoff += u64::from(node.lowpass_cutoff_freq_mhz);
            sum_temp += u64::from(node.thermalized_stage_temp_mk);
        }

        let count = nodes.len() as u64;
        Ok(SnjbValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count: nodes.len() as u32,
            mean_ir_photon_attenuation_db_x100: (sum_ir / count) as u32,
            mean_flux_bias_stability_ppm: (sum_bias / count) as u32,
            mean_johnson_noise_suppression_ppm: (sum_johnson / count) as u32,
            mean_ground_loop_isolation_db_x100: (sum_ground / count) as u32,
            mean_lowpass_cutoff_freq_mhz: (sum_cutoff / count) as u32,
            mean_thermalized_stage_temp_mk: (sum_temp / count) as u32,
            filter_merkle_root: derive_merkle_root_snjb(nodes),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnjbValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnjbDescriptor, SnjbError> {
        if execution_latency_ns > MAX_SNJB_LATENCY_NS {
            return Err(SnjbError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNJB_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snjb(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_ir_photon_attenuation_db_x100,
                batch.mean_flux_bias_stability_ppm,
                batch.mean_johnson_noise_suppression_ppm,
                batch.mean_ground_loop_isolation_db_x100,
                batch.mean_lowpass_cutoff_freq_mhz,
                batch.mean_thermalized_stage_temp_mk,
            ],
            execution_latency_ns,
            &batch.filter_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snjb(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.filter_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnjbDescriptor {
            magic: SNJB_MAGIC,
            version: SNJB_WIRE_VERSION,
            flags: SNJB_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_ir_photon_attenuation_db_x100: batch.mean_ir_photon_attenuation_db_x100,
            mean_flux_bias_stability_ppm: batch.mean_flux_bias_stability_ppm,
            mean_johnson_noise_suppression_ppm: batch.mean_johnson_noise_suppression_ppm,
            mean_ground_loop_isolation_db_x100: batch.mean_ground_loop_isolation_db_x100,
            mean_lowpass_cutoff_freq_mhz: batch.mean_lowpass_cutoff_freq_mhz,
            mean_thermalized_stage_temp_mk: batch.mean_thermalized_stage_temp_mk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            filter_merkle_root: batch.filter_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snjb_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnjbDescriptor,
        nodes: &[SnjbBiasFilterNode],
    ) -> Result<[u8; SNJB_DESCRIPTOR_BYTES], SnjbError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnjbError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnjbDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations = self.total_latched_operations.saturating_add(1);
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnjbBiasFilterNode],
        execution_latency_ns: u64,
    ) -> Result<(SnjbDescriptor, [u8; SNJB_DESCRIPTOR_BYTES]), SnjbError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

fn check_snjb_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), SnjbError> {
    if value < minimum {
        return Err(SnjbError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(SnjbError::NodeOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 327 cryogenic bias-filter node fixture for tests and CLI certification.
#[must_use]
pub fn make_test_snjb_node(index: u32, epoch: u32) -> SnjbBiasFilterNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNJBNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnjbBiasFilterNode {
        node_id: 20_000 + index,
        ir_photon_attenuation_db_x100: 5_200 + (index % 8) * 180,
        flux_bias_stability_ppm: 997_400 + (index % 5) * 400,
        johnson_noise_suppression_ppm: 996_800 + (index % 6) * 350,
        ground_loop_isolation_db_x100: 4_100 + (index % 7) * 210,
        lowpass_cutoff_freq_mhz: 180 + (index % 6) * 95,
        thermalized_stage_temp_mk: 12 + (index % 5) * 4,
        bias_filter_calibration_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnjbJosephsonBiasFilterEngine {
        SnjbJosephsonBiasFilterEngine::new(
            blake3_hash(b"SNJB-UNIT-MAC-KEY"),
            blake3_hash(b"SNJB-UNIT-TX-HGEI"),
            blake3_hash(b"SNJB-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snjb_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
            PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER,
            PROFILE_GROUND_LOOP_ISOLATED_DC_BIAS_BUS,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnjbBiasFilterNode> =
                (0..4).map(|idx| make_test_snjb_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 240_000)
                .expect("SNJB lifecycle must succeed");
            assert_eq!(desc.magic, SNJB_MAGIC);
            assert_eq!(desc.version, SNJB_WIRE_VERSION);
            assert_eq!(desc.flags, SNJB_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_SNJB_LATENCY_NS);

            let verified =
                SnjbDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("SNJB verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn snjb_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snjb_node(0, 1)]),
            Err(SnjbError::UnknownProfile(0xAAAA))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &[]),
            Err(SnjbError::EmptyBiasFilterNodeSet)
        );

        let mut low_ir = vec![make_test_snjb_node(0, 1), make_test_snjb_node(1, 1)];
        low_ir[1].ir_photon_attenuation_db_x100 = MIN_SNJB_IR_ATTENUATION_DB_X100 - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &low_ir),
            Err(SnjbError::ThresholdBelowMinimum {
                index: 1,
                field: "ir_photon_attenuation_db_x100",
                value: MIN_SNJB_IR_ATTENUATION_DB_X100 - 1,
                minimum: MIN_SNJB_IR_ATTENUATION_DB_X100,
            })
        );

        let mut bad_cutoff = vec![make_test_snjb_node(0, 1)];
        bad_cutoff[0].lowpass_cutoff_freq_mhz = 2_501;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &bad_cutoff),
            Err(SnjbError::NodeOutOfBounds {
                index: 0,
                field: "lowpass_cutoff_freq_mhz",
                value: 2_501,
            })
        );

        let good = vec![make_test_snjb_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_SNJB_LATENCY_NS + 1),
            Err(SnjbError::LatencySloExceeded {
                latency_ns: MAX_SNJB_LATENCY_NS + 1,
                max_ns: MAX_SNJB_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 2, &good, 190_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 2, &good, 190_000),
            Err(SnjbError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn snjb_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_snjb(&[]),
            blake3_hash(b"SNJB-EMPTY-MERKLE")
        );
        let single = vec![make_test_snjb_node(0, 3)];
        let single_root = derive_merkle_root_snjb(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<SnjbBiasFilterNode> = (0..5).map(|idx| make_test_snjb_node(idx, 3)).collect();
        let even: Vec<SnjbBiasFilterNode> = (0..8).map(|idx| make_test_snjb_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_snjb(&odd);
        let r_odd_2 = derive_merkle_root_snjb(&odd);
        let r_even = derive_merkle_root_snjb(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_snjb_node(0, 3), make_test_snjb_node(1, 3)];
        let r_orig = derive_merkle_root_snjb(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_snjb(&swapped));
    }

    #[test]
    fn snjb_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snjb_node(0, 1);
        n.ir_photon_attenuation_db_x100 = 9_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &[n]),
            Err(SnjbError::NodeOutOfBounds {
                field: "ir_photon_attenuation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snjb_node(0, 1);
        n.flux_bias_stability_ppm = MIN_SNJB_BIAS_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::ThresholdBelowMinimum {
                field: "flux_bias_stability_ppm",
                ..
            })
        ));
        n.flux_bias_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::NodeOutOfBounds {
                field: "flux_bias_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_snjb_node(0, 1);
        n.johnson_noise_suppression_ppm = MIN_SNJB_JOHNSON_SUPPRESSION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::ThresholdBelowMinimum {
                field: "johnson_noise_suppression_ppm",
                ..
            })
        ));
        n.johnson_noise_suppression_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::NodeOutOfBounds {
                field: "johnson_noise_suppression_ppm",
                ..
            })
        ));

        let mut n = make_test_snjb_node(0, 1);
        n.ground_loop_isolation_db_x100 = MIN_SNJB_GROUND_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::ThresholdBelowMinimum {
                field: "ground_loop_isolation_db_x100",
                ..
            })
        ));
        n.ground_loop_isolation_db_x100 = 7_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::NodeOutOfBounds {
                field: "ground_loop_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snjb_node(0, 1);
        n.lowpass_cutoff_freq_mhz = 9;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE, 1, &[n]),
            Err(SnjbError::NodeOutOfBounds {
                field: "lowpass_cutoff_freq_mhz",
                ..
            })
        ));

        let mut n = make_test_snjb_node(0, 1);
        n.thermalized_stage_temp_mk = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::NodeOutOfBounds {
                field: "thermalized_stage_temp_mk",
                ..
            })
        ));
        n.thermalized_stage_temp_mk = 121;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SUBKELVIN_COAX_ATTENUATOR_STAGE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjbError::NodeOutOfBounds {
                field: "thermalized_stage_temp_mk",
                ..
            })
        ));

        let nodes = vec![make_test_snjb_node(0, 1), make_test_snjb_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER,
                1,
                &nodes,
                215_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNJB");
        assert_eq!(wire[4], SNJB_WIRE_VERSION);
        assert_eq!(wire[5], SNJB_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_JOSEPHSON_FLUX_BIAS_ECCOSORB_FILTER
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
        assert_eq!(&wire[112..144], &desc.filter_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnjbDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }
}
