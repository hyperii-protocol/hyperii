#![forbid(unsafe_code)]

//! Stage 353 (`SNJX`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Josephson Parametric Converter & Cryo-Mixer Guard Engine
//! (`ADR-584`, `CONF-335`, Chapter 337).
//!
//! Enforces parametric three/four-wave mixing efficiency, quadrature phase balance,
//! pump-tone leakage isolation, quantum-limited added noise margin, idler detuning bounds,
//! and `< 10.00 ms` execution latency SLOs over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNJX-JOSEPHSON-MIXER-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 353 (`SNJX`).
pub const SNJX_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4A, 0x58];
/// Wire protocol version for Stage 353 descriptors.
pub const SNJX_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnjxDescriptor`].
pub const SNJX_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 353 descriptors.
pub const SNJX_FLAG_MIXER_CONVERSION_LOCKED: u8 = 0x01;
pub const SNJX_FLAG_PUMP_ISOLATION_GUARDED: u8 = 0x02;
pub const SNJX_FLAG_CRYO_QUADRATURE_BALANCED: u8 = 0x04;
pub const SNJX_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNJX_DEFAULT_FLAGS: u8 = SNJX_FLAG_MIXER_CONVERSION_LOCKED
    | SNJX_FLAG_PUMP_ISOLATION_GUARDED
    | SNJX_FLAG_CRYO_QUADRATURE_BALANCED
    | SNJX_FLAG_PQ_AUTHENTICATED;

/// Supported Josephson parametric converter & cryo-mixer guard profiles.
pub const PROFILE_JPC_HYBRID_RING_CONVERTER: u16 = 0x0101;
pub const PROFILE_FOUR_WAVE_SNAIL_MIXER: u16 = 0x0102;
pub const PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER: u16 = 0x0103;

/// Maximum permitted Josephson mixer guard execution latency (10.00 ms).
pub const MAX_SNJX_LATENCY_NS: u64 = 10_000_000;
/// Minimum required parametric conversion efficiency (0.995000 = 995,000 ppm).
pub const MIN_SNJX_CONVERSION_EFFICIENCY_PPM: u32 = 995_000;
/// Minimum required quadrature phase balance (0.996000 = 996,000 ppm).
pub const MIN_SNJX_QUADRATURE_BALANCE_PPM: u32 = 996_000;
/// Minimum required pump-tone leakage suppression (35.00 dB = 3,500 x100).
pub const MIN_SNJX_PUMP_SUPPRESSION_DB_X100: u32 = 3_500;
/// Minimum required quantum-limited noise margin (0.994000 = 994,000 ppm).
pub const MIN_SNJX_QUANTUM_NOISE_MARGIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 353 keyed MACs.
pub const SNJX_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNJX-JOSEPHSON-MIXER-V1";

/// Error variants surfaced by Stage 353 Josephson parametric converter & mixer guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnjxError {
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
    EmptyMixerNodeSet,
    MixerOutOfBounds {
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

impl fmt::Display for SnjxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNJX descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNJX magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNJX wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNJX flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNJX profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNJX non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyMixerNodeSet => write!(f, "SNJX mixer node slice must not be empty"),
            Self::MixerOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNJX mixer node {index} field `{field}` out of bounds: {value}"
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
                    "SNJX mixer node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNJX latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNJX mixer Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNJX telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNJX latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNJX keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnjxError {}

/// Single cryogenic Josephson parametric converter & mixer guard telemetry node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnjxMixerGuardNode {
    pub mixer_node_id: u32,
    pub parametric_conversion_efficiency_ppm: u32,
    pub quadrature_phase_balance_ppm: u32,
    pub pump_leakage_suppression_db_x100: u32,
    pub quantum_limited_added_noise_ppm: u32,
    pub idler_detuning_mhz: u32,
    pub cryo_mixer_bandwidth_mhz: u32,
    pub mixer_telemetry_digest: [u8; 32],
}

impl SnjxMixerGuardNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNJXLEAF");
        buf[8..12].copy_from_slice(&self.mixer_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.parametric_conversion_efficiency_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.quadrature_phase_balance_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.pump_leakage_suppression_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.quantum_limited_added_noise_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.idler_detuning_mhz.to_le_bytes());
        buf[32..36].copy_from_slice(&self.cryo_mixer_bandwidth_mhz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.mixer_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 353 (`SNJX`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnjxDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_mixers_count: u32,
    pub mean_parametric_conversion_efficiency_ppm: u32,
    pub mean_quadrature_phase_balance_ppm: u32,
    pub mean_pump_leakage_suppression_db_x100: u32,
    pub mean_quantum_limited_added_noise_ppm: u32,
    pub mean_idler_detuning_mhz: u32,
    pub mean_cryo_mixer_bandwidth_mhz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub mixer_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnjxDescriptor>() == SNJX_DESCRIPTOR_BYTES);

/// Validated Josephson parametric mixer batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnjxValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_mixers_count: u32,
    pub mean_parametric_conversion_efficiency_ppm: u32,
    pub mean_quadrature_phase_balance_ppm: u32,
    pub mean_pump_leakage_suppression_db_x100: u32,
    pub mean_quantum_limited_added_noise_ppm: u32,
    pub mean_idler_detuning_mhz: u32,
    pub mean_cryo_mixer_bandwidth_mhz: u32,
    pub mixer_merkle_root: [u8; 32],
}

/// Validates whether a Stage 353 Josephson mixer profile identifier is supported.
#[must_use]
pub const fn is_valid_snjx_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_JPC_HYBRID_RING_CONVERTER
            | PROFILE_FOUR_WAVE_SNAIL_MIXER
            | PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over mixer nodes.
#[must_use]
pub fn derive_merkle_root_snjx(nodes: &[SnjxMixerGuardNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNJX-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(SnjxMixerGuardNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNJX");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over mixer means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snjx(
    profile_id: u16,
    epoch: u32,
    evaluated_mixers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    mixer_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNJX-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_mixers_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(mixer_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snjx(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    mixer_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNJX-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(mixer_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNJX_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snjx_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNJX_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snjx_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnjxError> {
    if value > max_allowed {
        return Err(SnjxError::MixerOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnjxError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnjxDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNJX_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNJX_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_mixers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_parametric_conversion_efficiency_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_quadrature_phase_balance_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_pump_leakage_suppression_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quantum_limited_added_noise_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_idler_detuning_mhz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cryo_mixer_bandwidth_mhz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.mixer_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnjxError> {
        if bytes.len() != SNJX_DESCRIPTOR_BYTES {
            return Err(SnjxError::InvalidLength {
                expected: SNJX_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_mixers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_parametric_conversion_efficiency_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_quadrature_phase_balance_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_pump_leakage_suppression_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_quantum_limited_added_noise_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_idler_detuning_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_cryo_mixer_bandwidth_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut mixer_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        mixer_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_mixers_count,
            mean_parametric_conversion_efficiency_ppm,
            mean_quadrature_phase_balance_ppm,
            mean_pump_leakage_suppression_db_x100,
            mean_quantum_limited_added_noise_ppm,
            mean_idler_detuning_mhz,
            mean_cryo_mixer_bandwidth_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            mixer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 353 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnjxMixerGuardNode]>,
    ) -> Result<Self, SnjxError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNJX_MAGIC {
            return Err(SnjxError::InvalidMagic(desc.magic));
        }
        if desc.version != SNJX_WIRE_VERSION {
            return Err(SnjxError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNJX_DEFAULT_FLAGS {
            return Err(SnjxError::InvalidFlags(desc.flags));
        }
        if !is_valid_snjx_profile(desc.profile_id) {
            return Err(SnjxError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_mixers_count == 0 {
            return Err(SnjxError::EmptyMixerNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNJX_LATENCY_NS {
            return Err(SnjxError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNJX_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_mixers_count as usize {
                return Err(SnjxError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snjx(nodes);
            if desc.mixer_merkle_root != expected_merkle {
                return Err(SnjxError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snjx(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_mixers_count,
            [
                desc.mean_parametric_conversion_efficiency_ppm,
                desc.mean_quadrature_phase_balance_ppm,
                desc.mean_pump_leakage_suppression_db_x100,
                desc.mean_quantum_limited_added_noise_ppm,
                desc.mean_idler_detuning_mhz,
                desc.mean_cryo_mixer_bandwidth_mhz,
            ],
            desc.execution_latency_ns,
            &desc.mixer_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnjxError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snjx(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.mixer_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnjxError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snjx_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnjxError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 353 Josephson Parametric Converter & Mixer Guard.
#[derive(Debug, Clone)]
pub struct SnjxMixerGuardEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnjxMixerGuardEngine {
    /// Initializes a new Josephson mixer guard engine with genesis root `SNJX-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNJX-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, mixer bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnjxMixerGuardNode],
    ) -> Result<SnjxValidatedBatch, SnjxError> {
        if !is_valid_snjx_profile(profile_id) {
            return Err(SnjxError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnjxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnjxError::EmptyMixerNodeSet);
        }

        let mut sum_eff: u64 = 0;
        let mut sum_bal: u64 = 0;
        let mut sum_pump: u64 = 0;
        let mut sum_noise: u64 = 0;
        let mut sum_idler: u64 = 0;
        let mut sum_bw: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snjx_min_bound(
                index,
                "parametric_conversion_efficiency_ppm",
                node.parametric_conversion_efficiency_ppm,
                MIN_SNJX_CONVERSION_EFFICIENCY_PPM,
                1_000_000,
            )?;
            check_snjx_min_bound(
                index,
                "quadrature_phase_balance_ppm",
                node.quadrature_phase_balance_ppm,
                MIN_SNJX_QUADRATURE_BALANCE_PPM,
                1_000_000,
            )?;
            check_snjx_min_bound(
                index,
                "pump_leakage_suppression_db_x100",
                node.pump_leakage_suppression_db_x100,
                MIN_SNJX_PUMP_SUPPRESSION_DB_X100,
                6_500,
            )?;
            check_snjx_min_bound(
                index,
                "quantum_limited_added_noise_ppm",
                node.quantum_limited_added_noise_ppm,
                MIN_SNJX_QUANTUM_NOISE_MARGIN_PPM,
                1_000_000,
            )?;
            if !(20..=3_200).contains(&node.idler_detuning_mhz) {
                return Err(SnjxError::MixerOutOfBounds {
                    index,
                    field: "idler_detuning_mhz",
                    value: node.idler_detuning_mhz,
                });
            }
            if !(40..=4_500).contains(&node.cryo_mixer_bandwidth_mhz) {
                return Err(SnjxError::MixerOutOfBounds {
                    index,
                    field: "cryo_mixer_bandwidth_mhz",
                    value: node.cryo_mixer_bandwidth_mhz,
                });
            }

            sum_eff += u64::from(node.parametric_conversion_efficiency_ppm);
            sum_bal += u64::from(node.quadrature_phase_balance_ppm);
            sum_pump += u64::from(node.pump_leakage_suppression_db_x100);
            sum_noise += u64::from(node.quantum_limited_added_noise_ppm);
            sum_idler += u64::from(node.idler_detuning_mhz);
            sum_bw += u64::from(node.cryo_mixer_bandwidth_mhz);
        }

        let count = nodes.len() as u64;
        Ok(SnjxValidatedBatch {
            profile_id,
            epoch,
            evaluated_mixers_count: nodes.len() as u32,
            mean_parametric_conversion_efficiency_ppm: (sum_eff / count) as u32,
            mean_quadrature_phase_balance_ppm: (sum_bal / count) as u32,
            mean_pump_leakage_suppression_db_x100: (sum_pump / count) as u32,
            mean_quantum_limited_added_noise_ppm: (sum_noise / count) as u32,
            mean_idler_detuning_mhz: (sum_idler / count) as u32,
            mean_cryo_mixer_bandwidth_mhz: (sum_bw / count) as u32,
            mixer_merkle_root: derive_merkle_root_snjx(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnjxDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnjxValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnjxDescriptor, SnjxError> {
        if execution_latency_ns > MAX_SNJX_LATENCY_NS {
            return Err(SnjxError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNJX_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snjx(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_mixers_count,
            [
                batch.mean_parametric_conversion_efficiency_ppm,
                batch.mean_quadrature_phase_balance_ppm,
                batch.mean_pump_leakage_suppression_db_x100,
                batch.mean_quantum_limited_added_noise_ppm,
                batch.mean_idler_detuning_mhz,
                batch.mean_cryo_mixer_bandwidth_mhz,
            ],
            execution_latency_ns,
            &batch.mixer_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snjx(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.mixer_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnjxDescriptor {
            magic: SNJX_MAGIC,
            version: SNJX_WIRE_VERSION,
            flags: SNJX_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_mixers_count: batch.evaluated_mixers_count,
            mean_parametric_conversion_efficiency_ppm: batch
                .mean_parametric_conversion_efficiency_ppm,
            mean_quadrature_phase_balance_ppm: batch.mean_quadrature_phase_balance_ppm,
            mean_pump_leakage_suppression_db_x100: batch.mean_pump_leakage_suppression_db_x100,
            mean_quantum_limited_added_noise_ppm: batch.mean_quantum_limited_added_noise_ppm,
            mean_idler_detuning_mhz: batch.mean_idler_detuning_mhz,
            mean_cryo_mixer_bandwidth_mhz: batch.mean_cryo_mixer_bandwidth_mhz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            mixer_merkle_root: batch.mixer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snjx_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnjxDescriptor,
        nodes: &[SnjxMixerGuardNode],
    ) -> Result<[u8; SNJX_DESCRIPTOR_BYTES], SnjxError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnjxError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnjxDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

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
        nodes: &[SnjxMixerGuardNode],
        execution_latency_ns: u64,
    ) -> Result<(SnjxDescriptor, [u8; SNJX_DESCRIPTOR_BYTES]), SnjxError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a Josephson mixer node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snjx_node(index: u32, epoch: u32) -> SnjxMixerGuardNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNJXNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnjxMixerGuardNode {
        mixer_node_id: index + 1,
        parametric_conversion_efficiency_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        quadrature_phase_balance_ppm: 998_250 + (index * 17 + epoch * 5) % 1_600,
        pump_leakage_suppression_db_x100: 4_140 + (index * 49 + epoch * 21) % 1_450,
        quantum_limited_added_noise_ppm: 996_800 + (index * 23 + epoch * 11) % 2_900,
        idler_detuning_mhz: 280 + (index * 95 + epoch * 35) % 1_650,
        cryo_mixer_bandwidth_mhz: 640 + (index * 110 + epoch * 40) % 2_100,
        mixer_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnjxMixerGuardEngine {
        SnjxMixerGuardEngine::new(
            blake3_hash(b"SNJX-UNIT-MAC-KEY"),
            blake3_hash(b"SNJX-UNIT-TX-HGEI"),
            blake3_hash(b"SNJX-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snjx_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnjxDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_JPC_HYBRID_RING_CONVERTER,
            PROFILE_FOUR_WAVE_SNAIL_MIXER,
            PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnjxMixerGuardNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snjx_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNJX_LATENCY_NS
            } else {
                225_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 353 SNJX latch must succeed");
            assert_eq!(desc.magic, SNJX_MAGIC);
            assert_eq!(desc.version, SNJX_WIRE_VERSION);
            assert_eq!(desc.flags, SNJX_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnjxDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snjx_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snjx_node(0, 1)]),
            Err(SnjxError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[]),
            Err(SnjxError::EmptyMixerNodeSet)
        ));

        let mut low_eff = vec![make_test_snjx_node(0, 1), make_test_snjx_node(1, 1)];
        low_eff[1].parametric_conversion_efficiency_ppm = MIN_SNJX_CONVERSION_EFFICIENCY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FOUR_WAVE_SNAIL_MIXER, 1, &low_eff, 140_000),
            Err(SnjxError::ThresholdBelowMinimum {
                index: 1,
                field: "parametric_conversion_efficiency_ppm",
                ..
            })
        ));

        let mut low_pump = vec![make_test_snjx_node(0, 1)];
        low_pump[0].pump_leakage_suppression_db_x100 = MIN_SNJX_PUMP_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER,
                1,
                &low_pump,
                140_000
            ),
            Err(SnjxError::ThresholdBelowMinimum {
                field: "pump_leakage_suppression_db_x100",
                ..
            })
        ));

        let mut high_bw = vec![make_test_snjx_node(0, 1)];
        high_bw[0].cryo_mixer_bandwidth_mhz = 4_501;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER, 1, &high_bw, 140_000),
            Err(SnjxError::MixerOutOfBounds {
                field: "cryo_mixer_bandwidth_mhz",
                ..
            })
        ));

        let good = vec![make_test_snjx_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_JPC_HYBRID_RING_CONVERTER,
                1,
                &good,
                MAX_SNJX_LATENCY_NS + 1
            ),
            Err(SnjxError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnjxDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnjxError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snjx_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snjx_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snjx(&single),
            derive_merkle_root_snjx(&single)
        );
        let five: Vec<SnjxMixerGuardNode> = (0..5).map(|idx| make_test_snjx_node(idx, 3)).collect();
        let eight: Vec<SnjxMixerGuardNode> =
            (0..8).map(|idx| make_test_snjx_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snjx(&five);
        let r8 = derive_merkle_root_snjx(&eight);
        assert_ne!(r5, derive_merkle_root_snjx(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snjx(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snjx(&[]),
            blake3_hash(b"SNJX-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snjx_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snjx_node(0, 1);
        n.parametric_conversion_efficiency_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "parametric_conversion_efficiency_ppm",
                ..
            })
        ));

        let mut n = make_test_snjx_node(0, 1);
        n.quadrature_phase_balance_ppm = MIN_SNJX_QUADRATURE_BALANCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JPC_HYBRID_RING_CONVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjxError::ThresholdBelowMinimum {
                field: "quadrature_phase_balance_ppm",
                ..
            })
        ));
        n.quadrature_phase_balance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "quadrature_phase_balance_ppm",
                ..
            })
        ));

        let mut n = make_test_snjx_node(0, 1);
        n.pump_leakage_suppression_db_x100 = 6_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "pump_leakage_suppression_db_x100",
                ..
            })
        ));

        let mut n = make_test_snjx_node(0, 1);
        n.quantum_limited_added_noise_ppm = MIN_SNJX_QUANTUM_NOISE_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JPC_HYBRID_RING_CONVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjxError::ThresholdBelowMinimum {
                field: "quantum_limited_added_noise_ppm",
                ..
            })
        ));
        n.quantum_limited_added_noise_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "quantum_limited_added_noise_ppm",
                ..
            })
        ));

        let mut n = make_test_snjx_node(0, 1);
        n.idler_detuning_mhz = 19;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JPC_HYBRID_RING_CONVERTER,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnjxError::MixerOutOfBounds {
                field: "idler_detuning_mhz",
                ..
            })
        ));
        n.idler_detuning_mhz = 3_201;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "idler_detuning_mhz",
                ..
            })
        ));

        let mut n = make_test_snjx_node(0, 1);
        n.cryo_mixer_bandwidth_mhz = 39;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JPC_HYBRID_RING_CONVERTER, 1, &[n]),
            Err(SnjxError::MixerOutOfBounds {
                field: "cryo_mixer_bandwidth_mhz",
                ..
            })
        ));

        let nodes = vec![make_test_snjx_node(0, 1), make_test_snjx_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_FOUR_WAVE_SNAIL_MIXER, 1, &nodes, 240_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNJX");
        assert_eq!(wire[4], SNJX_WIRE_VERSION);
        assert_eq!(wire[5], SNJX_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_FOUR_WAVE_SNAIL_MIXER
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
            240_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.mixer_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnjxDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snjx_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnjxMixerGuardNode {
            mixer_node_id: 1,
            parametric_conversion_efficiency_ppm: MIN_SNJX_CONVERSION_EFFICIENCY_PPM,
            quadrature_phase_balance_ppm: MIN_SNJX_QUADRATURE_BALANCE_PPM,
            pump_leakage_suppression_db_x100: MIN_SNJX_PUMP_SUPPRESSION_DB_X100,
            quantum_limited_added_noise_ppm: MIN_SNJX_QUANTUM_NOISE_MARGIN_PPM,
            idler_detuning_mhz: 20,
            cryo_mixer_bandwidth_mhz: 40,
            mixer_telemetry_digest: blake3_hash(b"MIN-MIXER-NODE"),
        };
        let max_node = SnjxMixerGuardNode {
            mixer_node_id: 2,
            parametric_conversion_efficiency_ppm: 1_000_000,
            quadrature_phase_balance_ppm: 1_000_000,
            pump_leakage_suppression_db_x100: 6_500,
            quantum_limited_added_noise_ppm: 1_000_000,
            idler_detuning_mhz: 3_200,
            cryo_mixer_bandwidth_mhz: 4_500,
            mixer_telemetry_digest: blake3_hash(b"MAX-MIXER-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_FLUX_PUMPED_DIFFERENTIAL_MIXER,
                1,
                &[min_node, max_node],
                MAX_SNJX_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_parametric_conversion_efficiency_ppm, 997_500);
        assert_eq!(desc.mean_quadrature_phase_balance_ppm, 998_000);
        assert_eq!(desc.mean_pump_leakage_suppression_db_x100, 5_000);
        assert_eq!(desc.mean_quantum_limited_added_noise_ppm, 997_000);
        assert_eq!(desc.mean_idler_detuning_mhz, 1_610);
        assert_eq!(desc.mean_cryo_mixer_bandwidth_mhz, 2_270);
        assert_eq!(desc.execution_latency_ns, MAX_SNJX_LATENCY_NS);
    }
}
