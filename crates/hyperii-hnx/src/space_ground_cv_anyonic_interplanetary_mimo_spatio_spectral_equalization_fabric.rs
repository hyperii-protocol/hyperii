#![forbid(unsafe_code)]

//! Stage 304 (`HAMY` — ADR-535 / CONF-286 / Chapter 288):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Adaptive MIMO Spatio-Spectral Equalization & Mode-Dependent Loss
//! Compensation Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across adaptive optical MIMO channels, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HAMY`), keyed BLAKE3 authentication
//! bound to `HYPERII-V3-HAMY-MIMO-SPATIO-SPECTRAL-EQUALIZATION-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 304 (`HAMY`).
pub const HAMY_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x59];
/// Wire protocol version for Stage 304 descriptors.
pub const HAMY_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HamyDescriptor`].
pub const HAMY_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 304 descriptors.
pub const HAMY_FLAG_MIMO_CONVERGED: u8 = 0x01;
pub const HAMY_FLAG_MDL_COMPENSATED: u8 = 0x02;
pub const HAMY_FLAG_SPECTRAL_ALIGNED: u8 = 0x04;
pub const HAMY_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAMY_DEFAULT_FLAGS: u8 = HAMY_FLAG_MIMO_CONVERGED
    | HAMY_FLAG_MDL_COMPENSATED
    | HAMY_FLAG_SPECTRAL_ALIGNED
    | HAMY_FLAG_PQ_AUTHENTICATED;

/// Supported adaptive MIMO spatio-spectral equalization profiles.
pub const PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER: u16 = 0x0201;
pub const PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR: u16 = 0x0202;
pub const PROFILE_SPATIO_SPECTRAL_MMSE_FILTER: u16 = 0x0203;

/// Maximum permitted equalization execution latency (10.00 ms).
pub const MAX_HAMY_LATENCY_NS: u64 = 10_000_000;
/// Minimum required modal crosstalk suppression (20.00 dB = 2,000 x100).
pub const MIN_HAMY_XTALK_SUPPRESSION_DB_X100: u32 = 2_000;
/// Minimum required mode-dependent loss equalization margin (8.00 dB = 800 x100).
pub const MIN_HAMY_MDL_MARGIN_DB_X100: u32 = 800;
/// Minimum required OAM spatial mode purity (0.985000 = 985,000 ppm).
pub const MIN_HAMY_OAM_PURITY_PPM: u32 = 985_000;

/// Cryptographic domain separation string for Stage 304 keyed MACs.
pub const HAMY_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMY-MIMO-SPATIO-SPECTRAL-EQUALIZATION-V1";

/// Error variants surfaced by Stage 304 equalization, serialization, and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamyError {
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
    EmptyEqualizerChannelSet,
    ChannelNodeOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    EqualizationBelowThreshold {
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

impl fmt::Display for HamyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAMY byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HAMY magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAMY wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HAMY flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HAMY equalizer profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAMY epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyEqualizerChannelSet => {
                write!(f, "HAMY equalizer channel set cannot be empty")
            }
            Self::ChannelNodeOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAMY channel[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::EqualizationBelowThreshold {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAMY channel[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAMY execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAMY equalizer Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAMY telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAMY latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAMY keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HamyError {}

/// Per-channel adaptive MIMO spatio-spectral & mode-dependent loss telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HamyEqualizerChannelNode {
    pub channel_id: u32,
    pub modal_crosstalk_suppression_db_x100: u32,
    pub mdl_equalization_margin_db_x100: u32,
    pub tap_convergence_residual_ppm: u32,
    pub oam_channel_purity_ppm: u32,
    pub dispersion_slope_compensation_ppm: u32,
    pub equalized_constellation_evm_db_x100: u32,
    pub channel_response_digest: [u8; 32],
}

impl HamyEqualizerChannelNode {
    /// Deterministic BLAKE3 leaf hash representing this MIMO equalizer channel.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAMYLEAF");
        buf[8..12].copy_from_slice(&self.channel_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.modal_crosstalk_suppression_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mdl_equalization_margin_db_x100.to_le_bytes());
        buf[20..24].copy_from_slice(&self.tap_convergence_residual_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.oam_channel_purity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.dispersion_slope_compensation_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.equalized_constellation_evm_db_x100.to_le_bytes());
        buf[36..68].copy_from_slice(&self.channel_response_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 304 (`HAMY`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamyDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channels_count: u32,
    pub mean_modal_crosstalk_suppression_db_x100: u32,
    pub mean_mdl_equalization_margin_db_x100: u32,
    pub mean_tap_convergence_residual_ppm: u32,
    pub mean_oam_channel_purity_ppm: u32,
    pub mean_dispersion_slope_compensation_ppm: u32,
    pub mean_equalized_constellation_evm_db_x100: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub equalizer_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamyDescriptor>() == HAMY_DESCRIPTOR_BYTES);

/// Validated equalization batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HamyValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channels_count: u32,
    pub mean_modal_crosstalk_suppression_db_x100: u32,
    pub mean_mdl_equalization_margin_db_x100: u32,
    pub mean_tap_convergence_residual_ppm: u32,
    pub mean_oam_channel_purity_ppm: u32,
    pub mean_dispersion_slope_compensation_ppm: u32,
    pub mean_equalized_constellation_evm_db_x100: u32,
    pub equalizer_merkle_root: [u8; 32],
}

/// Validates whether a MIMO equalization profile identifier is supported.
#[must_use]
pub const fn is_valid_hamy_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER
            | PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR
            | PROFILE_SPATIO_SPECTRAL_MMSE_FILTER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over channel leaves.
#[must_use]
pub fn derive_merkle_root_hamy(channels: &[HamyEqualizerChannelNode]) -> [u8; 32] {
    if channels.is_empty() {
        return blake3_hash(b"HAMY-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = channels
        .iter()
        .map(HamyEqualizerChannelNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAMY");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over MIMO equalization means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hamy(
    profile_id: u16,
    epoch: u32,
    evaluated_channels_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    equalizer_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAMY-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_channels_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(equalizer_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hamy(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    equalizer_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAMY-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(equalizer_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAMY_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hamy_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HAMY_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HAMY_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

impl HamyDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAMY_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAMY_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_channels_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_modal_crosstalk_suppression_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_mdl_equalization_margin_db_x100.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_tap_convergence_residual_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_oam_channel_purity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_dispersion_slope_compensation_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_equalized_constellation_evm_db_x100.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.equalizer_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HamyError> {
        if bytes.len() != HAMY_DESCRIPTOR_BYTES {
            return Err(HamyError::InvalidLength {
                expected: HAMY_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_modal_crosstalk_suppression_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_mdl_equalization_margin_db_x100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_tap_convergence_residual_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_oam_channel_purity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_dispersion_slope_compensation_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_equalized_constellation_evm_db_x100 =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut equalizer_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        equalizer_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_channels_count,
            mean_modal_crosstalk_suppression_db_x100,
            mean_mdl_equalization_margin_db_x100,
            mean_tap_convergence_residual_ppm,
            mean_oam_channel_purity_ppm,
            mean_dispersion_slope_compensation_ppm,
            mean_equalized_constellation_evm_db_x100,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            equalizer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 304 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_channels: Option<&[HamyEqualizerChannelNode]>,
    ) -> Result<Self, HamyError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HAMY_MAGIC {
            return Err(HamyError::InvalidMagic(desc.magic));
        }
        if desc.version != HAMY_WIRE_VERSION {
            return Err(HamyError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HAMY_DEFAULT_FLAGS {
            return Err(HamyError::InvalidFlags(desc.flags));
        }
        if !is_valid_hamy_profile(desc.profile_id) {
            return Err(HamyError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_channels_count == 0 {
            return Err(HamyError::EmptyEqualizerChannelSet);
        }
        if desc.execution_latency_ns > MAX_HAMY_LATENCY_NS {
            return Err(HamyError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HAMY_LATENCY_NS,
            });
        }

        if let Some(channels) = expected_channels {
            if channels.len() != desc.evaluated_channels_count as usize {
                return Err(HamyError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hamy(channels);
            if desc.equalizer_merkle_root != expected_merkle {
                return Err(HamyError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hamy(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_channels_count,
            [
                desc.mean_modal_crosstalk_suppression_db_x100,
                desc.mean_mdl_equalization_margin_db_x100,
                desc.mean_tap_convergence_residual_ppm,
                desc.mean_oam_channel_purity_ppm,
                desc.mean_dispersion_slope_compensation_ppm,
                desc.mean_equalized_constellation_evm_db_x100,
            ],
            desc.execution_latency_ns,
            &desc.equalizer_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HamyError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hamy(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.equalizer_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HamyError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hamy_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HamyError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 304 Adaptive MIMO Spatio-Spectral Equalization.
#[derive(Debug, Clone)]
pub struct HamyMimoEqualizationEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HamyMimoEqualizationEngine {
    /// Initializes a new equalization engine with genesis state root `HAMY-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAMY-GENESIS-ROOT-V1"),
            total_latched_frames: 0,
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
    pub const fn total_latched_frames(&self) -> u64 {
        self.total_latched_frames
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, MIMO equalization thresholds, and aggregates means.
    pub fn step1_validate_channels(
        &self,
        profile_id: u16,
        epoch: u32,
        channels: &[HamyEqualizerChannelNode],
    ) -> Result<HamyValidatedBatch, HamyError> {
        if !is_valid_hamy_profile(profile_id) {
            return Err(HamyError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HamyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if channels.is_empty() {
            return Err(HamyError::EmptyEqualizerChannelSet);
        }

        let mut sum_xtalk: u64 = 0;
        let mut sum_mdl: u64 = 0;
        let mut sum_residual: u64 = 0;
        let mut sum_purity: u64 = 0;
        let mut sum_slope: u64 = 0;
        let mut sum_evm: u64 = 0;

        for (index, ch) in channels.iter().enumerate() {
            if ch.modal_crosstalk_suppression_db_x100 > 8_000 {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "modal_crosstalk_suppression_db_x100",
                    value: ch.modal_crosstalk_suppression_db_x100,
                });
            }
            if ch.modal_crosstalk_suppression_db_x100 < MIN_HAMY_XTALK_SUPPRESSION_DB_X100 {
                return Err(HamyError::EqualizationBelowThreshold {
                    index,
                    field: "modal_crosstalk_suppression_db_x100",
                    value: ch.modal_crosstalk_suppression_db_x100,
                    minimum: MIN_HAMY_XTALK_SUPPRESSION_DB_X100,
                });
            }
            if ch.mdl_equalization_margin_db_x100 > 5_000 {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "mdl_equalization_margin_db_x100",
                    value: ch.mdl_equalization_margin_db_x100,
                });
            }
            if ch.mdl_equalization_margin_db_x100 < MIN_HAMY_MDL_MARGIN_DB_X100 {
                return Err(HamyError::EqualizationBelowThreshold {
                    index,
                    field: "mdl_equalization_margin_db_x100",
                    value: ch.mdl_equalization_margin_db_x100,
                    minimum: MIN_HAMY_MDL_MARGIN_DB_X100,
                });
            }
            if !(1..=50_000).contains(&ch.tap_convergence_residual_ppm) {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "tap_convergence_residual_ppm",
                    value: ch.tap_convergence_residual_ppm,
                });
            }
            if ch.oam_channel_purity_ppm > 1_000_000 {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "oam_channel_purity_ppm",
                    value: ch.oam_channel_purity_ppm,
                });
            }
            if ch.oam_channel_purity_ppm < MIN_HAMY_OAM_PURITY_PPM {
                return Err(HamyError::EqualizationBelowThreshold {
                    index,
                    field: "oam_channel_purity_ppm",
                    value: ch.oam_channel_purity_ppm,
                    minimum: MIN_HAMY_OAM_PURITY_PPM,
                });
            }
            if !(950_000..=1_050_000).contains(&ch.dispersion_slope_compensation_ppm) {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "dispersion_slope_compensation_ppm",
                    value: ch.dispersion_slope_compensation_ppm,
                });
            }
            if !(1_500..=6_500).contains(&ch.equalized_constellation_evm_db_x100) {
                return Err(HamyError::ChannelNodeOutOfBounds {
                    index,
                    field: "equalized_constellation_evm_db_x100",
                    value: ch.equalized_constellation_evm_db_x100,
                });
            }

            sum_xtalk += u64::from(ch.modal_crosstalk_suppression_db_x100);
            sum_mdl += u64::from(ch.mdl_equalization_margin_db_x100);
            sum_residual += u64::from(ch.tap_convergence_residual_ppm);
            sum_purity += u64::from(ch.oam_channel_purity_ppm);
            sum_slope += u64::from(ch.dispersion_slope_compensation_ppm);
            sum_evm += u64::from(ch.equalized_constellation_evm_db_x100);
        }

        let count = channels.len() as u64;
        Ok(HamyValidatedBatch {
            profile_id,
            epoch,
            evaluated_channels_count: channels.len() as u32,
            mean_modal_crosstalk_suppression_db_x100: (sum_xtalk / count) as u32,
            mean_mdl_equalization_margin_db_x100: (sum_mdl / count) as u32,
            mean_tap_convergence_residual_ppm: (sum_residual / count) as u32,
            mean_oam_channel_purity_ppm: (sum_purity / count) as u32,
            mean_dispersion_slope_compensation_ppm: (sum_slope / count) as u32,
            mean_equalized_constellation_evm_db_x100: (sum_evm / count) as u32,
            equalizer_merkle_root: derive_merkle_root_hamy(channels),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HamyDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HamyValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HamyDescriptor, HamyError> {
        if execution_latency_ns > MAX_HAMY_LATENCY_NS {
            return Err(HamyError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAMY_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hamy(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_channels_count,
            [
                batch.mean_modal_crosstalk_suppression_db_x100,
                batch.mean_mdl_equalization_margin_db_x100,
                batch.mean_tap_convergence_residual_ppm,
                batch.mean_oam_channel_purity_ppm,
                batch.mean_dispersion_slope_compensation_ppm,
                batch.mean_equalized_constellation_evm_db_x100,
            ],
            execution_latency_ns,
            &batch.equalizer_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hamy(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.equalizer_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HamyDescriptor {
            magic: HAMY_MAGIC,
            version: HAMY_WIRE_VERSION,
            flags: HAMY_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_channels_count: batch.evaluated_channels_count,
            mean_modal_crosstalk_suppression_db_x100: batch
                .mean_modal_crosstalk_suppression_db_x100,
            mean_mdl_equalization_margin_db_x100: batch.mean_mdl_equalization_margin_db_x100,
            mean_tap_convergence_residual_ppm: batch.mean_tap_convergence_residual_ppm,
            mean_oam_channel_purity_ppm: batch.mean_oam_channel_purity_ppm,
            mean_dispersion_slope_compensation_ppm: batch.mean_dispersion_slope_compensation_ppm,
            mean_equalized_constellation_evm_db_x100: batch
                .mean_equalized_constellation_evm_db_x100,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            equalizer_merkle_root: batch.equalizer_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hamy_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HamyDescriptor,
        channels: &[HamyEqualizerChannelNode],
    ) -> Result<[u8; HAMY_DESCRIPTOR_BYTES], HamyError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HamyError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HamyDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(channels),
        )?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_frames += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        channels: &[HamyEqualizerChannelNode],
        execution_latency_ns: u64,
    ) -> Result<(HamyDescriptor, [u8; HAMY_DESCRIPTOR_BYTES]), HamyError> {
        let batch = self.step1_validate_channels(profile_id, epoch, channels)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, channels)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an adaptive MIMO equalizer node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hamy_node(index: u32, epoch: u32) -> HamyEqualizerChannelNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HAMYNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HamyEqualizerChannelNode {
        channel_id: index + 1,
        modal_crosstalk_suppression_db_x100: 3_420 + (index * 37 + epoch * 11) % 1_100,
        mdl_equalization_margin_db_x100: 1_680 + (index * 29 + epoch * 13) % 750,
        tap_convergence_residual_ppm: 420 + (index * 19 + epoch * 7) % 600,
        oam_channel_purity_ppm: 993_200 + (index * 23 + epoch * 9) % 6_200,
        dispersion_slope_compensation_ppm: 998_500 + (index * 41 + epoch * 17) % 3_000,
        equalized_constellation_evm_db_x100: 3_150 + (index * 31 + epoch * 5) % 900,
        channel_response_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HamyMimoEqualizationEngine {
        HamyMimoEqualizationEngine::new(
            blake3_hash(b"HAMY-UNIT-MAC-KEY"),
            blake3_hash(b"HAMY-UNIT-TX-HGEI"),
            blake3_hash(b"HAMY-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hamy_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HamyDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER,
            PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR,
            PROFILE_SPATIO_SPECTRAL_MMSE_FILTER,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let channels: Vec<HamyEqualizerChannelNode> = (0..(4 + step as u32))
                .map(|idx| make_test_hamy_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HAMY_LATENCY_NS
            } else {
                415_000 + (step as u64) * 75_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &channels, latency)
                .expect("valid Stage 304 HAMY latch must succeed");
            assert_eq!(desc.magic, HAMY_MAGIC);
            assert_eq!(desc.version, HAMY_WIRE_VERSION);
            assert_eq!(desc.flags, HAMY_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HamyDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&channels))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hamy_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_channels(0x8888, 1, &[make_test_hamy_node(0, 1)]),
            Err(HamyError::UnknownProfile(0x8888))
        ));
        assert!(matches!(
            engine.step1_validate_channels(PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER, 1, &[]),
            Err(HamyError::EmptyEqualizerChannelSet)
        ));

        let mut low_xtalk = vec![make_test_hamy_node(0, 1), make_test_hamy_node(1, 1)];
        low_xtalk[1].modal_crosstalk_suppression_db_x100 = MIN_HAMY_XTALK_SUPPRESSION_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_VOLTERRA_NONLINEAR_COMPENSATOR,
                1,
                &low_xtalk,
                210_000
            ),
            Err(HamyError::EqualizationBelowThreshold {
                index: 1,
                field: "modal_crosstalk_suppression_db_x100",
                ..
            })
        ));

        let mut low_purity = vec![make_test_hamy_node(0, 1)];
        low_purity[0].oam_channel_purity_ppm = MIN_HAMY_OAM_PURITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SPATIO_SPECTRAL_MMSE_FILTER, 1, &low_purity, 210_000),
            Err(HamyError::EqualizationBelowThreshold {
                field: "oam_channel_purity_ppm",
                ..
            })
        ));

        let mut bad_slope = vec![make_test_hamy_node(0, 1)];
        bad_slope[0].dispersion_slope_compensation_ppm = 1_050_001;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_SPATIO_SPECTRAL_MMSE_FILTER, 1, &bad_slope, 210_000),
            Err(HamyError::ChannelNodeOutOfBounds {
                field: "dispersion_slope_compensation_ppm",
                ..
            })
        ));

        let good = vec![make_test_hamy_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_OAM_MIMO_EQUALIZER,
                1,
                &good,
                MAX_HAMY_LATENCY_NS + 1
            ),
            Err(HamyError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HamyDescriptor::from_bytes_unchecked(&[0u8; 241]),
            Err(HamyError::InvalidLength {
                expected: 240,
                actual: 241
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hamy_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hamy_node(0, 4)];
        assert_eq!(
            derive_merkle_root_hamy(&single),
            derive_merkle_root_hamy(&single)
        );
        let seven: Vec<HamyEqualizerChannelNode> =
            (0..7).map(|idx| make_test_hamy_node(idx, 4)).collect();
        let eight: Vec<HamyEqualizerChannelNode> =
            (0..8).map(|idx| make_test_hamy_node(idx, 4)).collect();
        let r7 = derive_merkle_root_hamy(&seven);
        let r8 = derive_merkle_root_hamy(&eight);
        assert_ne!(r7, derive_merkle_root_hamy(&single));
        assert_ne!(r7, r8);
        assert_ne!(r8, [0u8; 32]);
    }
}
