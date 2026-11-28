#![forbid(unsafe_code)]

//! Stage 320 (`HANG` — ADR-551 / CONF-302 / Chapter 304):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Ground-Station Adaptive Array Phasing & Synthetic
//! Aperture Coherent Combining Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across ground-station optical aperture nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANG`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANG-ADAPTIVE-ARRAY-PHASING-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 320 (`HANG`).
pub const HANG_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x47];
/// Wire protocol version for Stage 320 descriptors.
pub const HANG_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HangDescriptor`].
pub const HANG_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 320 descriptors.
pub const HANG_FLAG_APERTURE_COPHASED: u8 = 0x01;
pub const HANG_FLAG_PISTON_PHASE_LOCKED: u8 = 0x02;
pub const HANG_FLAG_DELAY_LINE_COMPENSATED: u8 = 0x04;
pub const HANG_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANG_DEFAULT_FLAGS: u8 = HANG_FLAG_APERTURE_COPHASED
    | HANG_FLAG_PISTON_PHASE_LOCKED
    | HANG_FLAG_DELAY_LINE_COMPENSATED
    | HANG_FLAG_PQ_AUTHENTICATED;

/// Supported adaptive ground-station array phasing & synthetic aperture profiles.
pub const PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK: u16 = 0x0201;
pub const PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING: u16 = 0x0202;
pub const PROFILE_INTERPLANETARY_SYNTHETIC_APERTURE_ARRAY: u16 = 0x0203;

/// Maximum permitted array phasing execution latency (10.00 ms).
pub const MAX_HANG_LATENCY_NS: u64 = 10_000_000;
/// Minimum required coherent aperture combining Strehl ratio (0.994000 = 994,000 ppm).
pub const MIN_HANG_COPHASING_STREHL_PPM: u32 = 994_000;
/// Minimum required piston/tip-tilt phase-lock stability (0.995000 = 995,000 ppm).
pub const MIN_HANG_PISTON_LOCK_PPM: u32 = 995_000;
/// Minimum required synthetic array combining gain (15.00 dB = 1,500 x100).
pub const MIN_HANG_ARRAY_GAIN_DB_X100: u32 = 1_500;
/// Minimum required atmospheric delay-line tracking fidelity (0.993000 = 993,000 ppm).
pub const MIN_HANG_DELAY_TRACKING_PPM: u32 = 993_000;
/// Minimum required synthetic aperture link continuity (0.996000 = 996,000 ppm).
pub const MIN_HANG_APERTURE_CONTINUITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 320 keyed MACs.
pub const HANG_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANG-ADAPTIVE-ARRAY-PHASING-V1";

/// Error variants surfaced by Stage 320 adaptive array phasing routing and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HangError {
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
    EmptyApertureArraySet,
    ApertureOutOfBounds {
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

impl fmt::Display for HangError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANG byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANG magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANG wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANG flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANG array phasing profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANG epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyApertureArraySet => write!(f, "HANG aperture array set cannot be empty"),
            Self::ApertureOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANG aperture[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANG aperture[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANG execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANG aperture Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANG telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANG latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANG keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HangError {}

/// Per-aperture ground-station optical array phasing & synthetic combining sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HangApertureNode {
    pub aperture_node_id: u32,
    pub co_phasing_strehl_ppm: u32,
    pub piston_phase_lock_stability_ppm: u32,
    pub array_combining_gain_db_x100: u32,
    pub residual_phase_jitter_urad: u32,
    pub atmospheric_delay_tracking_ppm: u32,
    pub synthetic_aperture_continuity_ppm: u32,
    pub aperture_phase_digest: [u8; 32],
}

impl HangApertureNode {
    /// Deterministic BLAKE3 leaf hash representing this ground-station aperture node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANGLEAF");
        buf[8..12].copy_from_slice(&self.aperture_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.co_phasing_strehl_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.piston_phase_lock_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.array_combining_gain_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.residual_phase_jitter_urad.to_le_bytes());
        buf[28..32].copy_from_slice(&self.atmospheric_delay_tracking_ppm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.synthetic_aperture_continuity_ppm.to_le_bytes());
        buf[36..68].copy_from_slice(&self.aperture_phase_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 320 (`HANG`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HangDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_apertures_count: u32,
    pub mean_co_phasing_strehl_ppm: u32,
    pub mean_piston_phase_lock_stability_ppm: u32,
    pub mean_array_combining_gain_db_x100: u32,
    pub mean_residual_phase_jitter_urad: u32,
    pub mean_atmospheric_delay_tracking_ppm: u32,
    pub mean_synthetic_aperture_continuity_ppm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub aperture_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HangDescriptor>() == HANG_DESCRIPTOR_BYTES);

/// Validated ground-station aperture batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HangValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_apertures_count: u32,
    pub mean_co_phasing_strehl_ppm: u32,
    pub mean_piston_phase_lock_stability_ppm: u32,
    pub mean_array_combining_gain_db_x100: u32,
    pub mean_residual_phase_jitter_urad: u32,
    pub mean_atmospheric_delay_tracking_ppm: u32,
    pub mean_synthetic_aperture_continuity_ppm: u32,
    pub aperture_merkle_root: [u8; 32],
}

/// Validates whether a Stage 320 adaptive array phasing profile identifier is supported.
#[must_use]
pub const fn is_valid_hang_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK
            | PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING
            | PROFILE_INTERPLANETARY_SYNTHETIC_APERTURE_ARRAY
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over aperture nodes.
#[must_use]
pub fn derive_merkle_root_hang(apertures: &[HangApertureNode]) -> [u8; 32] {
    if apertures.is_empty() {
        return blake3_hash(b"HANG-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = apertures.iter().map(HangApertureNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANG");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over aperture phasing means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hang(
    profile_id: u16,
    epoch: u32,
    evaluated_apertures_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    aperture_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANG-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_apertures_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(aperture_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hang(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    aperture_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANG-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(aperture_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANG_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hang_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(HANG_DOMAIN_CONTEXT.len() + payload_0_to_208.len());
    mac_input.extend_from_slice(HANG_DOMAIN_CONTEXT.as_bytes());
    mac_input.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &mac_input)
}

fn check_hang_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_bound: u32,
) -> Result<(), HangError> {
    if value > max_bound {
        return Err(HangError::ApertureOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HangError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HangDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANG_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANG_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_apertures_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_co_phasing_strehl_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_piston_phase_lock_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_array_combining_gain_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_residual_phase_jitter_urad.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_atmospheric_delay_tracking_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_synthetic_aperture_continuity_ppm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.aperture_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HangError> {
        if bytes.len() != HANG_DESCRIPTOR_BYTES {
            return Err(HangError::InvalidLength {
                expected: HANG_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_apertures_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_co_phasing_strehl_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_piston_phase_lock_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_array_combining_gain_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_residual_phase_jitter_urad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_atmospheric_delay_tracking_ppm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_synthetic_aperture_continuity_ppm =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut aperture_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        aperture_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_apertures_count,
            mean_co_phasing_strehl_ppm,
            mean_piston_phase_lock_stability_ppm,
            mean_array_combining_gain_db_x100,
            mean_residual_phase_jitter_urad,
            mean_atmospheric_delay_tracking_ppm,
            mean_synthetic_aperture_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            aperture_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 320 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_apertures: Option<&[HangApertureNode]>,
    ) -> Result<Self, HangError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANG_MAGIC {
            return Err(HangError::InvalidMagic(desc.magic));
        }
        if desc.version != HANG_WIRE_VERSION {
            return Err(HangError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANG_DEFAULT_FLAGS {
            return Err(HangError::InvalidFlags(desc.flags));
        }
        if !is_valid_hang_profile(desc.profile_id) {
            return Err(HangError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_apertures_count == 0 {
            return Err(HangError::EmptyApertureArraySet);
        }
        if desc.execution_latency_ns > MAX_HANG_LATENCY_NS {
            return Err(HangError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANG_LATENCY_NS,
            });
        }

        if let Some(apertures) = expected_apertures {
            if apertures.len() != desc.evaluated_apertures_count as usize {
                return Err(HangError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hang(apertures);
            if desc.aperture_merkle_root != expected_merkle {
                return Err(HangError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hang(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_apertures_count,
            [
                desc.mean_co_phasing_strehl_ppm,
                desc.mean_piston_phase_lock_stability_ppm,
                desc.mean_array_combining_gain_db_x100,
                desc.mean_residual_phase_jitter_urad,
                desc.mean_atmospheric_delay_tracking_ppm,
                desc.mean_synthetic_aperture_continuity_ppm,
            ],
            desc.execution_latency_ns,
            &desc.aperture_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HangError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hang(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.aperture_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HangError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hang_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HangError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 320 Adaptive Ground-Station Array Phasing Fabric.
#[derive(Debug, Clone)]
pub struct HangArrayPhasingEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HangArrayPhasingEngine {
    /// Initializes a new adaptive array phasing engine with genesis root `HANG-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANG-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, aperture phasing thresholds, and aggregates means.
    pub fn step1_validate_apertures(
        &self,
        profile_id: u16,
        epoch: u32,
        apertures: &[HangApertureNode],
    ) -> Result<HangValidatedBatch, HangError> {
        if !is_valid_hang_profile(profile_id) {
            return Err(HangError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HangError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if apertures.is_empty() {
            return Err(HangError::EmptyApertureArraySet);
        }

        let mut sum_strehl: u64 = 0;
        let mut sum_piston: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_jitter: u64 = 0;
        let mut sum_delay: u64 = 0;
        let mut sum_cont: u64 = 0;

        for (index, ap) in apertures.iter().enumerate() {
            check_hang_threshold_bound(
                index,
                "co_phasing_strehl_ppm",
                ap.co_phasing_strehl_ppm,
                MIN_HANG_COPHASING_STREHL_PPM,
                1_000_000,
            )?;
            check_hang_threshold_bound(
                index,
                "piston_phase_lock_stability_ppm",
                ap.piston_phase_lock_stability_ppm,
                MIN_HANG_PISTON_LOCK_PPM,
                1_000_000,
            )?;
            check_hang_threshold_bound(
                index,
                "array_combining_gain_db_x100",
                ap.array_combining_gain_db_x100,
                MIN_HANG_ARRAY_GAIN_DB_X100,
                4_500,
            )?;
            if !(10..=2_500).contains(&ap.residual_phase_jitter_urad) {
                return Err(HangError::ApertureOutOfBounds {
                    index,
                    field: "residual_phase_jitter_urad",
                    value: ap.residual_phase_jitter_urad,
                });
            }
            check_hang_threshold_bound(
                index,
                "atmospheric_delay_tracking_ppm",
                ap.atmospheric_delay_tracking_ppm,
                MIN_HANG_DELAY_TRACKING_PPM,
                1_000_000,
            )?;
            check_hang_threshold_bound(
                index,
                "synthetic_aperture_continuity_ppm",
                ap.synthetic_aperture_continuity_ppm,
                MIN_HANG_APERTURE_CONTINUITY_PPM,
                1_000_000,
            )?;

            sum_strehl += u64::from(ap.co_phasing_strehl_ppm);
            sum_piston += u64::from(ap.piston_phase_lock_stability_ppm);
            sum_gain += u64::from(ap.array_combining_gain_db_x100);
            sum_jitter += u64::from(ap.residual_phase_jitter_urad);
            sum_delay += u64::from(ap.atmospheric_delay_tracking_ppm);
            sum_cont += u64::from(ap.synthetic_aperture_continuity_ppm);
        }

        let count = apertures.len() as u64;
        Ok(HangValidatedBatch {
            profile_id,
            epoch,
            evaluated_apertures_count: apertures.len() as u32,
            mean_co_phasing_strehl_ppm: (sum_strehl / count) as u32,
            mean_piston_phase_lock_stability_ppm: (sum_piston / count) as u32,
            mean_array_combining_gain_db_x100: (sum_gain / count) as u32,
            mean_residual_phase_jitter_urad: (sum_jitter / count) as u32,
            mean_atmospheric_delay_tracking_ppm: (sum_delay / count) as u32,
            mean_synthetic_aperture_continuity_ppm: (sum_cont / count) as u32,
            aperture_merkle_root: derive_merkle_root_hang(apertures),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HangDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HangValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HangDescriptor, HangError> {
        if execution_latency_ns > MAX_HANG_LATENCY_NS {
            return Err(HangError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANG_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hang(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_apertures_count,
            [
                batch.mean_co_phasing_strehl_ppm,
                batch.mean_piston_phase_lock_stability_ppm,
                batch.mean_array_combining_gain_db_x100,
                batch.mean_residual_phase_jitter_urad,
                batch.mean_atmospheric_delay_tracking_ppm,
                batch.mean_synthetic_aperture_continuity_ppm,
            ],
            execution_latency_ns,
            &batch.aperture_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hang(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.aperture_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HangDescriptor {
            magic: HANG_MAGIC,
            version: HANG_WIRE_VERSION,
            flags: HANG_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_apertures_count: batch.evaluated_apertures_count,
            mean_co_phasing_strehl_ppm: batch.mean_co_phasing_strehl_ppm,
            mean_piston_phase_lock_stability_ppm: batch.mean_piston_phase_lock_stability_ppm,
            mean_array_combining_gain_db_x100: batch.mean_array_combining_gain_db_x100,
            mean_residual_phase_jitter_urad: batch.mean_residual_phase_jitter_urad,
            mean_atmospheric_delay_tracking_ppm: batch.mean_atmospheric_delay_tracking_ppm,
            mean_synthetic_aperture_continuity_ppm: batch.mean_synthetic_aperture_continuity_ppm,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            aperture_merkle_root: batch.aperture_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hang_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HangDescriptor,
        apertures: &[HangApertureNode],
    ) -> Result<[u8; HANG_DESCRIPTOR_BYTES], HangError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HangError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HangDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(apertures),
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
        apertures: &[HangApertureNode],
        execution_latency_ns: u64,
    ) -> Result<(HangDescriptor, [u8; HANG_DESCRIPTOR_BYTES]), HangError> {
        let batch = self.step1_validate_apertures(profile_id, epoch, apertures)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, apertures)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing an optical aperture node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hang_node(index: u32, epoch: u32) -> HangApertureNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANGNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HangApertureNode {
        aperture_node_id: index + 1,
        co_phasing_strehl_ppm: 997_200 + (index * 17 + epoch * 7) % 2_600,
        piston_phase_lock_stability_ppm: 997_900 + (index * 19 + epoch * 7) % 1_900,
        array_combining_gain_db_x100: 2_350 + (index * 47 + epoch * 23) % 950,
        residual_phase_jitter_urad: 65 + (index * 13 + epoch * 5) % 190,
        atmospheric_delay_tracking_ppm: 996_800 + (index * 23 + epoch * 9) % 2_900,
        synthetic_aperture_continuity_ppm: 998_400 + (index * 13 + epoch * 5) % 1_500,
        aperture_phase_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HangArrayPhasingEngine {
        HangArrayPhasingEngine::new(
            blake3_hash(b"HANG-UNIT-MAC-KEY"),
            blake3_hash(b"HANG-UNIT-TX-HGEI"),
            blake3_hash(b"HANG-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hang_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HangDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
            PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING,
            PROFILE_INTERPLANETARY_SYNTHETIC_APERTURE_ARRAY,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let apertures: Vec<HangApertureNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hang_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANG_LATENCY_NS
            } else {
                345_000 + (step as u64) * 40_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &apertures, latency)
                .expect("valid Stage 320 HANG latch must succeed");
            assert_eq!(desc.magic, HANG_MAGIC);
            assert_eq!(desc.version, HANG_WIRE_VERSION);
            assert_eq!(desc.flags, HANG_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed = HangDescriptor::verify_bytes(
                &wire,
                &engine.mac_key(),
                &prev_root,
                Some(&apertures),
            )
            .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hang_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_apertures(0xBBBB, 1, &[make_test_hang_node(0, 1)]),
            Err(HangError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_apertures(PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK, 1, &[]),
            Err(HangError::EmptyApertureArraySet)
        ));

        let mut low_strehl = vec![make_test_hang_node(0, 1), make_test_hang_node(1, 1)];
        low_strehl[1].co_phasing_strehl_ppm = MIN_HANG_COPHASING_STREHL_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING,
                1,
                &low_strehl,
                150_000
            ),
            Err(HangError::ThresholdBelowMinimum {
                index: 1,
                field: "co_phasing_strehl_ppm",
                ..
            })
        ));

        let mut low_gain = vec![make_test_hang_node(0, 1)];
        low_gain[0].array_combining_gain_db_x100 = MIN_HANG_ARRAY_GAIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTERPLANETARY_SYNTHETIC_APERTURE_ARRAY,
                1,
                &low_gain,
                150_000
            ),
            Err(HangError::ThresholdBelowMinimum {
                field: "array_combining_gain_db_x100",
                ..
            })
        ));

        let mut high_jitter = vec![make_test_hang_node(0, 1)];
        high_jitter[0].residual_phase_jitter_urad = 2_501;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_INTERPLANETARY_SYNTHETIC_APERTURE_ARRAY,
                1,
                &high_jitter,
                150_000
            ),
            Err(HangError::ApertureOutOfBounds {
                field: "residual_phase_jitter_urad",
                ..
            })
        ));

        let good = vec![make_test_hang_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                &good,
                MAX_HANG_LATENCY_NS + 1
            ),
            Err(HangError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HangDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HangError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hang_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hang_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hang(&single),
            derive_merkle_root_hang(&single)
        );
        let five: Vec<HangApertureNode> = (0..5).map(|idx| make_test_hang_node(idx, 3)).collect();
        let eight: Vec<HangApertureNode> = (0..8).map(|idx| make_test_hang_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hang(&five);
        let r8 = derive_merkle_root_hang(&eight);
        assert_ne!(r5, derive_merkle_root_hang(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(
            derive_merkle_root_hang(&reversed),
            r5,
            "HANG Merkle root must be order-sensitive"
        );
        assert_eq!(
            derive_merkle_root_hang(&[]),
            blake3_hash(b"HANG-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hang_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hang_node(0, 1);
        n.co_phasing_strehl_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_apertures(PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK, 1, &[n]),
            Err(HangError::ApertureOutOfBounds {
                field: "co_phasing_strehl_ppm",
                ..
            })
        ));

        let mut n = make_test_hang_node(0, 1);
        n.piston_phase_lock_stability_ppm = MIN_HANG_PISTON_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ThresholdBelowMinimum {
                field: "piston_phase_lock_stability_ppm",
                ..
            })
        ));
        n.piston_phase_lock_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ApertureOutOfBounds {
                field: "piston_phase_lock_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hang_node(0, 1);
        n.array_combining_gain_db_x100 = 4_501;
        assert!(matches!(
            engine.step1_validate_apertures(PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK, 1, &[n]),
            Err(HangError::ApertureOutOfBounds {
                field: "array_combining_gain_db_x100",
                ..
            })
        ));

        let mut n = make_test_hang_node(0, 1);
        n.residual_phase_jitter_urad = 9;
        assert!(matches!(
            engine.step1_validate_apertures(PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK, 1, &[n]),
            Err(HangError::ApertureOutOfBounds {
                field: "residual_phase_jitter_urad",
                ..
            })
        ));

        let mut n = make_test_hang_node(0, 1);
        n.atmospheric_delay_tracking_ppm = MIN_HANG_DELAY_TRACKING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ThresholdBelowMinimum {
                field: "atmospheric_delay_tracking_ppm",
                ..
            })
        ));
        n.atmospheric_delay_tracking_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ApertureOutOfBounds {
                field: "atmospheric_delay_tracking_ppm",
                ..
            })
        ));

        let mut n = make_test_hang_node(0, 1);
        n.synthetic_aperture_continuity_ppm = MIN_HANG_APERTURE_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ThresholdBelowMinimum {
                field: "synthetic_aperture_continuity_ppm",
                ..
            })
        ));
        n.synthetic_aperture_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_apertures(
                PROFILE_ADAPTIVE_OPTICAL_ARRAY_COHERENT_LOCK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HangError::ApertureOutOfBounds {
                field: "synthetic_aperture_continuity_ppm",
                ..
            })
        ));

        let aps = vec![make_test_hang_node(0, 1), make_test_hang_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING,
                1,
                &aps,
                315_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANG");
        assert_eq!(wire[4], HANG_WIRE_VERSION);
        assert_eq!(wire[5], HANG_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CLOSED_LOOP_PISTON_TIP_TILT_PHASING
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
            315_000
        );
        assert_eq!(&wire[112..144], &desc.aperture_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HangDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_apertures must succeed"),
            desc
        );
    }
}
