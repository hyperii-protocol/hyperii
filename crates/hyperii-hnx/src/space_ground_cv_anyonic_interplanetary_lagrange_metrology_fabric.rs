#![forbid(unsafe_code)]

//! Stage 332 (`HANM` — ADR-563 / CONF-314 / Chapter 316):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Lagrange-Halo Differential Optical Metrology & Deep-Space
//! Astrometric Trunk Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across optical metrology baselines, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`HANM`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANM-LAGRANGE-METROLOGY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 332 (`HANM`).
pub const HANM_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4D];
/// Wire protocol version for Stage 332 descriptors.
pub const HANM_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanmDescriptor`].
pub const HANM_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 332 descriptors.
pub const HANM_FLAG_HALO_BASELINE_LOCKED: u8 = 0x01;
pub const HANM_FLAG_LASER_METROLOGY_SYNCED: u8 = 0x02;
pub const HANM_FLAG_ASTROMETRIC_TRUNK_ACTIVE: u8 = 0x04;
pub const HANM_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANM_DEFAULT_FLAGS: u8 = HANM_FLAG_HALO_BASELINE_LOCKED
    | HANM_FLAG_LASER_METROLOGY_SYNCED
    | HANM_FLAG_ASTROMETRIC_TRUNK_ACTIVE
    | HANM_FLAG_PQ_AUTHENTICATED;

/// Supported Lagrange-Halo optical metrology & astrometric trunk profiles.
pub const PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY: u16 = 0x0201;
pub const PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER: u16 = 0x0202;
pub const PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER: u16 = 0x0203;

/// Maximum permitted Lagrange metrology fabric execution latency (10.00 ms).
pub const MAX_HANM_LATENCY_NS: u64 = 10_000_000;
/// Minimum required optical baseline stability fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANM_BASELINE_FIDELITY_PPM: u32 = 995_000;
/// Minimum required heterodyne metrology phase lock fidelity (0.996000 = 996,000 ppm).
pub const MIN_HANM_HETERODYNE_PHASE_LOCK_PPM: u32 = 996_000;
/// Minimum required Lagrange differential optical SNR (21.00 dB = 2,100 x100).
pub const MIN_HANM_METROLOGY_SNR_DB_X100: u32 = 2_100;
/// Minimum required astrometric trunk calibration fidelity (0.994000 = 994,000 ppm).
pub const MIN_HANM_ASTROMETRIC_CALIBRATION_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 332 keyed MACs.
pub const HANM_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANM-LAGRANGE-METROLOGY-V1";

/// Error variants surfaced by Stage 332 Lagrange metrology synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanmError {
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
    EmptyMetrologyBaselineSet,
    MetrologyOutOfBounds {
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

impl fmt::Display for HanmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANM byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANM magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANM wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANM header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANM metrology profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANM epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyMetrologyBaselineSet => {
                write!(f, "empty HANM Lagrange metrology baseline set")
            }
            Self::MetrologyOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANM metrology node {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANM metrology node {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANM latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANM Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "HANM telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "HANM post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "HANM keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HanmError {}

/// Per-baseline Lagrange-Halo optical metrology & astrometric trunk telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanmLagrangeMetrologyNode {
    pub metrology_id: u32,
    pub baseline_fidelity_ppm: u32,
    pub heterodyne_phase_lock_ppm: u32,
    pub metrology_snr_db_x100: u32,
    pub astrometric_calibration_ppm: u32,
    pub range_drift_um_per_s: u32,
    pub ephemeris_residual_ns: u32,
    pub metrology_ephemeris_digest: [u8; 32],
}

impl HanmLagrangeMetrologyNode {
    /// Deterministic BLAKE3 leaf hash representing this metrology baseline.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANMLEAF");
        buf[8..12].copy_from_slice(&self.metrology_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.baseline_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.heterodyne_phase_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.metrology_snr_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.astrometric_calibration_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.range_drift_um_per_s.to_le_bytes());
        buf[32..36].copy_from_slice(&self.ephemeris_residual_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.metrology_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 332 (`HANM`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanmDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_baselines_count: u32,
    pub mean_baseline_fidelity_ppm: u32,
    pub mean_heterodyne_phase_lock_ppm: u32,
    pub mean_metrology_snr_db_x100: u32,
    pub mean_astrometric_calibration_ppm: u32,
    pub mean_range_drift_um_per_s: u32,
    pub mean_ephemeris_residual_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub baseline_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanmDescriptor>() == HANM_DESCRIPTOR_BYTES);

/// Validated Lagrange metrology baseline summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanmValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_baselines_count: u32,
    pub mean_baseline_fidelity_ppm: u32,
    pub mean_heterodyne_phase_lock_ppm: u32,
    pub mean_metrology_snr_db_x100: u32,
    pub mean_astrometric_calibration_ppm: u32,
    pub mean_range_drift_um_per_s: u32,
    pub mean_ephemeris_residual_ns: u32,
    pub baseline_merkle_root: [u8; 32],
}

/// Validates whether a Stage 332 Lagrange metrology profile identifier is supported.
#[must_use]
pub const fn is_valid_hanm_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY
            | PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER
            | PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over metrology baselines.
#[must_use]
pub fn derive_merkle_root_hanm(baselines: &[HanmLagrangeMetrologyNode]) -> [u8; 32] {
    if baselines.is_empty() {
        return blake3_hash(b"HANM-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = baselines
        .iter()
        .map(HanmLagrangeMetrologyNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"HANMNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated metrology metrics.
#[must_use]
pub fn derive_telemetry_digest_hanm(
    profile_id: u16,
    epoch: u32,
    evaluated_baselines_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    baseline_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"HANM-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_baselines_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(baseline_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 332 epochs.
#[must_use]
pub fn derive_post_state_root_hanm(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    baseline_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"HANM-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(baseline_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 332 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_hanm_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(HANM_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(HANM_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl HanmDescriptor {
    /// Serializes the Stage 332 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANM_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANM_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_baselines_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_baseline_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_heterodyne_phase_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_metrology_snr_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_astrometric_calibration_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_range_drift_um_per_s.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_ephemeris_residual_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.baseline_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanmError> {
        if bytes.len() != HANM_DESCRIPTOR_BYTES {
            return Err(HanmError::InvalidLength {
                expected: HANM_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_baselines_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_baseline_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_heterodyne_phase_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_metrology_snr_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_astrometric_calibration_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_range_drift_um_per_s =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_ephemeris_residual_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut baseline_merkle_root = [0u8; 32];
        baseline_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_baselines_count,
            mean_baseline_fidelity_ppm,
            mean_heterodyne_phase_lock_ppm,
            mean_metrology_snr_db_x100,
            mean_astrometric_calibration_ppm,
            mean_range_drift_um_per_s,
            mean_ephemeris_residual_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            baseline_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 332 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_baselines: Option<&[HanmLagrangeMetrologyNode]>,
    ) -> Result<Self, HanmError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANM_MAGIC {
            return Err(HanmError::InvalidMagic(desc.magic));
        }
        if desc.version != HANM_WIRE_VERSION {
            return Err(HanmError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANM_DEFAULT_FLAGS {
            return Err(HanmError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanm_profile(desc.profile_id) {
            return Err(HanmError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_baselines_count == 0 {
            return Err(HanmError::EmptyMetrologyBaselineSet);
        }
        if desc.execution_latency_ns > MAX_HANM_LATENCY_NS {
            return Err(HanmError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANM_LATENCY_NS,
            });
        }

        if let Some(baselines) = expected_baselines {
            if baselines.len() != desc.evaluated_baselines_count as usize {
                return Err(HanmError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanm(baselines);
            if desc.baseline_merkle_root != expected_merkle {
                return Err(HanmError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanm(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_baselines_count,
            [
                desc.mean_baseline_fidelity_ppm,
                desc.mean_heterodyne_phase_lock_ppm,
                desc.mean_metrology_snr_db_x100,
                desc.mean_astrometric_calibration_ppm,
                desc.mean_range_drift_um_per_s,
                desc.mean_ephemeris_residual_ns,
            ],
            desc.execution_latency_ns,
            &desc.baseline_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanmError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanm(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.baseline_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanmError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanm_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanmError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 332 (`HANM`).
#[derive(Debug, Clone)]
pub struct HanmLagrangeMetrologyEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl HanmLagrangeMetrologyEngine {
    /// Creates a new Stage 332 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"HANM-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and Lagrange metrology baseline thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        baselines: &[HanmLagrangeMetrologyNode],
    ) -> Result<HanmValidatedBatch, HanmError> {
        if !is_valid_hanm_profile(profile_id) {
            return Err(HanmError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if baselines.is_empty() {
            return Err(HanmError::EmptyMetrologyBaselineSet);
        }

        let mut sum_base: u64 = 0;
        let mut sum_lock: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_astro: u64 = 0;
        let mut sum_drift: u64 = 0;
        let mut sum_res: u64 = 0;

        for (index, m) in baselines.iter().enumerate() {
            check_hanm_bound(
                index,
                "baseline_fidelity_ppm",
                m.baseline_fidelity_ppm,
                MIN_HANM_BASELINE_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hanm_bound(
                index,
                "heterodyne_phase_lock_ppm",
                m.heterodyne_phase_lock_ppm,
                MIN_HANM_HETERODYNE_PHASE_LOCK_PPM,
                1_000_000,
            )?;
            check_hanm_bound(
                index,
                "metrology_snr_db_x100",
                m.metrology_snr_db_x100,
                MIN_HANM_METROLOGY_SNR_DB_X100,
                6_000,
            )?;
            check_hanm_bound(
                index,
                "astrometric_calibration_ppm",
                m.astrometric_calibration_ppm,
                MIN_HANM_ASTROMETRIC_CALIBRATION_PPM,
                1_000_000,
            )?;
            if !(1..=850).contains(&m.range_drift_um_per_s) {
                return Err(HanmError::MetrologyOutOfBounds {
                    index,
                    field: "range_drift_um_per_s",
                    value: m.range_drift_um_per_s,
                });
            }
            if !(2..=1_800).contains(&m.ephemeris_residual_ns) {
                return Err(HanmError::MetrologyOutOfBounds {
                    index,
                    field: "ephemeris_residual_ns",
                    value: m.ephemeris_residual_ns,
                });
            }

            sum_base += u64::from(m.baseline_fidelity_ppm);
            sum_lock += u64::from(m.heterodyne_phase_lock_ppm);
            sum_snr += u64::from(m.metrology_snr_db_x100);
            sum_astro += u64::from(m.astrometric_calibration_ppm);
            sum_drift += u64::from(m.range_drift_um_per_s);
            sum_res += u64::from(m.ephemeris_residual_ns);
        }

        let count = baselines.len() as u64;
        Ok(HanmValidatedBatch {
            profile_id,
            epoch,
            evaluated_baselines_count: baselines.len() as u32,
            mean_baseline_fidelity_ppm: (sum_base / count) as u32,
            mean_heterodyne_phase_lock_ppm: (sum_lock / count) as u32,
            mean_metrology_snr_db_x100: (sum_snr / count) as u32,
            mean_astrometric_calibration_ppm: (sum_astro / count) as u32,
            mean_range_drift_um_per_s: (sum_drift / count) as u32,
            mean_ephemeris_residual_ns: (sum_res / count) as u32,
            baseline_merkle_root: derive_merkle_root_hanm(baselines),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanmValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanmDescriptor, HanmError> {
        if execution_latency_ns > MAX_HANM_LATENCY_NS {
            return Err(HanmError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANM_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanm(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_baselines_count,
            [
                batch.mean_baseline_fidelity_ppm,
                batch.mean_heterodyne_phase_lock_ppm,
                batch.mean_metrology_snr_db_x100,
                batch.mean_astrometric_calibration_ppm,
                batch.mean_range_drift_um_per_s,
                batch.mean_ephemeris_residual_ns,
            ],
            execution_latency_ns,
            &batch.baseline_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanm(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.baseline_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanmDescriptor {
            magic: HANM_MAGIC,
            version: HANM_WIRE_VERSION,
            flags: HANM_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_baselines_count: batch.evaluated_baselines_count,
            mean_baseline_fidelity_ppm: batch.mean_baseline_fidelity_ppm,
            mean_heterodyne_phase_lock_ppm: batch.mean_heterodyne_phase_lock_ppm,
            mean_metrology_snr_db_x100: batch.mean_metrology_snr_db_x100,
            mean_astrometric_calibration_ppm: batch.mean_astrometric_calibration_ppm,
            mean_range_drift_um_per_s: batch.mean_range_drift_um_per_s,
            mean_ephemeris_residual_ns: batch.mean_ephemeris_residual_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            baseline_merkle_root: batch.baseline_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanm_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanmDescriptor,
        baselines: &[HanmLagrangeMetrologyNode],
    ) -> Result<[u8; HANM_DESCRIPTOR_BYTES], HanmError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanmError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HanmDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(baselines),
        )?;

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
        baselines: &[HanmLagrangeMetrologyNode],
        execution_latency_ns: u64,
    ) -> Result<(HanmDescriptor, [u8; HANM_DESCRIPTOR_BYTES]), HanmError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, baselines)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, baselines)?;
        Ok((desc, wire))
    }
}

fn check_hanm_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), HanmError> {
    if value < minimum {
        return Err(HanmError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(HanmError::MetrologyOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 332 Lagrange metrology baseline fixture for tests and CLI certification.
#[must_use]
pub fn make_test_hanm_node(index: u32, epoch: u32) -> HanmLagrangeMetrologyNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANMMET0");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanmLagrangeMetrologyNode {
        metrology_id: 36_000 + index,
        baseline_fidelity_ppm: 997_500 + (index % 5) * 380,
        heterodyne_phase_lock_ppm: 998_000 + (index % 4) * 360,
        metrology_snr_db_x100: 2_950 + (index % 7) * 230,
        astrometric_calibration_ppm: 996_800 + (index % 6) * 410,
        range_drift_um_per_s: 65 + (index % 6) * 24,
        ephemeris_residual_ns: 95 + (index % 7) * 55,
        metrology_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanmLagrangeMetrologyEngine {
        HanmLagrangeMetrologyEngine::new(
            blake3_hash(b"HANM-UNIT-MAC-KEY"),
            blake3_hash(b"HANM-UNIT-TX-HGEI"),
            blake3_hash(b"HANM-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanm_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
            PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER,
            PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let baselines: Vec<HanmLagrangeMetrologyNode> =
                (0..4).map(|idx| make_test_hanm_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &baselines, 255_000)
                .expect("HANM lifecycle must succeed");
            assert_eq!(desc.magic, HANM_MAGIC);
            assert_eq!(desc.version, HANM_WIRE_VERSION);
            assert_eq!(desc.flags, HANM_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_HANM_LATENCY_NS);

            let verified = HanmDescriptor::verify_bytes(
                &wire,
                &engine.mac_key(),
                &prev_root,
                Some(&baselines),
            )
            .expect("HANM verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn hanm_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanm_node(0, 1)]),
            Err(HanmError::UnknownProfile(0xBBBB))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &[]),
            Err(HanmError::EmptyMetrologyBaselineSet)
        );

        let mut low_base = vec![make_test_hanm_node(0, 1), make_test_hanm_node(1, 1)];
        low_base[1].baseline_fidelity_ppm = MIN_HANM_BASELINE_FIDELITY_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &low_base),
            Err(HanmError::ThresholdBelowMinimum {
                index: 1,
                field: "baseline_fidelity_ppm",
                value: MIN_HANM_BASELINE_FIDELITY_PPM - 1,
                minimum: MIN_HANM_BASELINE_FIDELITY_PPM,
            })
        );

        let mut bad_drift = vec![make_test_hanm_node(0, 1)];
        bad_drift[0].range_drift_um_per_s = 851;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &bad_drift),
            Err(HanmError::MetrologyOutOfBounds {
                index: 0,
                field: "range_drift_um_per_s",
                value: 851,
            })
        );

        let good = vec![make_test_hanm_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_HANM_LATENCY_NS + 1),
            Err(HanmError::LatencySloExceeded {
                latency_ns: MAX_HANM_LATENCY_NS + 1,
                max_ns: MAX_HANM_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 2, &good, 215_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 2, &good, 215_000,),
            Err(HanmError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn hanm_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_hanm(&[]),
            blake3_hash(b"HANM-EMPTY-MERKLE")
        );
        let single = vec![make_test_hanm_node(0, 3)];
        let single_root = derive_merkle_root_hanm(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<HanmLagrangeMetrologyNode> =
            (0..5).map(|idx| make_test_hanm_node(idx, 3)).collect();
        let even: Vec<HanmLagrangeMetrologyNode> =
            (0..8).map(|idx| make_test_hanm_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_hanm(&odd);
        let r_odd_2 = derive_merkle_root_hanm(&odd);
        let r_even = derive_merkle_root_hanm(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_hanm_node(0, 3), make_test_hanm_node(1, 3)];
        let r_orig = derive_merkle_root_hanm(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_hanm(&swapped));
    }

    #[test]
    fn hanm_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanm_node(0, 1);
        n.baseline_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &[n]),
            Err(HanmError::MetrologyOutOfBounds {
                field: "baseline_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanm_node(0, 1);
        n.heterodyne_phase_lock_ppm = MIN_HANM_HETERODYNE_PHASE_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::ThresholdBelowMinimum {
                field: "heterodyne_phase_lock_ppm",
                ..
            })
        ));
        n.heterodyne_phase_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::MetrologyOutOfBounds {
                field: "heterodyne_phase_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_hanm_node(0, 1);
        n.metrology_snr_db_x100 = MIN_HANM_METROLOGY_SNR_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::ThresholdBelowMinimum {
                field: "metrology_snr_db_x100",
                ..
            })
        ));
        n.metrology_snr_db_x100 = 6_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::MetrologyOutOfBounds {
                field: "metrology_snr_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanm_node(0, 1);
        n.astrometric_calibration_ppm = MIN_HANM_ASTROMETRIC_CALIBRATION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::ThresholdBelowMinimum {
                field: "astrometric_calibration_ppm",
                ..
            })
        ));
        n.astrometric_calibration_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::MetrologyOutOfBounds {
                field: "astrometric_calibration_ppm",
                ..
            })
        ));

        let mut n = make_test_hanm_node(0, 1);
        n.range_drift_um_per_s = 0;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY, 1, &[n]),
            Err(HanmError::MetrologyOutOfBounds {
                field: "range_drift_um_per_s",
                ..
            })
        ));

        let mut n = make_test_hanm_node(0, 1);
        n.ephemeris_residual_ns = 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::MetrologyOutOfBounds {
                field: "ephemeris_residual_ns",
                ..
            })
        ));
        n.ephemeris_residual_ns = 1_801;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SEL2_HALO_DIFFERENTIAL_METROLOGY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanmError::MetrologyOutOfBounds {
                field: "ephemeris_residual_ns",
                ..
            })
        ));

        let baselines = vec![make_test_hanm_node(0, 1), make_test_hanm_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER,
                1,
                &baselines,
                270_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANM");
        assert_eq!(wire[4], HANM_WIRE_VERSION);
        assert_eq!(wire[5], HANM_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_EML1_L2_ASTRO_TRUNK_SYNCHRONIZER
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
            270_000
        );
        assert_eq!(&wire[112..144], &desc.baseline_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanmDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_baselines must succeed"),
            desc
        );
    }

    #[test]
    fn hanm_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanmLagrangeMetrologyNode {
            metrology_id: 1,
            baseline_fidelity_ppm: MIN_HANM_BASELINE_FIDELITY_PPM,
            heterodyne_phase_lock_ppm: MIN_HANM_HETERODYNE_PHASE_LOCK_PPM,
            metrology_snr_db_x100: MIN_HANM_METROLOGY_SNR_DB_X100,
            astrometric_calibration_ppm: MIN_HANM_ASTROMETRIC_CALIBRATION_PPM,
            range_drift_um_per_s: 1,
            ephemeris_residual_ns: 2,
            metrology_ephemeris_digest: blake3_hash(b"MIN-METROLOGY"),
        };
        let max_node = HanmLagrangeMetrologyNode {
            metrology_id: 2,
            baseline_fidelity_ppm: 1_000_000,
            heterodyne_phase_lock_ppm: 1_000_000,
            metrology_snr_db_x100: 6_000,
            astrometric_calibration_ppm: 1_000_000,
            range_drift_um_per_s: 850,
            ephemeris_residual_ns: 1_800,
            metrology_ephemeris_digest: blake3_hash(b"MAX-METROLOGY"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_HELIOCENTRIC_BASELINE_INTERFEROMETER,
                1,
                &[min_node, max_node],
                MAX_HANM_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_baseline_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_heterodyne_phase_lock_ppm, 998_000);
        assert_eq!(desc.mean_metrology_snr_db_x100, 4_050);
        assert_eq!(desc.mean_astrometric_calibration_ppm, 997_000);
        assert_eq!(desc.mean_range_drift_um_per_s, 425);
        assert_eq!(desc.mean_ephemeris_residual_ns, 901);
        assert_eq!(desc.execution_latency_ns, MAX_HANM_LATENCY_NS);
    }
}
