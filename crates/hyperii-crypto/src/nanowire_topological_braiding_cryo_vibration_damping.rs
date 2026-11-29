#![forbid(unsafe_code)]

//! Stage 331 (`SNVD` — ADR-562 / CONF-313 / Chapter 315):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Pulse-Tube Cryocooler Active Vibration Isolation & Microphonic Damping
//! Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic vibration isolators, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNVD`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-SNVD-CRYO-VIBRATION-DAMPING-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 331 (`SNVD`).
pub const SNVD_MAGIC: [u8; 4] = [0x53, 0x4E, 0x56, 0x44];
/// Wire protocol version for Stage 331 descriptors.
pub const SNVD_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnvdDescriptor`].
pub const SNVD_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 331 descriptors.
pub const SNVD_FLAG_VIBRATION_ISOLATED: u8 = 0x01;
pub const SNVD_FLAG_MICROPHONIC_DAMPED: u8 = 0x02;
pub const SNVD_FLAG_ACTUATOR_FEEDBACK_LOCKED: u8 = 0x04;
pub const SNVD_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNVD_DEFAULT_FLAGS: u8 = SNVD_FLAG_VIBRATION_ISOLATED
    | SNVD_FLAG_MICROPHONIC_DAMPED
    | SNVD_FLAG_ACTUATOR_FEEDBACK_LOCKED
    | SNVD_FLAG_PQ_AUTHENTICATED;

/// Supported pulse-tube cryocooler active vibration isolation & microphonic damping profiles.
pub const PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION: u16 = 0x0101;
pub const PROFILE_MASS_SPRING_CRYOSTAT_DAMPER: u16 = 0x0102;
pub const PROFILE_MICROPHONIC_COAX_PHASE_CANCEL: u16 = 0x0103;

/// Maximum permitted cryo vibration damping latency (10.00 ms).
pub const MAX_SNVD_LATENCY_NS: u64 = 10_000_000;
/// Minimum required cryogenic vibration isolation attenuation (36.00 dB = 3,600 x100).
pub const MIN_SNVD_ISOLATION_ATTENUATION_DB_X100: u32 = 3_600;
/// Minimum required microphonic phase rejection fidelity (0.995000 = 995,000 ppm).
pub const MIN_SNVD_MICROPHONIC_REJECTION_PPM: u32 = 995_000;
/// Minimum required cryostat phase-noise floor margin (0.994000 = 994,000 ppm).
pub const MIN_SNVD_PHASE_NOISE_FLOOR_MARGIN_PPM: u32 = 994_000;
/// Minimum required closed-loop piezo damping fidelity (0.996000 = 996,000 ppm).
pub const MIN_SNVD_PIEZO_DAMPING_FIDELITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 331 keyed MACs.
pub const SNVD_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNVD-CRYO-VIBRATION-DAMPING-V1";

/// Error variants surfaced by Stage 331 cryo vibration damping synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnvdError {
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
    EmptyVibrationDamperSet,
    DamperOutOfBounds {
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

impl fmt::Display for SnvdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNVD byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNVD magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNVD wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNVD header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNVD vibration profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNVD epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyVibrationDamperSet => write!(f, "empty SNVD vibration damper node set"),
            Self::DamperOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNVD damper {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNVD damper {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNVD latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNVD Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "SNVD telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "SNVD post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "SNVD keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for SnvdError {}

/// Per-damper pulse-tube cryocooler active vibration isolation & microphonic telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnvdVibrationNode {
    pub damper_id: u32,
    pub isolation_attenuation_db_x100: u32,
    pub microphonic_rejection_ppm: u32,
    pub phase_noise_floor_margin_ppm: u32,
    pub piezo_damping_fidelity_ppm: u32,
    pub residual_displacement_pm: u32,
    pub fundamental_harm_skew_mhz: u32,
    pub accelerometer_calibration_digest: [u8; 32],
}

impl SnvdVibrationNode {
    /// Deterministic BLAKE3 leaf hash representing this vibration isolator channel.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNVDLEAF");
        buf[8..12].copy_from_slice(&self.damper_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.isolation_attenuation_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.microphonic_rejection_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.phase_noise_floor_margin_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.piezo_damping_fidelity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_displacement_pm.to_le_bytes());
        buf[32..36].copy_from_slice(&self.fundamental_harm_skew_mhz.to_le_bytes());
        buf[36..68].copy_from_slice(&self.accelerometer_calibration_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 331 (`SNVD`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnvdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dampers_count: u32,
    pub mean_isolation_attenuation_db_x100: u32,
    pub mean_microphonic_rejection_ppm: u32,
    pub mean_phase_noise_floor_margin_ppm: u32,
    pub mean_piezo_damping_fidelity_ppm: u32,
    pub mean_residual_displacement_pm: u32,
    pub mean_fundamental_harm_skew_mhz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub damper_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnvdDescriptor>() == SNVD_DESCRIPTOR_BYTES);

/// Validated vibration isolation batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnvdValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dampers_count: u32,
    pub mean_isolation_attenuation_db_x100: u32,
    pub mean_microphonic_rejection_ppm: u32,
    pub mean_phase_noise_floor_margin_ppm: u32,
    pub mean_piezo_damping_fidelity_ppm: u32,
    pub mean_residual_displacement_pm: u32,
    pub mean_fundamental_harm_skew_mhz: u32,
    pub damper_merkle_root: [u8; 32],
}

/// Validates whether a Stage 331 vibration isolation profile identifier is supported.
#[must_use]
pub const fn is_valid_snvd_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION
            | PROFILE_MASS_SPRING_CRYOSTAT_DAMPER
            | PROFILE_MICROPHONIC_COAX_PHASE_CANCEL
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over vibration dampers.
#[must_use]
pub fn derive_merkle_root_snvd(dampers: &[SnvdVibrationNode]) -> [u8; 32] {
    if dampers.is_empty() {
        return blake3_hash(b"SNVD-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = dampers.iter().map(SnvdVibrationNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"SNVDNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated vibration metrics.
#[must_use]
pub fn derive_telemetry_digest_snvd(
    profile_id: u16,
    epoch: u32,
    evaluated_dampers_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    damper_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"SNVD-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_dampers_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(damper_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 331 epochs.
#[must_use]
pub fn derive_post_state_root_snvd(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    damper_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"SNVD-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(damper_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 331 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_snvd_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(SNVD_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(SNVD_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl SnvdDescriptor {
    /// Serializes the Stage 331 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNVD_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNVD_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_dampers_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_isolation_attenuation_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_microphonic_rejection_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_phase_noise_floor_margin_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_piezo_damping_fidelity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_displacement_pm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_fundamental_harm_skew_mhz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.damper_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnvdError> {
        if bytes.len() != SNVD_DESCRIPTOR_BYTES {
            return Err(SnvdError::InvalidLength {
                expected: SNVD_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_dampers_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_isolation_attenuation_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_microphonic_rejection_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_phase_noise_floor_margin_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_piezo_damping_fidelity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_displacement_pm =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_fundamental_harm_skew_mhz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut damper_merkle_root = [0u8; 32];
        damper_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_dampers_count,
            mean_isolation_attenuation_db_x100,
            mean_microphonic_rejection_ppm,
            mean_phase_noise_floor_margin_ppm,
            mean_piezo_damping_fidelity_ppm,
            mean_residual_displacement_pm,
            mean_fundamental_harm_skew_mhz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            damper_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 331 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_dampers: Option<&[SnvdVibrationNode]>,
    ) -> Result<Self, SnvdError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNVD_MAGIC {
            return Err(SnvdError::InvalidMagic(desc.magic));
        }
        if desc.version != SNVD_WIRE_VERSION {
            return Err(SnvdError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNVD_DEFAULT_FLAGS {
            return Err(SnvdError::InvalidFlags(desc.flags));
        }
        if !is_valid_snvd_profile(desc.profile_id) {
            return Err(SnvdError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_dampers_count == 0 {
            return Err(SnvdError::EmptyVibrationDamperSet);
        }
        if desc.execution_latency_ns > MAX_SNVD_LATENCY_NS {
            return Err(SnvdError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNVD_LATENCY_NS,
            });
        }

        if let Some(dampers) = expected_dampers {
            if dampers.len() != desc.evaluated_dampers_count as usize {
                return Err(SnvdError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snvd(dampers);
            if desc.damper_merkle_root != expected_merkle {
                return Err(SnvdError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snvd(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_dampers_count,
            [
                desc.mean_isolation_attenuation_db_x100,
                desc.mean_microphonic_rejection_ppm,
                desc.mean_phase_noise_floor_margin_ppm,
                desc.mean_piezo_damping_fidelity_ppm,
                desc.mean_residual_displacement_pm,
                desc.mean_fundamental_harm_skew_mhz,
            ],
            desc.execution_latency_ns,
            &desc.damper_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnvdError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snvd(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.damper_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnvdError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snvd_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnvdError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 331 (`SNVD`).
#[derive(Debug, Clone)]
pub struct SnvdCryoVibrationDampingEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl SnvdCryoVibrationDampingEngine {
    /// Creates a new Stage 331 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"SNVD-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and cryogenic vibration isolation thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        dampers: &[SnvdVibrationNode],
    ) -> Result<SnvdValidatedBatch, SnvdError> {
        if !is_valid_snvd_profile(profile_id) {
            return Err(SnvdError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnvdError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if dampers.is_empty() {
            return Err(SnvdError::EmptyVibrationDamperSet);
        }

        let mut sum_atten: u64 = 0;
        let mut sum_micro: u64 = 0;
        let mut sum_phase: u64 = 0;
        let mut sum_piezo: u64 = 0;
        let mut sum_disp: u64 = 0;
        let mut sum_skew: u64 = 0;

        for (index, damper) in dampers.iter().enumerate() {
            check_snvd_bound(
                index,
                "isolation_attenuation_db_x100",
                damper.isolation_attenuation_db_x100,
                MIN_SNVD_ISOLATION_ATTENUATION_DB_X100,
                8_000,
            )?;
            check_snvd_bound(
                index,
                "microphonic_rejection_ppm",
                damper.microphonic_rejection_ppm,
                MIN_SNVD_MICROPHONIC_REJECTION_PPM,
                1_000_000,
            )?;
            check_snvd_bound(
                index,
                "phase_noise_floor_margin_ppm",
                damper.phase_noise_floor_margin_ppm,
                MIN_SNVD_PHASE_NOISE_FLOOR_MARGIN_PPM,
                1_000_000,
            )?;
            check_snvd_bound(
                index,
                "piezo_damping_fidelity_ppm",
                damper.piezo_damping_fidelity_ppm,
                MIN_SNVD_PIEZO_DAMPING_FIDELITY_PPM,
                1_000_000,
            )?;
            if !(2..=1_500).contains(&damper.residual_displacement_pm) {
                return Err(SnvdError::DamperOutOfBounds {
                    index,
                    field: "residual_displacement_pm",
                    value: damper.residual_displacement_pm,
                });
            }
            if !(5..=800).contains(&damper.fundamental_harm_skew_mhz) {
                return Err(SnvdError::DamperOutOfBounds {
                    index,
                    field: "fundamental_harm_skew_mhz",
                    value: damper.fundamental_harm_skew_mhz,
                });
            }

            sum_atten += u64::from(damper.isolation_attenuation_db_x100);
            sum_micro += u64::from(damper.microphonic_rejection_ppm);
            sum_phase += u64::from(damper.phase_noise_floor_margin_ppm);
            sum_piezo += u64::from(damper.piezo_damping_fidelity_ppm);
            sum_disp += u64::from(damper.residual_displacement_pm);
            sum_skew += u64::from(damper.fundamental_harm_skew_mhz);
        }

        let count = dampers.len() as u64;
        Ok(SnvdValidatedBatch {
            profile_id,
            epoch,
            evaluated_dampers_count: dampers.len() as u32,
            mean_isolation_attenuation_db_x100: (sum_atten / count) as u32,
            mean_microphonic_rejection_ppm: (sum_micro / count) as u32,
            mean_phase_noise_floor_margin_ppm: (sum_phase / count) as u32,
            mean_piezo_damping_fidelity_ppm: (sum_piezo / count) as u32,
            mean_residual_displacement_pm: (sum_disp / count) as u32,
            mean_fundamental_harm_skew_mhz: (sum_skew / count) as u32,
            damper_merkle_root: derive_merkle_root_snvd(dampers),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnvdValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnvdDescriptor, SnvdError> {
        if execution_latency_ns > MAX_SNVD_LATENCY_NS {
            return Err(SnvdError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNVD_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snvd(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_dampers_count,
            [
                batch.mean_isolation_attenuation_db_x100,
                batch.mean_microphonic_rejection_ppm,
                batch.mean_phase_noise_floor_margin_ppm,
                batch.mean_piezo_damping_fidelity_ppm,
                batch.mean_residual_displacement_pm,
                batch.mean_fundamental_harm_skew_mhz,
            ],
            execution_latency_ns,
            &batch.damper_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snvd(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.damper_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnvdDescriptor {
            magic: SNVD_MAGIC,
            version: SNVD_WIRE_VERSION,
            flags: SNVD_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_dampers_count: batch.evaluated_dampers_count,
            mean_isolation_attenuation_db_x100: batch.mean_isolation_attenuation_db_x100,
            mean_microphonic_rejection_ppm: batch.mean_microphonic_rejection_ppm,
            mean_phase_noise_floor_margin_ppm: batch.mean_phase_noise_floor_margin_ppm,
            mean_piezo_damping_fidelity_ppm: batch.mean_piezo_damping_fidelity_ppm,
            mean_residual_displacement_pm: batch.mean_residual_displacement_pm,
            mean_fundamental_harm_skew_mhz: batch.mean_fundamental_harm_skew_mhz,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            damper_merkle_root: batch.damper_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snvd_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnvdDescriptor,
        dampers: &[SnvdVibrationNode],
    ) -> Result<[u8; SNVD_DESCRIPTOR_BYTES], SnvdError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnvdError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SnvdDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(dampers),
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
        dampers: &[SnvdVibrationNode],
        execution_latency_ns: u64,
    ) -> Result<(SnvdDescriptor, [u8; SNVD_DESCRIPTOR_BYTES]), SnvdError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, dampers)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, dampers)?;
        Ok((desc, wire))
    }
}

fn check_snvd_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), SnvdError> {
    if value < minimum {
        return Err(SnvdError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(SnvdError::DamperOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 331 cryogenic vibration damper fixture for tests and CLI certification.
#[must_use]
pub fn make_test_snvd_node(index: u32, epoch: u32) -> SnvdVibrationNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNVDNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnvdVibrationNode {
        damper_id: 26_000 + index,
        isolation_attenuation_db_x100: 4_850 + (index % 7) * 240,
        microphonic_rejection_ppm: 997_400 + (index % 5) * 380,
        phase_noise_floor_margin_ppm: 996_900 + (index % 6) * 390,
        piezo_damping_fidelity_ppm: 998_000 + (index % 4) * 350,
        residual_displacement_pm: 95 + (index % 6) * 40,
        fundamental_harm_skew_mhz: 45 + (index % 7) * 28,
        accelerometer_calibration_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnvdCryoVibrationDampingEngine {
        SnvdCryoVibrationDampingEngine::new(
            blake3_hash(b"SNVD-UNIT-MAC-KEY"),
            blake3_hash(b"SNVD-UNIT-TX-HGEI"),
            blake3_hash(b"SNVD-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snvd_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
            PROFILE_MASS_SPRING_CRYOSTAT_DAMPER,
            PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let dampers: Vec<SnvdVibrationNode> =
                (0..4).map(|idx| make_test_snvd_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &dampers, 205_000)
                .expect("SNVD lifecycle must succeed");
            assert_eq!(desc.magic, SNVD_MAGIC);
            assert_eq!(desc.version, SNVD_WIRE_VERSION);
            assert_eq!(desc.flags, SNVD_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_SNVD_LATENCY_NS);

            let verified =
                SnvdDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&dampers))
                    .expect("SNVD verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn snvd_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snvd_node(0, 1)]),
            Err(SnvdError::UnknownProfile(0xAAAA))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &[]),
            Err(SnvdError::EmptyVibrationDamperSet)
        );

        let mut low_atten = vec![make_test_snvd_node(0, 1), make_test_snvd_node(1, 1)];
        low_atten[1].isolation_attenuation_db_x100 = MIN_SNVD_ISOLATION_ATTENUATION_DB_X100 - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &low_atten),
            Err(SnvdError::ThresholdBelowMinimum {
                index: 1,
                field: "isolation_attenuation_db_x100",
                value: MIN_SNVD_ISOLATION_ATTENUATION_DB_X100 - 1,
                minimum: MIN_SNVD_ISOLATION_ATTENUATION_DB_X100,
            })
        );

        let mut bad_disp = vec![make_test_snvd_node(0, 1)];
        bad_disp[0].residual_displacement_pm = 1_501;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &bad_disp),
            Err(SnvdError::DamperOutOfBounds {
                index: 0,
                field: "residual_displacement_pm",
                value: 1_501,
            })
        );

        let good = vec![make_test_snvd_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_SNVD_LATENCY_NS + 1),
            Err(SnvdError::LatencySloExceeded {
                latency_ns: MAX_SNVD_LATENCY_NS + 1,
                max_ns: MAX_SNVD_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 2, &good, 195_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 2, &good, 195_000,),
            Err(SnvdError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn snvd_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_snvd(&[]),
            blake3_hash(b"SNVD-EMPTY-MERKLE")
        );
        let single = vec![make_test_snvd_node(0, 3)];
        let single_root = derive_merkle_root_snvd(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<SnvdVibrationNode> = (0..5).map(|idx| make_test_snvd_node(idx, 3)).collect();
        let even: Vec<SnvdVibrationNode> = (0..8).map(|idx| make_test_snvd_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_snvd(&odd);
        let r_odd_2 = derive_merkle_root_snvd(&odd);
        let r_even = derive_merkle_root_snvd(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_snvd_node(0, 3), make_test_snvd_node(1, 3)];
        let r_orig = derive_merkle_root_snvd(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_snvd(&swapped));
    }

    #[test]
    fn snvd_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snvd_node(0, 1);
        n.isolation_attenuation_db_x100 = 8_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &[n]),
            Err(SnvdError::DamperOutOfBounds {
                field: "isolation_attenuation_db_x100",
                ..
            })
        ));

        let mut n = make_test_snvd_node(0, 1);
        n.microphonic_rejection_ppm = MIN_SNVD_MICROPHONIC_REJECTION_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::ThresholdBelowMinimum {
                field: "microphonic_rejection_ppm",
                ..
            })
        ));
        n.microphonic_rejection_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::DamperOutOfBounds {
                field: "microphonic_rejection_ppm",
                ..
            })
        ));

        let mut n = make_test_snvd_node(0, 1);
        n.phase_noise_floor_margin_ppm = MIN_SNVD_PHASE_NOISE_FLOOR_MARGIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::ThresholdBelowMinimum {
                field: "phase_noise_floor_margin_ppm",
                ..
            })
        ));
        n.phase_noise_floor_margin_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::DamperOutOfBounds {
                field: "phase_noise_floor_margin_ppm",
                ..
            })
        ));

        let mut n = make_test_snvd_node(0, 1);
        n.piezo_damping_fidelity_ppm = MIN_SNVD_PIEZO_DAMPING_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::ThresholdBelowMinimum {
                field: "piezo_damping_fidelity_ppm",
                ..
            })
        ));
        n.piezo_damping_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::DamperOutOfBounds {
                field: "piezo_damping_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_snvd_node(0, 1);
        n.residual_displacement_pm = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION, 1, &[n]),
            Err(SnvdError::DamperOutOfBounds {
                field: "residual_displacement_pm",
                ..
            })
        ));

        let mut n = make_test_snvd_node(0, 1);
        n.fundamental_harm_skew_mhz = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::DamperOutOfBounds {
                field: "fundamental_harm_skew_mhz",
                ..
            })
        ));
        n.fundamental_harm_skew_mhz = 801;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PULSE_TUBE_ACTIVE_PIEZO_ISOLATION,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnvdError::DamperOutOfBounds {
                field: "fundamental_harm_skew_mhz",
                ..
            })
        ));

        let dampers = vec![make_test_snvd_node(0, 1), make_test_snvd_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_MASS_SPRING_CRYOSTAT_DAMPER, 1, &dampers, 210_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNVD");
        assert_eq!(wire[4], SNVD_WIRE_VERSION);
        assert_eq!(wire[5], SNVD_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MASS_SPRING_CRYOSTAT_DAMPER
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
            210_000
        );
        assert_eq!(&wire[112..144], &desc.damper_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnvdDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_dampers must succeed"),
            desc
        );
    }

    #[test]
    fn snvd_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnvdVibrationNode {
            damper_id: 1,
            isolation_attenuation_db_x100: MIN_SNVD_ISOLATION_ATTENUATION_DB_X100,
            microphonic_rejection_ppm: MIN_SNVD_MICROPHONIC_REJECTION_PPM,
            phase_noise_floor_margin_ppm: MIN_SNVD_PHASE_NOISE_FLOOR_MARGIN_PPM,
            piezo_damping_fidelity_ppm: MIN_SNVD_PIEZO_DAMPING_FIDELITY_PPM,
            residual_displacement_pm: 2,
            fundamental_harm_skew_mhz: 5,
            accelerometer_calibration_digest: blake3_hash(b"MIN-DAMPER"),
        };
        let max_node = SnvdVibrationNode {
            damper_id: 2,
            isolation_attenuation_db_x100: 8_000,
            microphonic_rejection_ppm: 1_000_000,
            phase_noise_floor_margin_ppm: 1_000_000,
            piezo_damping_fidelity_ppm: 1_000_000,
            residual_displacement_pm: 1_500,
            fundamental_harm_skew_mhz: 800,
            accelerometer_calibration_digest: blake3_hash(b"MAX-DAMPER"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_MICROPHONIC_COAX_PHASE_CANCEL,
                1,
                &[min_node, max_node],
                MAX_SNVD_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_isolation_attenuation_db_x100, 5_800);
        assert_eq!(desc.mean_microphonic_rejection_ppm, 997_500);
        assert_eq!(desc.mean_phase_noise_floor_margin_ppm, 997_000);
        assert_eq!(desc.mean_piezo_damping_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_residual_displacement_pm, 751);
        assert_eq!(desc.mean_fundamental_harm_skew_mhz, 402);
        assert_eq!(desc.execution_latency_ns, MAX_SNVD_LATENCY_NS);
    }
}
