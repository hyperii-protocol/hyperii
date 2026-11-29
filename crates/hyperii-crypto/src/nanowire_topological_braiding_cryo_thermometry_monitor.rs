#![forbid(unsafe_code)]

//! Stage 329 (`SNTD` — ADR-560 / CONF-311 / Chapter 313):
//! Cryogenic Superconducting Nanowire Topological Anyonic Multi-Qubit Non-Abelian
//! Braiding Dilution-Stage Precision Thermometry & Mixing-Chamber Thermal Drift
//! Telemetry Engine.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cryogenic thermometry sensors, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`SNTD`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-SNTD-CRYO-THERMOMETRY-MONITOR-V1`, and a 10.00 ms SLO.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 329 (`SNTD`).
pub const SNTD_MAGIC: [u8; 4] = [0x53, 0x4E, 0x54, 0x44];
/// Wire protocol version for Stage 329 descriptors.
pub const SNTD_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SntdDescriptor`].
pub const SNTD_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 329 descriptors.
pub const SNTD_FLAG_THERMOMETRY_CALIBRATED: u8 = 0x01;
pub const SNTD_FLAG_MIXING_STAGE_LOCKED: u8 = 0x02;
pub const SNTD_FLAG_DRIFT_COMP_ACTIVE: u8 = 0x04;
pub const SNTD_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNTD_DEFAULT_FLAGS: u8 = SNTD_FLAG_THERMOMETRY_CALIBRATED
    | SNTD_FLAG_MIXING_STAGE_LOCKED
    | SNTD_FLAG_DRIFT_COMP_ACTIVE
    | SNTD_FLAG_PQ_AUTHENTICATED;

/// Supported dilution-stage precision thermometry profiles.
pub const PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY: u16 = 0x0101;
pub const PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID: u16 = 0x0102;
pub const PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG: u16 = 0x0103;

/// Maximum permitted cryo thermometry monitor latency (10.00 ms).
pub const MAX_SNTD_LATENCY_NS: u64 = 10_000_000;
/// Minimum required sensor calibration accuracy (0.995000 = 995,000 ppm).
pub const MIN_SNTD_CALIBRATION_ACCURACY_PPM: u32 = 995_000;
/// Minimum required mixing-chamber thermal stability (0.996000 = 996,000 ppm).
pub const MIN_SNTD_MIXING_STABILITY_PPM: u32 = 996_000;
/// Minimum required sensor self-heating electrical isolation (34.00 dB = 3,400 x100).
pub const MIN_SNTD_SELF_HEATING_ISOLATION_DB_X100: u32 = 3_400;
/// Minimum required closed-loop drift compensation fidelity (0.994000 = 994,000 ppm).
pub const MIN_SNTD_DRIFT_COMP_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 329 keyed MACs.
pub const SNTD_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNTD-CRYO-THERMOMETRY-MONITOR-V1";

/// Error variants surfaced by Stage 329 cryo thermometry synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntdError {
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
    EmptyThermometrySensorSet,
    SensorOutOfBounds {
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

impl fmt::Display for SntdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNTD byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid SNTD magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNTD wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNTD header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown SNTD thermometry profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic SNTD epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyThermometrySensorSet => write!(f, "empty SNTD thermometry sensor set"),
            Self::SensorOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "SNTD sensor {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "SNTD sensor {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNTD latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNTD Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "SNTD telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "SNTD post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "SNTD keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for SntdError {}

/// Per-sensor dilution-stage precision thermometry telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntdThermometryNode {
    pub sensor_id: u32,
    pub sensor_calibration_accuracy_ppm: u32,
    pub mixing_chamber_stability_ppm: u32,
    pub self_heating_isolation_db_x100: u32,
    pub drift_compensation_fidelity_ppm: u32,
    pub mixing_chamber_temp_uk: u32,
    pub thermal_gradient_skew_uk: u32,
    pub thermometry_calibration_digest: [u8; 32],
}

impl SntdThermometryNode {
    /// Deterministic BLAKE3 leaf hash representing this thermometry sensor.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNTDLEAF");
        buf[8..12].copy_from_slice(&self.sensor_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.sensor_calibration_accuracy_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.mixing_chamber_stability_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.self_heating_isolation_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.drift_compensation_fidelity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.mixing_chamber_temp_uk.to_le_bytes());
        buf[32..36].copy_from_slice(&self.thermal_gradient_skew_uk.to_le_bytes());
        buf[36..68].copy_from_slice(&self.thermometry_calibration_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 329 (`SNTD`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sensors_count: u32,
    pub mean_sensor_calibration_accuracy_ppm: u32,
    pub mean_mixing_chamber_stability_ppm: u32,
    pub mean_self_heating_isolation_db_x100: u32,
    pub mean_drift_compensation_fidelity_ppm: u32,
    pub mean_mixing_chamber_temp_uk: u32,
    pub mean_thermal_gradient_skew_uk: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub sensor_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SntdDescriptor>() == SNTD_DESCRIPTOR_BYTES);

/// Validated cryo thermometry batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntdValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_sensors_count: u32,
    pub mean_sensor_calibration_accuracy_ppm: u32,
    pub mean_mixing_chamber_stability_ppm: u32,
    pub mean_self_heating_isolation_db_x100: u32,
    pub mean_drift_compensation_fidelity_ppm: u32,
    pub mean_mixing_chamber_temp_uk: u32,
    pub mean_thermal_gradient_skew_uk: u32,
    pub sensor_merkle_root: [u8; 32],
}

/// Validates whether a Stage 329 thermometry profile identifier is supported.
#[must_use]
pub const fn is_valid_sntd_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY
            | PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID
            | PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over thermometry sensors.
#[must_use]
pub fn derive_merkle_root_sntd(sensors: &[SntdThermometryNode]) -> [u8; 32] {
    if sensors.is_empty() {
        return blake3_hash(b"SNTD-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = sensors.iter().map(SntdThermometryNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"SNTDNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated thermometry metrics.
#[must_use]
pub fn derive_telemetry_digest_sntd(
    profile_id: u16,
    epoch: u32,
    evaluated_sensors_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    sensor_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"SNTD-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_sensors_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(sensor_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 329 epochs.
#[must_use]
pub fn derive_post_state_root_sntd(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    sensor_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"SNTD-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(sensor_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 329 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_sntd_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(SNTD_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(SNTD_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl SntdDescriptor {
    /// Serializes the Stage 329 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNTD_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNTD_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_sensors_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_sensor_calibration_accuracy_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_mixing_chamber_stability_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_self_heating_isolation_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_drift_compensation_fidelity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_mixing_chamber_temp_uk.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_thermal_gradient_skew_uk.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.sensor_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SntdError> {
        if bytes.len() != SNTD_DESCRIPTOR_BYTES {
            return Err(SntdError::InvalidLength {
                expected: SNTD_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_sensors_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_sensor_calibration_accuracy_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_mixing_chamber_stability_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_self_heating_isolation_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_drift_compensation_fidelity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_mixing_chamber_temp_uk =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_thermal_gradient_skew_uk =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut sensor_merkle_root = [0u8; 32];
        sensor_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_sensors_count,
            mean_sensor_calibration_accuracy_ppm,
            mean_mixing_chamber_stability_ppm,
            mean_self_heating_isolation_db_x100,
            mean_drift_compensation_fidelity_ppm,
            mean_mixing_chamber_temp_uk,
            mean_thermal_gradient_skew_uk,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            sensor_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 329 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_sensors: Option<&[SntdThermometryNode]>,
    ) -> Result<Self, SntdError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNTD_MAGIC {
            return Err(SntdError::InvalidMagic(desc.magic));
        }
        if desc.version != SNTD_WIRE_VERSION {
            return Err(SntdError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNTD_DEFAULT_FLAGS {
            return Err(SntdError::InvalidFlags(desc.flags));
        }
        if !is_valid_sntd_profile(desc.profile_id) {
            return Err(SntdError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_sensors_count == 0 {
            return Err(SntdError::EmptyThermometrySensorSet);
        }
        if desc.execution_latency_ns > MAX_SNTD_LATENCY_NS {
            return Err(SntdError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNTD_LATENCY_NS,
            });
        }

        if let Some(sensors) = expected_sensors {
            if sensors.len() != desc.evaluated_sensors_count as usize {
                return Err(SntdError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_sntd(sensors);
            if desc.sensor_merkle_root != expected_merkle {
                return Err(SntdError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_sntd(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_sensors_count,
            [
                desc.mean_sensor_calibration_accuracy_ppm,
                desc.mean_mixing_chamber_stability_ppm,
                desc.mean_self_heating_isolation_db_x100,
                desc.mean_drift_compensation_fidelity_ppm,
                desc.mean_mixing_chamber_temp_uk,
                desc.mean_thermal_gradient_skew_uk,
            ],
            desc.execution_latency_ns,
            &desc.sensor_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SntdError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_sntd(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.sensor_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SntdError::InvalidPostStateRoot);
        }

        let expected_mac = compute_sntd_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SntdError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 329 (`SNTD`).
#[derive(Debug, Clone)]
pub struct SntdCryoThermometryEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl SntdCryoThermometryEngine {
    /// Creates a new Stage 329 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"SNTD-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and dilution-stage thermometry thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        sensors: &[SntdThermometryNode],
    ) -> Result<SntdValidatedBatch, SntdError> {
        if !is_valid_sntd_profile(profile_id) {
            return Err(SntdError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SntdError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if sensors.is_empty() {
            return Err(SntdError::EmptyThermometrySensorSet);
        }

        let mut sum_acc: u64 = 0;
        let mut sum_stab: u64 = 0;
        let mut sum_isol: u64 = 0;
        let mut sum_drift: u64 = 0;
        let mut sum_temp: u64 = 0;
        let mut sum_skew: u64 = 0;

        for (index, sensor) in sensors.iter().enumerate() {
            check_sntd_bound(
                index,
                "sensor_calibration_accuracy_ppm",
                sensor.sensor_calibration_accuracy_ppm,
                MIN_SNTD_CALIBRATION_ACCURACY_PPM,
                1_000_000,
            )?;
            check_sntd_bound(
                index,
                "mixing_chamber_stability_ppm",
                sensor.mixing_chamber_stability_ppm,
                MIN_SNTD_MIXING_STABILITY_PPM,
                1_000_000,
            )?;
            check_sntd_bound(
                index,
                "self_heating_isolation_db_x100",
                sensor.self_heating_isolation_db_x100,
                MIN_SNTD_SELF_HEATING_ISOLATION_DB_X100,
                7_500,
            )?;
            check_sntd_bound(
                index,
                "drift_compensation_fidelity_ppm",
                sensor.drift_compensation_fidelity_ppm,
                MIN_SNTD_DRIFT_COMP_PPM,
                1_000_000,
            )?;
            if !(4_000..=35_000).contains(&sensor.mixing_chamber_temp_uk) {
                return Err(SntdError::SensorOutOfBounds {
                    index,
                    field: "mixing_chamber_temp_uk",
                    value: sensor.mixing_chamber_temp_uk,
                });
            }
            if !(5..=1_200).contains(&sensor.thermal_gradient_skew_uk) {
                return Err(SntdError::SensorOutOfBounds {
                    index,
                    field: "thermal_gradient_skew_uk",
                    value: sensor.thermal_gradient_skew_uk,
                });
            }

            sum_acc += u64::from(sensor.sensor_calibration_accuracy_ppm);
            sum_stab += u64::from(sensor.mixing_chamber_stability_ppm);
            sum_isol += u64::from(sensor.self_heating_isolation_db_x100);
            sum_drift += u64::from(sensor.drift_compensation_fidelity_ppm);
            sum_temp += u64::from(sensor.mixing_chamber_temp_uk);
            sum_skew += u64::from(sensor.thermal_gradient_skew_uk);
        }

        let count = sensors.len() as u64;
        Ok(SntdValidatedBatch {
            profile_id,
            epoch,
            evaluated_sensors_count: sensors.len() as u32,
            mean_sensor_calibration_accuracy_ppm: (sum_acc / count) as u32,
            mean_mixing_chamber_stability_ppm: (sum_stab / count) as u32,
            mean_self_heating_isolation_db_x100: (sum_isol / count) as u32,
            mean_drift_compensation_fidelity_ppm: (sum_drift / count) as u32,
            mean_mixing_chamber_temp_uk: (sum_temp / count) as u32,
            mean_thermal_gradient_skew_uk: (sum_skew / count) as u32,
            sensor_merkle_root: derive_merkle_root_sntd(sensors),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SntdValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SntdDescriptor, SntdError> {
        if execution_latency_ns > MAX_SNTD_LATENCY_NS {
            return Err(SntdError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNTD_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_sntd(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_sensors_count,
            [
                batch.mean_sensor_calibration_accuracy_ppm,
                batch.mean_mixing_chamber_stability_ppm,
                batch.mean_self_heating_isolation_db_x100,
                batch.mean_drift_compensation_fidelity_ppm,
                batch.mean_mixing_chamber_temp_uk,
                batch.mean_thermal_gradient_skew_uk,
            ],
            execution_latency_ns,
            &batch.sensor_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_sntd(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.sensor_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SntdDescriptor {
            magic: SNTD_MAGIC,
            version: SNTD_WIRE_VERSION,
            flags: SNTD_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_sensors_count: batch.evaluated_sensors_count,
            mean_sensor_calibration_accuracy_ppm: batch.mean_sensor_calibration_accuracy_ppm,
            mean_mixing_chamber_stability_ppm: batch.mean_mixing_chamber_stability_ppm,
            mean_self_heating_isolation_db_x100: batch.mean_self_heating_isolation_db_x100,
            mean_drift_compensation_fidelity_ppm: batch.mean_drift_compensation_fidelity_ppm,
            mean_mixing_chamber_temp_uk: batch.mean_mixing_chamber_temp_uk,
            mean_thermal_gradient_skew_uk: batch.mean_thermal_gradient_skew_uk,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            sensor_merkle_root: batch.sensor_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_sntd_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SntdDescriptor,
        sensors: &[SntdThermometryNode],
    ) -> Result<[u8; SNTD_DESCRIPTOR_BYTES], SntdError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SntdError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = SntdDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(sensors),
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
        sensors: &[SntdThermometryNode],
        execution_latency_ns: u64,
    ) -> Result<(SntdDescriptor, [u8; SNTD_DESCRIPTOR_BYTES]), SntdError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, sensors)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, sensors)?;
        Ok((desc, wire))
    }
}

fn check_sntd_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), SntdError> {
    if value < minimum {
        return Err(SntdError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(SntdError::SensorOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 329 cryogenic thermometry sensor fixture for tests and CLI certification.
#[must_use]
pub fn make_test_sntd_node(index: u32, epoch: u32) -> SntdThermometryNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNTDSENS");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SntdThermometryNode {
        sensor_id: 24_000 + index,
        sensor_calibration_accuracy_ppm: 997_600 + (index % 5) * 350,
        mixing_chamber_stability_ppm: 998_100 + (index % 4) * 320,
        self_heating_isolation_db_x100: 4_400 + (index % 7) * 210,
        drift_compensation_fidelity_ppm: 996_700 + (index % 6) * 380,
        mixing_chamber_temp_uk: 10_500 + (index % 6) * 650,
        thermal_gradient_skew_uk: 85 + (index % 7) * 45,
        thermometry_calibration_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SntdCryoThermometryEngine {
        SntdCryoThermometryEngine::new(
            blake3_hash(b"SNTD-UNIT-MAC-KEY"),
            blake3_hash(b"SNTD-UNIT-TX-HGEI"),
            blake3_hash(b"SNTD-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn sntd_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
            PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID,
            PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let sensors: Vec<SntdThermometryNode> =
                (0..4).map(|idx| make_test_sntd_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &sensors, 225_000)
                .expect("SNTD lifecycle must succeed");
            assert_eq!(desc.magic, SNTD_MAGIC);
            assert_eq!(desc.version, SNTD_WIRE_VERSION);
            assert_eq!(desc.flags, SNTD_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_SNTD_LATENCY_NS);

            let verified =
                SntdDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&sensors))
                    .expect("SNTD verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn sntd_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_sntd_node(0, 1)]),
            Err(SntdError::UnknownProfile(0xAAAA))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &[]),
            Err(SntdError::EmptyThermometrySensorSet)
        );

        let mut low_acc = vec![make_test_sntd_node(0, 1), make_test_sntd_node(1, 1)];
        low_acc[1].sensor_calibration_accuracy_ppm = MIN_SNTD_CALIBRATION_ACCURACY_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &low_acc),
            Err(SntdError::ThresholdBelowMinimum {
                index: 1,
                field: "sensor_calibration_accuracy_ppm",
                value: MIN_SNTD_CALIBRATION_ACCURACY_PPM - 1,
                minimum: MIN_SNTD_CALIBRATION_ACCURACY_PPM,
            })
        );

        let mut bad_temp = vec![make_test_sntd_node(0, 1)];
        bad_temp[0].mixing_chamber_temp_uk = 35_001;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &bad_temp),
            Err(SntdError::SensorOutOfBounds {
                index: 0,
                field: "mixing_chamber_temp_uk",
                value: 35_001,
            })
        );

        let good = vec![make_test_sntd_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_SNTD_LATENCY_NS + 1),
            Err(SntdError::LatencySloExceeded {
                latency_ns: MAX_SNTD_LATENCY_NS + 1,
                max_ns: MAX_SNTD_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                2,
                &good,
                195_000,
            )
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                2,
                &good,
                195_000,
            ),
            Err(SntdError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn sntd_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_sntd(&[]),
            blake3_hash(b"SNTD-EMPTY-MERKLE")
        );
        let single = vec![make_test_sntd_node(0, 3)];
        let single_root = derive_merkle_root_sntd(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<SntdThermometryNode> = (0..5).map(|idx| make_test_sntd_node(idx, 3)).collect();
        let even: Vec<SntdThermometryNode> =
            (0..8).map(|idx| make_test_sntd_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_sntd(&odd);
        let r_odd_2 = derive_merkle_root_sntd(&odd);
        let r_even = derive_merkle_root_sntd(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_sntd_node(0, 3), make_test_sntd_node(1, 3)];
        let r_orig = derive_merkle_root_sntd(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_sntd(&swapped));
    }

    #[test]
    fn sntd_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_sntd_node(0, 1);
        n.sensor_calibration_accuracy_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &[n]),
            Err(SntdError::SensorOutOfBounds {
                field: "sensor_calibration_accuracy_ppm",
                ..
            })
        ));

        let mut n = make_test_sntd_node(0, 1);
        n.mixing_chamber_stability_ppm = MIN_SNTD_MIXING_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::ThresholdBelowMinimum {
                field: "mixing_chamber_stability_ppm",
                ..
            })
        ));
        n.mixing_chamber_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::SensorOutOfBounds {
                field: "mixing_chamber_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_sntd_node(0, 1);
        n.self_heating_isolation_db_x100 = MIN_SNTD_SELF_HEATING_ISOLATION_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::ThresholdBelowMinimum {
                field: "self_heating_isolation_db_x100",
                ..
            })
        ));
        n.self_heating_isolation_db_x100 = 7_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::SensorOutOfBounds {
                field: "self_heating_isolation_db_x100",
                ..
            })
        ));

        let mut n = make_test_sntd_node(0, 1);
        n.drift_compensation_fidelity_ppm = MIN_SNTD_DRIFT_COMP_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::ThresholdBelowMinimum {
                field: "drift_compensation_fidelity_ppm",
                ..
            })
        ));
        n.drift_compensation_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::SensorOutOfBounds {
                field: "drift_compensation_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_sntd_node(0, 1);
        n.mixing_chamber_temp_uk = 3_999;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY, 1, &[n]),
            Err(SntdError::SensorOutOfBounds {
                field: "mixing_chamber_temp_uk",
                ..
            })
        ));

        let mut n = make_test_sntd_node(0, 1);
        n.thermal_gradient_skew_uk = 4;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::SensorOutOfBounds {
                field: "thermal_gradient_skew_uk",
                ..
            })
        ));
        n.thermal_gradient_skew_uk = 1_201;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_COULOMB_BLOCKADE_PRIMARY_THERMOMETRY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SntdError::SensorOutOfBounds {
                field: "thermal_gradient_skew_uk",
                ..
            })
        ));

        let sensors = vec![make_test_sntd_node(0, 1), make_test_sntd_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID,
                1,
                &sensors,
                210_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNTD");
        assert_eq!(wire[4], SNTD_WIRE_VERSION);
        assert_eq!(wire[5], SNTD_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_RUTHENIUM_OXIDE_MIXING_CHAMBER_PID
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
        assert_eq!(&wire[112..144], &desc.sensor_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SntdDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_sensors must succeed"),
            desc
        );
    }

    #[test]
    fn sntd_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SntdThermometryNode {
            sensor_id: 1,
            sensor_calibration_accuracy_ppm: MIN_SNTD_CALIBRATION_ACCURACY_PPM,
            mixing_chamber_stability_ppm: MIN_SNTD_MIXING_STABILITY_PPM,
            self_heating_isolation_db_x100: MIN_SNTD_SELF_HEATING_ISOLATION_DB_X100,
            drift_compensation_fidelity_ppm: MIN_SNTD_DRIFT_COMP_PPM,
            mixing_chamber_temp_uk: 4_000,
            thermal_gradient_skew_uk: 5,
            thermometry_calibration_digest: blake3_hash(b"MIN-NODE"),
        };
        let max_node = SntdThermometryNode {
            sensor_id: 2,
            sensor_calibration_accuracy_ppm: 1_000_000,
            mixing_chamber_stability_ppm: 1_000_000,
            self_heating_isolation_db_x100: 7_500,
            drift_compensation_fidelity_ppm: 1_000_000,
            mixing_chamber_temp_uk: 35_000,
            thermal_gradient_skew_uk: 1_200,
            thermometry_calibration_digest: blake3_hash(b"MAX-NODE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_NOISE_THERMOMETRY_DRIFT_WATCHDOG,
                1,
                &[min_node, max_node],
                MAX_SNTD_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_sensor_calibration_accuracy_ppm, 997_500);
        assert_eq!(desc.mean_mixing_chamber_stability_ppm, 998_000);
        assert_eq!(desc.mean_self_heating_isolation_db_x100, 5_450);
        assert_eq!(desc.mean_drift_compensation_fidelity_ppm, 997_000);
        assert_eq!(desc.mean_mixing_chamber_temp_uk, 19_500);
        assert_eq!(desc.mean_thermal_gradient_skew_uk, 602);
        assert_eq!(desc.execution_latency_ns, MAX_SNTD_LATENCY_NS);
    }
}
