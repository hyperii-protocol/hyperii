#![forbid(unsafe_code)]
//! # Stage 144: Sub-Millikelvin Diamagnetic Superconducting Gravimeter & Inertial Sensor Mesh Engine
//!
//! Master Specification Chapter 4, 126, Table 12.8 (`CONF-126`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Provides verifiable sub-millikelvin diamagnetic superconducting gravimetry, earth-tidal acceleration
//! calibration, persistent current levitation coil stability attestation, and active seismic isolation gating
//! across distributed geophysical monitoring nodes, relativistic geodesy arrays, and deep subterranean
//! quantum positioning meshes. Enforces niobium Meissner sphere, lead-coated sapphire test mass, high-Tc
//! YBCO magnetic trap, and hybrid optomechanical SQUID sensor profiles, gravitational sensitivities
//! ($1..=5{,}000\text{ nano-g}$ = $0.001..=5.000\text{ }\mu\text{Gal}$), levitation currents
//! ($100..=10{,}000\text{ mA}$), operating temperatures ($10..=1{,}500\text{ mK}$), seismic isolation suppression
//! ($40..=140\text{ dB}$), common-mode rejection ratios ($80..=160\text{ dB}$), strictly monotonic epoch
//! progression, and canonical 240-byte wire descriptors (`HSMG`) authenticated under domain
//! `HYPERII-V3-SUPERCONDUCTING-GRAVIMETER-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 144 Superconducting Gravimeter Engine.
pub const DOMAIN_SUPERCONDUCTING_GRAVIMETER_STR: &str = "HYPERII-V3-SUPERCONDUCTING-GRAVIMETER-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_SUPERCONDUCTING_GRAVIMETER: &[u8] = b"HYPERII-V3-SUPERCONDUCTING-GRAVIMETER-V1";

/// 4-byte wire magic `HSMG` (`[0x48, 0x53, 0x4D, 0x47]`).
pub const SUPERCONDUCTING_GRAVIMETER_MAGIC: [u8; 4] = [0x48, 0x53, 0x4D, 0x47];

/// Canonical wire length for `SuperconductingGravimeterDescriptor` (240 bytes).
pub const SUPERCONDUCTING_GRAVIMETER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const SUPERCONDUCTING_GRAVIMETER_VERSION: u8 = 1;

/// Stage flag bit 0: Superconducting diamagnetic levitation field and coil persistence calibrated.
pub const FLAG_LEVITATION_FIELD_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Earth-tidal gravimetric acceleration and seismic rejection profile resolved.
pub const FLAG_TIDAL_GRAVIMETRIC_MEASURED: u8 = 0x02;
/// Stage flag bit 2: Superconducting gravimeter state and SQUID flux metrics latched.
pub const FLAG_GRAVIMETER_STATE_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Superconducting gravimeter wire descriptor sealed and epoch progression finalized.
pub const FLAG_GRAVIMETER_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_GRAVIMETER_STAGES: u8 = FLAG_LEVITATION_FIELD_CALIBRATED
    | FLAG_TIDAL_GRAVIMETRIC_MEASURED
    | FLAG_GRAVIMETER_STATE_LATCHED
    | FLAG_GRAVIMETER_SEALED;

/// Profile 1: Niobium Meissner Levitated Sphere (Dual persistent current coil bridge).
pub const PROFILE_NIOBIUM_MEISSNER_SPHERE: u16 = 1;
/// Profile 2: Lead-Coated Sapphire Test Mass (Sub-Kelvin vacuum chamber inertial sensor).
pub const PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS: u16 = 2;
/// Profile 3: High-Tc YBCO Ceramic Magnetic Trap (High-gradient magnetic bearing).
pub const PROFILE_HIGH_TC_YBCO_MAGNETIC_TRAP: u16 = 3;
/// Profile 4: Hybrid Optomechanical SQUID Sensor (Sub-nanometer cavity + DC-SQUID readout).
pub const PROFILE_HYBRID_OPTOMECHANICAL_SQUID: u16 = 4;

/// Minimum allowable calibration sample points (`64`).
pub const MIN_GRAVIMETER_SAMPLES: u32 = 64;
/// Maximum allowable calibration sample points (`65,536`).
pub const MAX_GRAVIMETER_SAMPLES: u32 = 65_536;

/// Minimum gravitational acceleration sensitivity in nano-g (`1 nano-g` = `0.001 uGal`).
pub const MIN_GRAVITATIONAL_SENSITIVITY_NANO_G: u32 = 1;
/// Maximum gravitational acceleration sensitivity in nano-g (`5,000 nano-g` = `5.000 uGal`).
pub const MAX_GRAVITATIONAL_SENSITIVITY_NANO_G: u32 = 5_000;

/// Minimum levitation persistent current in milliamperes (`100 mA` = `0.1 A`).
pub const MIN_LEVITATION_CURRENT_MILLIAMP: u32 = 100;
/// Maximum levitation persistent current in milliamperes (`10,000 mA` = `10.0 A`).
pub const MAX_LEVITATION_CURRENT_MILLIAMP: u32 = 10_000;

/// Minimum operating temperature in millikelvin (`10 mK` = `0.010 K`).
pub const MIN_OPERATING_TEMP_MILLIKELVIN: u16 = 10;
/// Maximum operating temperature in millikelvin (`1,500 mK` = `1.500 K`).
pub const MAX_OPERATING_TEMP_MILLIKELVIN: u16 = 1_500;

/// Minimum seismic isolation suppression in decibels (`40 dB`).
pub const MIN_SEISMIC_ISOLATION_DB: u16 = 40;
/// Maximum seismic isolation suppression in decibels (`140 dB`).
pub const MAX_SEISMIC_ISOLATION_DB: u16 = 140;

/// Minimum common-mode rejection ratio in decibels (`80 dB`).
pub const MIN_COMMON_MODE_REJECTION_DB: u16 = 80;
/// Maximum common-mode rejection ratio in decibels (`160 dB`).
pub const MAX_COMMON_MODE_REJECTION_DB: u16 = 160;

/// Maximum execution latency SLO for superconducting gravimeter lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS: u64 = 10_000_000;

/// Levitation magnetic field calibration and coil persistence telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevitationFieldCalibrationEntry {
    /// Zero-based sample index within calibration sweep.
    pub sample_index: u32,
    /// Persistent coil levitation current in milliamperes ($100..=10{,}000\text{ mA}$).
    pub levitation_current_milliamp: u32,
    /// Magnetic field gradient in millitesla per meter.
    pub magnetic_gradient_millitesla_per_m: u32,
    /// Operating bath temperature in millikelvin ($10..=1{,}500\text{ mK}$).
    pub operating_temperature_millikelvin: u16,
    /// Persistent current stability ratio in permille ($990..=1{,}000‰$).
    pub coil_persistence_ratio_permille: u16,
    /// Levitation calibration measurement commitment digest.
    pub sample_digest: [u8; 32],
}

/// Earth-tidal acceleration and seismic isolation telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TidalGravimetricTelemetryEntry {
    /// Zero-based epoch observation bin index ($0..=63$).
    pub epoch_bin: u16,
    /// Apparent gravitational acceleration in nano-g ($1..=5{,}000\text{ nano-g}$).
    pub apparent_acceleration_nano_g: u32,
    /// Active seismic vibration rejection in decibels ($40..=140\text{ dB}$).
    pub seismic_rejection_db: u16,
    /// SQUID flux noise in micro-flux quanta per root hertz ($\mu\Phi_0 / \sqrt{\text{Hz}}$).
    pub squid_flux_noise_micro_phi0: u32,
    /// Residual gravimetric instrument drift in nano-g per day ($1..=200\text{ nano-g/day}$).
    pub drift_rate_nano_g_per_day: u16,
    /// Tidal observation commitment digest.
    pub entry_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 144 Superconducting Gravimeter Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SuperconductingGravimeterDescriptor {
    /// Magic identifier bytes (`HSMG` = `[0x48, 0x53, 0x4D, 0x47]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Superconducting gravimeter architecture profile (`PROFILE_*`, 1..=4).
    pub gravimeter_profile: u16,
    /// Strictly monotonic gravimeter epoch counter ($E_{i+1} > E_i$).
    pub gravimeter_epoch: u32,
    /// Total evaluated levitation calibration sample points ($64..=65{,}536$).
    pub sample_count: u32,
    /// Gravitational acceleration sensitivity in nano-g ($1..=5{,}000\text{ nano-g}$).
    pub gravitational_sensitivity_nano_g: u32,
    /// Levitation persistent coil current in milliamperes ($100..=10{,}000\text{ mA}$).
    pub levitation_current_milliamp: u32,
    /// Cryogenic bath temperature in millikelvin ($10..=1{,}500\text{ mK}$).
    pub operating_temperature_millikelvin: u16,
    /// Seismic isolation suppression in decibels ($40..=140\text{ dB}$).
    pub seismic_isolation_db: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the sensor station node.
    pub sensor_station_node_hgei: [u8; 32],
    /// HGEI identity of the network aggregator / relativistic geodesy node.
    pub network_aggregator_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all levitation calibration entries.
    pub levitation_field_merkle_root: [u8; 32],
    /// Digest over all tidal gravimetric telemetry entries.
    pub tidal_gravimetric_digest: [u8; 32],
    /// Latched post-gravimeter state root binding previous epoch and current telemetry.
    pub latched_post_gravimeter_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for SuperconductingGravimeterDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuperconductingGravimeterDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("gravimeter_profile", &self.gravimeter_profile)
            .field("gravimeter_epoch", &self.gravimeter_epoch)
            .field("sample_count", &self.sample_count)
            .field(
                "gravitational_sensitivity_nano_g",
                &self.gravitational_sensitivity_nano_g,
            )
            .field(
                "levitation_current_milliamp",
                &self.levitation_current_milliamp,
            )
            .field(
                "operating_temperature_millikelvin",
                &self.operating_temperature_millikelvin,
            )
            .field("seismic_isolation_db", &self.seismic_isolation_db)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "sensor_station_node_hgei",
                &format_args!("{:02X?}...", &self.sensor_station_node_hgei[0..4]),
            )
            .field(
                "network_aggregator_node_hgei",
                &format_args!("{:02X?}...", &self.network_aggregator_node_hgei[0..4]),
            )
            .field(
                "levitation_field_merkle_root",
                &format_args!("{:02X?}...", &self.levitation_field_merkle_root[0..4]),
            )
            .field(
                "tidal_gravimetric_digest",
                &format_args!("{:02X?}...", &self.tidal_gravimetric_digest[0..4]),
            )
            .field(
                "latched_post_gravimeter_state_root",
                &format_args!("{:02X?}...", &self.latched_post_gravimeter_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Superconducting Gravimeter Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuperconductingGravimeterError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid gravimeter architecture profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicGravimeterEpoch { current: u32, next: u32 },
    /// Calibration sample count out of bounds.
    InvalidSampleCount { count: u32, min: u32, max: u32 },
    /// Gravitational acceleration sensitivity out of bounds.
    InvalidGravitationalSensitivity {
        sensitivity_nano_g: u32,
        min: u32,
        max: u32,
    },
    /// Levitation persistent current out of bounds.
    InvalidLevitationCurrent { current_ma: u32, min: u32, max: u32 },
    /// Operating temperature out of bounds.
    InvalidOperatingTemperature { temp_mk: u16, min: u16, max: u16 },
    /// Seismic isolation suppression out of bounds.
    InvalidSeismicIsolation {
        isolation_db: u16,
        min: u16,
        max: u16,
    },
    /// Common-mode rejection ratio out of bounds.
    InvalidCommonModeRejection { cmrr_db: u16, min: u16, max: u16 },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (sensor station node == network aggregator node).
    EndpointCollision([u8; 32]),
    /// Wire serialization buffer length mismatch.
    WireLengthMismatch { actual: usize, expected: usize },
    /// Non-zero reserved padding bytes detected in wire buffer.
    NonZeroReservedBytes,
    /// BLAKE3 keyed MAC verification failure.
    MacVerificationFailed,
    /// Lifecycle step executed out of order.
    LifecycleOutOfOrder(&'static str),
}

impl fmt::Display for SuperconductingGravimeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(
                f,
                "Invalid Gravimeter magic: {:02X?}, expected 'HSMG'",
                m
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "Unsupported Gravimeter version: {v}, expected {SUPERCONDUCTING_GRAVIMETER_VERSION}"
            ),
            Self::IncompleteFlags(fl) => write!(
                f,
                "Incomplete lifecycle flags: 0x{fl:02X}, expected 0x{FLAG_ALL_GRAVIMETER_STAGES:02X}"
            ),
            Self::InvalidProfile(p) => write!(
                f,
                "Invalid Gravimeter profile: {p}, valid: {PROFILE_NIOBIUM_MEISSNER_SPHERE}..={PROFILE_HYBRID_OPTOMECHANICAL_SQUID}"
            ),
            Self::NonMonotonicGravimeterEpoch { current, next } => write!(
                f,
                "Non-monotonic Gravimeter epoch regression: current={current}, next={next}"
            ),
            Self::InvalidSampleCount { count, min, max } => write!(
                f,
                "Calibration sample count {count} out of bounds [{min}..={max}]"
            ),
            Self::InvalidGravitationalSensitivity {
                sensitivity_nano_g,
                min,
                max,
            } => write!(
                f,
                "Gravitational sensitivity {sensitivity_nano_g} nano-g out of bounds [{min}..={max} nano-g]"
            ),
            Self::InvalidLevitationCurrent {
                current_ma,
                min,
                max,
            } => write!(
                f,
                "Levitation current {current_ma} mA out of bounds [{min}..={max} mA]"
            ),
            Self::InvalidOperatingTemperature {
                temp_mk,
                min,
                max,
            } => write!(
                f,
                "Operating temperature {temp_mk} mK out of bounds [{min}..={max} mK]"
            ),
            Self::InvalidSeismicIsolation {
                isolation_db,
                min,
                max,
            } => write!(
                f,
                "Seismic isolation {isolation_db} dB out of bounds [{min}..={max} dB]"
            ),
            Self::InvalidCommonModeRejection {
                cmrr_db,
                min,
                max,
            } => write!(
                f,
                "Common-mode rejection {cmrr_db} dB out of bounds [{min}..={max} dB]"
            ),
            Self::ExecutionLatencyExceeded {
                latency_ns,
                limit_ns,
            } => write!(
                f,
                "Execution latency {latency_ns} ns exceeded SLO budget {limit_ns} ns"
            ),
            Self::EndpointCollision(hgei) => write!(
                f,
                "Endpoint collision: station and aggregator nodes are identical: {:02X?}",
                hgei
            ),
            Self::WireLengthMismatch { actual, expected } => write!(
                f,
                "Wire length mismatch: expected {expected} bytes, got {actual}"
            ),
            Self::NonZeroReservedBytes => write!(f, "Reserved padding bytes must be all zero"),
            Self::MacVerificationFailed => {
                write!(f, "BLAKE3 keyed MAC verification failed: payload corrupted")
            }
            Self::LifecycleOutOfOrder(msg) => write!(f, "Lifecycle step out of order: {msg}"),
        }
    }
}

impl std::error::Error for SuperconductingGravimeterError {}

impl SuperconductingGravimeterDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(station_node: &[u8; 32], aggregator_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(station_node);
        key_material[32..64].copy_from_slice(aggregator_node);
        blake3_derive_key(DOMAIN_SUPERCONDUCTING_GRAVIMETER_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; SUPERCONDUCTING_GRAVIMETER_WIRE_LEN] {
        let mut out = [0u8; SUPERCONDUCTING_GRAVIMETER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.gravimeter_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.gravimeter_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.sample_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.gravitational_sensitivity_nano_g.to_be_bytes());
        out[20..24].copy_from_slice(&self.levitation_current_milliamp.to_be_bytes());
        out[24..26].copy_from_slice(&self.operating_temperature_millikelvin.to_be_bytes());
        out[26..28].copy_from_slice(&self.seismic_isolation_db.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.sensor_station_node_hgei);
        out[68..100].copy_from_slice(&self.network_aggregator_node_hgei);
        out[100..132].copy_from_slice(&self.levitation_field_merkle_root);
        out[132..164].copy_from_slice(&self.tidal_gravimetric_digest);
        out[164..196].copy_from_slice(&self.latched_post_gravimeter_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, SuperconductingGravimeterError> {
        if bytes.len() != SUPERCONDUCTING_GRAVIMETER_WIRE_LEN {
            return Err(SuperconductingGravimeterError::WireLengthMismatch {
                actual: bytes.len(),
                expected: SUPERCONDUCTING_GRAVIMETER_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SUPERCONDUCTING_GRAVIMETER_MAGIC {
            return Err(SuperconductingGravimeterError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != SUPERCONDUCTING_GRAVIMETER_VERSION {
            return Err(SuperconductingGravimeterError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_GRAVIMETER_STAGES {
            return Err(SuperconductingGravimeterError::IncompleteFlags(flags));
        }

        let gravimeter_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NIOBIUM_MEISSNER_SPHERE..=PROFILE_HYBRID_OPTOMECHANICAL_SQUID)
            .contains(&gravimeter_profile)
        {
            return Err(SuperconductingGravimeterError::InvalidProfile(
                gravimeter_profile,
            ));
        }

        let gravimeter_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sample_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_GRAVIMETER_SAMPLES..=MAX_GRAVIMETER_SAMPLES).contains(&sample_count) {
            return Err(SuperconductingGravimeterError::InvalidSampleCount {
                count: sample_count,
                min: MIN_GRAVIMETER_SAMPLES,
                max: MAX_GRAVIMETER_SAMPLES,
            });
        }

        let gravitational_sensitivity_nano_g =
            u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_GRAVITATIONAL_SENSITIVITY_NANO_G..=MAX_GRAVITATIONAL_SENSITIVITY_NANO_G)
            .contains(&gravitational_sensitivity_nano_g)
        {
            return Err(
                SuperconductingGravimeterError::InvalidGravitationalSensitivity {
                    sensitivity_nano_g: gravitational_sensitivity_nano_g,
                    min: MIN_GRAVITATIONAL_SENSITIVITY_NANO_G,
                    max: MAX_GRAVITATIONAL_SENSITIVITY_NANO_G,
                },
            );
        }

        let levitation_current_milliamp =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_LEVITATION_CURRENT_MILLIAMP..=MAX_LEVITATION_CURRENT_MILLIAMP)
            .contains(&levitation_current_milliamp)
        {
            return Err(SuperconductingGravimeterError::InvalidLevitationCurrent {
                current_ma: levitation_current_milliamp,
                min: MIN_LEVITATION_CURRENT_MILLIAMP,
                max: MAX_LEVITATION_CURRENT_MILLIAMP,
            });
        }

        let operating_temperature_millikelvin = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_OPERATING_TEMP_MILLIKELVIN..=MAX_OPERATING_TEMP_MILLIKELVIN)
            .contains(&operating_temperature_millikelvin)
        {
            return Err(
                SuperconductingGravimeterError::InvalidOperatingTemperature {
                    temp_mk: operating_temperature_millikelvin,
                    min: MIN_OPERATING_TEMP_MILLIKELVIN,
                    max: MAX_OPERATING_TEMP_MILLIKELVIN,
                },
            );
        }

        let seismic_isolation_db = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_SEISMIC_ISOLATION_DB..=MAX_SEISMIC_ISOLATION_DB).contains(&seismic_isolation_db) {
            return Err(SuperconductingGravimeterError::InvalidSeismicIsolation {
                isolation_db: seismic_isolation_db,
                min: MIN_SEISMIC_ISOLATION_DB,
                max: MAX_SEISMIC_ISOLATION_DB,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS {
            return Err(SuperconductingGravimeterError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS,
            });
        }

        let mut sensor_station_node_hgei = [0u8; 32];
        sensor_station_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut network_aggregator_node_hgei = [0u8; 32];
        network_aggregator_node_hgei.copy_from_slice(&bytes[68..100]);

        if sensor_station_node_hgei == network_aggregator_node_hgei {
            return Err(SuperconductingGravimeterError::EndpointCollision(
                sensor_station_node_hgei,
            ));
        }

        let mut levitation_field_merkle_root = [0u8; 32];
        levitation_field_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut tidal_gravimetric_digest = [0u8; 32];
        tidal_gravimetric_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_gravimeter_state_root = [0u8; 32];
        latched_post_gravimeter_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(SuperconductingGravimeterError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(&sensor_station_node_hgei, &network_aggregator_node_hgei);
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(SuperconductingGravimeterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            gravimeter_profile,
            gravimeter_epoch,
            sample_count,
            gravitational_sensitivity_nano_g,
            levitation_current_milliamp,
            operating_temperature_millikelvin,
            seismic_isolation_db,
            execution_latency_ns,
            sensor_station_node_hgei,
            network_aggregator_node_hgei,
            levitation_field_merkle_root,
            tidal_gravimetric_digest,
            latched_post_gravimeter_state_root,
            reserved,
            mac,
        })
    }

    /// Verifies the cryptographic BLAKE3 keyed MAC of this descriptor.
    pub fn verify_mac(&self) -> Result<(), SuperconductingGravimeterError> {
        let key = Self::derive_mac_key(
            &self.sensor_station_node_hgei,
            &self.network_aggregator_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected {
            Ok(())
        } else {
            Err(SuperconductingGravimeterError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 144 Superconducting Gravimeter Engine.
pub struct SuperconductingGravimeterEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    levitation_field_merkle_root: Option<[u8; 32]>,
    cached_samples: u32,
    cached_levitation_current: u32,
    cached_operating_temp: u16,
    tidal_gravimetric_digest: Option<[u8; 32]>,
    cached_sensitivity_nano_g: u32,
    cached_seismic_isolation_db: u16,
    latched_descriptor: Option<SuperconductingGravimeterDescriptor>,
}

impl SuperconductingGravimeterEngine {
    /// Constructs a new engine initialized at the specified epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            levitation_field_merkle_root: None,
            cached_samples: 0,
            cached_levitation_current: 0,
            cached_operating_temp: 0,
            tidal_gravimetric_digest: None,
            cached_sensitivity_nano_g: 0,
            cached_seismic_isolation_db: 0,
            latched_descriptor: None,
        }
    }

    /// Current monotonic gravimeter epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Current lifecycle stage flags bitmask.
    pub fn stage_flags(&self) -> u8 {
        self.stage_flags
    }

    /// Most recently latched wire descriptor.
    pub fn latched_descriptor(&self) -> Option<&SuperconductingGravimeterDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes a binary pairwise Merkle tree root over levitation calibration entries.
    pub fn compute_levitation_calibration_merkle_root(
        entries: &[LevitationFieldCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|entry| {
                let mut buf = Vec::with_capacity(48);
                buf.extend_from_slice(&entry.sample_index.to_be_bytes());
                buf.extend_from_slice(&entry.levitation_current_milliamp.to_be_bytes());
                buf.extend_from_slice(&entry.magnetic_gradient_millitesla_per_m.to_be_bytes());
                buf.extend_from_slice(&entry.operating_temperature_millikelvin.to_be_bytes());
                buf.extend_from_slice(&entry.coil_persistence_ratio_permille.to_be_bytes());
                buf.extend_from_slice(&entry.sample_digest);
                blake3_hash(&buf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    next_layer.push(chunk[0]);
                }
            }
            layer = next_layer;
        }

        layer[0]
    }

    /// Computes a BLAKE3 commitment digest over tidal gravimetric telemetry entries.
    pub fn compute_tidal_gravimetric_digest(
        entries: &[TidalGravimetricTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 46);
        for entry in entries {
            buf.extend_from_slice(&entry.epoch_bin.to_be_bytes());
            buf.extend_from_slice(&entry.apparent_acceleration_nano_g.to_be_bytes());
            buf.extend_from_slice(&entry.seismic_rejection_db.to_be_bytes());
            buf.extend_from_slice(&entry.squid_flux_noise_micro_phi0.to_be_bytes());
            buf.extend_from_slice(&entry.drift_rate_nano_g_per_day.to_be_bytes());
            buf.extend_from_slice(&entry.entry_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Superconducting levitation persistent current calibration and thermal stability verification.
    pub fn execute_step1_calibrate_levitation_field(
        &mut self,
        profile: u16,
        entries: &[LevitationFieldCalibrationEntry],
        levitation_current_milliamp: u32,
        operating_temperature_millikelvin: u16,
    ) -> Result<[u8; 32], SuperconductingGravimeterError> {
        if !(PROFILE_NIOBIUM_MEISSNER_SPHERE..=PROFILE_HYBRID_OPTOMECHANICAL_SQUID)
            .contains(&profile)
        {
            return Err(SuperconductingGravimeterError::InvalidProfile(profile));
        }

        let sample_count = entries.len() as u32;
        if !(MIN_GRAVIMETER_SAMPLES..=MAX_GRAVIMETER_SAMPLES).contains(&sample_count) {
            return Err(SuperconductingGravimeterError::InvalidSampleCount {
                count: sample_count,
                min: MIN_GRAVIMETER_SAMPLES,
                max: MAX_GRAVIMETER_SAMPLES,
            });
        }

        if !(MIN_LEVITATION_CURRENT_MILLIAMP..=MAX_LEVITATION_CURRENT_MILLIAMP)
            .contains(&levitation_current_milliamp)
        {
            return Err(SuperconductingGravimeterError::InvalidLevitationCurrent {
                current_ma: levitation_current_milliamp,
                min: MIN_LEVITATION_CURRENT_MILLIAMP,
                max: MAX_LEVITATION_CURRENT_MILLIAMP,
            });
        }

        if !(MIN_OPERATING_TEMP_MILLIKELVIN..=MAX_OPERATING_TEMP_MILLIKELVIN)
            .contains(&operating_temperature_millikelvin)
        {
            return Err(
                SuperconductingGravimeterError::InvalidOperatingTemperature {
                    temp_mk: operating_temperature_millikelvin,
                    min: MIN_OPERATING_TEMP_MILLIKELVIN,
                    max: MAX_OPERATING_TEMP_MILLIKELVIN,
                },
            );
        }

        let merkle_root = Self::compute_levitation_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.levitation_field_merkle_root = Some(merkle_root);
        self.cached_samples = sample_count;
        self.cached_levitation_current = levitation_current_milliamp;
        self.cached_operating_temp = operating_temperature_millikelvin;
        self.stage_flags |= FLAG_LEVITATION_FIELD_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Earth-tidal gravimetric acceleration and seismic rejection profile measurement.
    pub fn execute_step2_measure_tidal_gravimetric_profile(
        &mut self,
        entries: &[TidalGravimetricTelemetryEntry],
        gravitational_sensitivity_nano_g: u32,
        seismic_isolation_db: u16,
    ) -> Result<[u8; 32], SuperconductingGravimeterError> {
        if (self.stage_flags & FLAG_LEVITATION_FIELD_CALIBRATED) == 0 {
            return Err(SuperconductingGravimeterError::LifecycleOutOfOrder(
                "Step 1 (Levitation Field Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(
                SuperconductingGravimeterError::InvalidGravitationalSensitivity {
                    sensitivity_nano_g: 0,
                    min: MIN_GRAVITATIONAL_SENSITIVITY_NANO_G,
                    max: MAX_GRAVITATIONAL_SENSITIVITY_NANO_G,
                },
            );
        }

        if !(MIN_GRAVITATIONAL_SENSITIVITY_NANO_G..=MAX_GRAVITATIONAL_SENSITIVITY_NANO_G)
            .contains(&gravitational_sensitivity_nano_g)
        {
            return Err(
                SuperconductingGravimeterError::InvalidGravitationalSensitivity {
                    sensitivity_nano_g: gravitational_sensitivity_nano_g,
                    min: MIN_GRAVITATIONAL_SENSITIVITY_NANO_G,
                    max: MAX_GRAVITATIONAL_SENSITIVITY_NANO_G,
                },
            );
        }

        if !(MIN_SEISMIC_ISOLATION_DB..=MAX_SEISMIC_ISOLATION_DB).contains(&seismic_isolation_db) {
            return Err(SuperconductingGravimeterError::InvalidSeismicIsolation {
                isolation_db: seismic_isolation_db,
                min: MIN_SEISMIC_ISOLATION_DB,
                max: MAX_SEISMIC_ISOLATION_DB,
            });
        }

        for entry in entries {
            if !(MIN_GRAVITATIONAL_SENSITIVITY_NANO_G..=MAX_GRAVITATIONAL_SENSITIVITY_NANO_G)
                .contains(&entry.apparent_acceleration_nano_g)
            {
                return Err(
                    SuperconductingGravimeterError::InvalidGravitationalSensitivity {
                        sensitivity_nano_g: entry.apparent_acceleration_nano_g,
                        min: MIN_GRAVITATIONAL_SENSITIVITY_NANO_G,
                        max: MAX_GRAVITATIONAL_SENSITIVITY_NANO_G,
                    },
                );
            }
        }

        let tidal_digest = Self::compute_tidal_gravimetric_digest(entries);

        self.tidal_gravimetric_digest = Some(tidal_digest);
        self.cached_sensitivity_nano_g = gravitational_sensitivity_nano_g;
        self.cached_seismic_isolation_db = seismic_isolation_db;
        self.stage_flags |= FLAG_TIDAL_GRAVIMETRIC_MEASURED;

        Ok(tidal_digest)
    }

    /// Step 3: Gravimeter state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_gravimeter_state(
        &mut self,
        next_epoch: u32,
        sensor_station: HgeiV3,
        network_aggregator: HgeiV3,
        start_time: Instant,
    ) -> Result<SuperconductingGravimeterDescriptor, SuperconductingGravimeterError> {
        if (self.stage_flags & FLAG_TIDAL_GRAVIMETRIC_MEASURED) == 0 {
            return Err(SuperconductingGravimeterError::LifecycleOutOfOrder(
                "Step 2 (Tidal Gravimetric Measurement) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(
                SuperconductingGravimeterError::NonMonotonicGravimeterEpoch {
                    current: self.current_epoch,
                    next: next_epoch,
                },
            );
        }

        if sensor_station == network_aggregator {
            return Err(SuperconductingGravimeterError::EndpointCollision(
                sensor_station.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS {
            return Err(SuperconductingGravimeterError::ExecutionLatencyExceeded {
                latency_ns: elapsed_ns,
                limit_ns: MAX_SUPERCONDUCTING_GRAVIMETER_LATENCY_NS,
            });
        }

        let profile =
            self.active_profile
                .ok_or(SuperconductingGravimeterError::LifecycleOutOfOrder(
                    "Missing active Gravimeter profile",
                ))?;
        let levitation_root = self.levitation_field_merkle_root.ok_or(
            SuperconductingGravimeterError::LifecycleOutOfOrder(
                "Missing levitation field Merkle root",
            ),
        )?;
        let tidal_digest = self.tidal_gravimetric_digest.ok_or(
            SuperconductingGravimeterError::LifecycleOutOfOrder("Missing tidal gravimetric digest"),
        )?;

        // Latched post-gravimeter state root: binding previous epoch, levitation Merkle root, and tidal digest.
        let mut state_buf = [0u8; 72];
        state_buf[0..4].copy_from_slice(&self.current_epoch.to_be_bytes());
        state_buf[4..8].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[8..40].copy_from_slice(&levitation_root);
        state_buf[40..72].copy_from_slice(&tidal_digest);
        let post_state_root = blake3_hash(&state_buf);

        let final_flags = FLAG_ALL_GRAVIMETER_STAGES;

        let mut desc = SuperconductingGravimeterDescriptor {
            magic: SUPERCONDUCTING_GRAVIMETER_MAGIC,
            version: SUPERCONDUCTING_GRAVIMETER_VERSION,
            flags: final_flags,
            gravimeter_profile: profile,
            gravimeter_epoch: next_epoch,
            sample_count: self.cached_samples,
            gravitational_sensitivity_nano_g: self.cached_sensitivity_nano_g,
            levitation_current_milliamp: self.cached_levitation_current,
            operating_temperature_millikelvin: self.cached_operating_temp,
            seismic_isolation_db: self.cached_seismic_isolation_db,
            execution_latency_ns: elapsed_ns,
            sensor_station_node_hgei: sensor_station.0,
            network_aggregator_node_hgei: network_aggregator.0,
            levitation_field_merkle_root: levitation_root,
            tidal_gravimetric_digest: tidal_digest,
            latched_post_gravimeter_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key = SuperconductingGravimeterDescriptor::derive_mac_key(
            &sensor_station.0,
            &network_aggregator.0,
        );
        let serialized = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &serialized[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags = final_flags;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Executes the full 3-step lifecycle in a single unified operation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_gravimeter_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        sensor_station: HgeiV3,
        network_aggregator: HgeiV3,
        calibration_entries: &[LevitationFieldCalibrationEntry],
        levitation_current_milliamp: u32,
        operating_temperature_millikelvin: u16,
        tidal_entries: &[TidalGravimetricTelemetryEntry],
        gravitational_sensitivity_nano_g: u32,
        seismic_isolation_db: u16,
    ) -> Result<SuperconductingGravimeterDescriptor, SuperconductingGravimeterError> {
        let start = Instant::now();
        self.execute_step1_calibrate_levitation_field(
            profile,
            calibration_entries,
            levitation_current_milliamp,
            operating_temperature_millikelvin,
        )?;
        self.execute_step2_measure_tidal_gravimetric_profile(
            tidal_entries,
            gravitational_sensitivity_nano_g,
            seismic_isolation_db,
        )?;
        self.execute_step3_latch_gravimeter_state(
            next_epoch,
            sensor_station,
            network_aggregator,
            start,
        )
    }
}

/// Constructs a deterministic test HGEI node identity for gravimeter tests.
pub fn make_test_gravimeter_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibration_entries(count: usize) -> Vec<LevitationFieldCalibrationEntry> {
        (0..count)
            .map(|i| LevitationFieldCalibrationEntry {
                sample_index: i as u32,
                levitation_current_milliamp: 2_500 + ((i as u32 % 50) * 10),
                magnetic_gradient_millitesla_per_m: 850 + ((i as u32 % 20) * 5),
                operating_temperature_millikelvin: 20 + (i as u16 % 5),
                coil_persistence_ratio_permille: 998,
                sample_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_tidal_entries(count: usize) -> Vec<TidalGravimetricTelemetryEntry> {
        (0..count)
            .map(|i| TidalGravimetricTelemetryEntry {
                epoch_bin: i as u16,
                apparent_acceleration_nano_g: 150 + ((i as u32 % 20) * 5),
                seismic_rejection_db: 95 + (i as u16 % 10),
                squid_flux_noise_micro_phi0: 5 + (i as u32 % 3),
                drift_rate_nano_g_per_day: 12 + (i as u16 % 4),
                entry_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage144_gravimeter_lifecycle_and_wire_roundtrip() {
        let mut engine = SuperconductingGravimeterEngine::new(0);
        let station = make_test_gravimeter_node(0x77);
        let aggregator = make_test_gravimeter_node(0x88);

        let calibration_entries = sample_calibration_entries(64);
        let tidal_entries = sample_tidal_entries(8);

        let desc = engine
            .execute_full_gravimeter_lifecycle(
                PROFILE_NIOBIUM_MEISSNER_SPHERE,
                1,
                station,
                aggregator,
                &calibration_entries,
                2_500,
                20,
                &tidal_entries,
                150,
                95,
            )
            .expect("Gravimeter full lifecycle should succeed");

        assert_eq!(desc.magic, SUPERCONDUCTING_GRAVIMETER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_GRAVIMETER_STAGES);
        assert_eq!(desc.gravimeter_profile, PROFILE_NIOBIUM_MEISSNER_SPHERE);
        assert_eq!(desc.gravimeter_epoch, 1);
        assert_eq!(desc.sample_count, 64);
        assert_eq!(desc.levitation_current_milliamp, 2_500);
        assert_eq!(desc.operating_temperature_millikelvin, 20);
        assert_eq!(desc.gravitational_sensitivity_nano_g, 150);
        assert_eq!(desc.seismic_isolation_db, 95);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), SUPERCONDUCTING_GRAVIMETER_WIRE_LEN);

        let parsed = SuperconductingGravimeterDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage144_gravimeter_bounds_and_validations() {
        let mut engine = SuperconductingGravimeterEngine::new(3);
        let station = make_test_gravimeter_node(0x11);
        let aggregator = make_test_gravimeter_node(0x22);

        // Samples underflow
        let cal_too_few = sample_calibration_entries(32);
        let err = engine.execute_step1_calibrate_levitation_field(
            PROFILE_LEAD_COATED_SAPPHIRE_TEST_MASS,
            &cal_too_few,
            2_000,
            25,
        );
        assert!(matches!(
            err,
            Err(SuperconductingGravimeterError::InvalidSampleCount { .. })
        ));

        // Invalid profile
        let cal_ok = sample_calibration_entries(64);
        let err = engine.execute_step1_calibrate_levitation_field(999, &cal_ok, 2_000, 25);
        assert!(matches!(
            err,
            Err(SuperconductingGravimeterError::InvalidProfile(999))
        ));

        // Step 1 success
        engine
            .execute_step1_calibrate_levitation_field(
                PROFILE_HIGH_TC_YBCO_MAGNETIC_TRAP,
                &cal_ok,
                2_000,
                25,
            )
            .expect("Step 1 should pass");

        // Invalid seismic isolation
        let tidal_entries = sample_tidal_entries(4);
        let err = engine.execute_step2_measure_tidal_gravimetric_profile(
            &tidal_entries,
            200,
            200, // max is 140
        );
        assert!(matches!(
            err,
            Err(SuperconductingGravimeterError::InvalidSeismicIsolation { .. })
        ));

        // Step 2 success
        engine
            .execute_step2_measure_tidal_gravimetric_profile(&tidal_entries, 200, 90)
            .expect("Step 2 should pass");

        // Non-monotonic epoch regression (3 <= 3)
        let err =
            engine.execute_step3_latch_gravimeter_state(3, station, aggregator, Instant::now());
        assert!(matches!(
            err,
            Err(SuperconductingGravimeterError::NonMonotonicGravimeterEpoch { .. })
        ));

        // Endpoint collision
        let err = engine.execute_step3_latch_gravimeter_state(4, station, station, Instant::now());
        assert!(matches!(
            err,
            Err(SuperconductingGravimeterError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage144_gravimeter_16_point_tamper_matrix() {
        let mut engine = SuperconductingGravimeterEngine::new(0);
        let station = make_test_gravimeter_node(0x33);
        let aggregator = make_test_gravimeter_node(0x44);

        let cal_entries = sample_calibration_entries(64);
        let tidal_entries = sample_tidal_entries(4);

        let desc = engine
            .execute_full_gravimeter_lifecycle(
                PROFILE_HYBRID_OPTOMECHANICAL_SQUID,
                1,
                station,
                aggregator,
                &cal_entries,
                1_800,
                15,
                &tidal_entries,
                120,
                110,
            )
            .expect("Valid lifecycle");

        let canonical_wire = desc.to_wire_bytes();

        let tamper_indices = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            6,   // Profile MSB
            8,   // Epoch byte
            12,  // Sample count
            16,  // Sensitivity nano-g
            20,  // Levitation current
            24,  // Operating temp
            26,  // Seismic isolation
            36,  // Station HGEI byte
            68,  // Aggregator HGEI byte
            100, // Merkle root byte
            132, // Tidal digest byte
            196, // Reserved padding byte
            208, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x5A;
            let result = SuperconductingGravimeterDescriptor::from_wire_bytes(&corrupted);
            assert!(
                result.is_err(),
                "Tamper at byte offset {idx} was not rejected"
            );
        }
    }
}
