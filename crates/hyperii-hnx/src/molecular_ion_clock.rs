#![forbid(unsafe_code)]
//! # Stage 146: Ultra-High Vacuum Molecular Ion Optical Clock Lattice & Relativistic Redshift Geodesy Engine
//!
//! Master Specification Chapter 4, 127, Table 12.9 (`CONF-128`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements ultra-high vacuum (UHV) trapped molecular ion optical clocks, sympathetic laser cooling,
//! rovibrational clock transition spectroscopy, and sub-centimeter relativistic gravitational redshift
//! geodesy across distributed terrestrial optical clock networks, space-based relativistic chronometry,
//! and gravitational potential mapping arrays. Enforces nitrogen molecular ion ($N_2^+$), calcium hydride
//! ($CaH^+$), strontium fluoride ($SrF^+$), and lutetium multipole ($Lu^+$) clock profiles, trapped ion counts
//! ($1..=10{,}000$), optical carrier frequencies ($100..=2{,}000\text{ THz}$), fractional frequency instabilities
//! ($1..=50{,}000\times 10^{-19}$), geodetic redshift elevation sensitivities ($1..=1{,}000\text{ cm}$),
//! UHV background pressures ($1..=5{,}000\text{ pico-Torr}$), strictly monotonic epoch progression, and canonical
//! 240-byte wire descriptors (`HMIC`) authenticated under domain `HYPERII-V3-MOLECULAR-ION-CLOCK-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 146 Molecular Ion Clock Engine.
pub const DOMAIN_MOLECULAR_ION_CLOCK_STR: &str = "HYPERII-V3-MOLECULAR-ION-CLOCK-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_MOLECULAR_ION_CLOCK: &[u8] = b"HYPERII-V3-MOLECULAR-ION-CLOCK-V1";

/// 4-byte wire magic `HMIC` (`[0x48, 0x4D, 0x49, 0x43]`).
pub const MOLECULAR_ION_CLOCK_MAGIC: [u8; 4] = [0x48, 0x4D, 0x49, 0x43];

/// Canonical wire length for `MolecularIonClockDescriptor` (240 bytes).
pub const MOLECULAR_ION_CLOCK_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const MOLECULAR_ION_CLOCK_VERSION: u8 = 1;

/// Stage flag bit 0: UHV RF Paul trap potential and secular vibrational secular frequencies calibrated.
pub const FLAG_ION_TRAP_POTENTIAL_CALIBRATED: u8 = 0x01;
/// Stage flag bit 1: Molecular rovibrational optical clock transition and Allan deviation resolved.
pub const FLAG_VIBRATIONAL_CLOCK_TRANSITION_RESOLVED: u8 = 0x02;
/// Stage flag bit 2: Relativistic gravitational redshift elevation delta and geodetic height latched.
pub const FLAG_RELATIVISTIC_GEODESY_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Molecular ion clock wire descriptor sealed and epoch progression finalized.
pub const FLAG_MOLECULAR_CLOCK_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_CLOCK_STAGES: u8 = FLAG_ION_TRAP_POTENTIAL_CALIBRATED
    | FLAG_VIBRATIONAL_CLOCK_TRANSITION_RESOLVED
    | FLAG_RELATIVISTIC_GEODESY_LATCHED
    | FLAG_MOLECULAR_CLOCK_SEALED;

/// Profile 1: Diatomic Nitrogen Molecular Ion ($^{14}\text{N}_2^+$ Quadrupole Paul Trap Clock).
pub const PROFILE_NITROGEN_ION_N2_PLUS_RAMAN: u16 = 1;
/// Profile 2: Calcium Hydride ($\text{CaH}^+$ Sympathetically Cooled Logic-Ion Clock).
pub const PROFILE_CALCIUM_HYDRIDE_CAH_PLUS: u16 = 2;
/// Profile 3: Strontium Fluoride ($\text{SrF}^+$ Laser-Cooled Polar Diatomic Ion Multipole Clock).
pub const PROFILE_STRONTIUM_FLUORIDE_SRF_PLUS: u16 = 3;
/// Profile 4: Lutetium Ion ($^{176}\text{Lu}^+$ Octupole Ultra-Low BBR Shift Geodetic Clock).
pub const PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE: u16 = 4;

/// Minimum allowable trapped molecular ion count (`1` ion).
pub const MIN_TRAPPED_MOLECULAR_IONS: u32 = 1;
/// Maximum allowable trapped molecular ion count (`10,000` ions).
pub const MAX_TRAPPED_MOLECULAR_IONS: u32 = 10_000;

/// Minimum clock optical carrier frequency in terahertz (`100 THz`).
pub const MIN_CLOCK_CARRIER_THZ: u32 = 100;
/// Maximum clock optical carrier frequency in terahertz (`2,000 THz`).
pub const MAX_CLOCK_CARRIER_THZ: u32 = 2_000;

/// Minimum fractional frequency instability in $10^{-19}$ units (`1` = $10^{-19}$).
pub const MIN_FRACTIONAL_INSTABILITY_1E19: u32 = 1;
/// Maximum allowable fractional frequency instability in $10^{-19}$ units (`50,000` = $5 \times 10^{-15}$).
pub const MAX_FRACTIONAL_INSTABILITY_1E19: u32 = 50_000;

/// Minimum geodetic gravitational redshift elevation sensitivity in centimeters (`1 cm`).
pub const MIN_REDSHIFT_SENSITIVITY_CM: u16 = 1;
/// Maximum geodetic gravitational redshift elevation sensitivity in centimeters (`1,000 cm` = `10.0 m`).
pub const MAX_REDSHIFT_SENSITIVITY_CM: u16 = 1_000;

/// Minimum UHV chamber background pressure in pico-Torr (`1 pico-Torr` = $10^{-12}\text{ Torr}$).
pub const MIN_UHV_PRESSURE_PICO_TORR: u16 = 1;
/// Maximum UHV chamber background pressure in pico-Torr (`5,000 pico-Torr` = $5 \times 10^{-9}\text{ Torr}$).
pub const MAX_UHV_PRESSURE_PICO_TORR: u16 = 5_000;

/// Minimum interrogation coherence time in milliseconds (`10 ms`).
pub const MIN_CLOCK_COHERENCE_MS: u32 = 10;
/// Maximum interrogation coherence time in milliseconds (`100,000 ms` = `100 s`).
pub const MAX_CLOCK_COHERENCE_MS: u32 = 100_000;

/// Maximum execution latency SLO for molecular ion clock lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_MOLECULAR_CLOCK_LATENCY_NS: u64 = 10_000_000;

/// Individual ion trap secular potential and micromotion calibration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IonTrapPotentialCalibrationEntry {
    /// Zero-based ion index within linear Paul or surface trap lattice.
    pub ion_index: u32,
    /// Radial secular vibrational trap frequency in kilohertz ($500..=5{,}000\text{ kHz}$).
    pub secular_frequency_khz: u32,
    /// RF peak trap drive amplitude in volts ($50..=1{,}500\text{ V}$).
    pub trap_rf_amplitude_volts: u16,
    /// Excess micromotion displacement amplitude in nanometers ($\le 200\text{ nm}$).
    pub micromotion_amplitude_nm: u16,
    /// Cryogenic trap operating temperature in millikelvin ($10..=4{,}200\text{ mK}$).
    pub cryogenic_temperature_mk: u16,
    /// Ion trap calibration commitment digest.
    pub entry_digest: [u8; 32],
}

/// Relativistic gravitational redshift and geodetic chronometry telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelativisticRedshiftTelemetryEntry {
    /// Zero-based interrogation observation epoch bin ($0..=63$).
    pub interrogation_epoch_bin: u16,
    /// Relativistic fractional gravitational redshift $\Delta f / f$ in $10^{-19}$ units (signed).
    pub fractional_shift_1e19: i32,
    /// Computed differential geodetic height $\Delta h$ in centimeters (signed: $-10{,}000..=10{,}000\text{ cm}$).
    pub geodetic_height_delta_cm: i32,
    /// Allan deviation fractional frequency stability at observation tau in $10^{-19}$ units.
    pub allan_deviation_1e19: u32,
    /// Ultra-narrow clock laser interrogation coherence time in milliseconds ($10..=100{,}000\text{ ms}$).
    pub laser_coherence_ms: u32,
    /// Redshift observation commitment digest.
    pub observation_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 146 Molecular Ion Clock Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MolecularIonClockDescriptor {
    /// Magic identifier bytes (`HMIC` = `[0x48, 0x4D, 0x49, 0x43]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Clock architecture profile (`PROFILE_*`, 1..=4).
    pub clock_profile: u16,
    /// Strictly monotonic clock epoch counter ($E_{i+1} > E_i$).
    pub clock_epoch: u32,
    /// Total trapped and interrogated ions ($1..=10{,}000$).
    pub sample_count: u32,
    /// Optical clock carrier frequency in terahertz ($100..=2{,}000\text{ THz}$).
    pub clock_carrier_thz: u32,
    /// Fractional frequency instability in $10^{-19}$ units ($1..=50{,}000$).
    pub fractional_instability_1e19: u32,
    /// Relativistic geodetic redshift sensitivity in centimeters ($1..=1{,}000\text{ cm}$).
    pub redshift_sensitivity_cm: u16,
    /// Vacuum chamber background pressure in pico-Torr ($1..=5{,}000\text{ pico-Torr}$).
    pub uhv_pressure_pico_torr: u16,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the primary clock master node.
    pub clock_master_node_hgei: [u8; 32],
    /// HGEI identity of the geodetic reference / gravitational potential network node.
    pub geodetic_reference_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all ion trap calibration entries.
    pub ion_trap_calibration_merkle_root: [u8; 32],
    /// Digest over all relativistic redshift telemetry entries.
    pub relativistic_redshift_digest: [u8; 32],
    /// Latched post-clock state root binding previous epoch and current telemetry.
    pub latched_post_clock_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for MolecularIonClockDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MolecularIonClockDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("clock_profile", &self.clock_profile)
            .field("clock_epoch", &self.clock_epoch)
            .field("sample_count", &self.sample_count)
            .field("clock_carrier_thz", &self.clock_carrier_thz)
            .field(
                "fractional_instability_1e19",
                &self.fractional_instability_1e19,
            )
            .field("redshift_sensitivity_cm", &self.redshift_sensitivity_cm)
            .field("uhv_pressure_pico_torr", &self.uhv_pressure_pico_torr)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "clock_master_node_hgei",
                &format_args!("{:02X?}...", &self.clock_master_node_hgei[0..4]),
            )
            .field(
                "geodetic_reference_node_hgei",
                &format_args!("{:02X?}...", &self.geodetic_reference_node_hgei[0..4]),
            )
            .field(
                "ion_trap_calibration_merkle_root",
                &format_args!("{:02X?}...", &self.ion_trap_calibration_merkle_root[0..4]),
            )
            .field(
                "relativistic_redshift_digest",
                &format_args!("{:02X?}...", &self.relativistic_redshift_digest[0..4]),
            )
            .field(
                "latched_post_clock_state_root",
                &format_args!("{:02X?}...", &self.latched_post_clock_state_root[0..4]),
            )
            .field("mac", &format_args!("{:02X?}...", &self.mac[0..4]))
            .finish()
    }
}

/// Errors returned by the Molecular Ion Clock Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MolecularIonClockError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Invalid clock architecture profile.
    InvalidProfile(u16),
    /// Non-monotonic epoch regression.
    NonMonotonicClockEpoch { current: u32, next: u32 },
    /// Trapped ion sample count out of bounds.
    InvalidSampleCount { count: u32, min: u32, max: u32 },
    /// Clock carrier optical frequency out of bounds.
    InvalidCarrierFrequency { freq_thz: u32, min: u32, max: u32 },
    /// Fractional frequency instability out of bounds.
    InvalidFractionalInstability {
        instability_1e19: u32,
        min: u32,
        max: u32,
    },
    /// Geodetic redshift sensitivity out of bounds.
    InvalidRedshiftSensitivity {
        sensitivity_cm: u16,
        min: u16,
        max: u16,
    },
    /// UHV chamber background pressure out of bounds.
    InvalidUhvPressure {
        pressure_pico_torr: u16,
        min: u16,
        max: u16,
    },
    /// Interrogation coherence time out of bounds.
    InvalidClockCoherence {
        coherence_ms: u32,
        min: u32,
        max: u32,
    },
    /// Execution latency budget exceeded SLO.
    ExecutionLatencyExceeded { latency_ns: u64, limit_ns: u64 },
    /// Endpoint collision (clock master node == geodetic reference node).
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

impl fmt::Display for MolecularIonClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(
                f,
                "Invalid Molecular Ion Clock magic: {:02X?}, expected 'HMIC'",
                m
            ),
            Self::UnsupportedVersion(v) => write!(
                f,
                "Unsupported Clock version: {v}, expected {MOLECULAR_ION_CLOCK_VERSION}"
            ),
            Self::IncompleteFlags(fl) => write!(
                f,
                "Incomplete lifecycle flags: 0x{fl:02X}, expected 0x{FLAG_ALL_CLOCK_STAGES:02X}"
            ),
            Self::InvalidProfile(p) => write!(
                f,
                "Invalid Clock profile: {p}, valid: {PROFILE_NITROGEN_ION_N2_PLUS_RAMAN}..={PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE}"
            ),
            Self::NonMonotonicClockEpoch { current, next } => write!(
                f,
                "Non-monotonic Clock epoch regression: current={current}, next={next}"
            ),
            Self::InvalidSampleCount { count, min, max } => write!(
                f,
                "Trapped ion count {count} out of bounds [{min}..={max}]"
            ),
            Self::InvalidCarrierFrequency { freq_thz, min, max } => write!(
                f,
                "Clock carrier frequency {freq_thz} THz out of bounds [{min}..={max} THz]"
            ),
            Self::InvalidFractionalInstability {
                instability_1e19,
                min,
                max,
            } => write!(
                f,
                "Fractional instability {instability_1e19} x 10^-19 out of bounds [{min}..={max}]"
            ),
            Self::InvalidRedshiftSensitivity {
                sensitivity_cm,
                min,
                max,
            } => write!(
                f,
                "Redshift sensitivity {sensitivity_cm} cm out of bounds [{min}..={max} cm]"
            ),
            Self::InvalidUhvPressure {
                pressure_pico_torr,
                min,
                max,
            } => write!(
                f,
                "UHV pressure {pressure_pico_torr} pico-Torr out of bounds [{min}..={max}]"
            ),
            Self::InvalidClockCoherence {
                coherence_ms,
                min,
                max,
            } => write!(
                f,
                "Clock coherence {coherence_ms} ms out of bounds [{min}..={max} ms]"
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
                "Endpoint collision: master and reference nodes are identical: {:02X?}",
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

impl std::error::Error for MolecularIonClockError {}

impl MolecularIonClockDescriptor {
    /// Computes the 32-byte pairwise MAC key derived from domain separator and node identities.
    pub fn derive_mac_key(master_node: &[u8; 32], reference_node: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(master_node);
        key_material[32..64].copy_from_slice(reference_node);
        blake3_derive_key(DOMAIN_MOLECULAR_ION_CLOCK_STR, &key_material)
    }

    /// Serializes this descriptor to its canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; MOLECULAR_ION_CLOCK_WIRE_LEN] {
        let mut out = [0u8; MOLECULAR_ION_CLOCK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.clock_profile.to_be_bytes());
        out[8..12].copy_from_slice(&self.clock_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.sample_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.clock_carrier_thz.to_be_bytes());
        out[20..24].copy_from_slice(&self.fractional_instability_1e19.to_be_bytes());
        out[24..26].copy_from_slice(&self.redshift_sensitivity_cm.to_be_bytes());
        out[26..28].copy_from_slice(&self.uhv_pressure_pico_torr.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.clock_master_node_hgei);
        out[68..100].copy_from_slice(&self.geodetic_reference_node_hgei);
        out[100..132].copy_from_slice(&self.ion_trap_calibration_merkle_root);
        out[132..164].copy_from_slice(&self.relativistic_redshift_digest);
        out[164..196].copy_from_slice(&self.latched_post_clock_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Deserializes and validates a 240-byte wire buffer into a descriptor.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, MolecularIonClockError> {
        if bytes.len() != MOLECULAR_ION_CLOCK_WIRE_LEN {
            return Err(MolecularIonClockError::WireLengthMismatch {
                actual: bytes.len(),
                expected: MOLECULAR_ION_CLOCK_WIRE_LEN,
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != MOLECULAR_ION_CLOCK_MAGIC {
            return Err(MolecularIonClockError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != MOLECULAR_ION_CLOCK_VERSION {
            return Err(MolecularIonClockError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_CLOCK_STAGES {
            return Err(MolecularIonClockError::IncompleteFlags(flags));
        }

        let clock_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_NITROGEN_ION_N2_PLUS_RAMAN..=PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE)
            .contains(&clock_profile)
        {
            return Err(MolecularIonClockError::InvalidProfile(clock_profile));
        }

        let clock_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let sample_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_TRAPPED_MOLECULAR_IONS..=MAX_TRAPPED_MOLECULAR_IONS).contains(&sample_count) {
            return Err(MolecularIonClockError::InvalidSampleCount {
                count: sample_count,
                min: MIN_TRAPPED_MOLECULAR_IONS,
                max: MAX_TRAPPED_MOLECULAR_IONS,
            });
        }

        let clock_carrier_thz = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CLOCK_CARRIER_THZ..=MAX_CLOCK_CARRIER_THZ).contains(&clock_carrier_thz) {
            return Err(MolecularIonClockError::InvalidCarrierFrequency {
                freq_thz: clock_carrier_thz,
                min: MIN_CLOCK_CARRIER_THZ,
                max: MAX_CLOCK_CARRIER_THZ,
            });
        }

        let fractional_instability_1e19 =
            u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_FRACTIONAL_INSTABILITY_1E19..=MAX_FRACTIONAL_INSTABILITY_1E19)
            .contains(&fractional_instability_1e19)
        {
            return Err(MolecularIonClockError::InvalidFractionalInstability {
                instability_1e19: fractional_instability_1e19,
                min: MIN_FRACTIONAL_INSTABILITY_1E19,
                max: MAX_FRACTIONAL_INSTABILITY_1E19,
            });
        }

        let redshift_sensitivity_cm = u16::from_be_bytes([bytes[24], bytes[25]]);
        if !(MIN_REDSHIFT_SENSITIVITY_CM..=MAX_REDSHIFT_SENSITIVITY_CM)
            .contains(&redshift_sensitivity_cm)
        {
            return Err(MolecularIonClockError::InvalidRedshiftSensitivity {
                sensitivity_cm: redshift_sensitivity_cm,
                min: MIN_REDSHIFT_SENSITIVITY_CM,
                max: MAX_REDSHIFT_SENSITIVITY_CM,
            });
        }

        let uhv_pressure_pico_torr = u16::from_be_bytes([bytes[26], bytes[27]]);
        if !(MIN_UHV_PRESSURE_PICO_TORR..=MAX_UHV_PRESSURE_PICO_TORR)
            .contains(&uhv_pressure_pico_torr)
        {
            return Err(MolecularIonClockError::InvalidUhvPressure {
                pressure_pico_torr: uhv_pressure_pico_torr,
                min: MIN_UHV_PRESSURE_PICO_TORR,
                max: MAX_UHV_PRESSURE_PICO_TORR,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_MOLECULAR_CLOCK_LATENCY_NS {
            return Err(MolecularIonClockError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
                limit_ns: MAX_MOLECULAR_CLOCK_LATENCY_NS,
            });
        }

        let mut clock_master_node_hgei = [0u8; 32];
        clock_master_node_hgei.copy_from_slice(&bytes[36..68]);

        let mut geodetic_reference_node_hgei = [0u8; 32];
        geodetic_reference_node_hgei.copy_from_slice(&bytes[68..100]);

        if clock_master_node_hgei == geodetic_reference_node_hgei {
            return Err(MolecularIonClockError::EndpointCollision(
                clock_master_node_hgei,
            ));
        }

        let mut ion_trap_calibration_merkle_root = [0u8; 32];
        ion_trap_calibration_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut relativistic_redshift_digest = [0u8; 32];
        relativistic_redshift_digest.copy_from_slice(&bytes[132..164]);

        let mut latched_post_clock_state_root = [0u8; 32];
        latched_post_clock_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(MolecularIonClockError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let key = Self::derive_mac_key(&clock_master_node_hgei, &geodetic_reference_node_hgei);
        let expected_mac = blake3_keyed_hash(&key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(MolecularIonClockError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            clock_profile,
            clock_epoch,
            sample_count,
            clock_carrier_thz,
            fractional_instability_1e19,
            redshift_sensitivity_cm,
            uhv_pressure_pico_torr,
            execution_latency_ns,
            clock_master_node_hgei,
            geodetic_reference_node_hgei,
            ion_trap_calibration_merkle_root,
            relativistic_redshift_digest,
            latched_post_clock_state_root,
            reserved,
            mac,
        })
    }

    /// Verifies the cryptographic BLAKE3 keyed MAC of this descriptor.
    pub fn verify_mac(&self) -> Result<(), MolecularIonClockError> {
        let key = Self::derive_mac_key(
            &self.clock_master_node_hgei,
            &self.geodetic_reference_node_hgei,
        );
        let wire = self.to_wire_bytes();
        let expected = blake3_keyed_hash(&key, &wire[0..208]);
        if self.mac == expected {
            Ok(())
        } else {
            Err(MolecularIonClockError::MacVerificationFailed)
        }
    }
}

/// Verification and execution engine for Stage 146 Molecular Ion Clock Engine.
pub struct MolecularIonClockEngine {
    current_epoch: u32,
    stage_flags: u8,
    active_profile: Option<u16>,
    ion_trap_calibration_merkle_root: Option<[u8; 32]>,
    cached_ion_count: u32,
    cached_carrier_thz: u32,
    cached_uhv_pressure: u16,
    relativistic_redshift_digest: Option<[u8; 32]>,
    cached_instability_1e19: u32,
    cached_sensitivity_cm: u16,
    latched_descriptor: Option<MolecularIonClockDescriptor>,
}

impl MolecularIonClockEngine {
    /// Constructs a new engine initialized at the specified epoch.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            stage_flags: 0,
            active_profile: None,
            ion_trap_calibration_merkle_root: None,
            cached_ion_count: 0,
            cached_carrier_thz: 0,
            cached_uhv_pressure: 0,
            relativistic_redshift_digest: None,
            cached_instability_1e19: 0,
            cached_sensitivity_cm: 0,
            latched_descriptor: None,
        }
    }

    /// Current monotonic clock epoch.
    pub fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Current lifecycle stage flags bitmask.
    pub fn stage_flags(&self) -> u8 {
        self.stage_flags
    }

    /// Most recently latched wire descriptor.
    pub fn latched_descriptor(&self) -> Option<&MolecularIonClockDescriptor> {
        self.latched_descriptor.as_ref()
    }

    /// Computes a binary pairwise Merkle tree root over ion trap calibration entries.
    pub fn compute_ion_trap_calibration_merkle_root(
        entries: &[IonTrapPotentialCalibrationEntry],
    ) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|entry| {
                let mut buf = Vec::with_capacity(46);
                buf.extend_from_slice(&entry.ion_index.to_be_bytes());
                buf.extend_from_slice(&entry.secular_frequency_khz.to_be_bytes());
                buf.extend_from_slice(&entry.trap_rf_amplitude_volts.to_be_bytes());
                buf.extend_from_slice(&entry.micromotion_amplitude_nm.to_be_bytes());
                buf.extend_from_slice(&entry.cryogenic_temperature_mk.to_be_bytes());
                buf.extend_from_slice(&entry.entry_digest);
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

    /// Computes a BLAKE3 commitment digest over relativistic redshift telemetry entries.
    pub fn compute_relativistic_redshift_digest(
        entries: &[RelativisticRedshiftTelemetryEntry],
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(entries.len() * 50);
        for entry in entries {
            buf.extend_from_slice(&entry.interrogation_epoch_bin.to_be_bytes());
            buf.extend_from_slice(&entry.fractional_shift_1e19.to_be_bytes());
            buf.extend_from_slice(&entry.geodetic_height_delta_cm.to_be_bytes());
            buf.extend_from_slice(&entry.allan_deviation_1e19.to_be_bytes());
            buf.extend_from_slice(&entry.laser_coherence_ms.to_be_bytes());
            buf.extend_from_slice(&entry.observation_digest);
        }
        blake3_hash(&buf)
    }

    /// Step 1: Ion trap potential calibration and UHV vacuum stability verification.
    pub fn execute_step1_calibrate_ion_trap_potential(
        &mut self,
        profile: u16,
        entries: &[IonTrapPotentialCalibrationEntry],
        clock_carrier_thz: u32,
        uhv_pressure_pico_torr: u16,
    ) -> Result<[u8; 32], MolecularIonClockError> {
        if !(PROFILE_NITROGEN_ION_N2_PLUS_RAMAN..=PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE)
            .contains(&profile)
        {
            return Err(MolecularIonClockError::InvalidProfile(profile));
        }

        let ion_count = entries.len() as u32;
        if !(MIN_TRAPPED_MOLECULAR_IONS..=MAX_TRAPPED_MOLECULAR_IONS).contains(&ion_count) {
            return Err(MolecularIonClockError::InvalidSampleCount {
                count: ion_count,
                min: MIN_TRAPPED_MOLECULAR_IONS,
                max: MAX_TRAPPED_MOLECULAR_IONS,
            });
        }

        if !(MIN_CLOCK_CARRIER_THZ..=MAX_CLOCK_CARRIER_THZ).contains(&clock_carrier_thz) {
            return Err(MolecularIonClockError::InvalidCarrierFrequency {
                freq_thz: clock_carrier_thz,
                min: MIN_CLOCK_CARRIER_THZ,
                max: MAX_CLOCK_CARRIER_THZ,
            });
        }

        if !(MIN_UHV_PRESSURE_PICO_TORR..=MAX_UHV_PRESSURE_PICO_TORR)
            .contains(&uhv_pressure_pico_torr)
        {
            return Err(MolecularIonClockError::InvalidUhvPressure {
                pressure_pico_torr: uhv_pressure_pico_torr,
                min: MIN_UHV_PRESSURE_PICO_TORR,
                max: MAX_UHV_PRESSURE_PICO_TORR,
            });
        }

        let merkle_root = Self::compute_ion_trap_calibration_merkle_root(entries);

        self.active_profile = Some(profile);
        self.ion_trap_calibration_merkle_root = Some(merkle_root);
        self.cached_ion_count = ion_count;
        self.cached_carrier_thz = clock_carrier_thz;
        self.cached_uhv_pressure = uhv_pressure_pico_torr;
        self.stage_flags |= FLAG_ION_TRAP_POTENTIAL_CALIBRATED;

        Ok(merkle_root)
    }

    /// Step 2: Molecular rovibrational optical clock transition and Allan deviation resolution.
    pub fn execute_step2_resolve_vibrational_clock_transition(
        &mut self,
        entries: &[RelativisticRedshiftTelemetryEntry],
        fractional_instability_1e19: u32,
        redshift_sensitivity_cm: u16,
    ) -> Result<[u8; 32], MolecularIonClockError> {
        if (self.stage_flags & FLAG_ION_TRAP_POTENTIAL_CALIBRATED) == 0 {
            return Err(MolecularIonClockError::LifecycleOutOfOrder(
                "Step 1 (Ion Trap Potential Calibration) must precede Step 2",
            ));
        }

        if entries.is_empty() {
            return Err(MolecularIonClockError::InvalidFractionalInstability {
                instability_1e19: 0,
                min: MIN_FRACTIONAL_INSTABILITY_1E19,
                max: MAX_FRACTIONAL_INSTABILITY_1E19,
            });
        }

        if !(MIN_FRACTIONAL_INSTABILITY_1E19..=MAX_FRACTIONAL_INSTABILITY_1E19)
            .contains(&fractional_instability_1e19)
        {
            return Err(MolecularIonClockError::InvalidFractionalInstability {
                instability_1e19: fractional_instability_1e19,
                min: MIN_FRACTIONAL_INSTABILITY_1E19,
                max: MAX_FRACTIONAL_INSTABILITY_1E19,
            });
        }

        if !(MIN_REDSHIFT_SENSITIVITY_CM..=MAX_REDSHIFT_SENSITIVITY_CM)
            .contains(&redshift_sensitivity_cm)
        {
            return Err(MolecularIonClockError::InvalidRedshiftSensitivity {
                sensitivity_cm: redshift_sensitivity_cm,
                min: MIN_REDSHIFT_SENSITIVITY_CM,
                max: MAX_REDSHIFT_SENSITIVITY_CM,
            });
        }

        for entry in entries {
            if !(MIN_CLOCK_COHERENCE_MS..=MAX_CLOCK_COHERENCE_MS)
                .contains(&entry.laser_coherence_ms)
            {
                return Err(MolecularIonClockError::InvalidClockCoherence {
                    coherence_ms: entry.laser_coherence_ms,
                    min: MIN_CLOCK_COHERENCE_MS,
                    max: MAX_CLOCK_COHERENCE_MS,
                });
            }
        }

        let redshift_digest = Self::compute_relativistic_redshift_digest(entries);

        self.relativistic_redshift_digest = Some(redshift_digest);
        self.cached_instability_1e19 = fractional_instability_1e19;
        self.cached_sensitivity_cm = redshift_sensitivity_cm;
        self.stage_flags |= FLAG_VIBRATIONAL_CLOCK_TRANSITION_RESOLVED;

        Ok(redshift_digest)
    }

    /// Step 3: Relativistic geodesy state latching, monotonic epoch progression, and wire sealing.
    pub fn execute_step3_latch_relativistic_geodesy_state(
        &mut self,
        next_epoch: u32,
        clock_master: HgeiV3,
        geodetic_reference: HgeiV3,
        start_time: Instant,
    ) -> Result<MolecularIonClockDescriptor, MolecularIonClockError> {
        if (self.stage_flags & FLAG_VIBRATIONAL_CLOCK_TRANSITION_RESOLVED) == 0 {
            return Err(MolecularIonClockError::LifecycleOutOfOrder(
                "Step 2 (Vibrational Clock Transition Resolution) must precede Step 3",
            ));
        }

        if next_epoch <= self.current_epoch {
            return Err(MolecularIonClockError::NonMonotonicClockEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }

        if clock_master == geodetic_reference {
            return Err(MolecularIonClockError::EndpointCollision(clock_master.0));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_MOLECULAR_CLOCK_LATENCY_NS {
            return Err(MolecularIonClockError::ExecutionLatencyExceeded {
                latency_ns: elapsed_ns,
                limit_ns: MAX_MOLECULAR_CLOCK_LATENCY_NS,
            });
        }

        let profile = self
            .active_profile
            .ok_or(MolecularIonClockError::LifecycleOutOfOrder(
                "Missing active Clock profile",
            ))?;
        let trap_root = self.ion_trap_calibration_merkle_root.ok_or(
            MolecularIonClockError::LifecycleOutOfOrder("Missing ion trap calibration Merkle root"),
        )?;
        let redshift_digest = self.relativistic_redshift_digest.ok_or(
            MolecularIonClockError::LifecycleOutOfOrder("Missing relativistic redshift digest"),
        )?;

        // Latched post-clock state root: binding previous epoch, trap root, and redshift digest.
        let mut state_buf = [0u8; 72];
        state_buf[0..4].copy_from_slice(&self.current_epoch.to_be_bytes());
        state_buf[4..8].copy_from_slice(&next_epoch.to_be_bytes());
        state_buf[8..40].copy_from_slice(&trap_root);
        state_buf[40..72].copy_from_slice(&redshift_digest);
        let post_state_root = blake3_hash(&state_buf);

        let final_flags = FLAG_ALL_CLOCK_STAGES;

        let mut desc = MolecularIonClockDescriptor {
            magic: MOLECULAR_ION_CLOCK_MAGIC,
            version: MOLECULAR_ION_CLOCK_VERSION,
            flags: final_flags,
            clock_profile: profile,
            clock_epoch: next_epoch,
            sample_count: self.cached_ion_count,
            clock_carrier_thz: self.cached_carrier_thz,
            fractional_instability_1e19: self.cached_instability_1e19,
            redshift_sensitivity_cm: self.cached_sensitivity_cm,
            uhv_pressure_pico_torr: self.cached_uhv_pressure,
            execution_latency_ns: elapsed_ns,
            clock_master_node_hgei: clock_master.0,
            geodetic_reference_node_hgei: geodetic_reference.0,
            ion_trap_calibration_merkle_root: trap_root,
            relativistic_redshift_digest: redshift_digest,
            latched_post_clock_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let key =
            MolecularIonClockDescriptor::derive_mac_key(&clock_master.0, &geodetic_reference.0);
        let serialized = desc.to_wire_bytes();
        desc.mac = blake3_keyed_hash(&key, &serialized[0..208]);

        self.current_epoch = next_epoch;
        self.stage_flags = final_flags;
        self.latched_descriptor = Some(desc);

        Ok(desc)
    }

    /// Executes the full 3-step lifecycle in a single unified operation.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_clock_lifecycle(
        &mut self,
        profile: u16,
        next_epoch: u32,
        clock_master: HgeiV3,
        geodetic_reference: HgeiV3,
        trap_entries: &[IonTrapPotentialCalibrationEntry],
        clock_carrier_thz: u32,
        uhv_pressure_pico_torr: u16,
        redshift_entries: &[RelativisticRedshiftTelemetryEntry],
        fractional_instability_1e19: u32,
        redshift_sensitivity_cm: u16,
    ) -> Result<MolecularIonClockDescriptor, MolecularIonClockError> {
        let start = Instant::now();
        self.execute_step1_calibrate_ion_trap_potential(
            profile,
            trap_entries,
            clock_carrier_thz,
            uhv_pressure_pico_torr,
        )?;
        self.execute_step2_resolve_vibrational_clock_transition(
            redshift_entries,
            fractional_instability_1e19,
            redshift_sensitivity_cm,
        )?;
        self.execute_step3_latch_relativistic_geodesy_state(
            next_epoch,
            clock_master,
            geodetic_reference,
            start,
        )
    }
}

/// Constructs a deterministic test HGEI node identity for molecular ion clock tests.
pub fn make_test_clock_node(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_trap_entries(count: usize) -> Vec<IonTrapPotentialCalibrationEntry> {
        (0..count)
            .map(|i| IonTrapPotentialCalibrationEntry {
                ion_index: i as u32,
                secular_frequency_khz: 1_200 + ((i as u32 % 30) * 20),
                trap_rf_amplitude_volts: 350 + (i as u16 % 50),
                micromotion_amplitude_nm: 25 + (i as u16 % 10),
                cryogenic_temperature_mk: 400 + (i as u16 % 50),
                entry_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_redshift_entries(count: usize) -> Vec<RelativisticRedshiftTelemetryEntry> {
        (0..count)
            .map(|i| RelativisticRedshiftTelemetryEntry {
                interrogation_epoch_bin: i as u16,
                fractional_shift_1e19: 108 + ((i as i32 % 10) * 5),
                geodetic_height_delta_cm: 10 + (i as i32 % 4),
                allan_deviation_1e19: 15 + ((i as u32 % 5) * 2),
                laser_coherence_ms: 5_000 + ((i as u32 % 10) * 200),
                observation_digest: [(((i + 1) * 41) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn test_stage146_molecular_ion_clock_lifecycle_and_wire_roundtrip() {
        let mut engine = MolecularIonClockEngine::new(0);
        let master = make_test_clock_node(0x71);
        let reference = make_test_clock_node(0x82);

        let trap_entries = sample_trap_entries(64);
        let redshift_entries = sample_redshift_entries(8);

        let desc = engine
            .execute_full_clock_lifecycle(
                PROFILE_NITROGEN_ION_N2_PLUS_RAMAN,
                1,
                master,
                reference,
                &trap_entries,
                1_050,
                50,
                &redshift_entries,
                15,
                10,
            )
            .expect("Molecular ion clock lifecycle should succeed");

        assert_eq!(desc.magic, MOLECULAR_ION_CLOCK_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_CLOCK_STAGES);
        assert_eq!(desc.clock_profile, PROFILE_NITROGEN_ION_N2_PLUS_RAMAN);
        assert_eq!(desc.clock_epoch, 1);
        assert_eq!(desc.sample_count, 64);
        assert_eq!(desc.clock_carrier_thz, 1_050);
        assert_eq!(desc.uhv_pressure_pico_torr, 50);
        assert_eq!(desc.fractional_instability_1e19, 15);
        assert_eq!(desc.redshift_sensitivity_cm, 10);

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), MOLECULAR_ION_CLOCK_WIRE_LEN);

        let parsed = MolecularIonClockDescriptor::from_wire_bytes(&wire)
            .expect("Wire deserialization should succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage146_molecular_ion_clock_bounds_and_validations() {
        let mut engine = MolecularIonClockEngine::new(3);
        let master = make_test_clock_node(0x13);
        let reference = make_test_clock_node(0x24);

        // Invalid carrier frequency
        let trap_entries = sample_trap_entries(32);
        let err = engine.execute_step1_calibrate_ion_trap_potential(
            PROFILE_CALCIUM_HYDRIDE_CAH_PLUS,
            &trap_entries,
            50, // min is 100 THz
            20,
        );
        assert!(matches!(
            err,
            Err(MolecularIonClockError::InvalidCarrierFrequency { .. })
        ));

        // Invalid profile
        let err = engine.execute_step1_calibrate_ion_trap_potential(999, &trap_entries, 1_200, 20);
        assert!(matches!(
            err,
            Err(MolecularIonClockError::InvalidProfile(999))
        ));

        // Step 1 success
        engine
            .execute_step1_calibrate_ion_trap_potential(
                PROFILE_STRONTIUM_FLUORIDE_SRF_PLUS,
                &trap_entries,
                1_200,
                20,
            )
            .expect("Step 1 should pass");

        // Invalid redshift sensitivity
        let redshift_entries = sample_redshift_entries(4);
        let err = engine.execute_step2_resolve_vibrational_clock_transition(
            &redshift_entries,
            25,
            2_000, // max is 1,000 cm
        );
        assert!(matches!(
            err,
            Err(MolecularIonClockError::InvalidRedshiftSensitivity { .. })
        ));

        // Step 2 success
        engine
            .execute_step2_resolve_vibrational_clock_transition(&redshift_entries, 25, 10)
            .expect("Step 2 should pass");

        // Non-monotonic epoch regression (3 <= 3)
        let err = engine.execute_step3_latch_relativistic_geodesy_state(
            3,
            master,
            reference,
            Instant::now(),
        );
        assert!(matches!(
            err,
            Err(MolecularIonClockError::NonMonotonicClockEpoch { .. })
        ));

        // Endpoint collision
        let err = engine.execute_step3_latch_relativistic_geodesy_state(
            4,
            master,
            master,
            Instant::now(),
        );
        assert!(matches!(
            err,
            Err(MolecularIonClockError::EndpointCollision(_))
        ));
    }

    #[test]
    fn test_stage146_molecular_ion_clock_16_point_tamper_matrix() {
        let mut engine = MolecularIonClockEngine::new(0);
        let master = make_test_clock_node(0x35);
        let reference = make_test_clock_node(0x46);

        let trap_entries = sample_trap_entries(32);
        let redshift_entries = sample_redshift_entries(4);

        let desc = engine
            .execute_full_clock_lifecycle(
                PROFILE_LUTETIUM_ION_LU_PLUS_MULTIPOLE,
                1,
                master,
                reference,
                &trap_entries,
                1_500,
                30,
                &redshift_entries,
                10,
                5,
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
            16,  // Carrier frequency
            20,  // Fractional instability
            24,  // Redshift sensitivity
            26,  // UHV pressure
            36,  // Master HGEI byte
            68,  // Reference HGEI byte
            100, // Merkle root byte
            132, // Redshift digest byte
            196, // Reserved padding byte
            208, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = canonical_wire;
            corrupted[idx] ^= 0x7E;
            let result = MolecularIonClockDescriptor::from_wire_bytes(&corrupted);
            assert!(
                result.is_err(),
                "Tamper at byte offset {idx} was not rejected"
            );
        }
    }
}
