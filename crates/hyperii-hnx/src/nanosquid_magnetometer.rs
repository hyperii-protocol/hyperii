#![forbid(unsafe_code)]
//! # Stage 154: Micro-Kelvin Superconducting Kinetic Inductance Magnetometer (SQUID-on-Tip / Nano-SQUID) Scanning Mesh Engine
//!
//! Master Specification Chapter 4, 134, Table 12.16 (`CONF-136`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-303`, `ADR-305`, `ADR-339`, `ADR-382`, `ADR-402`).
//!
//! Implements ultra-sensitive scanning superconducting quantum interference devices (SQUID-on-tip and planar
//! nano-SQUID) fabricated on quartz capillary tips with sub-micron loop diameters ($30..=1{,}000\text{ nm}$),
//! single-spin magnetic sensitivity ($\approx 1\mu_B/\sqrt{\text{Hz}}$), flux sensitivity
//! ($\approx 100..=50{,}000\text{ n}\Phi_0/\sqrt{\text{Hz}}$), magnetic field sensitivity
//! ($1..=5{,}000\text{ pT}/\sqrt{\text{Hz}}$), sub-micron clearance heights ($5..=500\text{ nm}$), critical currents
//! ($1..=500\text{ }\mu\text{A}$), strictly monotonic epoch progression, and canonical 240-byte wire descriptors
//! (`HSQT`) authenticated under domain `HYPERII-V3-SUPERCONDUCTING-NANOSQUID-MESH-V1`.
//!
//! Provides verifiable spatial scanning across topological vortex lattices, chiral edge currents, quantum Hall
//! breakdown states, and cryogenic quantum computing telemetry backbones.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 154 Nano-SQUID Scanning Magnetometer Engine.
pub const DOMAIN_NANOSQUID_MAGNETOMETER_STR: &str = "HYPERII-V3-SUPERCONDUCTING-NANOSQUID-MESH-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_NANOSQUID_MAGNETOMETER: &[u8] = b"HYPERII-V3-SUPERCONDUCTING-NANOSQUID-MESH-V1";

/// 4-byte wire magic `HSQT` (`[0x48, 0x53, 0x51, 0x54]`).
pub const NANOSQUID_MAGNETOMETER_MAGIC: [u8; 4] = [0x48, 0x53, 0x51, 0x54];

/// Canonical wire length for `NanosquidMagnetometerDescriptor` (240 bytes).
pub const NANOSQUID_MAGNETOMETER_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const NANOSQUID_MAGNETOMETER_VERSION: u8 = 1;

/// Stage flag bit 0: Nano-SQUID sensor biased and critical current calibrated.
pub const FLAG_NANOSQUID_ARRAY_BIASED: u8 = 0x01;
/// Stage flag bit 1: Nanoscale magnetic flux distribution scanned and telemetry resolved.
pub const FLAG_MAGNETIC_FLUX_SCANNED: u8 = 0x02;
/// Stage flag bit 2: Scanning magnetometer mesh state latched and epoch progression verified.
pub const FLAG_SCANNING_MESH_LATCHED: u8 = 0x04;
/// Stage flag bit 3: Nano-SQUID magnetometer wire descriptor sealed.
pub const FLAG_NANOSQUID_DESCRIPTOR_SEALED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_NANOSQUID_STAGES: u8 = FLAG_NANOSQUID_ARRAY_BIASED
    | FLAG_MAGNETIC_FLUX_SCANNED
    | FLAG_SCANNING_MESH_LATCHED
    | FLAG_NANOSQUID_DESCRIPTOR_SEALED;

/// Profile 1: Quartz Capillary SQUID-on-Tip (SOT) Nanoscale Thermal/Magnetic Probe.
pub const PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP: u16 = 1;
/// Profile 2: Planar Niobium (Nb) Sub-Micron Dayem-Bridge Nano-SQUID Array.
pub const PROFILE_PLANAR_NB_NANOSQUID_ARRAY: u16 = 2;
/// Profile 3: High-Tc YBCO Bicrystal Grain Boundary Nano-SQUID (Elevated Temp 77K).
pub const PROFILE_HIGH_TC_YBCO_GRAIN_BOUNDARY_SQUID: u16 = 3;
/// Profile 4: Multi-Modal Scanning Topological Vortex Microscopy Probe.
pub const PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE: u16 = 4;

/// Minimum allowable evaluated scan pixels (`16` pixels).
pub const MIN_SCAN_PIXELS: u32 = 16;
/// Maximum allowable evaluated scan pixels (`4,096` pixels).
pub const MAX_SCAN_PIXELS: u32 = 4_096;

/// Minimum SQUID effective loop diameter in nanometers (`30 nm`).
pub const MIN_LOOP_DIAMETER_NM: u32 = 30;
/// Maximum SQUID effective loop diameter in nanometers (`1,000 nm` = `1.0 um`).
pub const MAX_LOOP_DIAMETER_NM: u32 = 1_000;

/// Minimum magnetic flux sensitivity in nano-flux quantum per root-Hz (`100 nPhi_0/rtHz`).
pub const MIN_FLUX_SENSITIVITY_NPHI0: u32 = 100;
/// Maximum magnetic flux sensitivity in nano-flux quantum per root-Hz (`50,000 nPhi_0/rtHz`).
pub const MAX_FLUX_SENSITIVITY_NPHI0: u32 = 50_000;

/// Minimum magnetic field sensitivity in picoteslas per root-Hz (`1 pT/rtHz`).
pub const MIN_FIELD_SENSITIVITY_PT: u32 = 1;
/// Maximum magnetic field sensitivity in picoteslas per root-Hz (`5,000 pT/rtHz`).
pub const MAX_FIELD_SENSITIVITY_PT: u32 = 5_000;

/// Minimum spin sensitivity in Bohr magnetons per root-Hz (`1 mu_B/rtHz`).
pub const MIN_SPIN_SENSITIVITY_BOHR: u32 = 1;
/// Maximum spin sensitivity in Bohr magnetons per root-Hz (`500 mu_B/rtHz`).
pub const MAX_SPIN_SENSITIVITY_BOHR: u32 = 500;

/// Minimum critical current $I_c$ in microamperes (`1 uA`).
pub const MIN_CRITICAL_CURRENT_UA: u32 = 1;
/// Maximum critical current $I_c$ in microamperes (`500 uA`).
pub const MAX_CRITICAL_CURRENT_UA: u32 = 500;

/// Minimum scan clearance height in nanometers (`5 nm`).
pub const MIN_SCAN_CLEARANCE_NM: u32 = 5;
/// Maximum scan clearance height in nanometers (`500 nm`).
pub const MAX_SCAN_CLEARANCE_NM: u32 = 500;

/// Maximum execution latency SLO for nano-SQUID lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_NANOSQUID_LATENCY_NS: u64 = 10_000_000;

/// Calibration record for an individual nano-SQUID spatial pixel or loop element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NanosquidCalibrationEntry {
    /// Zero-based scan pixel index ($0..=4{,}095$).
    pub pixel_index: u32,
    /// Effective SQUID loop diameter in nanometers ($30..=1{,}000\text{ nm}$).
    pub loop_diameter_nm: u32,
    /// Critical current $I_c$ in microamperes ($1..=500\text{ }\mu\text{A}$).
    pub critical_current_ua: u32,
    /// Flux sensitivity in nano-flux quantum per root-Hz ($100..=50{,}000\text{ n}\Phi_0/\sqrt{\text{Hz}}$).
    pub flux_sensitivity_nphi0: u32,
    /// Magnetic field sensitivity in picoteslas per root-Hz ($1..=5{,}000\text{ pT}/\sqrt{\text{Hz}}$).
    pub field_sensitivity_pt: u32,
    /// Pixel-specific cryptographic calibration digest.
    pub calibration_digest: [u8; 32],
}

/// Telemetry record from nanoscale magnetic flux scanning and vortex distribution tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NanoscaleMagneticFluxEntry {
    /// Zero-based telemetry sample index ($0..=4{,}095$).
    pub sample_index: u32,
    /// Spin sensitivity in Bohr magnetons per root-Hz ($1..=500\text{ }\mu_B/\sqrt{\text{Hz}}$).
    pub spin_sensitivity_bohr: u32,
    /// Tip-sample scanning clearance height in nanometers ($5..=500\text{ nm}$).
    pub scan_clearance_nm: u32,
    /// Local Abrikosov vortex vorticity in permille ($0..=1{,}000\text{ \textperthousand}$).
    pub local_vortex_vorticity_permille: u32,
    /// Local thermal dissipation in picowatts ($1..=10{,}000\text{ pW}$).
    pub thermal_dissipation_pw: u16,
    /// Transverse Hall potential in microvolts ($1..=1{,}000\text{ }\mu\text{V}$).
    pub hall_potential_uv: u16,
}

/// Canonical 240-byte wire descriptor for Stage 154 Nano-SQUID Scanning Magnetometer Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NanosquidMagnetometerDescriptor {
    /// Magic identifier bytes (`HSQT` = `[0x48, 0x53, 0x51, 0x54]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Nano-SQUID sensor profile (`PROFILE_*`, 1..=4).
    pub nanosquid_profile: u16,
    /// Strictly monotonic scan epoch counter ($E_{i+1} > E_i$).
    pub scan_epoch: u32,
    /// Total evaluated scan pixels ($16..=4{,}096$).
    pub pixel_count: u32,
    /// SQUID effective loop diameter in nanometers ($30..=1{,}000\text{ nm}$).
    pub loop_diameter_nm: u32,
    /// Critical current $I_c$ in microamperes ($1..=500\text{ }\mu\text{A}$).
    pub critical_current_ua: u32,
    /// Magnetic flux sensitivity in nano-flux quantum per root-Hz ($100..=50{,}000\text{ n}\Phi_0/\sqrt{\text{Hz}}$).
    pub flux_sensitivity_nphi0: u32,
    /// Magnetic field sensitivity in picoteslas per root-Hz ($1..=5{,}000\text{ pT}/\sqrt{\text{Hz}}$).
    pub field_sensitivity_pt: u32,
    /// Spin sensitivity in Bohr magnetons per root-Hz ($1..=500\text{ }\mu_B/\sqrt{\text{Hz}}$).
    pub spin_sensitivity_bohr: u32,
    /// Tip-sample scanning clearance in nanometers ($5..=500\text{ nm}$).
    pub scan_clearance_nm: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the scanning master nano-SQUID node.
    pub scanner_master_node_hgei: [u8; 32],
    /// HGEI identity of the destination telemetry target node.
    pub telemetry_target_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all pixel calibration entries.
    pub calibration_grid_merkle_root: [u8; 32],
    /// Digest over all nanoscale magnetic flux scan entries.
    pub flux_distribution_digest: [u8; 32],
    /// Latched post-scan state root binding previous epoch and current telemetry.
    pub latched_post_scan_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for NanosquidMagnetometerDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NanosquidMagnetometerDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("nanosquid_profile", &self.nanosquid_profile)
            .field("scan_epoch", &self.scan_epoch)
            .field("pixel_count", &self.pixel_count)
            .field("loop_diameter_nm", &self.loop_diameter_nm)
            .field("critical_current_ua", &self.critical_current_ua)
            .field("flux_sensitivity_nphi0", &self.flux_sensitivity_nphi0)
            .field("field_sensitivity_pt", &self.field_sensitivity_pt)
            .field("spin_sensitivity_bohr", &self.spin_sensitivity_bohr)
            .field("scan_clearance_nm", &self.scan_clearance_nm)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .field(
                "scanner_master_node_hgei",
                &format_args!("{:02x?}...", &self.scanner_master_node_hgei[..8]),
            )
            .field(
                "telemetry_target_node_hgei",
                &format_args!("{:02x?}...", &self.telemetry_target_node_hgei[..8]),
            )
            .field(
                "calibration_grid_merkle_root",
                &format_args!("{:02x?}...", &self.calibration_grid_merkle_root[..8]),
            )
            .field(
                "flux_distribution_digest",
                &format_args!("{:02x?}...", &self.flux_distribution_digest[..8]),
            )
            .field(
                "latched_post_scan_state_root",
                &format_args!("{:02x?}...", &self.latched_post_scan_state_root[..8]),
            )
            .field("mac", &format_args!("{:02x?}...", &self.mac[..8]))
            .finish()
    }
}

/// Errors originating from Stage 154 Nano-SQUID Scanning Magnetometer operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NanosquidMagnetometerError {
    /// Wire magic bytes did not match `HSQT`.
    InvalidMagic([u8; 4]),
    /// Wire payload length was not exactly 240 bytes.
    InvalidWireLength(usize),
    /// Protocol version is unsupported.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle stage flags bitmask.
    IncompleteStages(u8),
    /// Unrecognized nano-SQUID sensor profile ID.
    UnknownProfile(u16),
    /// Scan pixel count was outside permissible bounds.
    InvalidPixelCount { count: u32, min: u32, max: u32 },
    /// SQUID loop diameter was outside allowable bounds.
    InvalidLoopDiameter {
        diameter_nm: u32,
        min: u32,
        max: u32,
    },
    /// Critical current Ic was outside allowable bounds.
    InvalidCriticalCurrent { current_ua: u32, min: u32, max: u32 },
    /// Magnetic flux sensitivity was outside allowable bounds.
    InvalidFluxSensitivity {
        sensitivity_nphi0: u32,
        min: u32,
        max: u32,
    },
    /// Magnetic field sensitivity was outside allowable bounds.
    InvalidFieldSensitivity {
        sensitivity_pt: u32,
        min: u32,
        max: u32,
    },
    /// Spin sensitivity was outside allowable bounds.
    InvalidSpinSensitivity {
        sensitivity_bohr: u32,
        min: u32,
        max: u32,
    },
    /// Scanning clearance height was outside allowable bounds.
    InvalidScanClearance {
        clearance_nm: u32,
        min: u32,
        max: u32,
    },
    /// Epoch counter did not advance monotonically ($E_{new} \le E_{prev}$).
    NonMonotonicEpoch { previous: u32, offered: u32 },
    /// Scanner master and target telemetry nodes share the same HGEI identity.
    EndpointCollision([u8; 32]),
    /// Execution latency exceeded the 10.0 ms SLO budget.
    LatencyBudgetExceeded { latency_ns: u64, max_ns: u64 },
    /// Keyed BLAKE3 MAC verification failed.
    MacVerificationFailed,
    /// Empty calibration entries slice provided.
    EmptyCalibrationEntries,
    /// Empty telemetry entries slice provided.
    EmptyTelemetryEntries,
}

impl fmt::Display for NanosquidMagnetometerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid nano-SQUID magic: {:02X?}", m),
            Self::InvalidWireLength(len) => {
                write!(f, "Invalid wire length: {} (expected 240)", len)
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {}", v),
            Self::IncompleteStages(flags) => {
                write!(f, "Incomplete stage flags bitmask: 0x{:02X}", flags)
            }
            Self::UnknownProfile(p) => write!(f, "Unknown nano-SQUID profile: {}", p),
            Self::InvalidPixelCount { count, min, max } => {
                write!(
                    f,
                    "Invalid pixel count: {} (valid: {}..={})",
                    count, min, max
                )
            }
            Self::InvalidLoopDiameter {
                diameter_nm,
                min,
                max,
            } => write!(
                f,
                "Invalid loop diameter: {} nm (valid: {}..={})",
                diameter_nm, min, max
            ),
            Self::InvalidCriticalCurrent {
                current_ua,
                min,
                max,
            } => write!(
                f,
                "Invalid critical current: {} uA (valid: {}..={})",
                current_ua, min, max
            ),
            Self::InvalidFluxSensitivity {
                sensitivity_nphi0,
                min,
                max,
            } => write!(
                f,
                "Invalid flux sensitivity: {} nPhi0/rtHz (valid: {}..={})",
                sensitivity_nphi0, min, max
            ),
            Self::InvalidFieldSensitivity {
                sensitivity_pt,
                min,
                max,
            } => write!(
                f,
                "Invalid field sensitivity: {} pT/rtHz (valid: {}..={})",
                sensitivity_pt, min, max
            ),
            Self::InvalidSpinSensitivity {
                sensitivity_bohr,
                min,
                max,
            } => write!(
                f,
                "Invalid spin sensitivity: {} mu_B/rtHz (valid: {}..={})",
                sensitivity_bohr, min, max
            ),
            Self::InvalidScanClearance {
                clearance_nm,
                min,
                max,
            } => write!(
                f,
                "Invalid scan clearance: {} nm (valid: {}..={})",
                clearance_nm, min, max
            ),
            Self::NonMonotonicEpoch { previous, offered } => write!(
                f,
                "Non-monotonic epoch: previous {}, offered {}",
                previous, offered
            ),
            Self::EndpointCollision(hgei) => {
                write!(f, "Endpoint collision on HGEI: {:02x?}...", &hgei[..8])
            }
            Self::LatencyBudgetExceeded { latency_ns, max_ns } => write!(
                f,
                "Latency SLO exceeded: {} ns (max {} ns)",
                latency_ns, max_ns
            ),
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => {
                write!(f, "Calibration entries slice must not be empty")
            }
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries slice must not be empty"),
        }
    }
}

impl std::error::Error for NanosquidMagnetometerError {}

impl NanosquidMagnetometerDescriptor {
    /// Serializes the canonical 240-byte wire descriptor.
    pub fn to_bytes(&self) -> [u8; NANOSQUID_MAGNETOMETER_WIRE_LEN] {
        let mut buf = [0u8; NANOSQUID_MAGNETOMETER_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.nanosquid_profile.to_le_bytes());
        buf[8..12].copy_from_slice(&self.scan_epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.pixel_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.loop_diameter_nm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.critical_current_ua.to_le_bytes());
        buf[24..28].copy_from_slice(&self.flux_sensitivity_nphi0.to_le_bytes());
        buf[28..32].copy_from_slice(&self.field_sensitivity_pt.to_le_bytes());
        buf[32..36].copy_from_slice(&self.spin_sensitivity_bohr.to_le_bytes());
        buf[36..40].copy_from_slice(&self.scan_clearance_nm.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.scanner_master_node_hgei);
        buf[80..112].copy_from_slice(&self.telemetry_target_node_hgei);
        buf[112..144].copy_from_slice(&self.calibration_grid_merkle_root);
        buf[144..176].copy_from_slice(&self.flux_distribution_digest);
        buf[176..208].copy_from_slice(&self.latched_post_scan_state_root);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and verifies a 240-byte wire descriptor against the derived MAC key.
    pub fn from_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
    ) -> Result<Self, NanosquidMagnetometerError> {
        if bytes.len() != NANOSQUID_MAGNETOMETER_WIRE_LEN {
            return Err(NanosquidMagnetometerError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != NANOSQUID_MAGNETOMETER_MAGIC {
            return Err(NanosquidMagnetometerError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != NANOSQUID_MAGNETOMETER_VERSION {
            return Err(NanosquidMagnetometerError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_NANOSQUID_STAGES {
            return Err(NanosquidMagnetometerError::IncompleteStages(flags));
        }

        let profile = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP..=PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE)
            .contains(&profile)
        {
            return Err(NanosquidMagnetometerError::UnknownProfile(profile));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let pixels = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SCAN_PIXELS..=MAX_SCAN_PIXELS).contains(&pixels) {
            return Err(NanosquidMagnetometerError::InvalidPixelCount {
                count: pixels,
                min: MIN_SCAN_PIXELS,
                max: MAX_SCAN_PIXELS,
            });
        }

        let loop_dia = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_LOOP_DIAMETER_NM..=MAX_LOOP_DIAMETER_NM).contains(&loop_dia) {
            return Err(NanosquidMagnetometerError::InvalidLoopDiameter {
                diameter_nm: loop_dia,
                min: MIN_LOOP_DIAMETER_NM,
                max: MAX_LOOP_DIAMETER_NM,
            });
        }

        let ic = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CRITICAL_CURRENT_UA..=MAX_CRITICAL_CURRENT_UA).contains(&ic) {
            return Err(NanosquidMagnetometerError::InvalidCriticalCurrent {
                current_ua: ic,
                min: MIN_CRITICAL_CURRENT_UA,
                max: MAX_CRITICAL_CURRENT_UA,
            });
        }

        let flux_sens = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_FLUX_SENSITIVITY_NPHI0..=MAX_FLUX_SENSITIVITY_NPHI0).contains(&flux_sens) {
            return Err(NanosquidMagnetometerError::InvalidFluxSensitivity {
                sensitivity_nphi0: flux_sens,
                min: MIN_FLUX_SENSITIVITY_NPHI0,
                max: MAX_FLUX_SENSITIVITY_NPHI0,
            });
        }

        let field_sens = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_FIELD_SENSITIVITY_PT..=MAX_FIELD_SENSITIVITY_PT).contains(&field_sens) {
            return Err(NanosquidMagnetometerError::InvalidFieldSensitivity {
                sensitivity_pt: field_sens,
                min: MIN_FIELD_SENSITIVITY_PT,
                max: MAX_FIELD_SENSITIVITY_PT,
            });
        }

        let spin_sens = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SPIN_SENSITIVITY_BOHR..=MAX_SPIN_SENSITIVITY_BOHR).contains(&spin_sens) {
            return Err(NanosquidMagnetometerError::InvalidSpinSensitivity {
                sensitivity_bohr: spin_sens,
                min: MIN_SPIN_SENSITIVITY_BOHR,
                max: MAX_SPIN_SENSITIVITY_BOHR,
            });
        }

        let clearance = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SCAN_CLEARANCE_NM..=MAX_SCAN_CLEARANCE_NM).contains(&clearance) {
            return Err(NanosquidMagnetometerError::InvalidScanClearance {
                clearance_nm: clearance,
                min: MIN_SCAN_CLEARANCE_NM,
                max: MAX_SCAN_CLEARANCE_NM,
            });
        }

        let latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if latency_ns > MAX_NANOSQUID_LATENCY_NS {
            return Err(NanosquidMagnetometerError::LatencyBudgetExceeded {
                latency_ns,
                max_ns: MAX_NANOSQUID_LATENCY_NS,
            });
        }

        let mut scanner_node = [0u8; 32];
        scanner_node.copy_from_slice(&bytes[48..80]);

        let mut target_node = [0u8; 32];
        target_node.copy_from_slice(&bytes[80..112]);

        if scanner_node == target_node {
            return Err(NanosquidMagnetometerError::EndpointCollision(scanner_node));
        }

        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&bytes[176..208]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = blake3_keyed_hash(mac_key, &bytes[0..208]);
        if mac != expected_mac {
            return Err(NanosquidMagnetometerError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            nanosquid_profile: profile,
            scan_epoch: epoch,
            pixel_count: pixels,
            loop_diameter_nm: loop_dia,
            critical_current_ua: ic,
            flux_sensitivity_nphi0: flux_sens,
            field_sensitivity_pt: field_sens,
            spin_sensitivity_bohr: spin_sens,
            scan_clearance_nm: clearance,
            execution_latency_ns: latency_ns,
            scanner_master_node_hgei: scanner_node,
            telemetry_target_node_hgei: target_node,
            calibration_grid_merkle_root: merkle_root,
            flux_distribution_digest: telemetry_digest,
            latched_post_scan_state_root: state_root,
            mac,
        })
    }
}

/// Stage 154 Nano-SQUID Scanning Magnetometer Engine coordinator.
pub struct NanosquidMagnetometerEngine {
    mac_key: [u8; 32],
}

impl NanosquidMagnetometerEngine {
    /// Instantiates a new engine deriving its internal MAC key from `seed_key`.
    pub fn new(seed_key: &[u8; 32]) -> Self {
        let mac_key = blake3_derive_key(DOMAIN_NANOSQUID_MAGNETOMETER_STR, seed_key);
        Self { mac_key }
    }

    /// Read-only reference to the derived MAC key.
    pub fn mac_key(&self) -> &[u8; 32] {
        &self.mac_key
    }

    /// Step 1: Bias nano-SQUID sensor array, calibrate critical current and loop geometry.
    pub fn execute_step1_bias_and_calibrate_nanosquid_sensor(
        &self,
        profile: u16,
        calibrations: &[NanosquidCalibrationEntry],
    ) -> Result<([u8; 32], u32, u32, u32, u32), NanosquidMagnetometerError> {
        if calibrations.is_empty() {
            return Err(NanosquidMagnetometerError::EmptyCalibrationEntries);
        }

        let count = calibrations.len() as u32;
        if !(MIN_SCAN_PIXELS..=MAX_SCAN_PIXELS).contains(&count) {
            return Err(NanosquidMagnetometerError::InvalidPixelCount {
                count,
                min: MIN_SCAN_PIXELS,
                max: MAX_SCAN_PIXELS,
            });
        }

        if !(PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP..=PROFILE_TOPOLOGICAL_VORTEX_MICROSCOPY_PROBE)
            .contains(&profile)
        {
            return Err(NanosquidMagnetometerError::UnknownProfile(profile));
        }

        let mut sum_dia: u64 = 0;
        let mut sum_ic: u64 = 0;
        let mut sum_flux: u64 = 0;
        let mut sum_field: u64 = 0;

        for entry in calibrations {
            if !(MIN_LOOP_DIAMETER_NM..=MAX_LOOP_DIAMETER_NM).contains(&entry.loop_diameter_nm) {
                return Err(NanosquidMagnetometerError::InvalidLoopDiameter {
                    diameter_nm: entry.loop_diameter_nm,
                    min: MIN_LOOP_DIAMETER_NM,
                    max: MAX_LOOP_DIAMETER_NM,
                });
            }

            if !(MIN_CRITICAL_CURRENT_UA..=MAX_CRITICAL_CURRENT_UA)
                .contains(&entry.critical_current_ua)
            {
                return Err(NanosquidMagnetometerError::InvalidCriticalCurrent {
                    current_ua: entry.critical_current_ua,
                    min: MIN_CRITICAL_CURRENT_UA,
                    max: MAX_CRITICAL_CURRENT_UA,
                });
            }

            if !(MIN_FLUX_SENSITIVITY_NPHI0..=MAX_FLUX_SENSITIVITY_NPHI0)
                .contains(&entry.flux_sensitivity_nphi0)
            {
                return Err(NanosquidMagnetometerError::InvalidFluxSensitivity {
                    sensitivity_nphi0: entry.flux_sensitivity_nphi0,
                    min: MIN_FLUX_SENSITIVITY_NPHI0,
                    max: MAX_FLUX_SENSITIVITY_NPHI0,
                });
            }

            if !(MIN_FIELD_SENSITIVITY_PT..=MAX_FIELD_SENSITIVITY_PT)
                .contains(&entry.field_sensitivity_pt)
            {
                return Err(NanosquidMagnetometerError::InvalidFieldSensitivity {
                    sensitivity_pt: entry.field_sensitivity_pt,
                    min: MIN_FIELD_SENSITIVITY_PT,
                    max: MAX_FIELD_SENSITIVITY_PT,
                });
            }

            sum_dia += entry.loop_diameter_nm as u64;
            sum_ic += entry.critical_current_ua as u64;
            sum_flux += entry.flux_sensitivity_nphi0 as u64;
            sum_field += entry.field_sensitivity_pt as u64;
        }

        let mean_dia = (sum_dia / count as u64) as u32;
        let mean_ic = (sum_ic / count as u64) as u32;
        let mean_flux = (sum_flux / count as u64) as u32;
        let mean_field = (sum_field / count as u64) as u32;

        let merkle_root = Self::compute_calibration_grid_merkle_root(calibrations);

        Ok((merkle_root, mean_dia, mean_ic, mean_flux, mean_field))
    }

    /// Step 2: Scan nanoscale magnetic flux distribution, spin sensitivity, and vortex distribution.
    pub fn execute_step2_scan_nanoscale_magnetic_flux_distribution(
        &self,
        readings: &[NanoscaleMagneticFluxEntry],
    ) -> Result<([u8; 32], u32, u32), NanosquidMagnetometerError> {
        if readings.is_empty() {
            return Err(NanosquidMagnetometerError::EmptyTelemetryEntries);
        }

        let count = readings.len() as u32;
        let mut sum_spin: u64 = 0;
        let mut sum_clearance: u64 = 0;
        let mut hasher_payload = Vec::with_capacity(readings.len() * 16);

        for r in readings {
            if !(MIN_SPIN_SENSITIVITY_BOHR..=MAX_SPIN_SENSITIVITY_BOHR)
                .contains(&r.spin_sensitivity_bohr)
            {
                return Err(NanosquidMagnetometerError::InvalidSpinSensitivity {
                    sensitivity_bohr: r.spin_sensitivity_bohr,
                    min: MIN_SPIN_SENSITIVITY_BOHR,
                    max: MAX_SPIN_SENSITIVITY_BOHR,
                });
            }

            if !(MIN_SCAN_CLEARANCE_NM..=MAX_SCAN_CLEARANCE_NM).contains(&r.scan_clearance_nm) {
                return Err(NanosquidMagnetometerError::InvalidScanClearance {
                    clearance_nm: r.scan_clearance_nm,
                    min: MIN_SCAN_CLEARANCE_NM,
                    max: MAX_SCAN_CLEARANCE_NM,
                });
            }

            sum_spin += r.spin_sensitivity_bohr as u64;
            sum_clearance += r.scan_clearance_nm as u64;

            hasher_payload.extend_from_slice(&r.sample_index.to_le_bytes());
            hasher_payload.extend_from_slice(&r.spin_sensitivity_bohr.to_le_bytes());
            hasher_payload.extend_from_slice(&r.scan_clearance_nm.to_le_bytes());
            hasher_payload.extend_from_slice(&r.local_vortex_vorticity_permille.to_le_bytes());
            hasher_payload.extend_from_slice(&r.thermal_dissipation_pw.to_le_bytes());
            hasher_payload.extend_from_slice(&r.hall_potential_uv.to_le_bytes());
        }

        let mean_spin = (sum_spin / count as u64) as u32;
        let mean_clearance = (sum_clearance / count as u64) as u32;
        let telemetry_digest = blake3_hash(&hasher_payload);

        Ok((telemetry_digest, mean_spin, mean_clearance))
    }

    /// Step 3: Verify monotonic epoch progression, compute latched state root, and seal 240B descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_verify_magnetometer_mesh_state_and_latch(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        mean_dia: u32,
        mean_ic: u32,
        mean_flux: u32,
        mean_field: u32,
        mean_spin: u32,
        mean_clearance: u32,
        pixel_count: u32,
        scanner_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        merkle_root: &[u8; 32],
        telemetry_digest: &[u8; 32],
        previous_state_root: &[u8; 32],
        start_time: Instant,
    ) -> Result<NanosquidMagnetometerDescriptor, NanosquidMagnetometerError> {
        if new_epoch <= previous_epoch {
            return Err(NanosquidMagnetometerError::NonMonotonicEpoch {
                previous: previous_epoch,
                offered: new_epoch,
            });
        }

        if scanner_hgei.0 == target_hgei.0 {
            return Err(NanosquidMagnetometerError::EndpointCollision(
                scanner_hgei.0,
            ));
        }

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_NANOSQUID_LATENCY_NS {
            return Err(NanosquidMagnetometerError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
                max_ns: MAX_NANOSQUID_LATENCY_NS,
            });
        }

        let mut state_hasher_input = [0u8; 128];
        state_hasher_input[0..32].copy_from_slice(previous_state_root);
        state_hasher_input[32..64].copy_from_slice(merkle_root);
        state_hasher_input[64..96].copy_from_slice(telemetry_digest);
        state_hasher_input[96..100].copy_from_slice(&new_epoch.to_le_bytes());
        state_hasher_input[100..102].copy_from_slice(&profile.to_le_bytes());
        state_hasher_input[102..106].copy_from_slice(&mean_dia.to_le_bytes());
        state_hasher_input[106..110].copy_from_slice(&mean_flux.to_le_bytes());
        state_hasher_input[110..114].copy_from_slice(&mean_spin.to_le_bytes());
        state_hasher_input[114..128].copy_from_slice(&DOMAIN_NANOSQUID_MAGNETOMETER[0..14]);

        let latched_state_root = blake3_hash(&state_hasher_input);

        let mut desc = NanosquidMagnetometerDescriptor {
            magic: NANOSQUID_MAGNETOMETER_MAGIC,
            version: NANOSQUID_MAGNETOMETER_VERSION,
            flags: FLAG_ALL_NANOSQUID_STAGES,
            nanosquid_profile: profile,
            scan_epoch: new_epoch,
            pixel_count,
            loop_diameter_nm: mean_dia,
            critical_current_ua: mean_ic,
            flux_sensitivity_nphi0: mean_flux,
            field_sensitivity_pt: mean_field,
            spin_sensitivity_bohr: mean_spin,
            scan_clearance_nm: mean_clearance,
            execution_latency_ns: elapsed_ns,
            scanner_master_node_hgei: scanner_hgei.0,
            telemetry_target_node_hgei: target_hgei.0,
            calibration_grid_merkle_root: *merkle_root,
            flux_distribution_digest: *telemetry_digest,
            latched_post_scan_state_root: latched_state_root,
            mac: [0u8; 32],
        };

        let raw = desc.to_bytes();
        desc.mac = blake3_keyed_hash(&self.mac_key, &raw[0..208]);
        Ok(desc)
    }

    /// Full end-to-end 3-step nano-SQUID execution lifecycle.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_nanosquid_lifecycle(
        &self,
        previous_epoch: u32,
        new_epoch: u32,
        profile: u16,
        calibrations: &[NanosquidCalibrationEntry],
        readings: &[NanoscaleMagneticFluxEntry],
        scanner_hgei: &HgeiV3,
        target_hgei: &HgeiV3,
        previous_state_root: &[u8; 32],
    ) -> Result<NanosquidMagnetometerDescriptor, NanosquidMagnetometerError> {
        let start = Instant::now();
        let (merkle_root, dia, ic, flux, field) =
            self.execute_step1_bias_and_calibrate_nanosquid_sensor(profile, calibrations)?;
        let (telemetry_digest, spin, clearance) =
            self.execute_step2_scan_nanoscale_magnetic_flux_distribution(readings)?;
        self.execute_step3_verify_magnetometer_mesh_state_and_latch(
            previous_epoch,
            new_epoch,
            profile,
            dia,
            ic,
            flux,
            field,
            spin,
            clearance,
            calibrations.len() as u32,
            scanner_hgei,
            target_hgei,
            &merkle_root,
            &telemetry_digest,
            previous_state_root,
            start,
        )
    }

    /// Computes Merkle root over pixel calibration entries.
    pub fn compute_calibration_grid_merkle_root(entries: &[NanosquidCalibrationEntry]) -> [u8; 32] {
        if entries.is_empty() {
            return [0u8; 32];
        }

        let mut layer: Vec<[u8; 32]> = entries
            .iter()
            .map(|e| {
                let mut leaf = [0u8; 48];
                leaf[0..4].copy_from_slice(&e.pixel_index.to_le_bytes());
                leaf[4..8].copy_from_slice(&e.loop_diameter_nm.to_le_bytes());
                leaf[8..12].copy_from_slice(&e.critical_current_ua.to_le_bytes());
                leaf[12..16].copy_from_slice(&e.flux_sensitivity_nphi0.to_le_bytes());
                leaf[16..48].copy_from_slice(&e.calibration_digest);
                blake3_hash(&leaf)
            })
            .collect();

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for chunk in layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next.push(blake3_hash(&combined));
                } else {
                    next.push(chunk[0]);
                }
            }
            layer = next;
        }

        layer[0]
    }
}

/// Helper constructor to manufacture distinct test nodes for Stage 154.
pub fn make_test_nanosquid_node(tag: u8) -> HgeiV3 {
    let mut hgei = [tag; 32];
    hgei[0] = 0x53; // 'S'
    hgei[1] = 0x51; // 'Q'
    hgei[2] = 0x54; // 'T'
    HgeiV3(hgei)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_calibrations(count: usize) -> Vec<NanosquidCalibrationEntry> {
        (0..count)
            .map(|i| NanosquidCalibrationEntry {
                pixel_index: i as u32,
                loop_diameter_nm: 100 + ((i as u32 % 20) * 10),
                critical_current_ua: 50 + ((i as u32 % 15) * 5),
                flux_sensitivity_nphi0: 500 + ((i as u32 % 25) * 50),
                field_sensitivity_pt: 200 + ((i as u32 % 10) * 20),
                calibration_digest: blake3_hash(format!("nanosquid-calib-seed-{}", i).as_bytes()),
            })
            .collect()
    }

    fn generate_test_readings(count: usize) -> Vec<NanoscaleMagneticFluxEntry> {
        (0..count)
            .map(|i| NanoscaleMagneticFluxEntry {
                sample_index: i as u32,
                spin_sensitivity_bohr: 5 + ((i as u32 % 10) * 2),
                scan_clearance_nm: 20 + ((i as u32 % 15) * 5),
                local_vortex_vorticity_permille: 500 + ((i as u32 % 10) * 25),
                thermal_dissipation_pw: 100 + (i as u16 % 50),
                hall_potential_uv: 50 + (i as u16 % 20),
            })
            .collect()
    }

    #[test]
    fn test_stage154_lifecycle_and_wire_roundtrip() {
        let seed = [0x8Eu8; 32];
        let engine = NanosquidMagnetometerEngine::new(&seed);
        let scanner_hgei = make_test_nanosquid_node(0x11);
        let target_hgei = make_test_nanosquid_node(0x21);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xA8u8; 32];

        let desc = engine
            .execute_full_nanosquid_lifecycle(
                0,
                1,
                PROFILE_QUARTZ_CAPILLARY_SQUID_ON_TIP,
                &cals,
                &readings,
                &scanner_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(desc.magic, NANOSQUID_MAGNETOMETER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_NANOSQUID_STAGES);
        assert_eq!(desc.pixel_count, 32);
        assert!(desc.loop_diameter_nm >= MIN_LOOP_DIAMETER_NM);
        assert!(desc.loop_diameter_nm <= MAX_LOOP_DIAMETER_NM);
        assert!(desc.critical_current_ua >= MIN_CRITICAL_CURRENT_UA);
        assert!(desc.critical_current_ua <= MAX_CRITICAL_CURRENT_UA);
        assert!(desc.flux_sensitivity_nphi0 >= MIN_FLUX_SENSITIVITY_NPHI0);
        assert!(desc.flux_sensitivity_nphi0 <= MAX_FLUX_SENSITIVITY_NPHI0);
        assert!(desc.field_sensitivity_pt >= MIN_FIELD_SENSITIVITY_PT);
        assert!(desc.field_sensitivity_pt <= MAX_FIELD_SENSITIVITY_PT);
        assert!(desc.spin_sensitivity_bohr >= MIN_SPIN_SENSITIVITY_BOHR);
        assert!(desc.spin_sensitivity_bohr <= MAX_SPIN_SENSITIVITY_BOHR);
        assert!(desc.scan_clearance_nm >= MIN_SCAN_CLEARANCE_NM);
        assert!(desc.scan_clearance_nm <= MAX_SCAN_CLEARANCE_NM);
        assert!(desc.execution_latency_ns <= MAX_NANOSQUID_LATENCY_NS);

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), 240);

        let parsed = NanosquidMagnetometerDescriptor::from_bytes(&bytes, engine.mac_key())
            .expect("Parsing must succeed");
        assert_eq!(desc, parsed);
    }

    #[test]
    fn test_stage154_bounds_and_validations() {
        let seed = [0x9Eu8; 32];
        let engine = NanosquidMagnetometerEngine::new(&seed);
        let scanner_hgei = make_test_nanosquid_node(0x31);
        let target_hgei = make_test_nanosquid_node(0x41);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xB8u8; 32];

        // Non-monotonic epoch rejection
        let err = engine.execute_full_nanosquid_lifecycle(
            5,
            5,
            PROFILE_PLANAR_NB_NANOSQUID_ARRAY,
            &cals,
            &readings,
            &scanner_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(NanosquidMagnetometerError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision rejection
        let err = engine.execute_full_nanosquid_lifecycle(
            0,
            1,
            PROFILE_PLANAR_NB_NANOSQUID_ARRAY,
            &cals,
            &readings,
            &scanner_hgei,
            &scanner_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(NanosquidMagnetometerError::EndpointCollision(_))
        ));

        // Invalid profile rejection
        let err = engine.execute_full_nanosquid_lifecycle(
            0,
            1,
            99, // unknown profile
            &cals,
            &readings,
            &scanner_hgei,
            &target_hgei,
            &prev_root,
        );
        assert!(matches!(
            err,
            Err(NanosquidMagnetometerError::UnknownProfile(99))
        ));
    }

    #[test]
    fn test_stage154_16_point_tamper_matrix() {
        let seed = [0xAFu8; 32];
        let engine = NanosquidMagnetometerEngine::new(&seed);
        let scanner_hgei = make_test_nanosquid_node(0x51);
        let target_hgei = make_test_nanosquid_node(0x61);
        let cals = generate_test_calibrations(32);
        let readings = generate_test_readings(32);
        let prev_root = [0xC8u8; 32];

        let desc = engine
            .execute_full_nanosquid_lifecycle(
                0,
                1,
                PROFILE_HIGH_TC_YBCO_GRAIN_BOUNDARY_SQUID,
                &cals,
                &readings,
                &scanner_hgei,
                &target_hgei,
                &prev_root,
            )
            .expect("Lifecycle must succeed");

        let valid_bytes = desc.to_bytes();

        let tamper_indices: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version byte
            5,   // Flags byte
            7,   // Nanosquid profile byte
            10,  // Epoch byte
            14,  // Pixel count byte
            18,  // Loop diameter byte
            22,  // Critical current byte
            26,  // Flux sensitivity byte
            30,  // Field sensitivity byte
            34,  // Spin sensitivity byte
            38,  // Clearance byte
            52,  // Scanner master HGEI byte
            84,  // Target telemetry HGEI byte
            124, // Calibration Merkle root byte
            224, // MAC signature byte
        ];

        for &idx in &tamper_indices {
            let mut corrupted = valid_bytes;
            corrupted[idx] ^= 0xFF;
            let result = NanosquidMagnetometerDescriptor::from_bytes(&corrupted, engine.mac_key());
            assert!(
                result.is_err(),
                "Tampering at byte offset {idx} must be rejected"
            );
        }
    }
}
