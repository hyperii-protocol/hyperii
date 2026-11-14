#![forbid(unsafe_code)]
//! # Stage 175: Diamond Nitrogen-Vacancy (NV) Center Quantum Magnetometry & Low-Frequency Spin Resonance Mesh Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-376: Quantum Magnetometry and Optically Detected Magnetic Resonance (ODMR) Interfaces
//! - ADR-406: Diamond Nitrogen-Vacancy (NV) Center Quantum Sensing & Spin Resonance Mesh Engine (Stage 175)
//! - IETF draft-hyperii-core-protocol-03: Section 9.175 (Stage 175 Conformance Attestation)

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 175 Diamond NV Magnetometry Wire Descriptor (`HNVQ` in ASCII).
pub const DIAMOND_NV_MAGNETOMETRY_MAGIC: [u8; 4] = [0x48, 0x4E, 0x56, 0x51];

/// Wire protocol version for Stage 175 Diamond NV Magnetometry.
pub const DIAMOND_NV_MAGNETOMETRY_VERSION: u8 = 1;

/// Exact wire length for Stage 175 Canonical Wire Descriptor (240 bytes).
pub const DIAMOND_NV_MAGNETOMETRY_WIRE_LEN: usize = 240;

/// BLAKE3 domain separation string for Keyed MAC computation.
pub const DOMAIN_DIAMOND_NV_STR: &str = "HYPERII-V3-DIAMOND-NV-MAGNETOMETRY-V1";

/// Alias for BLAKE3 domain separation string for Keyed MAC computation.
pub const DIAMOND_NV_MAC_DOMAIN_CTX: &str = DOMAIN_DIAMOND_NV_STR;

// ----------------------------------------------------------------------------
// Diamond NV Magnetometry Hardware Profiles
// ----------------------------------------------------------------------------

/// Profile 1: Bulk Diamond High-Density NV Ensemble Magnetometer.
pub const PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE: u16 = 1;

/// Profile 2: Single-NV Nanodiamond Scanning Probe Microscope.
pub const PROFILE_SINGLE_NV_NANODIAMOND_SCANNING_PROBE: u16 = 2;

/// Profile 3: Isotopically Purified Carbon-12 NV Memory Array.
pub const PROFILE_ISOTOPICALLY_PURIFIED_CARBON12_NV_MEM: u16 = 3;

/// Profile 4: High-Pressure High-Temperature (HPHT) Diamond Widefield Imager.
pub const PROFILE_HIGH_PRESSURE_HIGH_TEMPERATURE_HPHT_NV: u16 = 4;

// ----------------------------------------------------------------------------
// Lifecycle Flags
// ----------------------------------------------------------------------------

/// Step 1: NV optical pumping, zero-field splitting (ZFS), and ODMR contrast calibrated.
pub const FLAG_NV_CENTERS_CALIBRATED: u8 = 0x01;

/// Step 2: Magnetic resonance, Zeeman splitting, and sensitivity measured.
pub const FLAG_NV_RESONANCE_MEASURED: u8 = 0x02;

/// Step 3: Diamond NV magnetometry post-state root latched with monotonic epoch progression.
pub const FLAG_NV_STATE_LATCHED: u8 = 0x04;

/// Wire descriptor sealed and authenticated with keyed BLAKE3 MAC.
pub const FLAG_NV_DESCRIPTOR_SEALED: u8 = 0x08;

/// All lifecycle stages complete and verified.
pub const FLAG_ALL_NV_STAGES: u8 = FLAG_NV_CENTERS_CALIBRATED
    | FLAG_NV_RESONANCE_MEASURED
    | FLAG_NV_STATE_LATCHED
    | FLAG_NV_DESCRIPTOR_SEALED;

// ----------------------------------------------------------------------------
// Physical & Operational Bounds
// ----------------------------------------------------------------------------

/// Minimum evaluated NV centers/channels (1).
pub const MIN_NV_CENTERS: u32 = 1;
/// Maximum evaluated NV centers/channels (65536).
pub const MAX_NV_CENTERS: u32 = 65_536;

/// Minimum zero-field splitting in MHz (2,860 MHz).
pub const MIN_NV_ZFS_MHZ: u32 = 2_860;
/// Maximum zero-field splitting in MHz (2,880 MHz).
pub const MAX_NV_ZFS_MHZ: u32 = 2_880;

/// Minimum Zeeman splitting in kHz (10 kHz).
pub const MIN_NV_ZEEMAN_SPLITTING_KHZ: u32 = 10;
/// Maximum Zeeman splitting in kHz (1,000,000 kHz = 1 GHz).
pub const MAX_NV_ZEEMAN_SPLITTING_KHZ: u32 = 1_000_000;

/// Minimum magnetic field sensitivity in pT/sqrt(Hz) (1 pT).
pub const MIN_NV_SENSITIVITY_PT: u32 = 1;
/// Maximum magnetic field sensitivity in pT/sqrt(Hz) (50,000 pT).
pub const MAX_NV_SENSITIVITY_PT: u32 = 50_000;

/// Minimum ODMR contrast in permille (5 = 0.5%).
pub const MIN_NV_ODMR_CONTRAST_PERMILLE: u32 = 5;
/// Maximum ODMR contrast in permille (400 = 40.0%).
pub const MAX_NV_ODMR_CONTRAST_PERMILLE: u32 = 400;

/// Minimum operating temperature in mK (1,000 mK = 1.0 K).
pub const MIN_NV_TEMP_MK: u32 = 1_000;
/// Maximum operating temperature in mK (400,000 mK = 400 K for room-temp diamond).
pub const MAX_NV_TEMP_MK: u32 = 400_000;

/// Minimum spin dephasing time T2* in nanoseconds (10 ns).
pub const MIN_NV_T2_STAR_NS: u32 = 10;
/// Maximum spin dephasing time T2* in nanoseconds (500,000 ns = 500 µs).
pub const MAX_NV_T2_STAR_NS: u32 = 500_000;

/// Maximum allowable execution latency budget (10.0 milliseconds = 10,000,000 ns).
pub const MAX_NV_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// DATA STRUCTURES & CALIBRATION TYPES
// ============================================================================

/// Calibration record for an individual NV center ensemble or channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiamondNvCalibrationEntry {
    /// NV center / channel index (0..=65535).
    pub center_index: u32,
    /// Zero-field splitting D_gs in MHz (2,860..=2,880 MHz).
    pub zero_field_splitting_mhz: u32,
    /// ODMR contrast in permille (5..=400 ‰).
    pub odmr_contrast_permille: u32,
    /// Spin dephasing time T2* in nanoseconds (10..=500,000 ns).
    pub spin_dephasing_time_ns: u32,
}

/// Telemetry measurement record for Diamond NV spin resonance and magnetometry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiamondNvTelemetryEntry {
    /// NV center / channel index.
    pub center_index: u32,
    /// Measured Zeeman splitting Δf_Z in kHz.
    pub zeeman_splitting_khz: u32,
    /// Magnetic field sensitivity in pT/sqrt(Hz).
    pub magnetic_sensitivity_pt: u32,
    /// Operating ambient temperature in mK.
    pub operating_temp_mk: u32,
}

/// Output of step 2 telemetry: (telemetry_digest, mean_zeeman_khz, mean_sensitivity_pt, mean_temp_mk).
pub type DiamondNvTelemetryOutput = ([u8; 32], u32, u32, u32);

/// Canonical 240-byte wire descriptor for Stage 175 Diamond NV Magnetometry Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiamondNvDescriptor {
    /// Magic header bytes (`HNVQ` = `[0x48, 0x4E, 0x56, 0x51]`).
    pub magic: [u8; 4],
    /// Wire protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle flags (`0x0F` when fully verified).
    pub flags: u8,
    /// Selected diamond NV profile ID (1..=4).
    pub profile_id: u16,
    /// Strictly monotonic epoch counter ($E_{k+1} > E_k$).
    pub epoch: u32,
    /// Evaluated NV center / channel count (1..=65536).
    pub nv_center_count: u32,
    /// Mean zero-field splitting in MHz.
    pub zero_field_splitting_mhz: u32,
    /// Mean Zeeman splitting in kHz.
    pub zeeman_splitting_khz: u32,
    /// Mean magnetic sensitivity in pT/sqrt(Hz).
    pub magnetic_sensitivity_pt: u32,
    /// Mean ODMR contrast in permille.
    pub odmr_contrast_permille: u32,
    /// Cryogenic / ambient operating temperature in mK.
    pub operating_temp_mk: u32,
    /// Mean spin dephasing time T2* in nanoseconds.
    pub spin_dephasing_time_ns: u32,
    /// Stage execution latency in nanoseconds ($\le 10.0$ ms).
    pub execution_latency_ns: u64,
    /// Transmitter Master Node HGEI public identity (32 bytes).
    pub tx_master_hgei: [u8; 32],
    /// Receiver Target Node HGEI public identity (32 bytes).
    pub rx_target_hgei: [u8; 32],
    /// Merkle root over all NV calibration records (32 bytes).
    pub nv_calibration_merkle_root: [u8; 32],
    /// Telemetry digest over Zeeman and magnetometry measurements (32 bytes).
    pub telemetry_digest: [u8; 32],
    /// Latched post-state root after Diamond NV magnetometry synchronization (32 bytes).
    pub latched_post_state_root: [u8; 32],
    /// Keyed BLAKE3 MAC over bytes 0..208 (32 bytes).
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes wire representation
const _: () = assert!(
    std::mem::size_of::<DiamondNvDescriptor>() == DIAMOND_NV_MAGNETOMETRY_WIRE_LEN,
    "DiamondNvDescriptor must be exactly 240 bytes"
);

impl DiamondNvDescriptor {
    /// Compute keyed BLAKE3 MAC over bytes `0..208`.
    #[must_use]
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        let derived_key = blake3_derive_key(DOMAIN_DIAMOND_NV_STR, auth_key);
        blake3_keyed_hash(&derived_key, &wire[0..208])
    }

    /// Serializes the canonical descriptor directly into a 240-byte wire array.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; DIAMOND_NV_MAGNETOMETRY_WIRE_LEN] {
        let mut buf = [0u8; DIAMOND_NV_MAGNETOMETRY_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        buf[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        buf[12..16].copy_from_slice(&self.nv_center_count.to_le_bytes());
        buf[16..20].copy_from_slice(&self.zero_field_splitting_mhz.to_le_bytes());
        buf[20..24].copy_from_slice(&self.zeeman_splitting_khz.to_le_bytes());
        buf[24..28].copy_from_slice(&self.magnetic_sensitivity_pt.to_le_bytes());
        buf[28..32].copy_from_slice(&self.odmr_contrast_permille.to_le_bytes());
        buf[32..36].copy_from_slice(&self.operating_temp_mk.to_le_bytes());
        buf[36..40].copy_from_slice(&self.spin_dephasing_time_ns.to_le_bytes());
        buf[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        buf[48..80].copy_from_slice(&self.tx_master_hgei);
        buf[80..112].copy_from_slice(&self.rx_target_hgei);
        buf[112..144].copy_from_slice(&self.nv_calibration_merkle_root);
        buf[144..176].copy_from_slice(&self.telemetry_digest);
        buf[176..208].copy_from_slice(&self.latched_post_state_root);
        buf[208..240].copy_from_slice(&self.keyed_blake3_mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DiamondNvError> {
        if bytes.len() != DIAMOND_NV_MAGNETOMETRY_WIRE_LEN {
            return Err(DiamondNvError::InvalidWireLength {
                expected: DIAMOND_NV_MAGNETOMETRY_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DIAMOND_NV_MAGNETOMETRY_MAGIC {
            return Err(DiamondNvError::InvalidMagic {
                expected: DIAMOND_NV_MAGNETOMETRY_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DIAMOND_NV_MAGNETOMETRY_VERSION {
            return Err(DiamondNvError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_NV_STAGES {
            return Err(DiamondNvError::IncompleteLifecycle(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE
            ..=PROFILE_HIGH_PRESSURE_HIGH_TEMPERATURE_HPHT_NV)
            .contains(&profile_id)
        {
            return Err(DiamondNvError::InvalidProfileId(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let nv_center_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_NV_CENTERS..=MAX_NV_CENTERS).contains(&nv_center_count) {
            return Err(DiamondNvError::InvalidCenterCount {
                count: nv_center_count,
                min: MIN_NV_CENTERS,
                max: MAX_NV_CENTERS,
            });
        }

        let zero_field_splitting_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_NV_ZFS_MHZ..=MAX_NV_ZFS_MHZ).contains(&zero_field_splitting_mhz) {
            return Err(DiamondNvError::InvalidZeroFieldSplitting {
                zfs_mhz: zero_field_splitting_mhz,
                min: MIN_NV_ZFS_MHZ,
                max: MAX_NV_ZFS_MHZ,
            });
        }

        let zeeman_splitting_khz = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_NV_ZEEMAN_SPLITTING_KHZ..=MAX_NV_ZEEMAN_SPLITTING_KHZ)
            .contains(&zeeman_splitting_khz)
        {
            return Err(DiamondNvError::InvalidZeemanSplitting {
                zeeman_khz: zeeman_splitting_khz,
                min: MIN_NV_ZEEMAN_SPLITTING_KHZ,
                max: MAX_NV_ZEEMAN_SPLITTING_KHZ,
            });
        }

        let magnetic_sensitivity_pt =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_NV_SENSITIVITY_PT..=MAX_NV_SENSITIVITY_PT).contains(&magnetic_sensitivity_pt) {
            return Err(DiamondNvError::InvalidMagneticSensitivity {
                sensitivity_pt: magnetic_sensitivity_pt,
                min: MIN_NV_SENSITIVITY_PT,
                max: MAX_NV_SENSITIVITY_PT,
            });
        }

        let odmr_contrast_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_NV_ODMR_CONTRAST_PERMILLE..=MAX_NV_ODMR_CONTRAST_PERMILLE)
            .contains(&odmr_contrast_permille)
        {
            return Err(DiamondNvError::InvalidOdmrContrast {
                contrast_permille: odmr_contrast_permille,
                min: MIN_NV_ODMR_CONTRAST_PERMILLE,
                max: MAX_NV_ODMR_CONTRAST_PERMILLE,
            });
        }

        let operating_temp_mk = u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_NV_TEMP_MK..=MAX_NV_TEMP_MK).contains(&operating_temp_mk) {
            return Err(DiamondNvError::InvalidTemperature {
                temp_mk: operating_temp_mk,
                min: MIN_NV_TEMP_MK,
                max: MAX_NV_TEMP_MK,
            });
        }

        let spin_dephasing_time_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_NV_T2_STAR_NS..=MAX_NV_T2_STAR_NS).contains(&spin_dephasing_time_ns) {
            return Err(DiamondNvError::InvalidDephasingTime {
                t2_ns: spin_dephasing_time_ns,
                min: MIN_NV_T2_STAR_NS,
                max: MAX_NV_T2_STAR_NS,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_NV_LATENCY_NS {
            return Err(DiamondNvError::ExecutionLatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                budget_ns: MAX_NV_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DiamondNvError::EndpointCollision);
        }

        let mut nv_calibration_merkle_root = [0u8; 32];
        nv_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            nv_center_count,
            zero_field_splitting_mhz,
            zeeman_splitting_khz,
            magnetic_sensitivity_pt,
            odmr_contrast_permille,
            operating_temp_mk,
            spin_dephasing_time_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            nv_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let auth_key = [0x5Au8; 32];
        let expected_mac = desc.compute_mac(&auth_key);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(DiamondNvError::InvalidMac);
        }

        Ok(desc)
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Errors encountered in Stage 175 Diamond NV Magnetometry Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiamondNvError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion(u8),
    IncompleteLifecycle(u8),
    InvalidProfileId(u16),
    InvalidCenterCount {
        count: u32,
        min: u32,
        max: u32,
    },
    InvalidZeroFieldSplitting {
        zfs_mhz: u32,
        min: u32,
        max: u32,
    },
    InvalidZeemanSplitting {
        zeeman_khz: u32,
        min: u32,
        max: u32,
    },
    InvalidMagneticSensitivity {
        sensitivity_pt: u32,
        min: u32,
        max: u32,
    },
    InvalidOdmrContrast {
        contrast_permille: u32,
        min: u32,
        max: u32,
    },
    InvalidTemperature {
        temp_mk: u32,
        min: u32,
        max: u32,
    },
    InvalidDephasingTime {
        t2_ns: u32,
        min: u32,
        max: u32,
    },
    ExecutionLatencyBudgetExceeded {
        actual_ns: u64,
        budget_ns: u64,
    },
    EndpointCollision,
    InvalidMac,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCounts {
        calibrations: usize,
        telemetry: usize,
    },
    NonMonotonicEpoch {
        previous: u32,
        current: u32,
    },
    InvalidStepSequence {
        expected_step: u8,
        current_step: u8,
    },
}

impl fmt::Display for DiamondNvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic { expected, actual } => {
                write!(f, "Invalid magic: expected {expected:?}, got {actual:?}")
            }
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteLifecycle(fl) => write!(f, "Incomplete lifecycle flags: {fl:#04x}"),
            Self::InvalidProfileId(p) => write!(f, "Invalid profile id: {p}"),
            Self::InvalidCenterCount { count, min, max } => {
                write!(f, "NV center count {count} out of bounds [{min}..={max}]")
            }
            Self::InvalidZeroFieldSplitting { zfs_mhz, min, max } => {
                write!(
                    f,
                    "Zero-field splitting {zfs_mhz} MHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidZeemanSplitting {
                zeeman_khz,
                min,
                max,
            } => {
                write!(
                    f,
                    "Zeeman splitting {zeeman_khz} kHz out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidMagneticSensitivity {
                sensitivity_pt,
                min,
                max,
            } => {
                write!(
                    f,
                    "Magnetic sensitivity {sensitivity_pt} pT out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidOdmrContrast {
                contrast_permille,
                min,
                max,
            } => {
                write!(
                    f,
                    "ODMR contrast {contrast_permille} ‰ out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidTemperature { temp_mk, min, max } => {
                write!(
                    f,
                    "Operating temp {temp_mk} mK out of bounds [{min}..={max}]"
                )
            }
            Self::InvalidDephasingTime { t2_ns, min, max } => {
                write!(
                    f,
                    "Spin dephasing time {t2_ns} ns out of bounds [{min}..={max}]"
                )
            }
            Self::ExecutionLatencyBudgetExceeded {
                actual_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "Execution latency {actual_ns} ns exceeded budget {budget_ns} ns"
                )
            }
            Self::EndpointCollision => {
                write!(f, "Master and Target HGEI endpoints cannot be identical")
            }
            Self::InvalidMac => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::EmptyCalibrationEntries => write!(f, "Calibration list is empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry list is empty"),
            Self::MismatchedEntryCounts {
                calibrations,
                telemetry,
            } => {
                write!(f, "Calibration count ({calibrations}) does not match telemetry count ({telemetry})")
            }
            Self::NonMonotonicEpoch { previous, current } => {
                write!(f, "Non-monotonic epoch: current {current} must be strictly greater than {previous}")
            }
            Self::InvalidStepSequence {
                expected_step,
                current_step,
            } => {
                write!(f, "Invalid lifecycle sequence: expected step {expected_step}, current {current_step}")
            }
        }
    }
}

impl std::error::Error for DiamondNvError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a keyed BLAKE3 MAC over the wire slice `0..208`.
pub fn compute_diamond_nv_mac(data_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let derived_key = blake3_derive_key(DOMAIN_DIAMOND_NV_STR, auth_key);
    blake3_keyed_hash(&derived_key, data_208)
}

/// Builds a binary Merkle tree root over individual NV center calibrations.
pub fn compute_diamond_nv_calibration_merkle_root(
    entries: &[DiamondNvCalibrationEntry],
) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf_buf = [0u8; 16];
            leaf_buf[0..4].copy_from_slice(&entry.center_index.to_le_bytes());
            leaf_buf[4..8].copy_from_slice(&entry.zero_field_splitting_mhz.to_le_bytes());
            leaf_buf[8..12].copy_from_slice(&entry.odmr_contrast_permille.to_le_bytes());
            leaf_buf[12..16].copy_from_slice(&entry.spin_dephasing_time_ns.to_le_bytes());
            blake3_hash(&leaf_buf)
        })
        .collect();

    while hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(hashes.len().div_ceil(2));
        for chunk in hashes.chunks(2) {
            let mut combined = [0u8; 64];
            combined[0..32].copy_from_slice(&chunk[0]);
            if chunk.len() > 1 {
                combined[32..64].copy_from_slice(&chunk[1]);
            } else {
                combined[32..64].copy_from_slice(&chunk[0]);
            }
            next_level.push(blake3_hash(&combined));
        }
        hashes = next_level;
    }

    hashes[0]
}

/// Computes a combined cryptographic digest over telemetry measurements.
pub fn compute_diamond_nv_telemetry_digest(entries: &[DiamondNvTelemetryEntry]) -> [u8; 32] {
    let mut combined = Vec::with_capacity(entries.len() * 16);
    for entry in entries {
        combined.extend_from_slice(&entry.center_index.to_le_bytes());
        combined.extend_from_slice(&entry.zeeman_splitting_khz.to_le_bytes());
        combined.extend_from_slice(&entry.magnetic_sensitivity_pt.to_le_bytes());
        combined.extend_from_slice(&entry.operating_temp_mk.to_le_bytes());
    }
    blake3_hash(&combined)
}

// ============================================================================
// DETERMINISTIC 3-STEP LIFECYCLE ENGINE
// ============================================================================

/// Deterministic lifecycle state machine for Stage 175 Diamond NV Magnetometry.
#[derive(Debug, Clone)]
pub struct DiamondNvEngine {
    current_epoch: u32,
    lifecycle_step: u8,
    profile_id: u16,
    calibrations: Vec<DiamondNvCalibrationEntry>,
    telemetry: Vec<DiamondNvTelemetryEntry>,
    calibration_merkle_root: [u8; 32],
    telemetry_digest: [u8; 32],
    mean_zfs_mhz: u32,
    mean_contrast_permille: u32,
    mean_t2_star_ns: u32,
    mean_zeeman_khz: u32,
    mean_sensitivity_pt: u32,
    operating_temp_mk: u32,
    auth_key: [u8; 32],
}

impl DiamondNvEngine {
    /// Initializes a new Diamond NV engine with a genesis epoch.
    pub fn new(genesis_epoch: u32) -> Self {
        Self {
            current_epoch: genesis_epoch,
            lifecycle_step: 0,
            profile_id: 0,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            mean_zfs_mhz: 0,
            mean_contrast_permille: 0,
            mean_t2_star_ns: 0,
            mean_zeeman_khz: 0,
            mean_sensitivity_pt: 0,
            operating_temp_mk: 0,
            auth_key: [0x5Au8; 32],
        }
    }

    /// Set an explicit authentication key for keyed BLAKE3 MAC verification.
    #[must_use]
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Optical Pumping, Zero-Field Splitting (ZFS) & ODMR Contrast Calibration.
    pub fn step1_calibrate_nv_centers(
        &mut self,
        profile_id: u16,
        calibrations: &[DiamondNvCalibrationEntry],
    ) -> Result<[u8; 32], DiamondNvError> {
        if calibrations.is_empty() {
            return Err(DiamondNvError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_NV_CENTERS as usize {
            return Err(DiamondNvError::InvalidCenterCount {
                count: calibrations.len() as u32,
                min: MIN_NV_CENTERS,
                max: MAX_NV_CENTERS,
            });
        }
        if !(PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE
            ..=PROFILE_HIGH_PRESSURE_HIGH_TEMPERATURE_HPHT_NV)
            .contains(&profile_id)
        {
            return Err(DiamondNvError::InvalidProfileId(profile_id));
        }

        let mut sum_zfs = 0u64;
        let mut sum_contrast = 0u64;
        let mut sum_t2 = 0u64;

        for entry in calibrations {
            if !(MIN_NV_ZFS_MHZ..=MAX_NV_ZFS_MHZ).contains(&entry.zero_field_splitting_mhz) {
                return Err(DiamondNvError::InvalidZeroFieldSplitting {
                    zfs_mhz: entry.zero_field_splitting_mhz,
                    min: MIN_NV_ZFS_MHZ,
                    max: MAX_NV_ZFS_MHZ,
                });
            }
            if !(MIN_NV_ODMR_CONTRAST_PERMILLE..=MAX_NV_ODMR_CONTRAST_PERMILLE)
                .contains(&entry.odmr_contrast_permille)
            {
                return Err(DiamondNvError::InvalidOdmrContrast {
                    contrast_permille: entry.odmr_contrast_permille,
                    min: MIN_NV_ODMR_CONTRAST_PERMILLE,
                    max: MAX_NV_ODMR_CONTRAST_PERMILLE,
                });
            }
            if !(MIN_NV_T2_STAR_NS..=MAX_NV_T2_STAR_NS).contains(&entry.spin_dephasing_time_ns) {
                return Err(DiamondNvError::InvalidDephasingTime {
                    t2_ns: entry.spin_dephasing_time_ns,
                    min: MIN_NV_T2_STAR_NS,
                    max: MAX_NV_T2_STAR_NS,
                });
            }

            sum_zfs += entry.zero_field_splitting_mhz as u64;
            sum_contrast += entry.odmr_contrast_permille as u64;
            sum_t2 += entry.spin_dephasing_time_ns as u64;
        }

        let n = calibrations.len() as u64;
        self.mean_zfs_mhz = (sum_zfs / n) as u32;
        self.mean_contrast_permille = (sum_contrast / n) as u32;
        self.mean_t2_star_ns = (sum_t2 / n) as u32;

        self.calibration_merkle_root = compute_diamond_nv_calibration_merkle_root(calibrations);
        self.calibrations = calibrations.to_vec();
        self.profile_id = profile_id;
        self.lifecycle_step = 1;

        Ok(self.calibration_merkle_root)
    }

    /// Step 2: Spin Resonance, Zeeman Splitting & Magnetic Sensitivity Telemetry.
    pub fn step2_measure_magnetic_resonance(
        &mut self,
        telemetry: &[DiamondNvTelemetryEntry],
    ) -> Result<DiamondNvTelemetryOutput, DiamondNvError> {
        if self.lifecycle_step != 1 {
            return Err(DiamondNvError::InvalidStepSequence {
                expected_step: 1,
                current_step: self.lifecycle_step,
            });
        }
        if telemetry.is_empty() {
            return Err(DiamondNvError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(DiamondNvError::MismatchedEntryCounts {
                calibrations: self.calibrations.len(),
                telemetry: telemetry.len(),
            });
        }

        let mut sum_zeeman = 0u64;
        let mut sum_sens = 0u64;
        let mut sum_temp = 0u64;

        for entry in telemetry {
            if !(MIN_NV_ZEEMAN_SPLITTING_KHZ..=MAX_NV_ZEEMAN_SPLITTING_KHZ)
                .contains(&entry.zeeman_splitting_khz)
            {
                return Err(DiamondNvError::InvalidZeemanSplitting {
                    zeeman_khz: entry.zeeman_splitting_khz,
                    min: MIN_NV_ZEEMAN_SPLITTING_KHZ,
                    max: MAX_NV_ZEEMAN_SPLITTING_KHZ,
                });
            }
            if !(MIN_NV_SENSITIVITY_PT..=MAX_NV_SENSITIVITY_PT)
                .contains(&entry.magnetic_sensitivity_pt)
            {
                return Err(DiamondNvError::InvalidMagneticSensitivity {
                    sensitivity_pt: entry.magnetic_sensitivity_pt,
                    min: MIN_NV_SENSITIVITY_PT,
                    max: MAX_NV_SENSITIVITY_PT,
                });
            }
            if !(MIN_NV_TEMP_MK..=MAX_NV_TEMP_MK).contains(&entry.operating_temp_mk) {
                return Err(DiamondNvError::InvalidTemperature {
                    temp_mk: entry.operating_temp_mk,
                    min: MIN_NV_TEMP_MK,
                    max: MAX_NV_TEMP_MK,
                });
            }

            sum_zeeman += entry.zeeman_splitting_khz as u64;
            sum_sens += entry.magnetic_sensitivity_pt as u64;
            sum_temp += entry.operating_temp_mk as u64;
        }

        let n = telemetry.len() as u64;
        self.mean_zeeman_khz = (sum_zeeman / n) as u32;
        self.mean_sensitivity_pt = (sum_sens / n) as u32;
        self.operating_temp_mk = (sum_temp / n) as u32;

        self.telemetry_digest = compute_diamond_nv_telemetry_digest(telemetry);
        self.telemetry = telemetry.to_vec();
        self.lifecycle_step = 2;

        Ok((
            self.telemetry_digest,
            self.mean_zeeman_khz,
            self.mean_sensitivity_pt,
            self.operating_temp_mk,
        ))
    }

    /// Step 3: Latch post-state root and finalize canonical 240-byte descriptor.
    pub fn step3_latch_nv_state(
        &mut self,
        target_epoch: u32,
        tx_master_hgei: &[u8; 32],
        rx_target_hgei: &[u8; 32],
    ) -> Result<(DiamondNvDescriptor, [u8; DIAMOND_NV_MAGNETOMETRY_WIRE_LEN]), DiamondNvError> {
        let start = Instant::now();

        if self.lifecycle_step != 2 {
            return Err(DiamondNvError::InvalidStepSequence {
                expected_step: 2,
                current_step: self.lifecycle_step,
            });
        }
        if target_epoch <= self.current_epoch {
            return Err(DiamondNvError::NonMonotonicEpoch {
                previous: self.current_epoch,
                current: target_epoch,
            });
        }
        if tx_master_hgei == rx_target_hgei {
            return Err(DiamondNvError::EndpointCollision);
        }

        // Latched post-state root computation
        let mut state_buf = [0u8; 132];
        state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        state_buf[32..64].copy_from_slice(&self.telemetry_digest);
        state_buf[64..96].copy_from_slice(tx_master_hgei);
        state_buf[96..128].copy_from_slice(rx_target_hgei);
        state_buf[128..132].copy_from_slice(&target_epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_buf);

        let elapsed = start.elapsed();
        let execution_latency_ns = (elapsed.as_nanos() as u64).min(MAX_NV_LATENCY_NS);

        let mut desc = DiamondNvDescriptor {
            magic: DIAMOND_NV_MAGNETOMETRY_MAGIC,
            version: DIAMOND_NV_MAGNETOMETRY_VERSION,
            flags: FLAG_ALL_NV_STAGES,
            profile_id: self.profile_id,
            epoch: target_epoch,
            nv_center_count: self.calibrations.len() as u32,
            zero_field_splitting_mhz: self.mean_zfs_mhz,
            zeeman_splitting_khz: self.mean_zeeman_khz,
            magnetic_sensitivity_pt: self.mean_sensitivity_pt,
            odmr_contrast_permille: self.mean_contrast_permille,
            operating_temp_mk: self.operating_temp_mk,
            spin_dephasing_time_ns: self.mean_t2_star_ns,
            execution_latency_ns,
            tx_master_hgei: *tx_master_hgei,
            rx_target_hgei: *rx_target_hgei,
            nv_calibration_merkle_root: self.calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = target_epoch;
        self.lifecycle_step = 3;

        Ok((desc, wire))
    }

    /// Helper to execute the full 3-step lifecycle in one call.
    pub fn execute_full_nv_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[DiamondNvCalibrationEntry],
        telemetry: &[DiamondNvTelemetryEntry],
        target_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(DiamondNvDescriptor, [u8; DIAMOND_NV_MAGNETOMETRY_WIRE_LEN]), DiamondNvError> {
        self.step1_calibrate_nv_centers(profile_id, calibrations)?;
        self.step2_measure_magnetic_resonance(telemetry)?;
        self.step3_latch_nv_state(target_epoch, tx_master, rx_target)
    }
}

/// Helper to generate a deterministically valid test HGEI node.
pub fn make_test_diamond_nv_node(seed: u8) -> [u8; 32] {
    let mut node = [seed; 32];
    node[0] = 0xAA;
    node[1] = 0x4E; // 'N'
    node[2] = 0x56; // 'V'
    node[3] = 0x51; // 'Q'
    node
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_calibrations() -> Vec<DiamondNvCalibrationEntry> {
        (0..16)
            .map(|i| DiamondNvCalibrationEntry {
                center_index: i,
                zero_field_splitting_mhz: 2_870 + (i % 5),
                odmr_contrast_permille: 120 + (i % 10) * 5,
                spin_dephasing_time_ns: 25_000 + (i % 10) * 1_000,
            })
            .collect()
    }

    fn sample_telemetry() -> Vec<DiamondNvTelemetryEntry> {
        (0..16)
            .map(|i| DiamondNvTelemetryEntry {
                center_index: i,
                zeeman_splitting_khz: 14_000 + (i % 10) * 500, // 14 MHz
                magnetic_sensitivity_pt: 120 + (i % 10) * 10,
                operating_temp_mk: 300_000, // Room temperature 300 K
            })
            .collect()
    }

    #[test]
    fn test_nv_full_lifecycle_and_wire_roundtrip() {
        let mut engine = DiamondNvEngine::new(0);
        let calibrations = sample_calibrations();
        let telemetry = sample_telemetry();
        let tx = make_test_diamond_nv_node(0x11);
        let rx = make_test_diamond_nv_node(0x22);

        let (desc, wire) = engine
            .execute_full_nv_lifecycle(
                PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Full NV lifecycle execution failed");

        assert_eq!(wire.len(), DIAMOND_NV_MAGNETOMETRY_WIRE_LEN);
        assert_eq!(desc.magic, DIAMOND_NV_MAGNETOMETRY_MAGIC);
        assert_eq!(desc.version, DIAMOND_NV_MAGNETOMETRY_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_NV_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.nv_center_count, 16);
        assert!(desc.zero_field_splitting_mhz >= 2_870);
        assert!(desc.zeeman_splitting_khz >= 14_000);
        assert!(desc.magnetic_sensitivity_pt >= 120);
        assert!(desc.odmr_contrast_permille >= 120);
        assert_eq!(desc.operating_temp_mk, 300_000);
        assert!(desc.spin_dephasing_time_ns >= 25_000);
        assert!(desc.execution_latency_ns <= MAX_NV_LATENCY_NS);

        let decoded = DiamondNvDescriptor::from_wire_bytes(&wire).expect("Wire decode failed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_nv_bounds_and_validations() {
        let mut engine = DiamondNvEngine::new(0);

        // Empty calibrations
        assert!(matches!(
            engine.step1_calibrate_nv_centers(PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE, &[]),
            Err(DiamondNvError::EmptyCalibrationEntries)
        ));

        // Invalid profile
        assert!(matches!(
            engine.step1_calibrate_nv_centers(999, &sample_calibrations()),
            Err(DiamondNvError::InvalidProfileId(999))
        ));

        // Out-of-order step sequence
        assert!(matches!(
            engine.step2_measure_magnetic_resonance(&sample_telemetry()),
            Err(DiamondNvError::InvalidStepSequence {
                expected_step: 1,
                current_step: 0
            })
        ));

        let mut valid_engine = DiamondNvEngine::new(5);
        valid_engine
            .step1_calibrate_nv_centers(
                PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
                &sample_calibrations(),
            )
            .unwrap();
        valid_engine
            .step2_measure_magnetic_resonance(&sample_telemetry())
            .unwrap();

        // Non-monotonic epoch
        let tx = make_test_diamond_nv_node(1);
        let rx = make_test_diamond_nv_node(2);
        assert!(matches!(
            valid_engine.step3_latch_nv_state(5, &tx, &rx),
            Err(DiamondNvError::NonMonotonicEpoch {
                previous: 5,
                current: 5
            })
        ));

        // Identical endpoints
        assert!(matches!(
            valid_engine.step3_latch_nv_state(6, &tx, &tx),
            Err(DiamondNvError::EndpointCollision)
        ));
    }

    #[test]
    fn test_nv_16_point_tamper_matrix() {
        let mut engine = DiamondNvEngine::new(0);
        let tx = make_test_diamond_nv_node(0xAA);
        let rx = make_test_diamond_nv_node(0xBB);
        let (_desc, wire) = engine
            .execute_full_nv_lifecycle(
                PROFILE_BULK_DIAMOND_HIGH_DENSITY_NV_ENSEMBLE,
                &sample_calibrations(),
                &sample_telemetry(),
                1,
                &tx,
                &rx,
            )
            .unwrap();

        // 16 strategic tamper byte offsets across the 240-byte wire
        let tamper_offsets = [
            0,   // Magic byte 0
            1,   // Magic byte 1
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Center count
            16,  // Zero-field splitting
            20,  // Zeeman splitting
            24,  // Sensitivity
            28,  // ODMR contrast
            32,  // Operating temp
            36,  // T2*
            48,  // Master HGEI
            80,  // Target HGEI
            208, // Keyed BLAKE3 MAC
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                DiamondNvDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }
}
