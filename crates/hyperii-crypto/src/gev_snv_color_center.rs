#![forbid(unsafe_code)]
//! # Stage 195: Quantum Diamond Germanium-Vacancy (GeV) and Tin-Vacancy (SnV) Color Center Optical Spin-Photon Coherence Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-395: Diamond Group-IV Color Center Optical Spin-Photon Coherence Interfaces
//! - ADR-426: Quantum Diamond Germanium-Vacancy (GeV) and Tin-Vacancy (SnV) Color Center Optical Spin-Photon Coherence Engine (Stage 195)
//! - IETF draft-hyperii-core-protocol-03: Section 9.195 (Stage 195 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 195 HGCV Color Center Wire Descriptor (`HGCV` in ASCII).
pub const HGCV_COLOR_CENTER_MAGIC: [u8; 4] = [0x48, 0x47, 0x43, 0x56];

/// Wire protocol version for Stage 195 HGCV Color Center Engine.
pub const HGCV_COLOR_CENTER_VERSION: u8 = 1;

/// Exact wire length for Stage 195 Canonical Wire Descriptor (240 bytes).
pub const HGCV_COLOR_CENTER_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 195 BLAKE3 MAC verification.
pub const DOMAIN_HGCV_COLOR_CENTER_STR: &str = "HYPERII-V3-GEV-SNV-COLOR-CENTER-V1";

/// Stage lifecycle flags.
pub const FLAG_HGCV_SPECTROSCOPY_CALIBRATED: u8 = 0x01;
pub const FLAG_HGCV_SPIN_COHERENCE_MEASURED: u8 = 0x02;
pub const FLAG_HGCV_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HGCV_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HGCV_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Germanium-vacancy (GeV⁻) optical transition coherence profile.
pub const PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE: u16 = 1;

/// Tin-vacancy (SnV⁻) millikelvin spin coherence profile.
pub const PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE: u16 = 2;

/// Diamond nanophotonic cavity spin-photon interface profile.
pub const PROFILE_DIAMOND_NANOPHOTONIC_CAVITY_SPIN_PHOTON_INTERFACE: u16 = 3;

/// Group-IV color center quantum repeater node profile.
pub const PROFILE_GROUP_IV_COLOR_CENTER_QUANTUM_REPEATER_NODE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated color center emitters (1 emitter).
pub const MIN_HGCV_EMITTER_COUNT: u32 = 1;
/// Maximum allowable evaluated color center emitters (1,000 emitters).
pub const MAX_HGCV_EMITTER_COUNT: u32 = 1_000;

/// Minimum zero-phonon line linewidth in MHz (10 MHz).
pub const MIN_HGCV_ZPL_LINEWIDTH_MHZ: u32 = 10;
/// Maximum zero-phonon line linewidth in MHz (5,000 MHz = 5 GHz).
pub const MAX_HGCV_ZPL_LINEWIDTH_MHZ: u32 = 5_000;

/// Minimum Debye-Waller factor in permille (100 ‰ = 10.0%).
pub const MIN_HGCV_DEBYE_WALLER_PERMILLE: u32 = 100;
/// Maximum Debye-Waller factor in permille (900 ‰ = 90.0%).
pub const MAX_HGCV_DEBYE_WALLER_PERMILLE: u32 = 900;

/// Minimum Purcell enhancement factor (1x).
pub const MIN_HGCV_PURCELL_FACTOR: u32 = 1;
/// Maximum Purcell enhancement factor (500x).
pub const MAX_HGCV_PURCELL_FACTOR: u32 = 500;

/// Minimum spin dephasing time T2 in microseconds (1 μs).
pub const MIN_HGCV_SPIN_T2_US: u32 = 1;
/// Maximum spin dephasing time T2 in microseconds (50,000 μs = 50 ms).
pub const MAX_HGCV_SPIN_T2_US: u32 = 50_000;

/// Minimum spin readout fidelity in permille (500 ‰ = 50.0%).
pub const MIN_HGCV_READOUT_FIDELITY_PERMILLE: u32 = 500;
/// Maximum spin readout fidelity in permille (999 ‰ = 99.9%).
pub const MAX_HGCV_READOUT_FIDELITY_PERMILLE: u32 = 999;

/// Minimum photon indistinguishability (HOM visibility) in permille (500 ‰ = 50.0%).
pub const MIN_HGCV_INDISTINGUISHABILITY_PERMILLE: u32 = 500;
/// Maximum photon indistinguishability in permille (999 ‰ = 99.9%).
pub const MAX_HGCV_INDISTINGUISHABILITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency for Stage 195 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HGCV_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 195 HGCV Color Center Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HgcvColorCenterError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    UnsupportedVersion {
        version: u8,
    },
    IncompleteLifecycleFlags {
        flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    NonMonotonicEpoch {
        last_epoch: u32,
        proposed: u32,
    },
    EmitterCountOutOfBounds {
        count: u32,
    },
    ZplLinewidthOutOfBounds {
        linewidth_mhz: u32,
    },
    DebyeWallerOutOfBounds {
        dw_permille: u32,
    },
    PurcellFactorOutOfBounds {
        purcell: u32,
    },
    SpinT2OutOfBounds {
        t2_us: u32,
    },
    ReadoutFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    IndistinguishabilityOutOfBounds {
        indistinguishability_permille: u32,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        tele_count: usize,
    },
    EndpointIdentityCollision,
    LatencyBudgetExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        expected_flag: u8,
        current_flags: u8,
    },
}

impl fmt::Display for HgcvColorCenterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HGCV wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HGCV magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HGCV wire version: {version} (expected {HGCV_COLOR_CENTER_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HGCV lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HGCV_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HGCV profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: last={last_epoch}, proposed={proposed}"
                )
            }
            Self::EmitterCountOutOfBounds { count } => {
                write!(
                    f,
                    "HGCV evaluated emitter count {count} out of bounds ({MIN_HGCV_EMITTER_COUNT}..={MAX_HGCV_EMITTER_COUNT})"
                )
            }
            Self::ZplLinewidthOutOfBounds { linewidth_mhz } => {
                write!(
                    f,
                    "ZPL linewidth {linewidth_mhz} MHz out of bounds ({MIN_HGCV_ZPL_LINEWIDTH_MHZ}..={MAX_HGCV_ZPL_LINEWIDTH_MHZ})"
                )
            }
            Self::DebyeWallerOutOfBounds { dw_permille } => {
                write!(
                    f,
                    "Debye-Waller factor {dw_permille} ‰ out of bounds ({MIN_HGCV_DEBYE_WALLER_PERMILLE}..={MAX_HGCV_DEBYE_WALLER_PERMILLE})"
                )
            }
            Self::PurcellFactorOutOfBounds { purcell } => {
                write!(
                    f,
                    "Purcell enhancement factor {purcell} out of bounds ({MIN_HGCV_PURCELL_FACTOR}..={MAX_HGCV_PURCELL_FACTOR})"
                )
            }
            Self::SpinT2OutOfBounds { t2_us } => {
                write!(
                    f,
                    "Spin dephasing time T2 {t2_us} μs out of bounds ({MIN_HGCV_SPIN_T2_US}..={MAX_HGCV_SPIN_T2_US})"
                )
            }
            Self::ReadoutFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Spin readout fidelity {fidelity_permille} ‰ out of bounds ({MIN_HGCV_READOUT_FIDELITY_PERMILLE}..={MAX_HGCV_READOUT_FIDELITY_PERMILLE})"
                )
            }
            Self::IndistinguishabilityOutOfBounds {
                indistinguishability_permille,
            } => {
                write!(
                    f,
                    "Photon indistinguishability {indistinguishability_permille} ‰ out of bounds ({MIN_HGCV_INDISTINGUISHABILITY_PERMILLE}..={MAX_HGCV_INDISTINGUISHABILITY_PERMILLE})"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HGCV spectroscopy calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(
                    f,
                    "HGCV spin coherence telemetry entries set cannot be empty"
                )
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibrations={cal_count}, telemetry={tele_count}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Cryptographic endpoint collision: tx_master and rx_target must be distinct"
                )
            }
            Self::LatencyBudgetExceeded { latency_ns } => {
                write!(
                    f,
                    "HGCV execution latency {latency_ns} ns exceeded budget of {MAX_HGCV_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HGCV descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HGCV lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HgcvColorCenterError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual color center emitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgcvSpectroscopyCalibrationEntry {
    pub emitter_index: u32,
    pub zero_phonon_line_linewidth_mhz: u32,
    pub debye_waller_factor_permille: u32,
    pub purcell_enhancement_factor: u32,
}

/// Telemetry measurement for color center spin coherence and optical indistinguishability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HgcvSpinCoherenceTelemetryEntry {
    pub emitter_index: u32,
    pub spin_dephasing_time_t2_us: u32,
    pub spin_readout_fidelity_permille: u32,
    pub photon_indistinguishability_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 195 HGCV Color Center Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HgcvColorCenterDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_emitter_count: u32,
    pub mean_zero_phonon_line_linewidth_mhz: u32,
    pub mean_debye_waller_factor_permille: u32,
    pub mean_purcell_enhancement_factor: u32,
    pub mean_spin_dephasing_time_t2_us: u32,
    pub mean_spin_readout_fidelity_permille: u32,
    pub mean_photon_indistinguishability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub spectroscopy_calibration_merkle_root: [u8; 32],
    pub spin_coherence_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HgcvColorCenterDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HGCV_COLOR_CENTER_WIRE_LEN] {
        let mut bytes = [0u8; HGCV_COLOR_CENTER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_emitter_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_zero_phonon_line_linewidth_mhz.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_debye_waller_factor_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_purcell_enhancement_factor.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_spin_dephasing_time_t2_us.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_spin_readout_fidelity_permille.to_le_bytes());
        bytes[36..40]
            .copy_from_slice(&self.mean_photon_indistinguishability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.spectroscopy_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.spin_coherence_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HGCV_COLOR_CENTER_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HgcvColorCenterError> {
        if bytes.len() != HGCV_COLOR_CENTER_WIRE_LEN {
            return Err(HgcvColorCenterError::InvalidWireLength {
                expected: HGCV_COLOR_CENTER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HGCV_COLOR_CENTER_MAGIC {
            return Err(HgcvColorCenterError::InvalidMagic {
                expected: HGCV_COLOR_CENTER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HGCV_COLOR_CENTER_VERSION {
            return Err(HgcvColorCenterError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HGCV_STAGES != FLAG_ALL_HGCV_STAGES {
            return Err(HgcvColorCenterError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HgcvColorCenterError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_emitter_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HGCV_EMITTER_COUNT..=MAX_HGCV_EMITTER_COUNT).contains(&evaluated_emitter_count) {
            return Err(HgcvColorCenterError::EmitterCountOutOfBounds {
                count: evaluated_emitter_count,
            });
        }

        let mean_zero_phonon_line_linewidth_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HGCV_ZPL_LINEWIDTH_MHZ..=MAX_HGCV_ZPL_LINEWIDTH_MHZ)
            .contains(&mean_zero_phonon_line_linewidth_mhz)
        {
            return Err(HgcvColorCenterError::ZplLinewidthOutOfBounds {
                linewidth_mhz: mean_zero_phonon_line_linewidth_mhz,
            });
        }

        let mean_debye_waller_factor_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HGCV_DEBYE_WALLER_PERMILLE..=MAX_HGCV_DEBYE_WALLER_PERMILLE)
            .contains(&mean_debye_waller_factor_permille)
        {
            return Err(HgcvColorCenterError::DebyeWallerOutOfBounds {
                dw_permille: mean_debye_waller_factor_permille,
            });
        }

        let mean_purcell_enhancement_factor =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HGCV_PURCELL_FACTOR..=MAX_HGCV_PURCELL_FACTOR)
            .contains(&mean_purcell_enhancement_factor)
        {
            return Err(HgcvColorCenterError::PurcellFactorOutOfBounds {
                purcell: mean_purcell_enhancement_factor,
            });
        }

        let mean_spin_dephasing_time_t2_us =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HGCV_SPIN_T2_US..=MAX_HGCV_SPIN_T2_US).contains(&mean_spin_dephasing_time_t2_us) {
            return Err(HgcvColorCenterError::SpinT2OutOfBounds {
                t2_us: mean_spin_dephasing_time_t2_us,
            });
        }

        let mean_spin_readout_fidelity_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HGCV_READOUT_FIDELITY_PERMILLE..=MAX_HGCV_READOUT_FIDELITY_PERMILLE)
            .contains(&mean_spin_readout_fidelity_permille)
        {
            return Err(HgcvColorCenterError::ReadoutFidelityOutOfBounds {
                fidelity_permille: mean_spin_readout_fidelity_permille,
            });
        }

        let mean_photon_indistinguishability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HGCV_INDISTINGUISHABILITY_PERMILLE..=MAX_HGCV_INDISTINGUISHABILITY_PERMILLE)
            .contains(&mean_photon_indistinguishability_permille)
        {
            return Err(HgcvColorCenterError::IndistinguishabilityOutOfBounds {
                indistinguishability_permille: mean_photon_indistinguishability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HGCV_LATENCY_NS {
            return Err(HgcvColorCenterError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HgcvColorCenterError::EndpointIdentityCollision);
        }

        let mut spectroscopy_calibration_merkle_root = [0u8; 32];
        spectroscopy_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut spin_coherence_telemetry_digest = [0u8; 32];
        spin_coherence_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_emitter_count,
            mean_zero_phonon_line_linewidth_mhz,
            mean_debye_waller_factor_permille,
            mean_purcell_enhancement_factor,
            mean_spin_dephasing_time_t2_us,
            mean_spin_readout_fidelity_permille,
            mean_photon_indistinguishability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            spectroscopy_calibration_merkle_root,
            spin_coherence_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HgcvColorCenterError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hgcv_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HGCV-EMPTY-LEAF");
    }
    if leaves.len() == 1 {
        let mut buf = [0u8; 64];
        buf[0..32].copy_from_slice(&leaves[0]);
        buf[32..64].copy_from_slice(&leaves[0]);
        return blake3_hash(&buf);
    }

    let mut current_level = leaves.to_vec();
    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
        for chunk in current_level.chunks(2) {
            let left = chunk[0];
            let right = if chunk.len() > 1 { chunk[1] } else { left };
            let mut pair = [0u8; 64];
            pair[0..32].copy_from_slice(&left);
            pair[32..64].copy_from_slice(&right);
            next_level.push(blake3_hash(&pair));
        }
        current_level = next_level;
    }
    current_level[0]
}

/// Computes keyed BLAKE3 MAC over bytes 0..208 under provided authentication key.
pub fn compute_hgcv_color_center_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HGCV_COLOR_CENTER_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 195 Quantum Diamond Germanium-Vacancy (GeV) and Tin-Vacancy (SnV) Color Center Optical Spin-Photon Coherence Engine.
#[derive(Debug)]
pub struct HgcvColorCenterEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HgcvSpectroscopyCalibrationEntry>,
    telemetry: Vec<HgcvSpinCoherenceTelemetryEntry>,
    spectroscopy_merkle_root: [u8; 32],
    coherence_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HgcvColorCenterEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            spectroscopy_merkle_root: [0u8; 32],
            coherence_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests color center spectroscopy calibrations and constructs Merkle root.
    pub fn step1_calibrate_spectroscopy(
        &mut self,
        profile_id: u16,
        calibrations: &[HgcvSpectroscopyCalibrationEntry],
    ) -> Result<[u8; 32], HgcvColorCenterError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HgcvColorCenterError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HgcvColorCenterError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HGCV_EMITTER_COUNT as usize {
            return Err(HgcvColorCenterError::EmitterCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HGCV_ZPL_LINEWIDTH_MHZ..=MAX_HGCV_ZPL_LINEWIDTH_MHZ)
                .contains(&cal.zero_phonon_line_linewidth_mhz)
            {
                return Err(HgcvColorCenterError::ZplLinewidthOutOfBounds {
                    linewidth_mhz: cal.zero_phonon_line_linewidth_mhz,
                });
            }
            if !(MIN_HGCV_DEBYE_WALLER_PERMILLE..=MAX_HGCV_DEBYE_WALLER_PERMILLE)
                .contains(&cal.debye_waller_factor_permille)
            {
                return Err(HgcvColorCenterError::DebyeWallerOutOfBounds {
                    dw_permille: cal.debye_waller_factor_permille,
                });
            }
            if !(MIN_HGCV_PURCELL_FACTOR..=MAX_HGCV_PURCELL_FACTOR)
                .contains(&cal.purcell_enhancement_factor)
            {
                return Err(HgcvColorCenterError::PurcellFactorOutOfBounds {
                    purcell: cal.purcell_enhancement_factor,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.emitter_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.zero_phonon_line_linewidth_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.debye_waller_factor_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.purcell_enhancement_factor.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hgcv_merkle_root(&leaf_hashes);
        self.spectroscopy_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HGCV_SPECTROSCOPY_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests spin coherence and optical indistinguishability measurements and constructs telemetry digest.
    pub fn step2_measure_spin_coherence(
        &mut self,
        telemetry: &[HgcvSpinCoherenceTelemetryEntry],
    ) -> Result<[u8; 32], HgcvColorCenterError> {
        if self.current_flags & FLAG_HGCV_SPECTROSCOPY_CALIBRATED == 0 {
            return Err(HgcvColorCenterError::InvalidLifecycleOrder {
                expected_flag: FLAG_HGCV_SPECTROSCOPY_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HgcvColorCenterError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HgcvColorCenterError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HGCV_SPIN_T2_US..=MAX_HGCV_SPIN_T2_US).contains(&tel.spin_dephasing_time_t2_us)
            {
                return Err(HgcvColorCenterError::SpinT2OutOfBounds {
                    t2_us: tel.spin_dephasing_time_t2_us,
                });
            }
            if !(MIN_HGCV_READOUT_FIDELITY_PERMILLE..=MAX_HGCV_READOUT_FIDELITY_PERMILLE)
                .contains(&tel.spin_readout_fidelity_permille)
            {
                return Err(HgcvColorCenterError::ReadoutFidelityOutOfBounds {
                    fidelity_permille: tel.spin_readout_fidelity_permille,
                });
            }
            if !(MIN_HGCV_INDISTINGUISHABILITY_PERMILLE..=MAX_HGCV_INDISTINGUISHABILITY_PERMILLE)
                .contains(&tel.photon_indistinguishability_permille)
            {
                return Err(HgcvColorCenterError::IndistinguishabilityOutOfBounds {
                    indistinguishability_permille: tel.photon_indistinguishability_permille,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.emitter_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.spin_dephasing_time_t2_us.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.spin_readout_fidelity_permille.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.photon_indistinguishability_permille.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.coherence_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HGCV_SPIN_COHERENCE_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hgcv_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HgcvColorCenterDescriptor, [u8; 240]), HgcvColorCenterError> {
        if self.current_flags
            & (FLAG_HGCV_SPECTROSCOPY_CALIBRATED | FLAG_HGCV_SPIN_COHERENCE_MEASURED)
            != (FLAG_HGCV_SPECTROSCOPY_CALIBRATED | FLAG_HGCV_SPIN_COHERENCE_MEASURED)
        {
            return Err(HgcvColorCenterError::InvalidLifecycleOrder {
                expected_flag: FLAG_HGCV_SPIN_COHERENCE_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HgcvColorCenterError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HgcvColorCenterError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HGCV_LATENCY_NS {
            return Err(HgcvColorCenterError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_zero_phonon_line_linewidth_mhz = (self
            .calibrations
            .iter()
            .map(|c| c.zero_phonon_line_linewidth_mhz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_debye_waller_factor_permille = (self
            .calibrations
            .iter()
            .map(|c| c.debye_waller_factor_permille as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_purcell_enhancement_factor = (self
            .calibrations
            .iter()
            .map(|c| c.purcell_enhancement_factor as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_spin_dephasing_time_t2_us = (self
            .telemetry
            .iter()
            .map(|t| t.spin_dephasing_time_t2_us as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_spin_readout_fidelity_permille = (self
            .telemetry
            .iter()
            .map(|t| t.spin_readout_fidelity_permille as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_photon_indistinguishability_permille = (self
            .telemetry
            .iter()
            .map(|t| t.photon_indistinguishability_permille as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HGCV_STATE_LATCHED | FLAG_HGCV_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.spectroscopy_merkle_root);
        post_state_buf.extend_from_slice(&self.coherence_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HgcvColorCenterDescriptor {
            magic: HGCV_COLOR_CENTER_MAGIC,
            version: HGCV_COLOR_CENTER_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_emitter_count: self.calibrations.len() as u32,
            mean_zero_phonon_line_linewidth_mhz,
            mean_debye_waller_factor_permille,
            mean_purcell_enhancement_factor,
            mean_spin_dephasing_time_t2_us,
            mean_spin_readout_fidelity_permille,
            mean_photon_indistinguishability_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            spectroscopy_calibration_merkle_root: self.spectroscopy_merkle_root,
            spin_coherence_telemetry_digest: self.coherence_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire_bytes = desc.to_wire_bytes();
        Ok((desc, wire_bytes))
    }

    /// Full lifecycle convenience execution function.
    pub fn execute_full_hgcv_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HgcvSpectroscopyCalibrationEntry],
        telemetry: &[HgcvSpinCoherenceTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HgcvColorCenterDescriptor, [u8; 240]), HgcvColorCenterError> {
        self.step1_calibrate_spectroscopy(profile_id, calibrations)?;
        self.step2_measure_spin_coherence(telemetry)?;
        self.step3_latch_hgcv_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to create synthetic valid test node identities.
pub fn make_test_hgcv_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS (3 IN-FILE TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hgcv_color_center_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgcvColorCenterEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hgcv_node(0x11);
        let rx = make_test_hgcv_node(0x22);

        let calibrations = vec![
            HgcvSpectroscopyCalibrationEntry {
                emitter_index: 0,
                zero_phonon_line_linewidth_mhz: 30,
                debye_waller_factor_permille: 650,
                purcell_enhancement_factor: 15,
            },
            HgcvSpectroscopyCalibrationEntry {
                emitter_index: 1,
                zero_phonon_line_linewidth_mhz: 50,
                debye_waller_factor_permille: 750,
                purcell_enhancement_factor: 25,
            },
        ];

        let telemetry = vec![
            HgcvSpinCoherenceTelemetryEntry {
                emitter_index: 0,
                spin_dephasing_time_t2_us: 200,
                spin_readout_fidelity_permille: 960,
                photon_indistinguishability_permille: 920,
            },
            HgcvSpinCoherenceTelemetryEntry {
                emitter_index: 1,
                spin_dephasing_time_t2_us: 400,
                spin_readout_fidelity_permille: 980,
                photon_indistinguishability_permille: 940,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hgcv_lifecycle(
                PROFILE_GERMANIUM_VACANCY_OPTICAL_TRANSITION_COHERENCE,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("HGCV lifecycle must succeed");

        assert_eq!(wire.len(), HGCV_COLOR_CENTER_WIRE_LEN);
        assert_eq!(std::mem::size_of::<HgcvColorCenterDescriptor>(), 240);
        assert_eq!(desc.magic, HGCV_COLOR_CENTER_MAGIC);
        assert_eq!(desc.flags, FLAG_ALL_HGCV_STAGES);
        assert_eq!(desc.evaluated_emitter_count, 2);
        assert_eq!(desc.mean_zero_phonon_line_linewidth_mhz, 40);
        assert_eq!(desc.mean_debye_waller_factor_permille, 700);
        assert_eq!(desc.mean_purcell_enhancement_factor, 20);
        assert_eq!(desc.mean_spin_dephasing_time_t2_us, 300);
        assert_eq!(desc.mean_spin_readout_fidelity_permille, 970);
        assert_eq!(desc.mean_photon_indistinguishability_permille, 930);

        let decoded = HgcvColorCenterDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hgcv_color_center_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgcvColorCenterEngine::new(10).with_auth_key(auth_key);
        let tx = make_test_hgcv_node(0x33);
        let rx = make_test_hgcv_node(0x44);

        // Invalid profile
        let err = engine.step1_calibrate_spectroscopy(5, &[]);
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::InvalidProfileId { profile_id: 5 })
        ));

        // Empty calibrations
        let err = engine
            .step1_calibrate_spectroscopy(PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE, &[]);
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::EmptyCalibrationEntries)
        ));

        // ZPL linewidth out of bounds
        let bad_cals = vec![HgcvSpectroscopyCalibrationEntry {
            emitter_index: 0,
            zero_phonon_line_linewidth_mhz: 5, // Below MIN 10
            debye_waller_factor_permille: 600,
            purcell_enhancement_factor: 10,
        }];
        let err = engine.step1_calibrate_spectroscopy(
            PROFILE_TIN_VACANCY_MILLIKELVIN_SPIN_COHERENCE,
            &bad_cals,
        );
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::ZplLinewidthOutOfBounds { linewidth_mhz: 5 })
        ));

        // Out of order step 2 before step 1
        let mut fresh_engine = HgcvColorCenterEngine::new(0);
        let err = fresh_engine.step2_measure_spin_coherence(&[]);
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::InvalidLifecycleOrder { .. })
        ));

        // Epoch rollback / non-monotonic
        let good_cals = vec![HgcvSpectroscopyCalibrationEntry {
            emitter_index: 0,
            zero_phonon_line_linewidth_mhz: 50,
            debye_waller_factor_permille: 600,
            purcell_enhancement_factor: 10,
        }];
        let good_tel = vec![HgcvSpinCoherenceTelemetryEntry {
            emitter_index: 0,
            spin_dephasing_time_t2_us: 100,
            spin_readout_fidelity_permille: 950,
            photon_indistinguishability_permille: 900,
        }];
        let mut ep_engine = HgcvColorCenterEngine::new(10);
        ep_engine
            .step1_calibrate_spectroscopy(1, &good_cals)
            .unwrap();
        ep_engine.step2_measure_spin_coherence(&good_tel).unwrap();
        let err = ep_engine.step3_latch_hgcv_state(10, &tx, &rx);
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::NonMonotonicEpoch {
                last_epoch: 10,
                proposed: 10
            })
        ));

        // Endpoint collision
        let err = ep_engine.step3_latch_hgcv_state(11, &tx, &tx);
        assert!(matches!(
            err,
            Err(HgcvColorCenterError::EndpointIdentityCollision)
        ));
    }

    #[test]
    fn test_hgcv_color_center_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HgcvColorCenterEngine::new(0).with_auth_key(auth_key);
        let tx = make_test_hgcv_node(0xAA);
        let rx = make_test_hgcv_node(0xBB);

        let calibrations = vec![HgcvSpectroscopyCalibrationEntry {
            emitter_index: 0,
            zero_phonon_line_linewidth_mhz: 40,
            debye_waller_factor_permille: 700,
            purcell_enhancement_factor: 20,
        }];

        let telemetry = vec![HgcvSpinCoherenceTelemetryEntry {
            emitter_index: 0,
            spin_dephasing_time_t2_us: 500,
            spin_readout_fidelity_permille: 975,
            photon_indistinguishability_permille: 950,
        }];

        let (_desc, wire) = engine
            .execute_full_hgcv_lifecycle(
                PROFILE_DIAMOND_NANOPHOTONIC_CAVITY_SPIN_PHOTON_INTERFACE,
                &calibrations,
                &telemetry,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets: [usize; 16] = [
            0,   // Magic byte 0
            4,   // Version
            5,   // Flags
            6,   // Profile ID
            8,   // Epoch
            12,  // Evaluated emitters
            16,  // Mean ZPL linewidth
            28,  // Mean spin T2
            40,  // Latency ns
            48,  // Tx master
            80,  // Rx target
            112, // Spectroscopy Merkle root
            144, // Spin coherence digest
            176, // Latched post-state root
            208, // Keyed BLAKE3 MAC byte 0
            239, // Keyed BLAKE3 MAC byte 31
        ];

        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let result = HgcvColorCenterDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                result.is_err(),
                "Tamper at offset {offset} must be rejected, got: {result:?}"
            );
        }
    }
}
