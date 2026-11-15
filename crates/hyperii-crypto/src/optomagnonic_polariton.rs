#![forbid(unsafe_code)]
//! # Stage 197: Cavity Optomagnonic Polariton Quantum Transduction & Hybrid Microwave-to-Optical Conversion Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-394: Cavity Magnomechanics, Spin-Phonon Interfaces, and Quantum Transduction
//! - ADR-428: Cavity Optomagnonic Polariton Quantum Transduction & Hybrid Microwave-to-Optical Conversion Engine (Stage 197)
//! - IETF draft-hyperii-core-protocol-03: Section 9.197 (Stage 197 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 197 HCOM Optomagnonic Transduction Wire Descriptor (`HCOM` in ASCII).
pub const HCOM_OPTOMAGNONIC_MAGIC: [u8; 4] = [0x48, 0x43, 0x4F, 0x4D];

/// Wire protocol version for Stage 197 HCOM Optomagnonic Engine.
pub const HCOM_OPTOMAGNONIC_VERSION: u8 = 1;

/// Exact wire length for Stage 197 Canonical Wire Descriptor (240 bytes).
pub const HCOM_OPTOMAGNONIC_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 197 BLAKE3 MAC verification.
pub const DOMAIN_HCOM_OPTOMAGNONIC_STR: &str = "HYPERII-V3-CAVITY-OPTOMAGNONIC-TRANSDUCTION-V1";

/// Stage lifecycle flags.
pub const FLAG_HCOM_TRANSDUCTION_CALIBRATED: u8 = 0x01;
pub const FLAG_HCOM_POLARITON_MEASURED: u8 = 0x02;
pub const FLAG_HCOM_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HCOM_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HCOM_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// YIG sphere cavity optomagnonic microwave-to-optical transducer profile.
pub const PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER: u16 = 1;

/// Lithium niobate magnon-polariton hybrid converter profile.
pub const PROFILE_LITHIUM_NIOBATE_MAGNON_POLARITON_HYBRID_CONVERTER: u16 = 2;

/// Coaxial superconducting resonator optomagnonic bridge profile.
pub const PROFILE_COAXIAL_SUPERCONDUCTING_RESONATOR_OPTOMAGNONIC_BRIDGE: u16 = 3;

/// Quantum internet microwave-to-telecom interface node profile.
pub const PROFILE_QUANTUM_INTERNET_MICROWAVE_TO_TELECOM_NODE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated optomagnonic transducers (1 transducer).
pub const MIN_HCOM_TRANSDUCER_COUNT: u32 = 1;
/// Maximum allowable evaluated optomagnonic transducers (1,000 transducers).
pub const MAX_HCOM_TRANSDUCER_COUNT: u32 = 1_000;

/// Minimum ferromagnetic resonance frequency in MHz (1,000 MHz = 1 GHz).
pub const MIN_HCOM_FMR_MHZ: u32 = 1_000;
/// Maximum ferromagnetic resonance frequency in MHz (40,000 MHz = 40 GHz).
pub const MAX_HCOM_FMR_MHZ: u32 = 40_000;

/// Minimum optomagnonic coupling rate in kHz (10 kHz).
pub const MIN_HCOM_COUPLING_KHZ: u32 = 10;
/// Maximum optomagnonic coupling rate in kHz (5,000 kHz = 5 MHz).
pub const MAX_HCOM_COUPLING_KHZ: u32 = 5_000;

/// Minimum microwave-to-optical efficiency in permille (50 ‰ = 5.0%).
pub const MIN_HCOM_EFFICIENCY_PERMILLE: u32 = 50;
/// Maximum microwave-to-optical efficiency in permille (999 ‰ = 99.9%).
pub const MAX_HCOM_EFFICIENCY_PERMILLE: u32 = 999;

/// Minimum added thermal noise quanta scaled by 100 (1 = 0.01 quanta).
pub const MIN_HCOM_ADDED_NOISE_SCALED: u32 = 1;
/// Maximum added thermal noise quanta scaled by 100 (2,000 = 20.00 quanta).
pub const MAX_HCOM_ADDED_NOISE_SCALED: u32 = 2_000;

/// Minimum cavity photon lifetime in nanoseconds (5 ns).
pub const MIN_HCOM_PHOTON_LIFETIME_NS: u32 = 5;
/// Maximum cavity photon lifetime in nanoseconds (10,000 ns = 10 μs).
pub const MAX_HCOM_PHOTON_LIFETIME_NS: u32 = 10_000;

/// Minimum polariton coherence time in microseconds (1 μs).
pub const MIN_HCOM_POLARITON_T2_US: u32 = 1;
/// Maximum polariton coherence time in microseconds (50,000 μs = 50 ms).
pub const MAX_HCOM_POLARITON_T2_US: u32 = 50_000;

/// Maximum allowable execution latency for Stage 197 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HCOM_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 197 HCOM Optomagnonic Transduction Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HcomOptomagnonicError {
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
    TransducerCountOutOfBounds {
        count: u32,
    },
    FmrFrequencyOutOfBounds {
        fmr_mhz: u32,
    },
    CouplingRateOutOfBounds {
        coupling_khz: u32,
    },
    EfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    AddedNoiseOutOfBounds {
        noise_scaled: u32,
    },
    PhotonLifetimeOutOfBounds {
        lifetime_ns: u32,
    },
    PolaritonT2OutOfBounds {
        t2_us: u32,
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

impl fmt::Display for HcomOptomagnonicError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HCOM wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HCOM magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HCOM wire version: {version} (expected {HCOM_OPTOMAGNONIC_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HCOM lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HCOM_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HCOM profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic HCOM epoch rejection: proposed {proposed} <= last {last_epoch}"
                )
            }
            Self::TransducerCountOutOfBounds { count } => {
                write!(
                    f,
                    "HCOM transducer count {count} outside [{MIN_HCOM_TRANSDUCER_COUNT}, {MAX_HCOM_TRANSDUCER_COUNT}]"
                )
            }
            Self::FmrFrequencyOutOfBounds { fmr_mhz } => {
                write!(
                    f,
                    "HCOM ferromagnetic resonance {fmr_mhz} MHz outside [{MIN_HCOM_FMR_MHZ}, {MAX_HCOM_FMR_MHZ}]"
                )
            }
            Self::CouplingRateOutOfBounds { coupling_khz } => {
                write!(
                    f,
                    "HCOM optomagnonic coupling rate {coupling_khz} kHz outside [{MIN_HCOM_COUPLING_KHZ}, {MAX_HCOM_COUPLING_KHZ}]"
                )
            }
            Self::EfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "HCOM microwave-to-optical efficiency {efficiency_permille} ‰ outside [{MIN_HCOM_EFFICIENCY_PERMILLE}, {MAX_HCOM_EFFICIENCY_PERMILLE}]"
                )
            }
            Self::AddedNoiseOutOfBounds { noise_scaled } => {
                write!(
                    f,
                    "HCOM added thermal noise {noise_scaled} (x100 quanta) outside [{MIN_HCOM_ADDED_NOISE_SCALED}, {MAX_HCOM_ADDED_NOISE_SCALED}]"
                )
            }
            Self::PhotonLifetimeOutOfBounds { lifetime_ns } => {
                write!(
                    f,
                    "HCOM cavity photon lifetime {lifetime_ns} ns outside [{MIN_HCOM_PHOTON_LIFETIME_NS}, {MAX_HCOM_PHOTON_LIFETIME_NS}]"
                )
            }
            Self::PolaritonT2OutOfBounds { t2_us } => {
                write!(
                    f,
                    "HCOM polariton coherence time {t2_us} μs outside [{MIN_HCOM_POLARITON_T2_US}, {MAX_HCOM_POLARITON_T2_US}]"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "HCOM transduction calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HCOM polariton telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "HCOM entry count mismatch: calibrations {cal_count} vs telemetry {tele_count}"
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
                    "HCOM execution latency {latency_ns} ns exceeded budget of {MAX_HCOM_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HCOM descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HCOM lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HcomOptomagnonicError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual optomagnonic transducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcomTransductionCalibrationEntry {
    pub transducer_index: u32,
    pub ferromagnetic_resonance_mhz: u32,
    pub optomagnonic_coupling_rate_khz: u32,
    pub microwave_to_optical_efficiency_permille: u32,
}

/// Telemetry measurement for polariton quantum coherence and noise properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcomPolaritonTelemetryEntry {
    pub transducer_index: u32,
    pub added_thermal_noise_quanta_scaled: u32,
    pub cavity_photon_lifetime_ns: u32,
    pub polariton_coherence_time_us: u32,
}

/// Canonical 240-byte wire descriptor for Stage 197 HCOM Optomagnonic Transduction Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HcomOptomagnonicDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_transducer_count: u32,
    pub mean_ferromagnetic_resonance_mhz: u32,
    pub mean_optomagnonic_coupling_rate_khz: u32,
    pub mean_microwave_to_optical_efficiency_permille: u32,
    pub mean_added_thermal_noise_quanta_scaled: u32,
    pub mean_cavity_photon_lifetime_ns: u32,
    pub mean_polariton_coherence_time_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub transduction_calibration_merkle_root: [u8; 32],
    pub polariton_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HcomOptomagnonicDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HCOM_OPTOMAGNONIC_WIRE_LEN] {
        let mut bytes = [0u8; HCOM_OPTOMAGNONIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_transducer_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_ferromagnetic_resonance_mhz.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_optomagnonic_coupling_rate_khz.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_microwave_to_optical_efficiency_permille
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_added_thermal_noise_quanta_scaled.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_cavity_photon_lifetime_ns.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_polariton_coherence_time_us.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.transduction_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.polariton_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HCOM_OPTOMAGNONIC_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HcomOptomagnonicError> {
        if bytes.len() != HCOM_OPTOMAGNONIC_WIRE_LEN {
            return Err(HcomOptomagnonicError::InvalidWireLength {
                expected: HCOM_OPTOMAGNONIC_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HCOM_OPTOMAGNONIC_MAGIC {
            return Err(HcomOptomagnonicError::InvalidMagic {
                expected: HCOM_OPTOMAGNONIC_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HCOM_OPTOMAGNONIC_VERSION {
            return Err(HcomOptomagnonicError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HCOM_STAGES != FLAG_ALL_HCOM_STAGES {
            return Err(HcomOptomagnonicError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HcomOptomagnonicError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_transducer_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HCOM_TRANSDUCER_COUNT..=MAX_HCOM_TRANSDUCER_COUNT)
            .contains(&evaluated_transducer_count)
        {
            return Err(HcomOptomagnonicError::TransducerCountOutOfBounds {
                count: evaluated_transducer_count,
            });
        }

        let mean_ferromagnetic_resonance_mhz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HCOM_FMR_MHZ..=MAX_HCOM_FMR_MHZ).contains(&mean_ferromagnetic_resonance_mhz) {
            return Err(HcomOptomagnonicError::FmrFrequencyOutOfBounds {
                fmr_mhz: mean_ferromagnetic_resonance_mhz,
            });
        }

        let mean_optomagnonic_coupling_rate_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HCOM_COUPLING_KHZ..=MAX_HCOM_COUPLING_KHZ)
            .contains(&mean_optomagnonic_coupling_rate_khz)
        {
            return Err(HcomOptomagnonicError::CouplingRateOutOfBounds {
                coupling_khz: mean_optomagnonic_coupling_rate_khz,
            });
        }

        let mean_microwave_to_optical_efficiency_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HCOM_EFFICIENCY_PERMILLE..=MAX_HCOM_EFFICIENCY_PERMILLE)
            .contains(&mean_microwave_to_optical_efficiency_permille)
        {
            return Err(HcomOptomagnonicError::EfficiencyOutOfBounds {
                efficiency_permille: mean_microwave_to_optical_efficiency_permille,
            });
        }

        let mean_added_thermal_noise_quanta_scaled =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HCOM_ADDED_NOISE_SCALED..=MAX_HCOM_ADDED_NOISE_SCALED)
            .contains(&mean_added_thermal_noise_quanta_scaled)
        {
            return Err(HcomOptomagnonicError::AddedNoiseOutOfBounds {
                noise_scaled: mean_added_thermal_noise_quanta_scaled,
            });
        }

        let mean_cavity_photon_lifetime_ns =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HCOM_PHOTON_LIFETIME_NS..=MAX_HCOM_PHOTON_LIFETIME_NS)
            .contains(&mean_cavity_photon_lifetime_ns)
        {
            return Err(HcomOptomagnonicError::PhotonLifetimeOutOfBounds {
                lifetime_ns: mean_cavity_photon_lifetime_ns,
            });
        }

        let mean_polariton_coherence_time_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HCOM_POLARITON_T2_US..=MAX_HCOM_POLARITON_T2_US)
            .contains(&mean_polariton_coherence_time_us)
        {
            return Err(HcomOptomagnonicError::PolaritonT2OutOfBounds {
                t2_us: mean_polariton_coherence_time_us,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HCOM_LATENCY_NS {
            return Err(HcomOptomagnonicError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HcomOptomagnonicError::EndpointIdentityCollision);
        }

        let mut transduction_calibration_merkle_root = [0u8; 32];
        transduction_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut polariton_telemetry_digest = [0u8; 32];
        polariton_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_transducer_count,
            mean_ferromagnetic_resonance_mhz,
            mean_optomagnonic_coupling_rate_khz,
            mean_microwave_to_optical_efficiency_permille,
            mean_added_thermal_noise_quanta_scaled,
            mean_cavity_photon_lifetime_ns,
            mean_polariton_coherence_time_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            transduction_calibration_merkle_root,
            polariton_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HcomOptomagnonicError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hcom_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HCOM-EMPTY-LEAF");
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
pub fn compute_hcom_optomagnonic_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HCOM_OPTOMAGNONIC_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 197 Cavity Optomagnonic Polariton Quantum Transduction & Hybrid Microwave-to-Optical Conversion Engine.
#[derive(Debug)]
pub struct HcomOptomagnonicEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HcomTransductionCalibrationEntry>,
    telemetry: Vec<HcomPolaritonTelemetryEntry>,
    transduction_merkle_root: [u8; 32],
    polariton_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HcomOptomagnonicEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            transduction_merkle_root: [0u8; 32],
            polariton_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests optomagnonic transduction calibrations and constructs Merkle root.
    pub fn step1_calibrate_transduction(
        &mut self,
        profile_id: u16,
        calibrations: &[HcomTransductionCalibrationEntry],
    ) -> Result<[u8; 32], HcomOptomagnonicError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HcomOptomagnonicError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HcomOptomagnonicError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HCOM_TRANSDUCER_COUNT as usize {
            return Err(HcomOptomagnonicError::TransducerCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HCOM_FMR_MHZ..=MAX_HCOM_FMR_MHZ).contains(&cal.ferromagnetic_resonance_mhz) {
                return Err(HcomOptomagnonicError::FmrFrequencyOutOfBounds {
                    fmr_mhz: cal.ferromagnetic_resonance_mhz,
                });
            }
            if !(MIN_HCOM_COUPLING_KHZ..=MAX_HCOM_COUPLING_KHZ)
                .contains(&cal.optomagnonic_coupling_rate_khz)
            {
                return Err(HcomOptomagnonicError::CouplingRateOutOfBounds {
                    coupling_khz: cal.optomagnonic_coupling_rate_khz,
                });
            }
            if !(MIN_HCOM_EFFICIENCY_PERMILLE..=MAX_HCOM_EFFICIENCY_PERMILLE)
                .contains(&cal.microwave_to_optical_efficiency_permille)
            {
                return Err(HcomOptomagnonicError::EfficiencyOutOfBounds {
                    efficiency_permille: cal.microwave_to_optical_efficiency_permille,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.transducer_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.ferromagnetic_resonance_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.optomagnonic_coupling_rate_khz.to_le_bytes());
            buf[12..16]
                .copy_from_slice(&cal.microwave_to_optical_efficiency_permille.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hcom_merkle_root(&leaf_hashes);
        self.transduction_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HCOM_TRANSDUCTION_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests polariton coherence and thermal noise telemetry and constructs digest.
    pub fn step2_measure_polariton_telemetry(
        &mut self,
        telemetry: &[HcomPolaritonTelemetryEntry],
    ) -> Result<[u8; 32], HcomOptomagnonicError> {
        if self.current_flags & FLAG_HCOM_TRANSDUCTION_CALIBRATED == 0 {
            return Err(HcomOptomagnonicError::InvalidLifecycleOrder {
                expected_flag: FLAG_HCOM_TRANSDUCTION_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HcomOptomagnonicError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HcomOptomagnonicError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HCOM_ADDED_NOISE_SCALED..=MAX_HCOM_ADDED_NOISE_SCALED)
                .contains(&tel.added_thermal_noise_quanta_scaled)
            {
                return Err(HcomOptomagnonicError::AddedNoiseOutOfBounds {
                    noise_scaled: tel.added_thermal_noise_quanta_scaled,
                });
            }
            if !(MIN_HCOM_PHOTON_LIFETIME_NS..=MAX_HCOM_PHOTON_LIFETIME_NS)
                .contains(&tel.cavity_photon_lifetime_ns)
            {
                return Err(HcomOptomagnonicError::PhotonLifetimeOutOfBounds {
                    lifetime_ns: tel.cavity_photon_lifetime_ns,
                });
            }
            if !(MIN_HCOM_POLARITON_T2_US..=MAX_HCOM_POLARITON_T2_US)
                .contains(&tel.polariton_coherence_time_us)
            {
                return Err(HcomOptomagnonicError::PolaritonT2OutOfBounds {
                    t2_us: tel.polariton_coherence_time_us,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.transducer_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.added_thermal_noise_quanta_scaled.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.cavity_photon_lifetime_ns.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.polariton_coherence_time_us.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.polariton_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HCOM_POLARITON_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hcom_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcomOptomagnonicDescriptor, [u8; 240]), HcomOptomagnonicError> {
        if self.current_flags & (FLAG_HCOM_TRANSDUCTION_CALIBRATED | FLAG_HCOM_POLARITON_MEASURED)
            != (FLAG_HCOM_TRANSDUCTION_CALIBRATED | FLAG_HCOM_POLARITON_MEASURED)
        {
            return Err(HcomOptomagnonicError::InvalidLifecycleOrder {
                expected_flag: FLAG_HCOM_POLARITON_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HcomOptomagnonicError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HcomOptomagnonicError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HCOM_LATENCY_NS {
            return Err(HcomOptomagnonicError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_ferromagnetic_resonance_mhz = (self
            .calibrations
            .iter()
            .map(|c| c.ferromagnetic_resonance_mhz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_optomagnonic_coupling_rate_khz = (self
            .calibrations
            .iter()
            .map(|c| c.optomagnonic_coupling_rate_khz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_microwave_to_optical_efficiency_permille = (self
            .calibrations
            .iter()
            .map(|c| c.microwave_to_optical_efficiency_permille as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_added_thermal_noise_quanta_scaled = (self
            .telemetry
            .iter()
            .map(|t| t.added_thermal_noise_quanta_scaled as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_cavity_photon_lifetime_ns = (self
            .telemetry
            .iter()
            .map(|t| t.cavity_photon_lifetime_ns as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_polariton_coherence_time_us = (self
            .telemetry
            .iter()
            .map(|t| t.polariton_coherence_time_us as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HCOM_STATE_LATCHED | FLAG_HCOM_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.transduction_merkle_root);
        post_state_buf.extend_from_slice(&self.polariton_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HcomOptomagnonicDescriptor {
            magic: HCOM_OPTOMAGNONIC_MAGIC,
            version: HCOM_OPTOMAGNONIC_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_transducer_count: self.calibrations.len() as u32,
            mean_ferromagnetic_resonance_mhz,
            mean_optomagnonic_coupling_rate_khz,
            mean_microwave_to_optical_efficiency_permille,
            mean_added_thermal_noise_quanta_scaled,
            mean_cavity_photon_lifetime_ns,
            mean_polariton_coherence_time_us,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            transduction_calibration_merkle_root: self.transduction_merkle_root,
            polariton_telemetry_digest: self.polariton_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience end-to-end full lifecycle execution method.
    pub fn execute_full_hcom_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HcomTransductionCalibrationEntry],
        telemetry: &[HcomPolaritonTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HcomOptomagnonicDescriptor, [u8; 240]), HcomOptomagnonicError> {
        self.step1_calibrate_transduction(profile_id, calibrations)?;
        self.step2_measure_polariton_telemetry(telemetry)?;
        self.step3_latch_hcom_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to generate distinct deterministic 32-byte test identities.
pub fn make_test_hcom_node(id_byte: u8) -> [u8; 32] {
    let mut node = [0u8; 32];
    node[0] = id_byte;
    node[15] = id_byte.wrapping_mul(7);
    node[31] = id_byte.wrapping_add(13);
    node
}

// ============================================================================
// UNIT TESTS (3 in-file tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_valid_calibrations(count: usize) -> Vec<HcomTransductionCalibrationEntry> {
        (0..count)
            .map(|i| HcomTransductionCalibrationEntry {
                transducer_index: i as u32,
                ferromagnetic_resonance_mhz: 5_000 + (i as u32 % 20) * 100,
                optomagnonic_coupling_rate_khz: 150 + (i as u32 % 15) * 20,
                microwave_to_optical_efficiency_permille: 450 + (i as u32 % 10) * 25,
            })
            .collect()
    }

    fn generate_valid_telemetry(count: usize) -> Vec<HcomPolaritonTelemetryEntry> {
        (0..count)
            .map(|i| HcomPolaritonTelemetryEntry {
                transducer_index: i as u32,
                added_thermal_noise_quanta_scaled: 50 + (i as u32 % 10) * 10,
                cavity_photon_lifetime_ns: 200 + (i as u32 % 15) * 20,
                polariton_coherence_time_us: 100 + (i as u32 % 12) * 15,
            })
            .collect()
    }

    #[test]
    fn test_hcom_optomagnonic_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcomOptomagnonicEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hcom_node(0x01);
        let rx = make_test_hcom_node(0x02);

        let (desc, wire) = engine
            .execute_full_hcom_lifecycle(
                PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("HCOM full lifecycle should succeed");

        assert_eq!(wire.len(), HCOM_OPTOMAGNONIC_WIRE_LEN);
        assert_eq!(&wire[0..4], &HCOM_OPTOMAGNONIC_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_transducer_count, 16);
        assert_eq!(desc.flags, FLAG_ALL_HCOM_STAGES);

        let decoded = HcomOptomagnonicDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding valid wire bytes must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hcom_optomagnonic_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcomOptomagnonicEngine::new(5).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(8);
        let tele = generate_valid_telemetry(8);
        let tx = make_test_hcom_node(0x10);
        let rx = make_test_hcom_node(0x20);

        // Epoch monotonicity
        assert!(matches!(
            engine.execute_full_hcom_lifecycle(
                PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
                &cals,
                &tele,
                5,
                &tx,
                &rx,
            ),
            Err(HcomOptomagnonicError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision
        assert!(matches!(
            engine.execute_full_hcom_lifecycle(
                PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
                &cals,
                &tele,
                6,
                &tx,
                &tx,
            ),
            Err(HcomOptomagnonicError::EndpointIdentityCollision)
        ));

        // Invalid profile
        assert!(matches!(
            engine.execute_full_hcom_lifecycle(99, &cals, &tele, 6, &tx, &rx),
            Err(HcomOptomagnonicError::InvalidProfileId { .. })
        ));
    }

    #[test]
    fn test_hcom_optomagnonic_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HcomOptomagnonicEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hcom_node(0xAA);
        let rx = make_test_hcom_node(0xBB);

        let (_desc, wire) = engine
            .execute_full_hcom_lifecycle(
                PROFILE_YIG_SPHERE_CAVITY_OPTOMAGNONIC_MICROWAVE_TRANSDUCER,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        // Test 16 distinct byte offsets across the 240-byte wire descriptor
        let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 24, 28, 40, 48, 80, 112, 176, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;
            assert!(
                HcomOptomagnonicDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampering at offset {offset} must be detected and rejected"
            );
        }
    }
}
