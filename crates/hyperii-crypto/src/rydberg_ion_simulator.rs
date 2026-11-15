#![forbid(unsafe_code)]
//! # Stage 199: Trapped Rydberg Ion Quantum Simulator & Phonon-Coupled Coulomb Crystal Multipole Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Zero-Copy Network Fabric and Wire Serialization
//! - ADR-309: Wire Formats, Session Framing, and Cryptographic Authentication Bounds
//! - ADR-311: Class-Partitioned Memory Pool Isolation and Epoch Fencing
//! - ADR-360: High-Precision Quantum Sensing and Quantum Metrology Protocols
//! - ADR-379: Optically Trapped Neutral Atom Optical Tweezers Array & Rydberg Quantum Logic
//! - ADR-430: Trapped Rydberg Ion Quantum Simulator & Phonon-Coupled Coulomb Crystal Multipole Engine (Stage 199)
//! - IETF draft-hyperii-core-protocol-03: Section 9.199 (Stage 199 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 199 HRIC Rydberg Ion Wire Descriptor (`HRIC` in ASCII).
pub const HRIC_RYDBERG_ION_MAGIC: [u8; 4] = [0x48, 0x52, 0x49, 0x43];

/// Wire protocol version for Stage 199 HRIC Rydberg Ion Engine.
pub const HRIC_RYDBERG_ION_VERSION: u8 = 1;

/// Exact wire length for Stage 199 Canonical Wire Descriptor (240 bytes).
pub const HRIC_RYDBERG_ION_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 199 BLAKE3 MAC verification.
pub const DOMAIN_HRIC_RYDBERG_ION_STR: &str = "HYPERII-V3-RYDBERG-ION-COULOMB-CRYSTAL-V1";

/// Stage lifecycle flags.
pub const FLAG_HRIC_TRAP_CALIBRATED: u8 = 0x01;
pub const FLAG_HRIC_MULTIPOLE_MEASURED: u8 = 0x02;
pub const FLAG_HRIC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HRIC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HRIC_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Strontium-88 (⁸⁸Sr⁺) Rydberg ion Coulomb crystal quantum simulator profile.
pub const PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL: u16 = 1;

/// Calcium-40 (⁴⁰Ca⁺) phonon-coupled multipole simulator profile.
pub const PROFILE_CALCIUM_40_PHONON_COUPLED_MULTIPOLE_SIMULATOR: u16 = 2;

/// Barium-138 (¹³⁸Ba⁺) electric octupole transition quantum clock profile.
pub const PROFILE_BARIUM_138_ELECTRIC_OCTUPOLE_TRANSITION_CLOCK: u16 = 3;

/// Planar cryogenic surface trap Rydberg ion lattice profile.
pub const PROFILE_PLANAR_CRYOGENIC_SURFACE_TRAP_RYDBERG_LATTICE: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

/// Minimum allowable evaluated trapped Rydberg ions (1 ion).
pub const MIN_HRIC_ION_COUNT: u32 = 1;
/// Maximum allowable evaluated trapped Rydberg ions (1,000 ions).
pub const MAX_HRIC_ION_COUNT: u32 = 1_000;

/// Minimum principal quantum number n (n = 20).
pub const MIN_HRIC_PRINCIPAL_Q_N: u32 = 20;
/// Maximum principal quantum number n (n = 150).
pub const MAX_HRIC_PRINCIPAL_Q_N: u32 = 150;

/// Minimum secular trap frequency in kHz (100 kHz).
pub const MIN_HRIC_SECULAR_TRAP_FREQ_KHZ: u32 = 100;
/// Maximum secular trap frequency in kHz (20,000 kHz = 20 MHz).
pub const MAX_HRIC_SECULAR_TRAP_FREQ_KHZ: u32 = 20_000;

/// Minimum electric polarizability scaled by 1,000 (1,000 scaled = 1.0 a.u.).
pub const MIN_HRIC_POLARIZABILITY_SCALED: u32 = 1_000;
/// Maximum electric polarizability scaled (10,000,000 scaled = 10,000.0 a.u.).
pub const MAX_HRIC_POLARIZABILITY_SCALED: u32 = 10_000_000;

/// Minimum Rydberg state lifetime in microseconds (5 μs).
pub const MIN_HRIC_RYDBERG_LIFETIME_US: u32 = 5;
/// Maximum Rydberg state lifetime in microseconds (2,000 μs = 2 ms).
pub const MAX_HRIC_RYDBERG_LIFETIME_US: u32 = 2_000;

/// Minimum phonon exchange rate in kHz (10 kHz).
pub const MIN_HRIC_PHONON_EXCHANGE_RATE_KHZ: u32 = 10;
/// Maximum phonon exchange rate in kHz (2,000 kHz = 2 MHz).
pub const MAX_HRIC_PHONON_EXCHANGE_RATE_KHZ: u32 = 2_000;

/// Minimum entanglement gate fidelity in permille (800 ‰ = 80.0%).
pub const MIN_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 800;
/// Maximum entanglement gate fidelity in permille (999 ‰ = 99.9%).
pub const MAX_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 999;

/// Maximum allowable execution latency for Stage 199 operations (10.0 ms = 10,000,000 ns).
pub const MAX_HRIC_LATENCY_NS: u64 = 10_000_000;

// ============================================================================
// ERROR ENUM
// ============================================================================

/// Specific error domain for Stage 199 HRIC Rydberg Ion Simulator Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HricRydbergIonError {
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
    IonCountOutOfBounds {
        count: u32,
    },
    PrincipalQuantumNumberOutOfBounds {
        principal_q_n: u32,
    },
    SecularTrapFrequencyOutOfBounds {
        freq_khz: u32,
    },
    PolarizabilityOutOfBounds {
        polarizability_scaled: u32,
    },
    RydbergLifetimeOutOfBounds {
        lifetime_us: u32,
    },
    PhononExchangeRateOutOfBounds {
        rate_khz: u32,
    },
    EntanglementFidelityOutOfBounds {
        fidelity_permille: u32,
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

impl fmt::Display for HricRydbergIonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "HRIC wire length mismatch: expected {expected} bytes, got {actual} bytes"
                )
            }
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid HRIC magic header bytes: expected {expected:?}, got {actual:?}"
                )
            }
            Self::UnsupportedVersion { version } => {
                write!(
                    f,
                    "Unsupported HRIC wire version: {version} (expected {HRIC_RYDBERG_ION_VERSION})"
                )
            }
            Self::IncompleteLifecycleFlags { flags } => {
                write!(
                    f,
                    "Incomplete HRIC lifecycle stages: flags 0x{flags:02X} (required 0x{FLAG_ALL_HRIC_STAGES:02X})"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HRIC profile ID: {profile_id} (allowed: 1..=4)")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                proposed,
            } => {
                write!(
                    f,
                    "Non-monotonic HRIC epoch rejection: proposed {proposed} <= last {last_epoch}"
                )
            }
            Self::IonCountOutOfBounds { count } => {
                write!(
                    f,
                    "HRIC ion count {count} outside [{MIN_HRIC_ION_COUNT}, {MAX_HRIC_ION_COUNT}]"
                )
            }
            Self::PrincipalQuantumNumberOutOfBounds { principal_q_n } => {
                write!(
                    f,
                    "HRIC principal quantum number {principal_q_n} outside [{MIN_HRIC_PRINCIPAL_Q_N}, {MAX_HRIC_PRINCIPAL_Q_N}]"
                )
            }
            Self::SecularTrapFrequencyOutOfBounds { freq_khz } => {
                write!(
                    f,
                    "HRIC secular trap frequency {freq_khz} kHz outside [{MIN_HRIC_SECULAR_TRAP_FREQ_KHZ}, {MAX_HRIC_SECULAR_TRAP_FREQ_KHZ}]"
                )
            }
            Self::PolarizabilityOutOfBounds {
                polarizability_scaled,
            } => {
                write!(
                    f,
                    "HRIC polarizability {polarizability_scaled} outside [{MIN_HRIC_POLARIZABILITY_SCALED}, {MAX_HRIC_POLARIZABILITY_SCALED}]"
                )
            }
            Self::RydbergLifetimeOutOfBounds { lifetime_us } => {
                write!(
                    f,
                    "HRIC Rydberg lifetime {lifetime_us} μs outside [{MIN_HRIC_RYDBERG_LIFETIME_US}, {MAX_HRIC_RYDBERG_LIFETIME_US}]"
                )
            }
            Self::PhononExchangeRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "HRIC phonon exchange rate {rate_khz} kHz outside [{MIN_HRIC_PHONON_EXCHANGE_RATE_KHZ}, {MAX_HRIC_PHONON_EXCHANGE_RATE_KHZ}]"
                )
            }
            Self::EntanglementFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "HRIC entanglement fidelity {fidelity_permille} ‰ outside [{MIN_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE}, {MAX_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE}]"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "HRIC trap calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "HRIC multipole telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                tele_count,
            } => {
                write!(
                    f,
                    "HRIC entry count mismatch: calibrations {cal_count} vs telemetry {tele_count}"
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
                    "HRIC execution latency {latency_ns} ns exceeded budget of {MAX_HRIC_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Cryptographic keyed BLAKE3 MAC verification failed for HRIC descriptor"
                )
            }
            Self::InvalidLifecycleOrder {
                expected_flag,
                current_flags,
            } => {
                write!(
                    f,
                    "Invalid HRIC lifecycle order: expected flag 0x{expected_flag:02X}, current 0x{current_flags:02X}"
                )
            }
        }
    }
}

impl std::error::Error for HricRydbergIonError {}

// ============================================================================
// DATA STRUCTURES
// ============================================================================

/// Calibration measurement for an individual trapped Rydberg ion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HricTrapCalibrationEntry {
    pub ion_index: u32,
    pub principal_quantum_number_n: u32,
    pub secular_trap_frequency_khz: u32,
    pub electric_polarizability_scaled: u32,
}

/// Telemetry measurement for multipole dynamics and phonon-mediated entanglement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HricMultipoleTelemetryEntry {
    pub ion_index: u32,
    pub rydberg_lifetime_us: u32,
    pub phonon_exchange_rate_khz: u32,
    pub entanglement_fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 199 HRIC Rydberg Ion Simulator Engine.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HricRydbergIonDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_ion_count: u32,
    pub mean_principal_quantum_number_n: u32,
    pub mean_secular_trap_frequency_khz: u32,
    pub mean_electric_polarizability_scaled: u32,
    pub mean_rydberg_lifetime_us: u32,
    pub mean_phonon_exchange_rate_khz: u32,
    pub mean_entanglement_fidelity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub trap_calibration_merkle_root: [u8; 32],
    pub multipole_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HricRydbergIonDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; HRIC_RYDBERG_ION_WIRE_LEN] {
        let mut bytes = [0u8; HRIC_RYDBERG_ION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_ion_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_principal_quantum_number_n.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_secular_trap_frequency_khz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_electric_polarizability_scaled.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_rydberg_lifetime_us.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_phonon_exchange_rate_khz.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_entanglement_fidelity_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.trap_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.multipole_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 using provided authentication key.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let full_bytes = self.to_wire_bytes();
        let mut msg = Vec::with_capacity(32 + 208);
        msg.extend_from_slice(DOMAIN_HRIC_RYDBERG_ION_STR.as_bytes());
        msg.extend_from_slice(&full_bytes[0..208]);
        blake3_keyed_hash(auth_key, &msg)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HricRydbergIonError> {
        if bytes.len() != HRIC_RYDBERG_ION_WIRE_LEN {
            return Err(HricRydbergIonError::InvalidWireLength {
                expected: HRIC_RYDBERG_ION_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HRIC_RYDBERG_ION_MAGIC {
            return Err(HricRydbergIonError::InvalidMagic {
                expected: HRIC_RYDBERG_ION_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != HRIC_RYDBERG_ION_VERSION {
            return Err(HricRydbergIonError::UnsupportedVersion { version });
        }

        let flags = bytes[5];
        if flags & FLAG_ALL_HRIC_STAGES != FLAG_ALL_HRIC_STAGES {
            return Err(HricRydbergIonError::IncompleteLifecycleFlags { flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HricRydbergIonError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_ion_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HRIC_ION_COUNT..=MAX_HRIC_ION_COUNT).contains(&evaluated_ion_count) {
            return Err(HricRydbergIonError::IonCountOutOfBounds {
                count: evaluated_ion_count,
            });
        }

        let mean_principal_quantum_number_n =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HRIC_PRINCIPAL_Q_N..=MAX_HRIC_PRINCIPAL_Q_N)
            .contains(&mean_principal_quantum_number_n)
        {
            return Err(HricRydbergIonError::PrincipalQuantumNumberOutOfBounds {
                principal_q_n: mean_principal_quantum_number_n,
            });
        }

        let mean_secular_trap_frequency_khz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HRIC_SECULAR_TRAP_FREQ_KHZ..=MAX_HRIC_SECULAR_TRAP_FREQ_KHZ)
            .contains(&mean_secular_trap_frequency_khz)
        {
            return Err(HricRydbergIonError::SecularTrapFrequencyOutOfBounds {
                freq_khz: mean_secular_trap_frequency_khz,
            });
        }

        let mean_electric_polarizability_scaled =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HRIC_POLARIZABILITY_SCALED..=MAX_HRIC_POLARIZABILITY_SCALED)
            .contains(&mean_electric_polarizability_scaled)
        {
            return Err(HricRydbergIonError::PolarizabilityOutOfBounds {
                polarizability_scaled: mean_electric_polarizability_scaled,
            });
        }

        let mean_rydberg_lifetime_us =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HRIC_RYDBERG_LIFETIME_US..=MAX_HRIC_RYDBERG_LIFETIME_US)
            .contains(&mean_rydberg_lifetime_us)
        {
            return Err(HricRydbergIonError::RydbergLifetimeOutOfBounds {
                lifetime_us: mean_rydberg_lifetime_us,
            });
        }

        let mean_phonon_exchange_rate_khz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HRIC_PHONON_EXCHANGE_RATE_KHZ..=MAX_HRIC_PHONON_EXCHANGE_RATE_KHZ)
            .contains(&mean_phonon_exchange_rate_khz)
        {
            return Err(HricRydbergIonError::PhononExchangeRateOutOfBounds {
                rate_khz: mean_phonon_exchange_rate_khz,
            });
        }

        let mean_entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&mean_entanglement_fidelity_permille)
        {
            return Err(HricRydbergIonError::EntanglementFidelityOutOfBounds {
                fidelity_permille: mean_entanglement_fidelity_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HRIC_LATENCY_NS {
            return Err(HricRydbergIonError::LatencyBudgetExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HricRydbergIonError::EndpointIdentityCollision);
        }

        let mut trap_calibration_merkle_root = [0u8; 32];
        trap_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut multipole_telemetry_digest = [0u8; 32];
        multipole_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_ion_count,
            mean_principal_quantum_number_n,
            mean_secular_trap_frequency_khz,
            mean_electric_polarizability_scaled,
            mean_rydberg_lifetime_us,
            mean_phonon_exchange_rate_khz,
            mean_entanglement_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            trap_calibration_merkle_root,
            multipole_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        let computed_mac = desc.compute_mac(auth_key);
        if computed_mac != keyed_blake3_mac {
            return Err(HricRydbergIonError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// MERKLE TREE & TELEMETRY PRIMITIVES
// ============================================================================

/// Computes a balanced BLAKE3 Merkle root for arbitrary leaf byte sequences.
pub fn compute_hric_merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HRIC-EMPTY-LEAF");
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
pub fn compute_hric_rydberg_ion_mac(bytes_0_to_208: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(32 + bytes_0_to_208.len());
    msg.extend_from_slice(DOMAIN_HRIC_RYDBERG_ION_STR.as_bytes());
    msg.extend_from_slice(bytes_0_to_208);
    blake3_keyed_hash(auth_key, &msg)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

/// State machine engine for Stage 199 Trapped Rydberg Ion Quantum Simulator & Phonon-Coupled Coulomb Crystal Multipole Engine.
#[derive(Debug)]
pub struct HricRydbergIonEngine {
    last_epoch: u32,
    current_flags: u8,
    active_profile_id: u16,
    calibrations: Vec<HricTrapCalibrationEntry>,
    telemetry: Vec<HricMultipoleTelemetryEntry>,
    trap_merkle_root: [u8; 32],
    multipole_digest: [u8; 32],
    start_time: Instant,
    auth_key: [u8; 32],
}

impl HricRydbergIonEngine {
    /// Creates a new engine instance initialized at epoch 0.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            last_epoch: initial_epoch,
            current_flags: 0,
            active_profile_id: PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
            calibrations: Vec::new(),
            telemetry: Vec::new(),
            trap_merkle_root: [0u8; 32],
            multipole_digest: [0u8; 32],
            start_time: Instant::now(),
            auth_key: [0x5Au8; 32],
        }
    }

    /// Sets explicit authentication key for keyed MAC calculation.
    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Ingests Rydberg ion trap calibrations and constructs Merkle root.
    pub fn step1_calibrate_trap(
        &mut self,
        profile_id: u16,
        calibrations: &[HricTrapCalibrationEntry],
    ) -> Result<[u8; 32], HricRydbergIonError> {
        self.start_time = Instant::now();
        self.current_flags = 0;

        if !(1..=4).contains(&profile_id) {
            return Err(HricRydbergIonError::InvalidProfileId { profile_id });
        }
        if calibrations.is_empty() {
            return Err(HricRydbergIonError::EmptyCalibrationEntries);
        }
        if calibrations.len() > MAX_HRIC_ION_COUNT as usize {
            return Err(HricRydbergIonError::IonCountOutOfBounds {
                count: calibrations.len() as u32,
            });
        }

        for cal in calibrations {
            if !(MIN_HRIC_PRINCIPAL_Q_N..=MAX_HRIC_PRINCIPAL_Q_N)
                .contains(&cal.principal_quantum_number_n)
            {
                return Err(HricRydbergIonError::PrincipalQuantumNumberOutOfBounds {
                    principal_q_n: cal.principal_quantum_number_n,
                });
            }
            if !(MIN_HRIC_SECULAR_TRAP_FREQ_KHZ..=MAX_HRIC_SECULAR_TRAP_FREQ_KHZ)
                .contains(&cal.secular_trap_frequency_khz)
            {
                return Err(HricRydbergIonError::SecularTrapFrequencyOutOfBounds {
                    freq_khz: cal.secular_trap_frequency_khz,
                });
            }
            if !(MIN_HRIC_POLARIZABILITY_SCALED..=MAX_HRIC_POLARIZABILITY_SCALED)
                .contains(&cal.electric_polarizability_scaled)
            {
                return Err(HricRydbergIonError::PolarizabilityOutOfBounds {
                    polarizability_scaled: cal.electric_polarizability_scaled,
                });
            }
        }

        let mut leaf_hashes = Vec::with_capacity(calibrations.len());
        for cal in calibrations {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&cal.ion_index.to_le_bytes());
            buf[4..8].copy_from_slice(&cal.principal_quantum_number_n.to_le_bytes());
            buf[8..12].copy_from_slice(&cal.secular_trap_frequency_khz.to_le_bytes());
            buf[12..16].copy_from_slice(&cal.electric_polarizability_scaled.to_le_bytes());
            leaf_hashes.push(blake3_hash(&buf));
        }

        let root = compute_hric_merkle_root(&leaf_hashes);
        self.trap_merkle_root = root;
        self.active_profile_id = profile_id;
        self.calibrations = calibrations.to_vec();
        self.current_flags |= FLAG_HRIC_TRAP_CALIBRATED;

        Ok(root)
    }

    /// Step 2: Ingests multipole dynamics and phonon-mediated entanglement telemetry and constructs digest.
    pub fn step2_measure_multipole(
        &mut self,
        telemetry: &[HricMultipoleTelemetryEntry],
    ) -> Result<[u8; 32], HricRydbergIonError> {
        if self.current_flags & FLAG_HRIC_TRAP_CALIBRATED == 0 {
            return Err(HricRydbergIonError::InvalidLifecycleOrder {
                expected_flag: FLAG_HRIC_TRAP_CALIBRATED,
                current_flags: self.current_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HricRydbergIonError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.calibrations.len() {
            return Err(HricRydbergIonError::MismatchedEntryCount {
                cal_count: self.calibrations.len(),
                tele_count: telemetry.len(),
            });
        }

        for tel in telemetry {
            if !(MIN_HRIC_RYDBERG_LIFETIME_US..=MAX_HRIC_RYDBERG_LIFETIME_US)
                .contains(&tel.rydberg_lifetime_us)
            {
                return Err(HricRydbergIonError::RydbergLifetimeOutOfBounds {
                    lifetime_us: tel.rydberg_lifetime_us,
                });
            }
            if !(MIN_HRIC_PHONON_EXCHANGE_RATE_KHZ..=MAX_HRIC_PHONON_EXCHANGE_RATE_KHZ)
                .contains(&tel.phonon_exchange_rate_khz)
            {
                return Err(HricRydbergIonError::PhononExchangeRateOutOfBounds {
                    rate_khz: tel.phonon_exchange_rate_khz,
                });
            }
            if !(MIN_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_HRIC_ENTANGLEMENT_FIDELITY_PERMILLE)
                .contains(&tel.entanglement_fidelity_permille)
            {
                return Err(HricRydbergIonError::EntanglementFidelityOutOfBounds {
                    fidelity_permille: tel.entanglement_fidelity_permille,
                });
            }
        }

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for tel in telemetry {
            raw_bytes.extend_from_slice(&tel.ion_index.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.rydberg_lifetime_us.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.phonon_exchange_rate_khz.to_le_bytes());
            raw_bytes.extend_from_slice(&tel.entanglement_fidelity_permille.to_le_bytes());
        }

        let digest = blake3_hash(&raw_bytes);
        self.multipole_digest = digest;
        self.telemetry = telemetry.to_vec();
        self.current_flags |= FLAG_HRIC_MULTIPOLE_MEASURED;

        Ok(digest)
    }

    /// Step 3: Latches post-state root, seals canonical 240-byte wire descriptor, and generates keyed MAC.
    pub fn step3_latch_hric_state(
        &mut self,
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HricRydbergIonDescriptor, [u8; 240]), HricRydbergIonError> {
        if self.current_flags & (FLAG_HRIC_TRAP_CALIBRATED | FLAG_HRIC_MULTIPOLE_MEASURED)
            != (FLAG_HRIC_TRAP_CALIBRATED | FLAG_HRIC_MULTIPOLE_MEASURED)
        {
            return Err(HricRydbergIonError::InvalidLifecycleOrder {
                expected_flag: FLAG_HRIC_MULTIPOLE_MEASURED,
                current_flags: self.current_flags,
            });
        }
        if epoch <= self.last_epoch {
            return Err(HricRydbergIonError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                proposed: epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HricRydbergIonError::EndpointIdentityCollision);
        }

        let elapsed_ns = self.start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_HRIC_LATENCY_NS {
            return Err(HricRydbergIonError::LatencyBudgetExceeded {
                latency_ns: elapsed_ns,
            });
        }

        let n = self.calibrations.len() as u64;
        let mean_principal_quantum_number_n = (self
            .calibrations
            .iter()
            .map(|c| c.principal_quantum_number_n as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_secular_trap_frequency_khz = (self
            .calibrations
            .iter()
            .map(|c| c.secular_trap_frequency_khz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_electric_polarizability_scaled = (self
            .calibrations
            .iter()
            .map(|c| c.electric_polarizability_scaled as u64)
            .sum::<u64>()
            / n) as u32;

        let mean_rydberg_lifetime_us = (self
            .telemetry
            .iter()
            .map(|t| t.rydberg_lifetime_us as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_phonon_exchange_rate_khz = (self
            .telemetry
            .iter()
            .map(|t| t.phonon_exchange_rate_khz as u64)
            .sum::<u64>()
            / n) as u32;
        let mean_entanglement_fidelity_permille = (self
            .telemetry
            .iter()
            .map(|t| t.entanglement_fidelity_permille as u64)
            .sum::<u64>()
            / n) as u32;

        self.current_flags |= FLAG_HRIC_STATE_LATCHED | FLAG_HRIC_DESCRIPTOR_SEALED;

        let mut post_state_buf = Vec::with_capacity(32 + 32 + 32 + 8);
        post_state_buf.extend_from_slice(&self.trap_merkle_root);
        post_state_buf.extend_from_slice(&self.multipole_digest);
        post_state_buf.extend_from_slice(tx_master);
        post_state_buf.extend_from_slice(rx_target);
        post_state_buf.extend_from_slice(&epoch.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = HricRydbergIonDescriptor {
            magic: HRIC_RYDBERG_ION_MAGIC,
            version: HRIC_RYDBERG_ION_VERSION,
            flags: self.current_flags,
            profile_id: self.active_profile_id,
            epoch,
            evaluated_ion_count: self.calibrations.len() as u32,
            mean_principal_quantum_number_n,
            mean_secular_trap_frequency_khz,
            mean_electric_polarizability_scaled,
            mean_rydberg_lifetime_us,
            mean_phonon_exchange_rate_khz,
            mean_entanglement_fidelity_permille,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            trap_calibration_merkle_root: self.trap_merkle_root,
            multipole_telemetry_digest: self.multipole_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        self.last_epoch = epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Convenience end-to-end full lifecycle execution method.
    pub fn execute_full_hric_lifecycle(
        &mut self,
        profile_id: u16,
        calibrations: &[HricTrapCalibrationEntry],
        telemetry: &[HricMultipoleTelemetryEntry],
        epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HricRydbergIonDescriptor, [u8; 240]), HricRydbergIonError> {
        self.step1_calibrate_trap(profile_id, calibrations)?;
        self.step2_measure_multipole(telemetry)?;
        self.step3_latch_hric_state(epoch, tx_master, rx_target)
    }
}

/// Helper function to generate distinct deterministic 32-byte test identities.
pub fn make_test_hric_node(id_byte: u8) -> [u8; 32] {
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

    fn generate_valid_calibrations(count: usize) -> Vec<HricTrapCalibrationEntry> {
        (0..count)
            .map(|i| HricTrapCalibrationEntry {
                ion_index: i as u32,
                principal_quantum_number_n: 40 + (i as u32 % 20),
                secular_trap_frequency_khz: 1_000 + (i as u32 % 15) * 50,
                electric_polarizability_scaled: 50_000 + (i as u32 % 10) * 5_000,
            })
            .collect()
    }

    fn generate_valid_telemetry(count: usize) -> Vec<HricMultipoleTelemetryEntry> {
        (0..count)
            .map(|i| HricMultipoleTelemetryEntry {
                ion_index: i as u32,
                rydberg_lifetime_us: 100 + (i as u32 % 15) * 10,
                phonon_exchange_rate_khz: 50 + (i as u32 % 10) * 5,
                entanglement_fidelity_permille: 950 + (i as u32 % 8) * 5,
            })
            .collect()
    }

    #[test]
    fn test_hric_rydberg_ion_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HricRydbergIonEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hric_node(0x01);
        let rx = make_test_hric_node(0x02);

        let (desc, wire) = engine
            .execute_full_hric_lifecycle(
                PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("HRIC full lifecycle should succeed");

        assert_eq!(wire.len(), HRIC_RYDBERG_ION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HRIC_RYDBERG_ION_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_ion_count, 16);
        assert_eq!(desc.flags, FLAG_ALL_HRIC_STAGES);

        let decoded = HricRydbergIonDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding valid wire bytes must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hric_rydberg_ion_bounds_and_validations() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HricRydbergIonEngine::new(5).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(8);
        let tele = generate_valid_telemetry(8);
        let tx = make_test_hric_node(0x10);
        let rx = make_test_hric_node(0x20);

        // Epoch monotonicity
        assert!(matches!(
            engine.execute_full_hric_lifecycle(
                PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
                &cals,
                &tele,
                5,
                &tx,
                &rx,
            ),
            Err(HricRydbergIonError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision
        assert!(matches!(
            engine.execute_full_hric_lifecycle(
                PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
                &cals,
                &tele,
                6,
                &tx,
                &tx,
            ),
            Err(HricRydbergIonError::EndpointIdentityCollision)
        ));

        // Invalid profile
        assert!(matches!(
            engine.execute_full_hric_lifecycle(99, &cals, &tele, 6, &tx, &rx),
            Err(HricRydbergIonError::InvalidProfileId { .. })
        ));
    }

    #[test]
    fn test_hric_rydberg_ion_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HricRydbergIonEngine::new(0).with_auth_key(auth_key);
        let cals = generate_valid_calibrations(16);
        let tele = generate_valid_telemetry(16);
        let tx = make_test_hric_node(0xAA);
        let rx = make_test_hric_node(0xBB);

        let (_desc, wire) = engine
            .execute_full_hric_lifecycle(
                PROFILE_STRONTIUM_88_RYDBERG_ION_COULOMB_CRYSTAL,
                &cals,
                &tele,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle must succeed");

        let tamper_offsets = [0, 3, 4, 5, 6, 8, 12, 16, 24, 28, 40, 48, 80, 112, 176, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x55;
            assert!(
                HricRydbergIonDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampering at offset {offset} must be detected and rejected"
            );
        }
    }
}
