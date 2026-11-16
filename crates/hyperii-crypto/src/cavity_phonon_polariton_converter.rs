#![forbid(unsafe_code)]
//! # Stage 227: Cavity Optomechanical Phonon-Polariton Frequency Converter Engine (`CPFC`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Quantum Microwave-to-Optical Polariton Conversion & Quantum Repeaters
//! - ADR-458: Cavity Optomechanical Phonon-Polariton Frequency Converter Engine (Stage 227)
//!
//! Conformance: CONF-209 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 227 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "CPFC" (0x43, 0x50, 0x46, 0x43).
pub const CPFC_POLARITON_CONVERTER_MAGIC: [u8; 4] = [0x43, 0x50, 0x46, 0x43];

/// Current Protocol Version for Stage 227.
pub const CPFC_POLARITON_CONVERTER_VERSION: u8 = 1;

/// Canonical wire length for Stage 227: strictly 240 bytes.
pub const CPFC_POLARITON_CONVERTER_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_CPFC_POLARITON_CONVERTER_STR: &str = "HYPERII-V3-CPFC-POLARITON-CONVERTER-V1";

// ============================================================================
// STAGE 227 PROFILES
// ============================================================================

/// Profile 1: Microwave-to-Optical Quantum Translator (superconducting qubit to 1550 nm fiber).
pub const PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR: u16 = 1;

/// Profile 2: Phononic Polariton Membrane Transducer (piezoelectric phononic crystal cavity).
pub const PROFILE_PHONONIC_POLARITON_MEMBRANE_TRANSDUCER: u16 = 2;

/// Profile 3: Magnon-Phonon-Optical Hybrid Converter (YIG tripartite polariton bridge).
pub const PROFILE_MAGNON_PHONON_OPTICAL_HYBRID_CONVERTER: u16 = 3;

/// Profile 4: Cryogenic Quantum Network Repeater Node (10 mK dilution refrigerator repeater).
pub const PROFILE_CRYOGENIC_QUANTUM_NETWORK_REPEATER_NODE: u16 = 4;

// ============================================================================
// STAGE 227 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_CPFC_CONVERTER_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_CPFC_POLARITON_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_CPFC_STATE_LATCHED: u8 = 0x04;
pub const FLAG_CPFC_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_CPFC_STAGES: u8 = FLAG_CPFC_CONVERTER_ARRAY_INITIALIZED
    | FLAG_CPFC_POLARITON_TELEMETRY_RESOLVED
    | FLAG_CPFC_STATE_LATCHED
    | FLAG_CPFC_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 227 BOUNDS & THRESHOLDS
// ============================================================================

pub const MIN_CPFC_CONVERTER_CHANNELS: u32 = 1;
pub const MAX_CPFC_CONVERTER_CHANNELS: u32 = 256;

pub const MIN_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE: u32 = 100; // 10.0%
pub const MAX_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE: u32 = 1_000; // 100.0%

pub const MIN_CPFC_ADDED_NOISE_QUANTA_MILLI: u32 = 10; // 0.010 quanta
pub const MAX_CPFC_ADDED_NOISE_QUANTA_MILLI: u32 = 50_000; // 50.0 quanta

pub const MIN_CPFC_COOPERATIVITY_SCALED: u32 = 10; // 1.0
pub const MAX_CPFC_COOPERATIVITY_SCALED: u32 = 100_000; // 10,000.0

pub const MIN_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ: u32 = 10;
pub const MAX_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ: u32 = 1_000_000;

pub const MIN_CPFC_POLARITON_LIFETIME_NS: u32 = 10;
pub const MAX_CPFC_POLARITON_LIFETIME_NS: u32 = 10_000_000;

pub const MIN_CPFC_FIDELITY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_CPFC_FIDELITY_PERMILLE: u32 = 1_000; // 100.0%

pub const MAX_CPFC_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// STAGE 227 ERROR TYPES
// ============================================================================

/// Error type for Stage 227 CPFC operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpfcPolaritonConverterError {
    InvalidMagic {
        expected: [u8; 4],
        actual: [u8; 4],
    },
    InvalidVersion {
        expected: u8,
        actual: u8,
    },
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    IncompleteLifecycle {
        expected_flags: u8,
        actual_flags: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    ConverterChannelsOutOfBounds {
        count: u32,
    },
    ConversionEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    AddedNoiseOutOfBounds {
        noise_quanta_milli: u32,
    },
    CooperativityOutOfBounds {
        cooperativity_scaled: u32,
    },
    BandwidthOutOfBounds {
        bandwidth_khz: u32,
    },
    LifetimeOutOfBounds {
        lifetime_ns: u32,
    },
    FidelityOutOfBounds {
        fidelity_permille: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    EndpointIdentityCollision,
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    MacVerificationFailed,
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for CpfcPolaritonConverterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid CPFC magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid CPFC version: expected {expected}, got {actual}")
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "Invalid wire length: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "Incomplete lifecycle flags: expected {expected_flags:#04x}, got {actual_flags:#04x}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile id: {profile_id}")
            }
            Self::ConverterChannelsOutOfBounds { count } => {
                write!(f, "Converter channels count out of bounds: {count}")
            }
            Self::ConversionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Conversion efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::AddedNoiseOutOfBounds { noise_quanta_milli } => {
                write!(
                    f,
                    "Added noise out of bounds: {noise_quanta_milli} milli-quanta"
                )
            }
            Self::CooperativityOutOfBounds {
                cooperativity_scaled,
            } => {
                write!(
                    f,
                    "Optomechanical cooperativity out of bounds: {cooperativity_scaled} * 10"
                )
            }
            Self::BandwidthOutOfBounds { bandwidth_khz } => {
                write!(f, "Bandwidth out of bounds: {bandwidth_khz} kHz")
            }
            Self::LifetimeOutOfBounds { lifetime_ns } => {
                write!(f, "Polariton lifetime out of bounds: {lifetime_ns} ns")
            }
            Self::FidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Quantum state fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Endpoint collision: tx_master and rx_target must differ")
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "Non-monotonic epoch offered: current {current_epoch}, offered {offered_epoch}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed on CPFC descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Converter calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Polariton telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {calibration_count} calibrations vs {telemetry_count} telemetry entries"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle stage order: requires flag {required:#04x}, current {current:#04x}"
                )
            }
        }
    }
}

impl std::error::Error for CpfcPolaritonConverterError {}

// ============================================================================
// STAGE 227 DATA STRUCTURES
// ============================================================================

/// Converter cavity calibration entry for Stage 227 CPFC Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpfcConverterCalibrationEntry {
    pub channel_id: u32,
    pub microwave_freq_mhz: u32,
    pub optical_wavelength_nm_scaled: u32,
    pub cooperativity_scaled: u32,
}

/// Phonon-polariton telemetry entry for Stage 227 CPFC Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpfcPolaritonTelemetryEntry {
    pub mode_id: u32,
    pub conversion_efficiency_permille: u32,
    pub added_noise_quanta_milli: u32,
    pub quantum_state_fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 227 CPFC Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct CpfcDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_converter_channels_count: u32,
    pub mean_conversion_efficiency_permille: u32,
    pub mean_added_noise_quanta_milli: u32,
    pub mean_optomechanical_cooperativity_scaled: u32,
    pub mean_optomechanical_bandwidth_khz: u32,
    pub mean_polariton_lifetime_ns: u32,
    pub mean_quantum_state_fidelity_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub converter_array_merkle_root: [u8; 32],
    pub polariton_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl CpfcDescriptor {
    /// Serializes canonical 240-byte descriptor into byte array.
    pub fn to_wire_bytes(&self) -> [u8; CPFC_POLARITON_CONVERTER_WIRE_LEN] {
        let mut bytes = [0u8; CPFC_POLARITON_CONVERTER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_converter_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_conversion_efficiency_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_added_noise_quanta_milli.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_optomechanical_cooperativity_scaled.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_optomechanical_bandwidth_khz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_polariton_lifetime_ns.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_quantum_state_fidelity_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.converter_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.polariton_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_cpfc_polariton_converter_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, CpfcPolaritonConverterError> {
        if bytes.len() != CPFC_POLARITON_CONVERTER_WIRE_LEN {
            return Err(CpfcPolaritonConverterError::InvalidWireLength {
                expected: CPFC_POLARITON_CONVERTER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != CPFC_POLARITON_CONVERTER_MAGIC {
            return Err(CpfcPolaritonConverterError::InvalidMagic {
                expected: CPFC_POLARITON_CONVERTER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != CPFC_POLARITON_CONVERTER_VERSION {
            return Err(CpfcPolaritonConverterError::InvalidVersion {
                expected: CPFC_POLARITON_CONVERTER_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(CpfcPolaritonConverterError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_converter_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_CPFC_CONVERTER_CHANNELS..=MAX_CPFC_CONVERTER_CHANNELS)
            .contains(&evaluated_converter_channels_count)
        {
            return Err(CpfcPolaritonConverterError::ConverterChannelsOutOfBounds {
                count: evaluated_converter_channels_count,
            });
        }

        let mean_conversion_efficiency_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE
            ..=MAX_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE)
            .contains(&mean_conversion_efficiency_permille)
        {
            return Err(
                CpfcPolaritonConverterError::ConversionEfficiencyOutOfBounds {
                    efficiency_permille: mean_conversion_efficiency_permille,
                },
            );
        }

        let mean_added_noise_quanta_milli =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_CPFC_ADDED_NOISE_QUANTA_MILLI..=MAX_CPFC_ADDED_NOISE_QUANTA_MILLI)
            .contains(&mean_added_noise_quanta_milli)
        {
            return Err(CpfcPolaritonConverterError::AddedNoiseOutOfBounds {
                noise_quanta_milli: mean_added_noise_quanta_milli,
            });
        }

        let mean_optomechanical_cooperativity_scaled =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_CPFC_COOPERATIVITY_SCALED..=MAX_CPFC_COOPERATIVITY_SCALED)
            .contains(&mean_optomechanical_cooperativity_scaled)
        {
            return Err(CpfcPolaritonConverterError::CooperativityOutOfBounds {
                cooperativity_scaled: mean_optomechanical_cooperativity_scaled,
            });
        }

        let mean_optomechanical_bandwidth_khz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ..=MAX_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ)
            .contains(&mean_optomechanical_bandwidth_khz)
        {
            return Err(CpfcPolaritonConverterError::BandwidthOutOfBounds {
                bandwidth_khz: mean_optomechanical_bandwidth_khz,
            });
        }

        let mean_polariton_lifetime_ns =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_CPFC_POLARITON_LIFETIME_NS..=MAX_CPFC_POLARITON_LIFETIME_NS)
            .contains(&mean_polariton_lifetime_ns)
        {
            return Err(CpfcPolaritonConverterError::LifetimeOutOfBounds {
                lifetime_ns: mean_polariton_lifetime_ns,
            });
        }

        let mean_quantum_state_fidelity_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_CPFC_FIDELITY_PERMILLE..=MAX_CPFC_FIDELITY_PERMILLE)
            .contains(&mean_quantum_state_fidelity_permille)
        {
            return Err(CpfcPolaritonConverterError::FidelityOutOfBounds {
                fidelity_permille: mean_quantum_state_fidelity_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_CPFC_LATENCY_NS {
            return Err(CpfcPolaritonConverterError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_CPFC_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(CpfcPolaritonConverterError::EndpointIdentityCollision);
        }

        let mut converter_array_merkle_root = [0u8; 32];
        converter_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut polariton_telemetry_digest = [0u8; 32];
        polariton_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_cpfc_polariton_converter_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(CpfcPolaritonConverterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_converter_channels_count,
            mean_conversion_efficiency_permille,
            mean_added_noise_quanta_milli,
            mean_optomechanical_cooperativity_scaled,
            mean_optomechanical_bandwidth_khz,
            mean_polariton_lifetime_ns,
            mean_quantum_state_fidelity_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            converter_array_merkle_root,
            polariton_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 227 CRYPTOGRAPHIC HELPERS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_cpfc_polariton_converter_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_CPFC_POLARITON_CONVERTER_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes binary Merkle tree root over converter calibration entries using `div_ceil(2)`.
pub fn compute_cpfc_converter_merkle_root(entries: &[CpfcConverterCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.microwave_freq_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.optical_wavelength_nm_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&e.cooperativity_scaled.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let parent_count = current_hashes.len().div_ceil(2);
        let mut parents = Vec::with_capacity(parent_count);

        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                parents.push(blake3_hash(&concat));
            } else {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[0]); // duplication of odd node
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

/// Helper function to create test node HGEI identities.
pub fn make_test_cpfc_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x43;
    out[1] = 0x50;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 227 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 227 CPFC Engine.
#[derive(Debug, Clone)]
pub struct CpfcPolaritonConverterEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub converter_array_merkle_root: [u8; 32],
    pub polariton_telemetry_digest: [u8; 32],
    pub mean_conversion_efficiency_permille: u32,
    pub mean_added_noise_quanta_milli: u32,
    pub mean_optomechanical_cooperativity_scaled: u32,
    pub mean_optomechanical_bandwidth_khz: u32,
    pub mean_polariton_lifetime_ns: u32,
    pub mean_quantum_state_fidelity_permille: u32,
    pub evaluated_converter_channels: u32,
}

impl CpfcPolaritonConverterEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            converter_array_merkle_root: [0u8; 32],
            polariton_telemetry_digest: [0u8; 32],
            mean_conversion_efficiency_permille: 0,
            mean_added_noise_quanta_milli: 0,
            mean_optomechanical_cooperativity_scaled: 0,
            mean_optomechanical_bandwidth_khz: 0,
            mean_polariton_lifetime_ns: 0,
            mean_quantum_state_fidelity_permille: 0,
            evaluated_converter_channels: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize converter channel array and calculate calibration Merkle root.
    pub fn initialize_polariton_converter_and_cavities(
        &mut self,
        profile_id: u16,
        entries: &[CpfcConverterCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], CpfcPolaritonConverterError> {
        if !(PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR
            ..=PROFILE_CRYOGENIC_QUANTUM_NETWORK_REPEATER_NODE)
            .contains(&profile_id)
        {
            return Err(CpfcPolaritonConverterError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(CpfcPolaritonConverterError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_CPFC_CONVERTER_CHANNELS..=MAX_CPFC_CONVERTER_CHANNELS).contains(&count) {
            return Err(CpfcPolaritonConverterError::ConverterChannelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(CpfcPolaritonConverterError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_converter_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_coop: u64 = entries.iter().map(|e| e.cooperativity_scaled as u64).sum();
        let avg_coop = (total_coop / count as u64) as u32;

        self.mean_optomechanical_cooperativity_scaled =
            avg_coop.clamp(MIN_CPFC_COOPERATIVITY_SCALED, MAX_CPFC_COOPERATIVITY_SCALED);

        // Bandwidth scales with cooperativity
        let bandwidth = (avg_coop * 25).clamp(
            MIN_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ,
            MAX_CPFC_OPTOMECHANICAL_BANDWIDTH_KHZ,
        );
        self.mean_optomechanical_bandwidth_khz = bandwidth;

        // Polariton lifetime scales with cooperativity
        let lifetime = (500_000 / (avg_coop / 10 + 1)).clamp(
            MIN_CPFC_POLARITON_LIFETIME_NS,
            MAX_CPFC_POLARITON_LIFETIME_NS,
        );
        self.mean_polariton_lifetime_ns = lifetime;

        let root = compute_cpfc_converter_merkle_root(entries);
        self.converter_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_CPFC_CONVERTER_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce phonon-polariton quantum conversion telemetry.
    pub fn transduce_phonon_polariton_telemetry(
        &mut self,
        telemetry: &[CpfcPolaritonTelemetryEntry],
    ) -> Result<[u8; 32], CpfcPolaritonConverterError> {
        if (self.lifecycle_flags & FLAG_CPFC_CONVERTER_ARRAY_INITIALIZED) == 0 {
            return Err(CpfcPolaritonConverterError::InvalidLifecycleOrder {
                required: FLAG_CPFC_CONVERTER_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(CpfcPolaritonConverterError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_converter_channels {
            return Err(CpfcPolaritonConverterError::MismatchedEntryCount {
                calibration_count: self.evaluated_converter_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_eff = 0u64;
        let mut sum_noise = 0u64;
        let mut sum_fid = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.conversion_efficiency_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.added_noise_quanta_milli.to_le_bytes());
            buf[12..16].copy_from_slice(&t.quantum_state_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_eff += t.conversion_efficiency_permille as u64;
            sum_noise += t.added_noise_quanta_milli as u64;
            sum_fid += t.quantum_state_fidelity_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_eff = (sum_eff / n) as u32;
        let avg_noise = (sum_noise / n) as u32;
        let avg_fid = (sum_fid / n) as u32;

        self.mean_conversion_efficiency_permille = avg_eff.clamp(
            MIN_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE,
            MAX_CPFC_BIDIRECTIONAL_CONVERSION_EFFICIENCY_PERMILLE,
        );
        self.mean_added_noise_quanta_milli = avg_noise.clamp(
            MIN_CPFC_ADDED_NOISE_QUANTA_MILLI,
            MAX_CPFC_ADDED_NOISE_QUANTA_MILLI,
        );
        self.mean_quantum_state_fidelity_permille =
            avg_fid.clamp(MIN_CPFC_FIDELITY_PERMILLE, MAX_CPFC_FIDELITY_PERMILLE);

        let digest = blake3_hash(&telem_bytes);
        self.polariton_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_CPFC_POLARITON_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (CpfcDescriptor, [u8; CPFC_POLARITON_CONVERTER_WIRE_LEN]),
        CpfcPolaritonConverterError,
    > {
        if self.lifecycle_flags & FLAG_CPFC_POLARITON_TELEMETRY_RESOLVED == 0 {
            return Err(CpfcPolaritonConverterError::InvalidLifecycleOrder {
                required: FLAG_CPFC_POLARITON_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(CpfcPolaritonConverterError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_CPFC_LATENCY_NS {
            return Err(CpfcPolaritonConverterError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_CPFC_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_CPFC_STATE_LATCHED | FLAG_CPFC_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.converter_array_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.polariton_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = CpfcDescriptor {
            magic: CPFC_POLARITON_CONVERTER_MAGIC,
            version: CPFC_POLARITON_CONVERTER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_converter_channels_count: self.evaluated_converter_channels,
            mean_conversion_efficiency_permille: self.mean_conversion_efficiency_permille,
            mean_added_noise_quanta_milli: self.mean_added_noise_quanta_milli,
            mean_optomechanical_cooperativity_scaled: self.mean_optomechanical_cooperativity_scaled,
            mean_optomechanical_bandwidth_khz: self.mean_optomechanical_bandwidth_khz,
            mean_polariton_lifetime_ns: self.mean_polariton_lifetime_ns,
            mean_quantum_state_fidelity_permille: self.mean_quantum_state_fidelity_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            converter_array_merkle_root: self.converter_array_merkle_root,
            polariton_telemetry_digest: self.polariton_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mac = desc.compute_mac(&self.auth_key);
        desc.keyed_blake3_mac = mac;
        self.current_epoch = next_epoch;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Executes full end-to-end 3-step lifecycle.
    pub fn execute_full_cpfc_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[CpfcConverterCalibrationEntry],
        telemetry: &[CpfcPolaritonTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (CpfcDescriptor, [u8; CPFC_POLARITON_CONVERTER_WIRE_LEN]),
        CpfcPolaritonConverterError,
    > {
        let t0 = Instant::now();
        self.initialize_polariton_converter_and_cavities(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.transduce_phonon_polariton_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 227 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage227_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<CpfcDescriptor>(),
            CPFC_POLARITON_CONVERTER_WIRE_LEN,
            "CPFC wire descriptor must be strictly 240 bytes"
        );
    }

    #[test]
    fn test_stage227_merkle_root_single_and_odd() {
        let c1 = CpfcConverterCalibrationEntry {
            channel_id: 1,
            microwave_freq_mhz: 5_200,
            optical_wavelength_nm_scaled: 1_550_100,
            cooperativity_scaled: 250,
        };
        let r1 = compute_cpfc_converter_merkle_root(&[c1]);
        assert_ne!(r1, [0u8; 32]);

        let c2 = CpfcConverterCalibrationEntry {
            channel_id: 2,
            microwave_freq_mhz: 5_400,
            optical_wavelength_nm_scaled: 1_550_200,
            cooperativity_scaled: 300,
        };
        let c3 = CpfcConverterCalibrationEntry {
            channel_id: 3,
            microwave_freq_mhz: 5_600,
            optical_wavelength_nm_scaled: 1_550_300,
            cooperativity_scaled: 350,
        };
        let r3 = compute_cpfc_converter_merkle_root(&[c1, c2, c3]);
        assert_ne!(r3, [0u8; 32]);
        assert_ne!(r1, r3);
    }

    #[test]
    fn test_stage227_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = CpfcPolaritonConverterEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            CpfcConverterCalibrationEntry {
                channel_id: 1,
                microwave_freq_mhz: 5_000,
                optical_wavelength_nm_scaled: 1_550_000,
                cooperativity_scaled: 200,
            },
            CpfcConverterCalibrationEntry {
                channel_id: 2,
                microwave_freq_mhz: 5_500,
                optical_wavelength_nm_scaled: 1_550_500,
                cooperativity_scaled: 250,
            },
        ];

        let telemetry = vec![
            CpfcPolaritonTelemetryEntry {
                mode_id: 1,
                conversion_efficiency_permille: 480, // 48.0%
                added_noise_quanta_milli: 80,        // 0.080 quanta
                quantum_state_fidelity_permille: 965,
            },
            CpfcPolaritonTelemetryEntry {
                mode_id: 2,
                conversion_efficiency_permille: 520, // 52.0%
                added_noise_quanta_milli: 75,        // 0.075 quanta
                quantum_state_fidelity_permille: 975,
            },
        ];

        let tx_master = make_test_cpfc_node(0x10);
        let rx_target = make_test_cpfc_node(0x20);

        let (desc, wire) = engine
            .execute_full_cpfc_lifecycle(
                PROFILE_MICROWAVE_TO_OPTICAL_QUANTUM_TRANSLATOR,
                &calibration,
                &telemetry,
                1,
                &tx_master,
                &rx_target,
            )
            .expect("Stage 227 full lifecycle must succeed");

        assert_eq!(wire.len(), CPFC_POLARITON_CONVERTER_WIRE_LEN);
        assert_eq!(&wire[0..4], &CPFC_POLARITON_CONVERTER_MAGIC);
        assert_eq!(wire[4], CPFC_POLARITON_CONVERTER_VERSION);
        assert_eq!(wire[5], FLAG_ALL_CPFC_STAGES);

        let decoded =
            CpfcDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }
}
