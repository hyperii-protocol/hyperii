#![forbid(unsafe_code)]
//! # Stage 213: Superconducting Fluxonium Qubit Millimeter-Wave Dispersive Readout Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-444: Superconducting Fluxonium Qubit Millimeter-Wave Dispersive Readout Engine (Stage 213)
//! - IETF draft-hyperii-core-protocol-03: Section 9.213 (Stage 213 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 213 SFMD Fluxonium Dispersive Readout Wire Descriptor (`SFMD` in ASCII).
pub const SFMD_FLUXONIUM_READOUT_MAGIC: [u8; 4] = [0x53, 0x46, 0x4D, 0x44];

/// Wire protocol version for Stage 213 SFMD Engine.
pub const SFMD_FLUXONIUM_READOUT_VERSION: u8 = 1;

/// Exact wire length for Stage 213 Canonical Wire Descriptor (240 bytes).
pub const SFMD_FLUXONIUM_READOUT_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 213 BLAKE3 MAC verification.
pub const DOMAIN_SFMD_FLUXONIUM_READOUT_STR: &str = "HYPERII-V3-SFMD-FLUXONIUM-READOUT-V1";

/// Stage lifecycle flags.
pub const FLAG_SFMD_RESONATOR_BIASED: u8 = 0x01;
pub const FLAG_SFMD_DISPERSIVE_DEMODULATED: u8 = 0x02;
pub const FLAG_SFMD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SFMD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SFMD_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Dispersive cavity frequency shift readout profile.
pub const PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT: u16 = 1;

/// Millimeter-wave heterodyne readout profile.
pub const PROFILE_MILLIMETER_WAVE_HETERODYNE_READOUT: u16 = 2;

/// Quasiparticle parity tunneling detection profile.
pub const PROFILE_QUASIPARTICLE_PARITY_TUNNELING_DETECTION: u16 = 3;

/// Quantum non-demolition (QND) measurement profile.
pub const PROFILE_QUANTUM_NON_DEMOLITION_MEASUREMENT: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_SFMD_QUBIT_COUNT: u32 = 1;
pub const MAX_SFMD_QUBIT_COUNT: u32 = 2_048;

pub const MIN_SFMD_DISPERSIVE_SHIFT_MHZ: u32 = 1;
pub const MAX_SFMD_DISPERSIVE_SHIFT_MHZ: u32 = 50_000;

pub const MIN_SFMD_CAVITY_FREQ_GHZ_SCALED: u32 = 1_000; // 1.000 GHz
pub const MAX_SFMD_CAVITY_FREQ_GHZ_SCALED: u32 = 300_000; // 300.000 GHz

pub const MIN_SFMD_PARITY_LIFETIME_US: u32 = 1;
pub const MAX_SFMD_PARITY_LIFETIME_US: u32 = 100_000;

pub const MIN_SFMD_READOUT_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_SFMD_READOUT_FIDELITY_PERMILLE: u32 = 1_000;

pub const MIN_SFMD_DEMODULATION_SNR_MDB: u32 = 1;
pub const MAX_SFMD_DEMODULATION_SNR_MDB: u32 = 50_000;

pub const MIN_SFMD_MEASUREMENT_DURATION_NS: u32 = 10;
pub const MAX_SFMD_MEASUREMENT_DURATION_NS: u32 = 10_000_000;

pub const MAX_SFMD_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 213 SFMD Fluxonium Dispersive Readout Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SfmdFluxoniumReadoutError {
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
    QubitCountOutOfBounds {
        count: u32,
    },
    DispersiveShiftOutOfBounds {
        shift_mhz: u32,
    },
    CavityFrequencyOutOfBounds {
        freq_scaled: u32,
    },
    ParityLifetimeOutOfBounds {
        lifetime_us: u32,
    },
    ReadoutFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    DemodulationSnrOutOfBounds {
        snr_mdb: u32,
    },
    MeasurementDurationOutOfBounds {
        duration_ns: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_allowed_ns: u64,
    },
    NonMonotonicEpoch {
        current_epoch: u32,
        offered_epoch: u32,
    },
    EndpointIdentityCollision,
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        cal_count: usize,
        telemetry_count: usize,
    },
}

impl fmt::Display for SfmdFluxoniumReadoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "SFMD magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "SFMD version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "SFMD wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "SFMD lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "SFMD invalid profile id: {profile_id}")
            }
            Self::QubitCountOutOfBounds { count } => {
                write!(f, "SFMD qubit count out of bounds: {count}")
            }
            Self::DispersiveShiftOutOfBounds { shift_mhz } => {
                write!(f, "SFMD dispersive shift out of bounds: {shift_mhz} MHz")
            }
            Self::CavityFrequencyOutOfBounds { freq_scaled } => {
                write!(
                    f,
                    "SFMD cavity frequency out of bounds: {freq_scaled} GHz (scaled)"
                )
            }
            Self::ParityLifetimeOutOfBounds { lifetime_us } => {
                write!(
                    f,
                    "SFMD quasiparticle parity lifetime out of bounds: {lifetime_us} µs"
                )
            }
            Self::ReadoutFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "SFMD readout fidelity out of bounds: {fidelity_permille} ‰"
                )
            }
            Self::DemodulationSnrOutOfBounds { snr_mdb } => {
                write!(f, "SFMD demodulation SNR out of bounds: {snr_mdb} m-dB")
            }
            Self::MeasurementDurationOutOfBounds { duration_ns } => {
                write!(
                    f,
                    "SFMD measurement duration out of bounds: {duration_ns} ns"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "SFMD latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "SFMD non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "SFMD endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "SFMD keyed BLAKE3 MAC verification failed under {DOMAIN_SFMD_FLUXONIUM_READOUT_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "SFMD lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "SFMD cavity calibration entries set cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "SFMD readout telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "SFMD entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for SfmdFluxoniumReadoutError {}

// ============================================================================
// STAGE 213 DATA STRUCTURES
// ============================================================================

/// Cavity calibration entry for Stage 213 SFMD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfmdCavityCalibrationEntry {
    pub qubit_id: u32,
    pub cavity_bare_freq_ghz_scaled: u32,
    pub coupling_strength_g_mhz: u32,
    pub cavity_linewidth_kappa_khz: u32,
}

/// Readout telemetry entry for Stage 213 SFMD Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfmdReadoutTelemetryEntry {
    pub qubit_id: u32,
    pub measured_shift_mhz: u32,
    pub snr_mdb: u32,
    pub fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 213 SFMD Fluxonium Dispersive Readout Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct SfmdFluxoniumReadoutDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_fluxonium_qubit_count: u32,
    pub mean_dispersive_shift_chi_megahertz: u32,
    pub mean_readout_cavity_frequency_ghz_scaled: u32,
    pub mean_quasiparticle_parity_lifetime_microseconds: u32,
    pub mean_readout_fidelity_permille: u32,
    pub mean_demodulation_snr_millidb: u32,
    pub mean_measurement_duration_nanoseconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub cavity_calibration_merkle_root: [u8; 32],
    pub readout_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl SfmdFluxoniumReadoutDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; SFMD_FLUXONIUM_READOUT_WIRE_LEN] {
        let mut bytes = [0u8; SFMD_FLUXONIUM_READOUT_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_fluxonium_qubit_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_dispersive_shift_chi_megahertz.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_readout_cavity_frequency_ghz_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_quasiparticle_parity_lifetime_microseconds
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_readout_fidelity_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_demodulation_snr_millidb.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_measurement_duration_nanoseconds.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.cavity_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.readout_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_sfmd_fluxonium_readout_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, SfmdFluxoniumReadoutError> {
        if bytes.len() != SFMD_FLUXONIUM_READOUT_WIRE_LEN {
            return Err(SfmdFluxoniumReadoutError::InvalidWireLength {
                expected: SFMD_FLUXONIUM_READOUT_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SFMD_FLUXONIUM_READOUT_MAGIC {
            return Err(SfmdFluxoniumReadoutError::InvalidMagic {
                expected: SFMD_FLUXONIUM_READOUT_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != SFMD_FLUXONIUM_READOUT_VERSION {
            return Err(SfmdFluxoniumReadoutError::InvalidVersion {
                expected: SFMD_FLUXONIUM_READOUT_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SFMD_STAGES {
            return Err(SfmdFluxoniumReadoutError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_SFMD_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT
            ..=PROFILE_QUANTUM_NON_DEMOLITION_MEASUREMENT)
            .contains(&profile_id)
        {
            return Err(SfmdFluxoniumReadoutError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_fluxonium_qubit_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SFMD_QUBIT_COUNT..=MAX_SFMD_QUBIT_COUNT).contains(&evaluated_fluxonium_qubit_count)
        {
            return Err(SfmdFluxoniumReadoutError::QubitCountOutOfBounds {
                count: evaluated_fluxonium_qubit_count,
            });
        }

        let mean_dispersive_shift_chi_megahertz =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SFMD_DISPERSIVE_SHIFT_MHZ..=MAX_SFMD_DISPERSIVE_SHIFT_MHZ)
            .contains(&mean_dispersive_shift_chi_megahertz)
        {
            return Err(SfmdFluxoniumReadoutError::DispersiveShiftOutOfBounds {
                shift_mhz: mean_dispersive_shift_chi_megahertz,
            });
        }

        let mean_readout_cavity_frequency_ghz_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SFMD_CAVITY_FREQ_GHZ_SCALED..=MAX_SFMD_CAVITY_FREQ_GHZ_SCALED)
            .contains(&mean_readout_cavity_frequency_ghz_scaled)
        {
            return Err(SfmdFluxoniumReadoutError::CavityFrequencyOutOfBounds {
                freq_scaled: mean_readout_cavity_frequency_ghz_scaled,
            });
        }

        let mean_quasiparticle_parity_lifetime_microseconds =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SFMD_PARITY_LIFETIME_US..=MAX_SFMD_PARITY_LIFETIME_US)
            .contains(&mean_quasiparticle_parity_lifetime_microseconds)
        {
            return Err(SfmdFluxoniumReadoutError::ParityLifetimeOutOfBounds {
                lifetime_us: mean_quasiparticle_parity_lifetime_microseconds,
            });
        }

        let mean_readout_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SFMD_READOUT_FIDELITY_PERMILLE..=MAX_SFMD_READOUT_FIDELITY_PERMILLE)
            .contains(&mean_readout_fidelity_permille)
        {
            return Err(SfmdFluxoniumReadoutError::ReadoutFidelityOutOfBounds {
                fidelity_permille: mean_readout_fidelity_permille,
            });
        }

        let mean_demodulation_snr_millidb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SFMD_DEMODULATION_SNR_MDB..=MAX_SFMD_DEMODULATION_SNR_MDB)
            .contains(&mean_demodulation_snr_millidb)
        {
            return Err(SfmdFluxoniumReadoutError::DemodulationSnrOutOfBounds {
                snr_mdb: mean_demodulation_snr_millidb,
            });
        }

        let mean_measurement_duration_nanoseconds =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SFMD_MEASUREMENT_DURATION_NS..=MAX_SFMD_MEASUREMENT_DURATION_NS)
            .contains(&mean_measurement_duration_nanoseconds)
        {
            return Err(SfmdFluxoniumReadoutError::MeasurementDurationOutOfBounds {
                duration_ns: mean_measurement_duration_nanoseconds,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SFMD_LATENCY_NS {
            return Err(SfmdFluxoniumReadoutError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_SFMD_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(SfmdFluxoniumReadoutError::EndpointIdentityCollision);
        }

        let mut cavity_calibration_merkle_root = [0u8; 32];
        cavity_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut readout_telemetry_digest = [0u8; 32];
        readout_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_sfmd_fluxonium_readout_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(SfmdFluxoniumReadoutError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_fluxonium_qubit_count,
            mean_dispersive_shift_chi_megahertz,
            mean_readout_cavity_frequency_ghz_scaled,
            mean_quasiparticle_parity_lifetime_microseconds,
            mean_readout_fidelity_permille,
            mean_demodulation_snr_millidb,
            mean_measurement_duration_nanoseconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            cavity_calibration_merkle_root,
            readout_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_sfmd_fluxonium_readout_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_SFMD_FLUXONIUM_READOUT_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for cavity calibration entries using ceiling division.
pub fn compute_sfmd_merkle_root(entries: &[SfmdCavityCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.cavity_bare_freq_ghz_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&e.coupling_strength_g_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.cavity_linewidth_kappa_khz.to_le_bytes());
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
                concat[32..64].copy_from_slice(&chunk[0]);
                parents.push(blake3_hash(&concat));
            }
        }
        current_hashes = parents;
    }

    current_hashes[0]
}

// ============================================================================
// STAGE 213 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 213 SFMD Fluxonium Dispersive Readout.
#[derive(Debug, Clone)]
pub struct SfmdFluxoniumReadoutEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub readout_telemetry_digest: [u8; 32],
    pub mean_dispersive_shift_mhz: u32,
    pub mean_cavity_freq_ghz_scaled: u32,
    pub mean_parity_lifetime_us: u32,
    pub mean_readout_fidelity_permille: u32,
    pub mean_demodulation_snr_mdb: u32,
    pub mean_measurement_duration_ns: u32,
    pub evaluated_qubit_count: u32,
}

impl SfmdFluxoniumReadoutEngine {
    /// Creates a new engine instance initialized at epoch 0 with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            calibration_merkle_root: [0u8; 32],
            readout_telemetry_digest: [0u8; 32],
            mean_dispersive_shift_mhz: 0,
            mean_cavity_freq_ghz_scaled: 0,
            mean_parity_lifetime_us: 0,
            mean_readout_fidelity_permille: 0,
            mean_demodulation_snr_mdb: 0,
            mean_measurement_duration_ns: 0,
            evaluated_qubit_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize readout cavities and biasing.
    pub fn initialize_readout_cavities_and_biasing(
        &mut self,
        profile_id: u16,
        cals: &[SfmdCavityCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SfmdFluxoniumReadoutError> {
        if !(PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT
            ..=PROFILE_QUANTUM_NON_DEMOLITION_MEASUREMENT)
            .contains(&profile_id)
        {
            return Err(SfmdFluxoniumReadoutError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(SfmdFluxoniumReadoutError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_SFMD_QUBIT_COUNT as usize {
            return Err(SfmdFluxoniumReadoutError::QubitCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(SfmdFluxoniumReadoutError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_SFMD_CAVITY_FREQ_GHZ_SCALED..=MAX_SFMD_CAVITY_FREQ_GHZ_SCALED)
                .contains(&cal.cavity_bare_freq_ghz_scaled)
            {
                return Err(SfmdFluxoniumReadoutError::CavityFrequencyOutOfBounds {
                    freq_scaled: cal.cavity_bare_freq_ghz_scaled,
                });
            }
        }

        let root = compute_sfmd_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_qubit_count = cals.len() as u32;

        let total_freq: u64 = cals
            .iter()
            .map(|c| c.cavity_bare_freq_ghz_scaled as u64)
            .sum();
        self.mean_cavity_freq_ghz_scaled = (total_freq / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_SFMD_RESONATOR_BIASED;
        Ok(root)
    }

    /// Step 2: Demodulate millimeter-wave dispersive readout telemetry.
    pub fn demodulate_dispersive_readout(
        &mut self,
        telemetry: &[SfmdReadoutTelemetryEntry],
    ) -> Result<[u8; 32], SfmdFluxoniumReadoutError> {
        if self.lifecycle_flags & FLAG_SFMD_RESONATOR_BIASED == 0 {
            return Err(SfmdFluxoniumReadoutError::InvalidLifecycleOrder {
                required: FLAG_SFMD_RESONATOR_BIASED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SfmdFluxoniumReadoutError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_qubit_count as usize {
            return Err(SfmdFluxoniumReadoutError::MismatchedEntryCount {
                cal_count: self.evaluated_qubit_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_shift: u64 = 0;
        let mut sum_snr: u64 = 0;
        let mut sum_fidelity: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.qubit_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.measured_shift_mhz.to_le_bytes());
            buf[8..12].copy_from_slice(&t.snr_mdb.to_le_bytes());
            buf[12..16].copy_from_slice(&t.fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_shift += t.measured_shift_mhz as u64;
            sum_snr += t.snr_mdb as u64;
            sum_fidelity += t.fidelity_permille as u64;
        }

        let count = telemetry.len() as u64;
        let avg_shift = (sum_shift / count) as u32;
        let avg_snr = (sum_snr / count) as u32;
        let avg_fidelity = (sum_fidelity / count) as u32;

        self.mean_dispersive_shift_mhz =
            avg_shift.clamp(MIN_SFMD_DISPERSIVE_SHIFT_MHZ, MAX_SFMD_DISPERSIVE_SHIFT_MHZ);
        self.mean_parity_lifetime_us = (250 + (avg_fidelity / 10))
            .clamp(MIN_SFMD_PARITY_LIFETIME_US, MAX_SFMD_PARITY_LIFETIME_US);
        self.mean_readout_fidelity_permille = avg_fidelity.clamp(
            MIN_SFMD_READOUT_FIDELITY_PERMILLE,
            MAX_SFMD_READOUT_FIDELITY_PERMILLE,
        );
        self.mean_demodulation_snr_mdb =
            avg_snr.clamp(MIN_SFMD_DEMODULATION_SNR_MDB, MAX_SFMD_DEMODULATION_SNR_MDB);
        self.mean_measurement_duration_ns = (400 + (avg_shift % 200)).clamp(
            MIN_SFMD_MEASUREMENT_DURATION_NS,
            MAX_SFMD_MEASUREMENT_DURATION_NS,
        );

        let telem_digest = blake3_hash(&telem_bytes);
        self.readout_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_SFMD_DISPERSIVE_DEMODULATED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            SfmdFluxoniumReadoutDescriptor,
            [u8; SFMD_FLUXONIUM_READOUT_WIRE_LEN],
        ),
        SfmdFluxoniumReadoutError,
    > {
        if self.lifecycle_flags & FLAG_SFMD_DISPERSIVE_DEMODULATED == 0 {
            return Err(SfmdFluxoniumReadoutError::InvalidLifecycleOrder {
                required: FLAG_SFMD_DISPERSIVE_DEMODULATED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SfmdFluxoniumReadoutError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_SFMD_LATENCY_NS {
            return Err(SfmdFluxoniumReadoutError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_SFMD_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_SFMD_STATE_LATCHED | FLAG_SFMD_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.readout_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72].copy_from_slice(&self.mean_dispersive_shift_mhz.to_le_bytes());
        post_state_buf[72..76].copy_from_slice(&self.mean_readout_fidelity_permille.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = SfmdFluxoniumReadoutDescriptor {
            magic: SFMD_FLUXONIUM_READOUT_MAGIC,
            version: SFMD_FLUXONIUM_READOUT_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_fluxonium_qubit_count: self.evaluated_qubit_count,
            mean_dispersive_shift_chi_megahertz: self.mean_dispersive_shift_mhz,
            mean_readout_cavity_frequency_ghz_scaled: self.mean_cavity_freq_ghz_scaled,
            mean_quasiparticle_parity_lifetime_microseconds: self.mean_parity_lifetime_us,
            mean_readout_fidelity_permille: self.mean_readout_fidelity_permille,
            mean_demodulation_snr_millidb: self.mean_demodulation_snr_mdb,
            mean_measurement_duration_nanoseconds: self.mean_measurement_duration_ns,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            cavity_calibration_merkle_root: self.calibration_merkle_root,
            readout_telemetry_digest: self.readout_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_sfmd_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[SfmdCavityCalibrationEntry],
        telemetry: &[SfmdReadoutTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            SfmdFluxoniumReadoutDescriptor,
            [u8; SFMD_FLUXONIUM_READOUT_WIRE_LEN],
        ),
        SfmdFluxoniumReadoutError,
    > {
        let t0 = Instant::now();
        self.initialize_readout_cavities_and_biasing(profile_id, cals, tx_master, rx_target)?;
        self.demodulate_dispersive_readout(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns)
    }
}

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Creates a test endpoint HGEI address from a seed byte.
pub fn make_test_sfmd_node(b: u8) -> [u8; 32] {
    let mut hgei = [b; 32];
    hgei[0] = b ^ 0x53;
    hgei[31] = b ^ 0x35;
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage213_sfmd_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<SfmdFluxoniumReadoutDescriptor>(),
            SFMD_FLUXONIUM_READOUT_WIRE_LEN
        );
        assert_eq!(SFMD_FLUXONIUM_READOUT_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage213_sfmd_full_lifecycle_and_verification() {
        let node_a = make_test_sfmd_node(0x11);
        let node_b = make_test_sfmd_node(0x22);
        let auth_key = [0x5Au8; 32];

        let mut engine = SfmdFluxoniumReadoutEngine::new(0).with_auth_key(auth_key);

        let cals = vec![
            SfmdCavityCalibrationEntry {
                qubit_id: 1,
                cavity_bare_freq_ghz_scaled: 10_000,
                coupling_strength_g_mhz: 200,
                cavity_linewidth_kappa_khz: 500,
            },
            SfmdCavityCalibrationEntry {
                qubit_id: 2,
                cavity_bare_freq_ghz_scaled: 10_200,
                coupling_strength_g_mhz: 210,
                cavity_linewidth_kappa_khz: 520,
            },
        ];

        let telemetry = vec![
            SfmdReadoutTelemetryEntry {
                qubit_id: 1,
                measured_shift_mhz: 15,
                snr_mdb: 18_000,
                fidelity_permille: 995,
            },
            SfmdReadoutTelemetryEntry {
                qubit_id: 2,
                measured_shift_mhz: 16,
                snr_mdb: 18_200,
                fidelity_permille: 992,
            },
        ];

        let (desc, wire) = engine
            .execute_full_sfmd_lifecycle(
                PROFILE_DISPERSIVE_CAVITY_FREQUENCY_SHIFT_READOUT,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .expect("SFMD lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_fluxonium_qubit_count, 2);
        assert_eq!(desc.magic, SFMD_FLUXONIUM_READOUT_MAGIC);
        assert_eq!(wire.len(), SFMD_FLUXONIUM_READOUT_WIRE_LEN);

        let parsed = SfmdFluxoniumReadoutDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage213_sfmd_tamper_rejection() {
        let node_a = make_test_sfmd_node(0x33);
        let node_b = make_test_sfmd_node(0x44);
        let auth_key = [0x5Au8; 32];

        let mut engine = SfmdFluxoniumReadoutEngine::new(0).with_auth_key(auth_key);

        let cals = vec![SfmdCavityCalibrationEntry {
            qubit_id: 1,
            cavity_bare_freq_ghz_scaled: 12_000,
            coupling_strength_g_mhz: 250,
            cavity_linewidth_kappa_khz: 450,
        }];

        let telemetry = vec![SfmdReadoutTelemetryEntry {
            qubit_id: 1,
            measured_shift_mhz: 20,
            snr_mdb: 19_000,
            fidelity_permille: 998,
        }];

        let (_, mut wire) = engine
            .execute_full_sfmd_lifecycle(
                PROFILE_MILLIMETER_WAVE_HETERODYNE_READOUT,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .unwrap();

        // Tamper with magic byte
        wire[0] ^= 0xFF;
        assert!(SfmdFluxoniumReadoutDescriptor::from_wire_bytes(&wire, &auth_key).is_err());
    }
}
