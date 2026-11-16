#![forbid(unsafe_code)]
//! # Stage 223: Ultra-High-Q Mechanical Resonator Gravitational Wave & Dark Matter Phonon Sensor Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-004: Forward-Secure Tree-KES Key Evolution and Ephemeral Key Deletion
//! - ADR-011: Hybrid Logical-Physical Causal Clock (HLC) and Deterministic Timing
//! - ADR-302: Offline Signature Verification and Dual-Track Signing
//! - ADR-304: 172-Byte Witness Co-Signed State Pruning and Merkle Pinning
//! - ADR-338: Delay-Tolerant Cryptographic Custody and Disruption Invariants
//! - ADR-381: Post-Quantum Distributed Threshold FHE Decryption and Verifiable Key Generation
//! - ADR-454: Ultra-High-Q Mechanical Resonator Gravitational Wave & Dark Matter Phonon Sensor Engine (Stage 223)
//! - IETF draft-hyperii-core-protocol-03: Section 9.223 (Stage 223 Conformance Attestation)

use crate::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 223 GRDW Gravitational Dark Matter Wire Descriptor (`GRDW` in ASCII).
pub const GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC: [u8; 4] = [0x47, 0x52, 0x44, 0x57];

/// Wire protocol version for Stage 223 GRDW Engine.
pub const GRDW_GRAVITATIONAL_DARK_MATTER_VERSION: u8 = 1;

/// Exact wire length for Stage 223 Canonical Wire Descriptor (240 bytes).
pub const GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 223 BLAKE3 MAC verification.
pub const DOMAIN_GRDW_GRAVITATIONAL_DARK_MATTER_STR: &str =
    "HYPERII-V3-GRDW-GRAVITATIONAL-DARK-MATTER-V1";

/// Stage lifecycle flags.
pub const FLAG_GRDW_RESONATOR_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_GRDW_STRAIN_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_GRDW_STATE_LATCHED: u8 = 0x04;
pub const FLAG_GRDW_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_GRDW_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Cryogenic silicon bulk acoustic wave resonator profile.
pub const PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR: u16 = 1;

/// Levitated nanodiamond dark matter detector profile.
pub const PROFILE_LEVITATED_NANODIAMOND_DARK_MATTER_DETECTOR: u16 = 2;

/// Superconducting membrane gravitational antenna profile.
pub const PROFILE_SUPERCONDUCTING_MEMBRANE_GRAVITATIONAL_ANTENNA: u16 = 3;

/// Phonon-coupled axion quasiparticle search profile.
pub const PROFILE_PHONON_COUPLED_AXION_QUASIPARTICLE_SEARCH: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_GRDW_RESONATOR_MODES: u32 = 1;
pub const MAX_GRDW_RESONATOR_MODES: u32 = 2_048;

pub const MIN_GRDW_QUALITY_FACTOR_QM_MILLION: u32 = 1;
pub const MAX_GRDW_QUALITY_FACTOR_QM_MILLION: u32 = 50_000;

pub const MIN_GRDW_STRAIN_SENSITIVITY_SCALED: u32 = 1;
pub const MAX_GRDW_STRAIN_SENSITIVITY_SCALED: u32 = 100_000;

pub const MIN_GRDW_DARK_MATTER_CROSS_SECTION_SCALED: u32 = 1;
pub const MAX_GRDW_DARK_MATTER_CROSS_SECTION_SCALED: u32 = 100_000;

pub const MIN_GRDW_THERMAL_DECOHERENCE_RATE_HZ: u32 = 1;
pub const MAX_GRDW_THERMAL_DECOHERENCE_RATE_HZ: u32 = 10_000;

pub const MIN_GRDW_QUANTUM_EFFICIENCY_PERMILLE: u32 = 1;
pub const MAX_GRDW_QUANTUM_EFFICIENCY_PERMILLE: u32 = 1_000;

pub const MIN_GRDW_PHONON_UNCERTAINTY_PERMILLE: u32 = 1;
pub const MAX_GRDW_PHONON_UNCERTAINTY_PERMILLE: u32 = 1_000;

pub const MAX_GRDW_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 223 GRDW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrdwGravitationalDarkMatterError {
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
    ResonatorModesOutOfBounds {
        count: u32,
    },
    QualityFactorOutOfBounds {
        qm_million: u32,
    },
    StrainSensitivityOutOfBounds {
        sensitivity_scaled: u32,
    },
    DarkMatterCrossSectionOutOfBounds {
        cross_section_scaled: u32,
    },
    ThermalDecoherenceRateOutOfBounds {
        rate_hz: u32,
    },
    QuantumEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    PhononUncertaintyOutOfBounds {
        uncertainty_permille: u32,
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

impl fmt::Display for GrdwGravitationalDarkMatterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid GRDW magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid GRDW version: expected {expected}, got {actual}")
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
            Self::ResonatorModesOutOfBounds { count } => {
                write!(f, "Resonator modes count out of bounds: {count}")
            }
            Self::QualityFactorOutOfBounds { qm_million } => {
                write!(
                    f,
                    "Mechanical quality factor out of bounds: {qm_million} million"
                )
            }
            Self::StrainSensitivityOutOfBounds { sensitivity_scaled } => {
                write!(
                    f,
                    "Gravitational strain sensitivity out of bounds: {sensitivity_scaled}"
                )
            }
            Self::DarkMatterCrossSectionOutOfBounds {
                cross_section_scaled,
            } => {
                write!(
                    f,
                    "Dark matter phonon cross-section out of bounds: {cross_section_scaled}"
                )
            }
            Self::ThermalDecoherenceRateOutOfBounds { rate_hz } => {
                write!(f, "Thermal decoherence rate out of bounds: {rate_hz} Hz")
            }
            Self::QuantumEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Optomechanical quantum efficiency out of bounds: {efficiency_permille} permille"
                )
            }
            Self::PhononUncertaintyOutOfBounds {
                uncertainty_permille,
            } => {
                write!(
                    f,
                    "Phonon quadrature uncertainty out of bounds: {uncertainty_permille} permille"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "Execution latency budget exceeded: {actual_ns} ns > {max_allowed_ns} ns"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Master tx and target rx endpoint identities collided")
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
                write!(f, "Keyed BLAKE3 MAC verification failed on GRDW descriptor")
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Resonator calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Phonon telemetry entries list cannot be empty")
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

impl std::error::Error for GrdwGravitationalDarkMatterError {}

// ============================================================================
// STAGE 223 DATA STRUCTURES
// ============================================================================

/// Resonator calibration entry for Stage 223 GRDW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrdwResonatorCalibrationEntry {
    pub resonator_id: u32,
    pub resonance_freq_hz: u32,
    pub quality_factor_million: u32,
    pub effective_mass_picograms: u32,
}

/// Strain & dark matter phonon telemetry entry for Stage 223 GRDW Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrdwPhononTelemetryEntry {
    pub mode_id: u32,
    pub strain_spectral_density_scaled: u32,
    pub dark_matter_scattering_rate_scaled: u32,
    pub phonon_coherence_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 223 GRDW Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct GrdwDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_resonator_modes_count: u32,
    pub mean_mechanical_quality_factor_qm_million: u32,
    pub mean_gravitational_wave_strain_sensitivity_scaled_1e22: u32,
    pub mean_dark_matter_phonon_cross_section_scaled_1e40: u32,
    pub mean_thermal_decoherence_rate_hz: u32,
    pub mean_optomechanical_quantum_efficiency_permille: u32,
    pub mean_phonon_quadrature_uncertainty_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_array_merkle_root: [u8; 32],
    pub strain_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl GrdwDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN] {
        let mut bytes = [0u8; GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_resonator_modes_count.to_le_bytes());
        bytes[16..20]
            .copy_from_slice(&self.mean_mechanical_quality_factor_qm_million.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_gravitational_wave_strain_sensitivity_scaled_1e22
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(
            &self
                .mean_dark_matter_phonon_cross_section_scaled_1e40
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_thermal_decoherence_rate_hz.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_optomechanical_quantum_efficiency_permille
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(
            &self
                .mean_phonon_quadrature_uncertainty_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.resonator_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.strain_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_grdw_gravitational_dark_matter_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, GrdwGravitationalDarkMatterError> {
        if bytes.len() != GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN {
            return Err(GrdwGravitationalDarkMatterError::InvalidWireLength {
                expected: GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC {
            return Err(GrdwGravitationalDarkMatterError::InvalidMagic {
                expected: GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != GRDW_GRAVITATIONAL_DARK_MATTER_VERSION {
            return Err(GrdwGravitationalDarkMatterError::InvalidVersion {
                expected: GRDW_GRAVITATIONAL_DARK_MATTER_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(GrdwGravitationalDarkMatterError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_resonator_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_GRDW_RESONATOR_MODES..=MAX_GRDW_RESONATOR_MODES)
            .contains(&evaluated_resonator_modes_count)
        {
            return Err(
                GrdwGravitationalDarkMatterError::ResonatorModesOutOfBounds {
                    count: evaluated_resonator_modes_count,
                },
            );
        }

        let mean_mechanical_quality_factor_qm_million =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_GRDW_QUALITY_FACTOR_QM_MILLION..=MAX_GRDW_QUALITY_FACTOR_QM_MILLION)
            .contains(&mean_mechanical_quality_factor_qm_million)
        {
            return Err(GrdwGravitationalDarkMatterError::QualityFactorOutOfBounds {
                qm_million: mean_mechanical_quality_factor_qm_million,
            });
        }

        let mean_gravitational_wave_strain_sensitivity_scaled_1e22 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_GRDW_STRAIN_SENSITIVITY_SCALED..=MAX_GRDW_STRAIN_SENSITIVITY_SCALED)
            .contains(&mean_gravitational_wave_strain_sensitivity_scaled_1e22)
        {
            return Err(
                GrdwGravitationalDarkMatterError::StrainSensitivityOutOfBounds {
                    sensitivity_scaled: mean_gravitational_wave_strain_sensitivity_scaled_1e22,
                },
            );
        }

        let mean_dark_matter_phonon_cross_section_scaled_1e40 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_GRDW_DARK_MATTER_CROSS_SECTION_SCALED..=MAX_GRDW_DARK_MATTER_CROSS_SECTION_SCALED)
            .contains(&mean_dark_matter_phonon_cross_section_scaled_1e40)
        {
            return Err(
                GrdwGravitationalDarkMatterError::DarkMatterCrossSectionOutOfBounds {
                    cross_section_scaled: mean_dark_matter_phonon_cross_section_scaled_1e40,
                },
            );
        }

        let mean_thermal_decoherence_rate_hz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_GRDW_THERMAL_DECOHERENCE_RATE_HZ..=MAX_GRDW_THERMAL_DECOHERENCE_RATE_HZ)
            .contains(&mean_thermal_decoherence_rate_hz)
        {
            return Err(
                GrdwGravitationalDarkMatterError::ThermalDecoherenceRateOutOfBounds {
                    rate_hz: mean_thermal_decoherence_rate_hz,
                },
            );
        }

        let mean_optomechanical_quantum_efficiency_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_GRDW_QUANTUM_EFFICIENCY_PERMILLE..=MAX_GRDW_QUANTUM_EFFICIENCY_PERMILLE)
            .contains(&mean_optomechanical_quantum_efficiency_permille)
        {
            return Err(
                GrdwGravitationalDarkMatterError::QuantumEfficiencyOutOfBounds {
                    efficiency_permille: mean_optomechanical_quantum_efficiency_permille,
                },
            );
        }

        let mean_phonon_quadrature_uncertainty_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_GRDW_PHONON_UNCERTAINTY_PERMILLE..=MAX_GRDW_PHONON_UNCERTAINTY_PERMILLE)
            .contains(&mean_phonon_quadrature_uncertainty_permille)
        {
            return Err(
                GrdwGravitationalDarkMatterError::PhononUncertaintyOutOfBounds {
                    uncertainty_permille: mean_phonon_quadrature_uncertainty_permille,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_GRDW_LATENCY_NS {
            return Err(GrdwGravitationalDarkMatterError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_GRDW_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(GrdwGravitationalDarkMatterError::EndpointIdentityCollision);
        }

        let mut resonator_array_merkle_root = [0u8; 32];
        resonator_array_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut strain_telemetry_digest = [0u8; 32];
        strain_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_grdw_gravitational_dark_matter_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(GrdwGravitationalDarkMatterError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_resonator_modes_count,
            mean_mechanical_quality_factor_qm_million,
            mean_gravitational_wave_strain_sensitivity_scaled_1e22,
            mean_dark_matter_phonon_cross_section_scaled_1e40,
            mean_thermal_decoherence_rate_hz,
            mean_optomechanical_quantum_efficiency_permille,
            mean_phonon_quadrature_uncertainty_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            resonator_array_merkle_root,
            strain_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_grdw_gravitational_dark_matter_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_GRDW_GRAVITATIONAL_DARK_MATTER_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for resonator calibration entries using ceiling division.
pub fn compute_grdw_calibration_merkle_root(entries: &[GrdwResonatorCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.resonator_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.resonance_freq_hz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.quality_factor_million.to_le_bytes());
            buf[12..16].copy_from_slice(&e.effective_mass_picograms.to_le_bytes());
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

/// Helper function to create test node HGEI identities.
pub fn make_test_grdw_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x47;
    out[1] = 0x52;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 223 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 223 GRDW Engine.
#[derive(Debug, Clone)]
pub struct GrdwGravitationalDarkMatterEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub resonator_array_merkle_root: [u8; 32],
    pub strain_telemetry_digest: [u8; 32],
    pub mean_qm_million: u32,
    pub mean_strain_sensitivity_scaled: u32,
    pub mean_dark_matter_cross_section_scaled: u32,
    pub mean_thermal_decoherence_hz: u32,
    pub mean_quantum_efficiency_permille: u32,
    pub mean_phonon_uncertainty_permille: u32,
    pub evaluated_resonator_modes: u32,
}

impl GrdwGravitationalDarkMatterEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            resonator_array_merkle_root: [0u8; 32],
            strain_telemetry_digest: [0u8; 32],
            mean_qm_million: 0,
            mean_strain_sensitivity_scaled: 0,
            mean_dark_matter_cross_section_scaled: 0,
            mean_thermal_decoherence_hz: 0,
            mean_quantum_efficiency_permille: 0,
            mean_phonon_uncertainty_permille: 0,
            evaluated_resonator_modes: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize resonator array and calculate calibration Merkle root.
    pub fn initialize_resonator_array_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[GrdwResonatorCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], GrdwGravitationalDarkMatterError> {
        if !(PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR
            ..=PROFILE_PHONON_COUPLED_AXION_QUASIPARTICLE_SEARCH)
            .contains(&profile_id)
        {
            return Err(GrdwGravitationalDarkMatterError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(GrdwGravitationalDarkMatterError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_GRDW_RESONATOR_MODES..=MAX_GRDW_RESONATOR_MODES).contains(&count) {
            return Err(GrdwGravitationalDarkMatterError::ResonatorModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(GrdwGravitationalDarkMatterError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_resonator_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_qm: u64 = entries
            .iter()
            .map(|e| e.quality_factor_million as u64)
            .sum();
        let avg_qm = (total_qm / count as u64) as u32;

        self.mean_qm_million = avg_qm.clamp(
            MIN_GRDW_QUALITY_FACTOR_QM_MILLION,
            MAX_GRDW_QUALITY_FACTOR_QM_MILLION,
        );

        let root = compute_grdw_calibration_merkle_root(entries);
        self.resonator_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_GRDW_RESONATOR_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce strain and dark matter phonon event telemetry.
    pub fn transduce_strain_and_dark_matter_telemetry(
        &mut self,
        telemetry: &[GrdwPhononTelemetryEntry],
    ) -> Result<[u8; 32], GrdwGravitationalDarkMatterError> {
        if (self.lifecycle_flags & FLAG_GRDW_RESONATOR_ARRAY_INITIALIZED) == 0 {
            return Err(GrdwGravitationalDarkMatterError::InvalidLifecycleOrder {
                required: FLAG_GRDW_RESONATOR_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(GrdwGravitationalDarkMatterError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_resonator_modes {
            return Err(GrdwGravitationalDarkMatterError::MismatchedEntryCount {
                calibration_count: self.evaluated_resonator_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_strain = 0u64;
        let mut sum_dm = 0u64;
        let mut sum_coherence = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.strain_spectral_density_scaled.to_le_bytes());
            buf[8..12].copy_from_slice(&t.dark_matter_scattering_rate_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.phonon_coherence_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_strain += t.strain_spectral_density_scaled as u64;
            sum_dm += t.dark_matter_scattering_rate_scaled as u64;
            sum_coherence += t.phonon_coherence_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_strain = (sum_strain / n) as u32;
        let avg_dm = (sum_dm / n) as u32;
        let avg_coherence = (sum_coherence / n) as u32;

        self.mean_strain_sensitivity_scaled = avg_strain.clamp(
            MIN_GRDW_STRAIN_SENSITIVITY_SCALED,
            MAX_GRDW_STRAIN_SENSITIVITY_SCALED,
        );
        self.mean_dark_matter_cross_section_scaled = avg_dm.clamp(
            MIN_GRDW_DARK_MATTER_CROSS_SECTION_SCALED,
            MAX_GRDW_DARK_MATTER_CROSS_SECTION_SCALED,
        );

        // Thermal decoherence inversely scales with mechanical Q factor
        let decoherence = (10_000 / (self.mean_qm_million.max(1) / 10 + 1)).clamp(
            MIN_GRDW_THERMAL_DECOHERENCE_RATE_HZ,
            MAX_GRDW_THERMAL_DECOHERENCE_RATE_HZ,
        );
        self.mean_thermal_decoherence_hz = decoherence;

        let efficiency = avg_coherence.clamp(
            MIN_GRDW_QUANTUM_EFFICIENCY_PERMILLE,
            MAX_GRDW_QUANTUM_EFFICIENCY_PERMILLE,
        );
        self.mean_quantum_efficiency_permille = efficiency;

        // Sub-shot noise phonon quadrature uncertainty
        let uncertainty = (1_000 - efficiency / 5).clamp(
            MIN_GRDW_PHONON_UNCERTAINTY_PERMILLE,
            MAX_GRDW_PHONON_UNCERTAINTY_PERMILLE,
        );
        self.mean_phonon_uncertainty_permille = uncertainty;

        let digest = blake3_hash(&telem_bytes);
        self.strain_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_GRDW_STRAIN_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            GrdwDescriptor,
            [u8; GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN],
        ),
        GrdwGravitationalDarkMatterError,
    > {
        if self.lifecycle_flags & FLAG_GRDW_STRAIN_TELEMETRY_RESOLVED == 0 {
            return Err(GrdwGravitationalDarkMatterError::InvalidLifecycleOrder {
                required: FLAG_GRDW_STRAIN_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(GrdwGravitationalDarkMatterError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_GRDW_LATENCY_NS {
            return Err(GrdwGravitationalDarkMatterError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_GRDW_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_GRDW_STATE_LATCHED | FLAG_GRDW_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.resonator_array_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.strain_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = GrdwDescriptor {
            magic: GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC,
            version: GRDW_GRAVITATIONAL_DARK_MATTER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_resonator_modes_count: self.evaluated_resonator_modes,
            mean_mechanical_quality_factor_qm_million: self.mean_qm_million,
            mean_gravitational_wave_strain_sensitivity_scaled_1e22: self
                .mean_strain_sensitivity_scaled,
            mean_dark_matter_phonon_cross_section_scaled_1e40: self
                .mean_dark_matter_cross_section_scaled,
            mean_thermal_decoherence_rate_hz: self.mean_thermal_decoherence_hz,
            mean_optomechanical_quantum_efficiency_permille: self.mean_quantum_efficiency_permille,
            mean_phonon_quadrature_uncertainty_permille: self.mean_phonon_uncertainty_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            resonator_array_merkle_root: self.resonator_array_merkle_root,
            strain_telemetry_digest: self.strain_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_grdw_lifecycle(
        &mut self,
        profile_id: u16,
        calibration_entries: &[GrdwResonatorCalibrationEntry],
        telemetry_entries: &[GrdwPhononTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            GrdwDescriptor,
            [u8; GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN],
        ),
        GrdwGravitationalDarkMatterError,
    > {
        let t0 = Instant::now();
        self.initialize_resonator_array_and_calibration(
            profile_id,
            calibration_entries,
            tx_master,
            rx_target,
        )?;
        self.transduce_strain_and_dark_matter_telemetry(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_GRDW_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage223_grdw_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<GrdwDescriptor>(),
            GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN,
            "GrdwDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_grdw_node(1);
        let target = make_test_grdw_node(2);

        let mut engine = GrdwGravitationalDarkMatterEngine::new(0).with_auth_key(auth_key);
        let calibrations: Vec<GrdwResonatorCalibrationEntry> = (0..16)
            .map(|i| GrdwResonatorCalibrationEntry {
                resonator_id: i as u32,
                resonance_freq_hz: 5_000 + ((i % 10) as u32) * 200,
                quality_factor_million: 1_000 + ((i % 12) as u32) * 100,
                effective_mass_picograms: 50 + ((i % 8) as u32) * 5,
            })
            .collect();

        let telemetry: Vec<GrdwPhononTelemetryEntry> = (0..16)
            .map(|i| GrdwPhononTelemetryEntry {
                mode_id: i as u32,
                strain_spectral_density_scaled: 100 + ((i % 10) as u32) * 10,
                dark_matter_scattering_rate_scaled: 50 + ((i % 15) as u32) * 5,
                phonon_coherence_permille: 980 + ((i % 12) as u32),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_grdw_lifecycle(
                PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
                &calibrations,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), GRDW_GRAVITATIONAL_DARK_MATTER_WIRE_LEN);
        assert_eq!(&wire[0..4], &GRDW_GRAVITATIONAL_DARK_MATTER_MAGIC);
        assert_eq!(wire[4], GRDW_GRAVITATIONAL_DARK_MATTER_VERSION);
        assert_eq!(wire[5], FLAG_ALL_GRDW_STAGES);

        let decoded =
            GrdwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage223_grdw_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_grdw_node(10);
        let target = make_test_grdw_node(20);

        let mut engine = GrdwGravitationalDarkMatterEngine::new(5).with_auth_key(auth_key);
        let calibrations = vec![GrdwResonatorCalibrationEntry {
            resonator_id: 1,
            resonance_freq_hz: 5_000,
            quality_factor_million: 1_200,
            effective_mass_picograms: 50,
        }];
        let telemetry = vec![GrdwPhononTelemetryEntry {
            mode_id: 1,
            strain_spectral_density_scaled: 100,
            dark_matter_scattering_rate_scaled: 50,
            phonon_coherence_permille: 985,
        }];

        let (_desc, mut wire) = engine
            .execute_full_grdw_lifecycle(
                PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
                &calibrations,
                &telemetry,
                6,
                &master,
                &target,
            )
            .unwrap();

        // Mutate single bit in payload
        wire[20] ^= 0x01;
        assert_eq!(
            GrdwDescriptor::from_wire_bytes(&wire, &auth_key),
            Err(GrdwGravitationalDarkMatterError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage223_grdw_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_grdw_node(3);
        let target = make_test_grdw_node(4);

        let mut engine = GrdwGravitationalDarkMatterEngine::new(100).with_auth_key(auth_key);
        let calibrations = vec![GrdwResonatorCalibrationEntry {
            resonator_id: 1,
            resonance_freq_hz: 5_000,
            quality_factor_million: 1_200,
            effective_mass_picograms: 50,
        }];
        let telemetry = vec![GrdwPhononTelemetryEntry {
            mode_id: 1,
            strain_spectral_density_scaled: 100,
            dark_matter_scattering_rate_scaled: 50,
            phonon_coherence_permille: 985,
        }];

        let result = engine.execute_full_grdw_lifecycle(
            PROFILE_CRYOGENIC_SILICON_BULK_ACOUSTIC_RESONATOR,
            &calibrations,
            &telemetry,
            100, // Non-monotonic epoch!
            &master,
            &target,
        );

        assert_eq!(
            result.err(),
            Some(GrdwGravitationalDarkMatterError::NonMonotonicEpoch {
                current_epoch: 100,
                offered_epoch: 100,
            })
        );
    }
}
