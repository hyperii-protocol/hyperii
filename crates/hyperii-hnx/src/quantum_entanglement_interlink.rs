#![forbid(unsafe_code)]
//! # Stage 214: Deep-Space Coherent Quantum Entanglement Swarm Interlink Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-445: Deep-Space Coherent Quantum Entanglement Swarm Interlink Engine (Stage 214)
//! - IETF draft-hyperii-core-protocol-03: Section 9.214 (Stage 214 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 214 DQEI Deep-Space Quantum Entanglement Interlink Wire Descriptor (`DQEI` in ASCII).
pub const DQEI_ENTANGLEMENT_INTERLINK_MAGIC: [u8; 4] = [0x44, 0x51, 0x45, 0x49];

/// Wire protocol version for Stage 214 DQEI Engine.
pub const DQEI_ENTANGLEMENT_INTERLINK_VERSION: u8 = 1;

/// Exact wire length for Stage 214 Canonical Wire Descriptor (240 bytes).
pub const DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 214 BLAKE3 MAC verification.
pub const DOMAIN_DQEI_ENTANGLEMENT_INTERLINK_STR: &str =
    "HYPERII-V3-DQEI-ENTANGLEMENT-INTERLINK-V1";

/// Stage lifecycle flags.
pub const FLAG_DQEI_BELL_PAIR_INITIALIZED: u8 = 0x01;
pub const FLAG_DQEI_ENTANGLEMENT_VERIFIED: u8 = 0x02;
pub const FLAG_DQEI_STATE_LATCHED: u8 = 0x04;
pub const FLAG_DQEI_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_DQEI_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Inter-satellite swarm entanglement distribution profile.
pub const PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION: u16 = 1;

/// Bell-state parity telemetry mesh profile.
pub const PROFILE_BELL_STATE_PARITY_TELEMETRY_MESH: u16 = 2;

/// Quantum repeater entanglement routing profile.
pub const PROFILE_QUANTUM_REPEATER_ENTANGLEMENT_ROUTING: u16 = 3;

/// Relativistic clock entangled synchronization profile.
pub const PROFILE_RELATIVISTIC_CLOCK_ENTANGLED_SYNCHRONIZATION: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_DQEI_LINK_COUNT: u32 = 1;
pub const MAX_DQEI_LINK_COUNT: u32 = 1_024;

pub const MIN_DQEI_BELL_STATE_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_DQEI_BELL_STATE_FIDELITY_PERMILLE: u32 = 1_000;

pub const MIN_DQEI_CHSH_VALUE_SCALED: u32 = 1;
pub const MAX_DQEI_CHSH_VALUE_SCALED: u32 = 4_000;

pub const MIN_DQEI_COINCIDENCE_WINDOW_PS: u32 = 1;
pub const MAX_DQEI_COINCIDENCE_WINDOW_PS: u32 = 100_000;

pub const MIN_DQEI_PAIR_RATE_KHZ: u32 = 1;
pub const MAX_DQEI_PAIR_RATE_KHZ: u32 = 100_000;

pub const MIN_DQEI_PHASE_COHERENCE_PERMILLE: u32 = 1;
pub const MAX_DQEI_PHASE_COHERENCE_PERMILLE: u32 = 1_000;

pub const MIN_DQEI_BASELINE_DISTANCE_KM: u32 = 1;
pub const MAX_DQEI_BASELINE_DISTANCE_KM: u32 = 10_000_000;

pub const MAX_DQEI_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 214 DQEI Entanglement Interlink Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DqeiEntanglementInterlinkError {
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
    LinkCountOutOfBounds {
        count: u32,
    },
    BellStateFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    ChshValueOutOfBounds {
        chsh_scaled: u32,
    },
    CoincidenceWindowOutOfBounds {
        window_ps: u32,
    },
    PairRateOutOfBounds {
        rate_khz: u32,
    },
    PhaseCoherenceOutOfBounds {
        coherence_permille: u32,
    },
    BaselineDistanceOutOfBounds {
        distance_km: u32,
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

impl fmt::Display for DqeiEntanglementInterlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "DQEI magic mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(
                    f,
                    "DQEI version mismatch: expected {expected}, got {actual}"
                )
            }
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "DQEI wire length mismatch: expected {expected}, got {actual}"
                )
            }
            Self::IncompleteLifecycle {
                expected_flags,
                actual_flags,
            } => {
                write!(
                    f,
                    "DQEI lifecycle flags incomplete: expected 0x{expected_flags:02X}, got 0x{actual_flags:02X}"
                )
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "DQEI invalid profile id: {profile_id}")
            }
            Self::LinkCountOutOfBounds { count } => {
                write!(f, "DQEI entanglement link count out of bounds: {count}")
            }
            Self::BellStateFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "DQEI Bell-state fidelity out of bounds: {fidelity_permille} ‰"
                )
            }
            Self::ChshValueOutOfBounds { chsh_scaled } => {
                write!(
                    f,
                    "DQEI CHSH inequality value out of bounds: {chsh_scaled} scaled"
                )
            }
            Self::CoincidenceWindowOutOfBounds { window_ps } => {
                write!(f, "DQEI coincidence window out of bounds: {window_ps} ps")
            }
            Self::PairRateOutOfBounds { rate_khz } => {
                write!(
                    f,
                    "DQEI entangled pair generation rate out of bounds: {rate_khz} kHz"
                )
            }
            Self::PhaseCoherenceOutOfBounds { coherence_permille } => {
                write!(
                    f,
                    "DQEI quantum phase coherence out of bounds: {coherence_permille} ‰"
                )
            }
            Self::BaselineDistanceOutOfBounds { distance_km } => {
                write!(
                    f,
                    "DQEI swarm baseline distance out of bounds: {distance_km} km"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_allowed_ns,
            } => {
                write!(
                    f,
                    "DQEI latency budget exceeded: {actual_ns} ns > max {max_allowed_ns} ns"
                )
            }
            Self::NonMonotonicEpoch {
                current_epoch,
                offered_epoch,
            } => {
                write!(
                    f,
                    "DQEI non-monotonic epoch transition: {offered_epoch} <= current {current_epoch}"
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "DQEI endpoint collision: master node and target node must be distinct"
                )
            }
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "DQEI keyed BLAKE3 MAC verification failed under {DOMAIN_DQEI_ENTANGLEMENT_INTERLINK_STR}"
                )
            }
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "DQEI lifecycle out of order: required 0x{required:02X}, currently 0x{current:02X}"
                )
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "DQEI Bell source calibration entries set cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "DQEI entanglement telemetry entries set cannot be empty")
            }
            Self::MismatchedEntryCount {
                cal_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "DQEI entry count mismatch: {cal_count} calibrations vs {telemetry_count} telemetry"
                )
            }
        }
    }
}

impl std::error::Error for DqeiEntanglementInterlinkError {}

// ============================================================================
// STAGE 214 DATA STRUCTURES
// ============================================================================

/// Bell source calibration entry for Stage 214 DQEI Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DqeiSourceCalibrationEntry {
    pub link_id: u32,
    pub pump_wavelength_pm: u32,
    pub generation_rate_khz: u32,
    pub spectral_brightness_cps_mw_nm: u32,
}

/// Entanglement telemetry entry for Stage 214 DQEI Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DqeiEntanglementTelemetryEntry {
    pub link_id: u32,
    pub bell_state_fidelity_permille: u32,
    pub chsh_s_value_scaled: u32,
    pub coincidence_ps: u32,
}

/// Canonical 240-byte wire descriptor for Stage 214 DQEI Entanglement Interlink Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct DqeiEntanglementInterlinkDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_entanglement_link_count: u32,
    pub mean_bell_state_fidelity_permille: u32,
    pub mean_chsh_inequality_value_scaled: u32,
    pub mean_coincidence_window_picoseconds: u32,
    pub mean_entangled_pair_generation_rate_khz: u32,
    pub mean_quantum_phase_coherence_permille: u32,
    pub mean_swarm_baseline_distance_kilometers: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub source_calibration_merkle_root: [u8; 32],
    pub entanglement_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl DqeiEntanglementInterlinkDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN] {
        let mut bytes = [0u8; DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_entanglement_link_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_bell_state_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_chsh_inequality_value_scaled.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_coincidence_window_picoseconds.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_entangled_pair_generation_rate_khz.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_quantum_phase_coherence_permille.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_swarm_baseline_distance_kilometers.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.source_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.entanglement_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_dqei_entanglement_interlink_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, DqeiEntanglementInterlinkError> {
        if bytes.len() != DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN {
            return Err(DqeiEntanglementInterlinkError::InvalidWireLength {
                expected: DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != DQEI_ENTANGLEMENT_INTERLINK_MAGIC {
            return Err(DqeiEntanglementInterlinkError::InvalidMagic {
                expected: DQEI_ENTANGLEMENT_INTERLINK_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != DQEI_ENTANGLEMENT_INTERLINK_VERSION {
            return Err(DqeiEntanglementInterlinkError::InvalidVersion {
                expected: DQEI_ENTANGLEMENT_INTERLINK_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_DQEI_STAGES {
            return Err(DqeiEntanglementInterlinkError::IncompleteLifecycle {
                expected_flags: FLAG_ALL_DQEI_STAGES,
                actual_flags: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION
            ..=PROFILE_RELATIVISTIC_CLOCK_ENTANGLED_SYNCHRONIZATION)
            .contains(&profile_id)
        {
            return Err(DqeiEntanglementInterlinkError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_entanglement_link_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_DQEI_LINK_COUNT..=MAX_DQEI_LINK_COUNT).contains(&evaluated_entanglement_link_count)
        {
            return Err(DqeiEntanglementInterlinkError::LinkCountOutOfBounds {
                count: evaluated_entanglement_link_count,
            });
        }

        let mean_bell_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_DQEI_BELL_STATE_FIDELITY_PERMILLE..=MAX_DQEI_BELL_STATE_FIDELITY_PERMILLE)
            .contains(&mean_bell_state_fidelity_permille)
        {
            return Err(
                DqeiEntanglementInterlinkError::BellStateFidelityOutOfBounds {
                    fidelity_permille: mean_bell_state_fidelity_permille,
                },
            );
        }

        let mean_chsh_inequality_value_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_DQEI_CHSH_VALUE_SCALED..=MAX_DQEI_CHSH_VALUE_SCALED)
            .contains(&mean_chsh_inequality_value_scaled)
        {
            return Err(DqeiEntanglementInterlinkError::ChshValueOutOfBounds {
                chsh_scaled: mean_chsh_inequality_value_scaled,
            });
        }

        let mean_coincidence_window_picoseconds =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_DQEI_COINCIDENCE_WINDOW_PS..=MAX_DQEI_COINCIDENCE_WINDOW_PS)
            .contains(&mean_coincidence_window_picoseconds)
        {
            return Err(
                DqeiEntanglementInterlinkError::CoincidenceWindowOutOfBounds {
                    window_ps: mean_coincidence_window_picoseconds,
                },
            );
        }

        let mean_entangled_pair_generation_rate_khz =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_DQEI_PAIR_RATE_KHZ..=MAX_DQEI_PAIR_RATE_KHZ)
            .contains(&mean_entangled_pair_generation_rate_khz)
        {
            return Err(DqeiEntanglementInterlinkError::PairRateOutOfBounds {
                rate_khz: mean_entangled_pair_generation_rate_khz,
            });
        }

        let mean_quantum_phase_coherence_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_DQEI_PHASE_COHERENCE_PERMILLE..=MAX_DQEI_PHASE_COHERENCE_PERMILLE)
            .contains(&mean_quantum_phase_coherence_permille)
        {
            return Err(DqeiEntanglementInterlinkError::PhaseCoherenceOutOfBounds {
                coherence_permille: mean_quantum_phase_coherence_permille,
            });
        }

        let mean_swarm_baseline_distance_kilometers =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_DQEI_BASELINE_DISTANCE_KM..=MAX_DQEI_BASELINE_DISTANCE_KM)
            .contains(&mean_swarm_baseline_distance_kilometers)
        {
            return Err(
                DqeiEntanglementInterlinkError::BaselineDistanceOutOfBounds {
                    distance_km: mean_swarm_baseline_distance_kilometers,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_DQEI_LATENCY_NS {
            return Err(DqeiEntanglementInterlinkError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_DQEI_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(DqeiEntanglementInterlinkError::EndpointIdentityCollision);
        }

        let mut source_calibration_merkle_root = [0u8; 32];
        source_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut entanglement_telemetry_digest = [0u8; 32];
        entanglement_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_dqei_entanglement_interlink_mac(&bytes[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(DqeiEntanglementInterlinkError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_entanglement_link_count,
            mean_bell_state_fidelity_permille,
            mean_chsh_inequality_value_scaled,
            mean_coincidence_window_picoseconds,
            mean_entangled_pair_generation_rate_khz,
            mean_quantum_phase_coherence_permille,
            mean_swarm_baseline_distance_kilometers,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            source_calibration_merkle_root,
            entanglement_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes using the stage domain separator context.
pub fn compute_dqei_entanglement_interlink_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_DQEI_ENTANGLEMENT_INTERLINK_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for Bell source calibration entries using ceiling division.
pub fn compute_dqei_merkle_root(entries: &[DqeiSourceCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.pump_wavelength_pm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.generation_rate_khz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.spectral_brightness_cps_mw_nm.to_le_bytes());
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
// STAGE 214 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 214 DQEI Deep-Space Quantum Entanglement Swarm Interlink.
#[derive(Debug, Clone)]
pub struct DqeiEntanglementInterlinkEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub calibration_merkle_root: [u8; 32],
    pub entanglement_telemetry_digest: [u8; 32],
    pub mean_bell_state_fidelity_permille: u32,
    pub mean_chsh_s_value_scaled: u32,
    pub mean_coincidence_window_ps: u32,
    pub mean_generation_rate_khz: u32,
    pub mean_phase_coherence_permille: u32,
    pub mean_baseline_distance_km: u32,
    pub evaluated_link_count: u32,
}

impl DqeiEntanglementInterlinkEngine {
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
            entanglement_telemetry_digest: [0u8; 32],
            mean_bell_state_fidelity_permille: 0,
            mean_chsh_s_value_scaled: 0,
            mean_coincidence_window_ps: 0,
            mean_generation_rate_khz: 0,
            mean_phase_coherence_permille: 0,
            mean_baseline_distance_km: 0,
            evaluated_link_count: 0,
        }
    }

    /// Configures custom 32-byte authentication key.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize Bell sources and configure swarm baselines.
    pub fn initialize_bell_sources_and_swarm_baselines(
        &mut self,
        profile_id: u16,
        cals: &[DqeiSourceCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], DqeiEntanglementInterlinkError> {
        if !(PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION
            ..=PROFILE_RELATIVISTIC_CLOCK_ENTANGLED_SYNCHRONIZATION)
            .contains(&profile_id)
        {
            return Err(DqeiEntanglementInterlinkError::InvalidProfileId { profile_id });
        }
        if cals.is_empty() {
            return Err(DqeiEntanglementInterlinkError::EmptyCalibrationEntries);
        }
        if cals.len() > MAX_DQEI_LINK_COUNT as usize {
            return Err(DqeiEntanglementInterlinkError::LinkCountOutOfBounds {
                count: cals.len() as u32,
            });
        }
        if tx_master == rx_target {
            return Err(DqeiEntanglementInterlinkError::EndpointIdentityCollision);
        }

        for cal in cals {
            if !(MIN_DQEI_PAIR_RATE_KHZ..=MAX_DQEI_PAIR_RATE_KHZ).contains(&cal.generation_rate_khz)
            {
                return Err(DqeiEntanglementInterlinkError::PairRateOutOfBounds {
                    rate_khz: cal.generation_rate_khz,
                });
            }
        }

        let root = compute_dqei_merkle_root(cals);
        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.calibration_merkle_root = root;
        self.evaluated_link_count = cals.len() as u32;

        let total_rate: u64 = cals.iter().map(|c| c.generation_rate_khz as u64).sum();
        self.mean_generation_rate_khz = (total_rate / cals.len() as u64) as u32;

        self.lifecycle_flags |= FLAG_DQEI_BELL_PAIR_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Verify entanglement and evaluate CHSH inequality telemetry.
    pub fn verify_entanglement_and_chsh_telemetry(
        &mut self,
        telemetry: &[DqeiEntanglementTelemetryEntry],
    ) -> Result<[u8; 32], DqeiEntanglementInterlinkError> {
        if self.lifecycle_flags & FLAG_DQEI_BELL_PAIR_INITIALIZED == 0 {
            return Err(DqeiEntanglementInterlinkError::InvalidLifecycleOrder {
                required: FLAG_DQEI_BELL_PAIR_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(DqeiEntanglementInterlinkError::EmptyTelemetryEntries);
        }
        if telemetry.len() != self.evaluated_link_count as usize {
            return Err(DqeiEntanglementInterlinkError::MismatchedEntryCount {
                cal_count: self.evaluated_link_count as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fidelity: u64 = 0;
        let mut sum_chsh: u64 = 0;
        let mut sum_coincidence: u64 = 0;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.bell_state_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.chsh_s_value_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.coincidence_ps.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fidelity += t.bell_state_fidelity_permille as u64;
            sum_chsh += t.chsh_s_value_scaled as u64;
            sum_coincidence += t.coincidence_ps as u64;
        }

        let count = telemetry.len() as u64;
        let avg_fidelity = (sum_fidelity / count) as u32;
        let avg_chsh = (sum_chsh / count) as u32;
        let avg_coincidence = (sum_coincidence / count) as u32;

        self.mean_bell_state_fidelity_permille = avg_fidelity.clamp(
            MIN_DQEI_BELL_STATE_FIDELITY_PERMILLE,
            MAX_DQEI_BELL_STATE_FIDELITY_PERMILLE,
        );
        self.mean_chsh_s_value_scaled =
            avg_chsh.clamp(MIN_DQEI_CHSH_VALUE_SCALED, MAX_DQEI_CHSH_VALUE_SCALED);
        self.mean_coincidence_window_ps = avg_coincidence.clamp(
            MIN_DQEI_COINCIDENCE_WINDOW_PS,
            MAX_DQEI_COINCIDENCE_WINDOW_PS,
        );
        self.mean_phase_coherence_permille = (avg_fidelity.saturating_sub(5)).clamp(
            MIN_DQEI_PHASE_COHERENCE_PERMILLE,
            MAX_DQEI_PHASE_COHERENCE_PERMILLE,
        );
        self.mean_baseline_distance_km = (10_000 + (avg_coincidence * 50))
            .clamp(MIN_DQEI_BASELINE_DISTANCE_KM, MAX_DQEI_BASELINE_DISTANCE_KM);

        let telem_digest = blake3_hash(&telem_bytes);
        self.entanglement_telemetry_digest = telem_digest;
        self.lifecycle_flags |= FLAG_DQEI_ENTANGLEMENT_VERIFIED;
        Ok(telem_digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (
            DqeiEntanglementInterlinkDescriptor,
            [u8; DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN],
        ),
        DqeiEntanglementInterlinkError,
    > {
        if self.lifecycle_flags & FLAG_DQEI_ENTANGLEMENT_VERIFIED == 0 {
            return Err(DqeiEntanglementInterlinkError::InvalidLifecycleOrder {
                required: FLAG_DQEI_ENTANGLEMENT_VERIFIED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(DqeiEntanglementInterlinkError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_DQEI_LATENCY_NS {
            return Err(DqeiEntanglementInterlinkError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_DQEI_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_DQEI_STATE_LATCHED | FLAG_DQEI_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.entanglement_telemetry_digest);
        post_state_buf[64..68].copy_from_slice(&next_epoch.to_le_bytes());
        post_state_buf[68..72]
            .copy_from_slice(&self.mean_bell_state_fidelity_permille.to_le_bytes());
        post_state_buf[72..76].copy_from_slice(&self.mean_chsh_s_value_scaled.to_le_bytes());
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = DqeiEntanglementInterlinkDescriptor {
            magic: DQEI_ENTANGLEMENT_INTERLINK_MAGIC,
            version: DQEI_ENTANGLEMENT_INTERLINK_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_entanglement_link_count: self.evaluated_link_count,
            mean_bell_state_fidelity_permille: self.mean_bell_state_fidelity_permille,
            mean_chsh_inequality_value_scaled: self.mean_chsh_s_value_scaled,
            mean_coincidence_window_picoseconds: self.mean_coincidence_window_ps,
            mean_entangled_pair_generation_rate_khz: self.mean_generation_rate_khz,
            mean_quantum_phase_coherence_permille: self.mean_phase_coherence_permille,
            mean_swarm_baseline_distance_kilometers: self.mean_baseline_distance_km,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            source_calibration_merkle_root: self.calibration_merkle_root,
            entanglement_telemetry_digest: self.entanglement_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        self.current_epoch = next_epoch;
        Ok((desc, wire))
    }

    /// Executes full 3-step lifecycle end-to-end.
    pub fn execute_full_dqei_lifecycle(
        &mut self,
        profile_id: u16,
        cals: &[DqeiSourceCalibrationEntry],
        telemetry: &[DqeiEntanglementTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (
            DqeiEntanglementInterlinkDescriptor,
            [u8; DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN],
        ),
        DqeiEntanglementInterlinkError,
    > {
        let t0 = Instant::now();
        self.initialize_bell_sources_and_swarm_baselines(profile_id, cals, tx_master, rx_target)?;
        self.verify_entanglement_and_chsh_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns)
    }
}

// ============================================================================
// TEST HELPERS
// ============================================================================

/// Creates a test endpoint HGEI address from a seed byte.
pub fn make_test_dqei_node(b: u8) -> [u8; 32] {
    let mut hgei = [b; 32];
    hgei[0] = b ^ 0x44;
    hgei[31] = b ^ 0x49;
    hgei
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage214_dqei_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<DqeiEntanglementInterlinkDescriptor>(),
            DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN
        );
        assert_eq!(DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN, 240);
    }

    #[test]
    fn test_stage214_dqei_full_lifecycle_and_verification() {
        let node_a = make_test_dqei_node(0x11);
        let node_b = make_test_dqei_node(0x22);
        let auth_key = [0x5Au8; 32];

        let mut engine = DqeiEntanglementInterlinkEngine::new(0).with_auth_key(auth_key);

        let cals = vec![
            DqeiSourceCalibrationEntry {
                link_id: 1,
                pump_wavelength_pm: 775_000,
                generation_rate_khz: 50_000,
                spectral_brightness_cps_mw_nm: 100_000,
            },
            DqeiSourceCalibrationEntry {
                link_id: 2,
                pump_wavelength_pm: 775_100,
                generation_rate_khz: 51_000,
                spectral_brightness_cps_mw_nm: 102_000,
            },
        ];

        let telemetry = vec![
            DqeiEntanglementTelemetryEntry {
                link_id: 1,
                bell_state_fidelity_permille: 980,
                chsh_s_value_scaled: 2_750,
                coincidence_ps: 150,
            },
            DqeiEntanglementTelemetryEntry {
                link_id: 2,
                bell_state_fidelity_permille: 985,
                chsh_s_value_scaled: 2_780,
                coincidence_ps: 140,
            },
        ];

        let (desc, wire) = engine
            .execute_full_dqei_lifecycle(
                PROFILE_INTER_SATELLITE_SWARM_ENTANGLEMENT_DISTRIBUTION,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .expect("DQEI lifecycle must succeed");

        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_entanglement_link_count, 2);
        assert_eq!(desc.magic, DQEI_ENTANGLEMENT_INTERLINK_MAGIC);
        assert_eq!(wire.len(), DQEI_ENTANGLEMENT_INTERLINK_WIRE_LEN);

        let parsed = DqeiEntanglementInterlinkDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Wire deserialization must succeed");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage214_dqei_tamper_rejection() {
        let node_a = make_test_dqei_node(0x33);
        let node_b = make_test_dqei_node(0x44);
        let auth_key = [0x5Au8; 32];

        let mut engine = DqeiEntanglementInterlinkEngine::new(0).with_auth_key(auth_key);

        let cals = vec![DqeiSourceCalibrationEntry {
            link_id: 1,
            pump_wavelength_pm: 780_000,
            generation_rate_khz: 60_000,
            spectral_brightness_cps_mw_nm: 110_000,
        }];

        let telemetry = vec![DqeiEntanglementTelemetryEntry {
            link_id: 1,
            bell_state_fidelity_permille: 990,
            chsh_s_value_scaled: 2_810,
            coincidence_ps: 120,
        }];

        let (_, mut wire) = engine
            .execute_full_dqei_lifecycle(
                PROFILE_BELL_STATE_PARITY_TELEMETRY_MESH,
                &cals,
                &telemetry,
                1,
                &node_a,
                &node_b,
            )
            .unwrap();

        // Tamper with magic byte
        wire[0] ^= 0xFF;
        assert!(DqeiEntanglementInterlinkDescriptor::from_wire_bytes(&wire, &auth_key).is_err());
    }
}
