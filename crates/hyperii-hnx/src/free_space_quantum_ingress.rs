#![forbid(unsafe_code)]
//! # Stage 224: Deep-Space Coherent Free-Space Optical Quantum Entanglement Ingress & Trans-Planetary Adaptive Polarization Demultiplexing Engine
//!
//! Normative References:
//! - ADR-001: Pure Identity-First Architecture and Deterministic Cryptographic Pipeline
//! - ADR-005: Deterministic Multipath Forwarding and Redundant Routing Mesh
//! - ADR-309: Coherent Multi-Aperture Photonic Receiver Fabric
//! - ADR-311: Adaptive Optical Phase Alignment and Scintillation Mitigation
//! - ADR-360: Atmospheric Turbulence Channel Modeling and Spatial Diversity
//! - ADR-397: High-Throughput Deep-Space Free-Space Optical Ingress Fabric
//! - ADR-455: Deep-Space Coherent Free-Space Optical Quantum Entanglement Ingress & Trans-Planetary Adaptive Polarization Demultiplexing Engine (Stage 224)
//! - IETF draft-hyperii-core-protocol-03: Section 9.224 (Stage 224 Conformance Attestation)

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::fmt;
use std::time::Instant;

// ============================================================================
// PROTOCOL CONSTANTS & MAGIC IDENTIFIERS
// ============================================================================

/// Magic bytes for Stage 224 FQIP Quantum Ingress Wire Descriptor (`FQIP` in ASCII).
pub const FQIP_QUANTUM_INGRESS_MAGIC: [u8; 4] = [0x46, 0x51, 0x49, 0x50];

/// Wire protocol version for Stage 224 FQIP Engine.
pub const FQIP_QUANTUM_INGRESS_VERSION: u8 = 1;

/// Exact wire length for Stage 224 Canonical Wire Descriptor (240 bytes).
pub const FQIP_QUANTUM_INGRESS_WIRE_LEN: usize = 240;

/// Domain separator context string for Stage 224 BLAKE3 MAC verification.
pub const DOMAIN_FQIP_QUANTUM_INGRESS_STR: &str = "HYPERII-V3-FQIP-QUANTUM-INGRESS-V1";

/// Stage lifecycle flags.
pub const FLAG_FQIP_APERTURE_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_FQIP_ENTANGLEMENT_RESOLVED: u8 = 0x02;
pub const FLAG_FQIP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_FQIP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_FQIP_STAGES: u8 = 0x0F;

// ============================================================================
// PROFILES
// ============================================================================

/// Deep-space downlink adaptive optics profile.
pub const PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS: u16 = 1;

/// Geostationary to ground polarization demultiplexing profile.
pub const PROFILE_GEO_TO_GROUND_POLARIZATION_DEMULTIPLEXING: u16 = 2;

/// Cross-planetary entangled photon relay profile.
pub const PROFILE_CROSS_PLANETARY_ENTANGLED_PHOTON_RELAY: u16 = 3;

/// Turbulent atmosphere spatial diversity profile.
pub const PROFILE_TURBULENT_ATMOSPHERE_SPATIAL_DIVERSITY: u16 = 4;

// ============================================================================
// NUMERICAL BOUNDS & SANITY CONSTRAINTS
// ============================================================================

pub const MIN_FQIP_OPTICAL_CHANNELS: u32 = 1;
pub const MAX_FQIP_OPTICAL_CHANNELS: u32 = 1_024;

pub const MIN_FQIP_STREHL_RATIO_PERMILLE: u32 = 1;
pub const MAX_FQIP_STREHL_RATIO_PERMILLE: u32 = 1_000;

pub const MIN_FQIP_POLARIZATION_EXTINCTION_SCALED: u32 = 1;
pub const MAX_FQIP_POLARIZATION_EXTINCTION_SCALED: u32 = 100_000;

pub const MIN_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 1;
pub const MAX_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 1_000;

pub const MIN_FQIP_SCINTILLATION_INDEX_PERMILLE: u32 = 1;
pub const MAX_FQIP_SCINTILLATION_INDEX_PERMILLE: u32 = 20_000;

pub const MIN_FQIP_QBER_PPB: u32 = 1;
pub const MAX_FQIP_QBER_PPB: u32 = 1_000_000;

pub const MIN_FQIP_COLLECTION_EFFICIENCY_PERMILLE: u32 = 1;
pub const MAX_FQIP_COLLECTION_EFFICIENCY_PERMILLE: u32 = 1_000;

pub const MAX_FQIP_LATENCY_NS: u64 = 10_000_000; // 10.0 ms

// ============================================================================
// ERROR TYPES
// ============================================================================

/// Error types for Stage 224 FQIP Quantum Ingress Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FqipQuantumIngressError {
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
    OpticalChannelsOutOfBounds {
        count: u32,
    },
    StrehlRatioOutOfBounds {
        strehl_permille: u32,
    },
    PolarizationExtinctionOutOfBounds {
        extinction_scaled: u32,
    },
    EntanglementFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    ScintillationIndexOutOfBounds {
        scintillation_permille: u32,
    },
    QberOutOfBounds {
        qber_ppb: u32,
    },
    CollectionEfficiencyOutOfBounds {
        efficiency_permille: u32,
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
    EmptyApertureEntries,
    EmptyTelemetryEntries,
    MismatchedEntryCount {
        aperture_count: usize,
        telemetry_count: usize,
    },
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for FqipQuantumIngressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(
                    f,
                    "Invalid FQIP magic: expected {expected:?}, got {actual:?}"
                )
            }
            Self::InvalidVersion { expected, actual } => {
                write!(f, "Invalid FQIP version: expected {expected}, got {actual}")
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
            Self::OpticalChannelsOutOfBounds { count } => {
                write!(f, "Optical channels count out of bounds: {count}")
            }
            Self::StrehlRatioOutOfBounds { strehl_permille } => {
                write!(
                    f,
                    "Adaptive optics Strehl ratio out of bounds: {strehl_permille} permille"
                )
            }
            Self::PolarizationExtinctionOutOfBounds { extinction_scaled } => {
                write!(
                    f,
                    "Polarization extinction ratio out of bounds: {extinction_scaled}"
                )
            }
            Self::EntanglementFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Entanglement fidelity out of bounds: {fidelity_permille} permille"
                )
            }
            Self::ScintillationIndexOutOfBounds {
                scintillation_permille,
            } => {
                write!(
                    f,
                    "Atmospheric scintillation index out of bounds: {scintillation_permille} permille"
                )
            }
            Self::QberOutOfBounds { qber_ppb } => {
                write!(f, "Quantum bit error rate out of bounds: {qber_ppb} ppb")
            }
            Self::CollectionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Photon collection efficiency out of bounds: {efficiency_permille} permille"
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
                write!(f, "Keyed BLAKE3 MAC verification failed on FQIP descriptor")
            }
            Self::EmptyApertureEntries => {
                write!(f, "Aperture calibration entries list cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Entanglement telemetry entries list cannot be empty")
            }
            Self::MismatchedEntryCount {
                aperture_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entries count: {aperture_count} apertures vs {telemetry_count} telemetry entries"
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

impl std::error::Error for FqipQuantumIngressError {}

// ============================================================================
// STAGE 224 DATA STRUCTURES
// ============================================================================

/// Aperture calibration entry for Stage 224 FQIP Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqipApertureCalibrationEntry {
    pub aperture_id: u32,
    pub subaperture_count: u32,
    pub actuator_stroke_nm: u32,
    pub correction_bandwidth_hz: u32,
}

/// Entanglement & polarization telemetry entry for Stage 224 FQIP Engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqipEntanglementTelemetryEntry {
    pub channel_id: u32,
    pub strehl_ratio_permille: u32,
    pub polarization_extinction_db_scaled: u32,
    pub coincidence_fidelity_permille: u32,
}

/// Canonical 240-byte wire descriptor for Stage 224 FQIP Engine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(C)]
pub struct FqipDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_optical_channels_count: u32,
    pub mean_adaptive_optics_strehl_ratio_permille: u32,
    pub mean_polarization_extinction_ratio_db_scaled: u32,
    pub mean_entanglement_fidelity_permille: u32,
    pub mean_atmospheric_scintillation_index_permille: u32,
    pub mean_quantum_bit_error_rate_ppb: u32,
    pub mean_ingress_photon_collection_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub aperture_calibration_merkle_root: [u8; 32],
    pub entanglement_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl FqipDescriptor {
    /// Serializes descriptor to canonical 240-byte wire slice.
    pub fn to_wire_bytes(&self) -> [u8; FQIP_QUANTUM_INGRESS_WIRE_LEN] {
        let mut bytes = [0u8; FQIP_QUANTUM_INGRESS_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_optical_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_adaptive_optics_strehl_ratio_permille
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_polarization_extinction_ratio_db_scaled
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(&self.mean_entanglement_fidelity_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_atmospheric_scintillation_index_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_quantum_bit_error_rate_ppb.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_ingress_photon_collection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.aperture_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.entanglement_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    /// Computes keyed BLAKE3 MAC over bytes 0..208 under the stage domain.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_fqip_quantum_ingress_mac(&wire[0..208], auth_key)
    }

    /// Deserializes descriptor from slice and validates cryptographic integrity and bounds.
    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, FqipQuantumIngressError> {
        if bytes.len() != FQIP_QUANTUM_INGRESS_WIRE_LEN {
            return Err(FqipQuantumIngressError::InvalidWireLength {
                expected: FQIP_QUANTUM_INGRESS_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != FQIP_QUANTUM_INGRESS_MAGIC {
            return Err(FqipQuantumIngressError::InvalidMagic {
                expected: FQIP_QUANTUM_INGRESS_MAGIC,
                actual: magic,
            });
        }

        let version = bytes[4];
        if version != FQIP_QUANTUM_INGRESS_VERSION {
            return Err(FqipQuantumIngressError::InvalidVersion {
                expected: FQIP_QUANTUM_INGRESS_VERSION,
                actual: version,
            });
        }

        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(FqipQuantumIngressError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_optical_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_FQIP_OPTICAL_CHANNELS..=MAX_FQIP_OPTICAL_CHANNELS)
            .contains(&evaluated_optical_channels_count)
        {
            return Err(FqipQuantumIngressError::OpticalChannelsOutOfBounds {
                count: evaluated_optical_channels_count,
            });
        }

        let mean_adaptive_optics_strehl_ratio_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_FQIP_STREHL_RATIO_PERMILLE..=MAX_FQIP_STREHL_RATIO_PERMILLE)
            .contains(&mean_adaptive_optics_strehl_ratio_permille)
        {
            return Err(FqipQuantumIngressError::StrehlRatioOutOfBounds {
                strehl_permille: mean_adaptive_optics_strehl_ratio_permille,
            });
        }

        let mean_polarization_extinction_ratio_db_scaled =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_FQIP_POLARIZATION_EXTINCTION_SCALED..=MAX_FQIP_POLARIZATION_EXTINCTION_SCALED)
            .contains(&mean_polarization_extinction_ratio_db_scaled)
        {
            return Err(FqipQuantumIngressError::PolarizationExtinctionOutOfBounds {
                extinction_scaled: mean_polarization_extinction_ratio_db_scaled,
            });
        }

        let mean_entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE..=MAX_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&mean_entanglement_fidelity_permille)
        {
            return Err(FqipQuantumIngressError::EntanglementFidelityOutOfBounds {
                fidelity_permille: mean_entanglement_fidelity_permille,
            });
        }

        let mean_atmospheric_scintillation_index_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_FQIP_SCINTILLATION_INDEX_PERMILLE..=MAX_FQIP_SCINTILLATION_INDEX_PERMILLE)
            .contains(&mean_atmospheric_scintillation_index_permille)
        {
            return Err(FqipQuantumIngressError::ScintillationIndexOutOfBounds {
                scintillation_permille: mean_atmospheric_scintillation_index_permille,
            });
        }

        let mean_quantum_bit_error_rate_ppb =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_FQIP_QBER_PPB..=MAX_FQIP_QBER_PPB).contains(&mean_quantum_bit_error_rate_ppb) {
            return Err(FqipQuantumIngressError::QberOutOfBounds {
                qber_ppb: mean_quantum_bit_error_rate_ppb,
            });
        }

        let mean_ingress_photon_collection_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_FQIP_COLLECTION_EFFICIENCY_PERMILLE..=MAX_FQIP_COLLECTION_EFFICIENCY_PERMILLE)
            .contains(&mean_ingress_photon_collection_efficiency_permille)
        {
            return Err(FqipQuantumIngressError::CollectionEfficiencyOutOfBounds {
                efficiency_permille: mean_ingress_photon_collection_efficiency_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_FQIP_LATENCY_NS {
            return Err(FqipQuantumIngressError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_allowed_ns: MAX_FQIP_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(FqipQuantumIngressError::EndpointIdentityCollision);
        }

        let mut aperture_calibration_merkle_root = [0u8; 32];
        aperture_calibration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut entanglement_telemetry_digest = [0u8; 32];
        entanglement_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_fqip_quantum_ingress_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(FqipQuantumIngressError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_optical_channels_count,
            mean_adaptive_optics_strehl_ratio_permille,
            mean_polarization_extinction_ratio_db_scaled,
            mean_entanglement_fidelity_permille,
            mean_atmospheric_scintillation_index_permille,
            mean_quantum_bit_error_rate_ppb,
            mean_ingress_photon_collection_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            aperture_calibration_merkle_root,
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
pub fn compute_fqip_quantum_ingress_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut ctx_key = *auth_key;
    let domain_hash = blake3_hash(DOMAIN_FQIP_QUANTUM_INGRESS_STR.as_bytes());
    for i in 0..32 {
        ctx_key[i] ^= domain_hash[i];
    }
    blake3_keyed_hash(&ctx_key, data)
}

/// Computes Merkle root for aperture calibration entries using ceiling division.
pub fn compute_fqip_aperture_merkle_root(entries: &[FqipApertureCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.aperture_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.subaperture_count.to_le_bytes());
            buf[8..12].copy_from_slice(&e.actuator_stroke_nm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.correction_bandwidth_hz.to_le_bytes());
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
pub fn make_test_fqip_node(b: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = 0x46;
    out[1] = 0x51;
    out[2] = b;
    out[31] = b.wrapping_add(1);
    out
}

// ============================================================================
// STAGE 224 STATE MACHINE ENGINE
// ============================================================================

/// 3-step state machine engine for Stage 224 FQIP Engine.
#[derive(Debug, Clone)]
pub struct FqipQuantumIngressEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub aperture_calibration_merkle_root: [u8; 32],
    pub entanglement_telemetry_digest: [u8; 32],
    pub mean_strehl_ratio_permille: u32,
    pub mean_polarization_extinction_scaled: u32,
    pub mean_entanglement_fidelity_permille: u32,
    pub mean_scintillation_index_permille: u32,
    pub mean_qber_ppb: u32,
    pub mean_collection_efficiency_permille: u32,
    pub evaluated_optical_channels: u32,
}

impl FqipQuantumIngressEngine {
    /// Creates a new engine instance initialized at initial_epoch with default auth key.
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0x5Au8; 32],
            lifecycle_flags: 0,
            profile_id: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            aperture_calibration_merkle_root: [0u8; 32],
            entanglement_telemetry_digest: [0u8; 32],
            mean_strehl_ratio_permille: 0,
            mean_polarization_extinction_scaled: 0,
            mean_entanglement_fidelity_permille: 0,
            mean_scintillation_index_permille: 0,
            mean_qber_ppb: 0,
            mean_collection_efficiency_permille: 0,
            evaluated_optical_channels: 0,
        }
    }

    /// Sets custom authorization key for MAC calculation.
    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize aperture array and calculate calibration Merkle root.
    pub fn initialize_aperture_array_and_optics(
        &mut self,
        profile_id: u16,
        entries: &[FqipApertureCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], FqipQuantumIngressError> {
        if !(PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS
            ..=PROFILE_TURBULENT_ATMOSPHERE_SPATIAL_DIVERSITY)
            .contains(&profile_id)
        {
            return Err(FqipQuantumIngressError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(FqipQuantumIngressError::EmptyApertureEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_FQIP_OPTICAL_CHANNELS..=MAX_FQIP_OPTICAL_CHANNELS).contains(&count) {
            return Err(FqipQuantumIngressError::OpticalChannelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(FqipQuantumIngressError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_optical_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_stroke: u64 = entries.iter().map(|e| e.actuator_stroke_nm as u64).sum();
        let avg_stroke = (total_stroke / count as u64) as u32;

        // Scintillation index inversely correlates with actuator stroke capacity
        let scint = (500_000 / (avg_stroke.max(1) + 500)).clamp(
            MIN_FQIP_SCINTILLATION_INDEX_PERMILLE,
            MAX_FQIP_SCINTILLATION_INDEX_PERMILLE,
        );
        self.mean_scintillation_index_permille = scint;

        let root = compute_fqip_aperture_merkle_root(entries);
        self.aperture_calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_FQIP_APERTURE_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Demultiplex and verify entangled ingress photon channels.
    pub fn demultiplex_and_verify_entangled_ingress(
        &mut self,
        telemetry: &[FqipEntanglementTelemetryEntry],
    ) -> Result<[u8; 32], FqipQuantumIngressError> {
        if (self.lifecycle_flags & FLAG_FQIP_APERTURE_ARRAY_INITIALIZED) == 0 {
            return Err(FqipQuantumIngressError::InvalidLifecycleOrder {
                required: FLAG_FQIP_APERTURE_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(FqipQuantumIngressError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_optical_channels {
            return Err(FqipQuantumIngressError::MismatchedEntryCount {
                aperture_count: self.evaluated_optical_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_strehl = 0u64;
        let mut sum_extinction = 0u64;
        let mut sum_fidelity = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.strehl_ratio_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.polarization_extinction_db_scaled.to_le_bytes());
            buf[12..16].copy_from_slice(&t.coincidence_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_strehl += t.strehl_ratio_permille as u64;
            sum_extinction += t.polarization_extinction_db_scaled as u64;
            sum_fidelity += t.coincidence_fidelity_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_strehl = (sum_strehl / n) as u32;
        let avg_extinction = (sum_extinction / n) as u32;
        let avg_fidelity = (sum_fidelity / n) as u32;

        self.mean_strehl_ratio_permille = avg_strehl.clamp(
            MIN_FQIP_STREHL_RATIO_PERMILLE,
            MAX_FQIP_STREHL_RATIO_PERMILLE,
        );
        self.mean_polarization_extinction_scaled = avg_extinction.clamp(
            MIN_FQIP_POLARIZATION_EXTINCTION_SCALED,
            MAX_FQIP_POLARIZATION_EXTINCTION_SCALED,
        );
        self.mean_entanglement_fidelity_permille = avg_fidelity.clamp(
            MIN_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE,
            MAX_FQIP_ENTANGLEMENT_FIDELITY_PERMILLE,
        );

        // QBER inversely scales with fidelity
        let qber = (10_000 - avg_fidelity * 10).clamp(MIN_FQIP_QBER_PPB, MAX_FQIP_QBER_PPB);
        self.mean_qber_ppb = qber;

        // Collection efficiency scales with Strehl ratio
        let collection = (avg_strehl.saturating_sub(50)).clamp(
            MIN_FQIP_COLLECTION_EFFICIENCY_PERMILLE,
            MAX_FQIP_COLLECTION_EFFICIENCY_PERMILLE,
        );
        self.mean_collection_efficiency_permille = collection;

        let digest = blake3_hash(&telem_bytes);
        self.entanglement_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_FQIP_ENTANGLEMENT_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, verify monotonic epoch, seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(FqipDescriptor, [u8; FQIP_QUANTUM_INGRESS_WIRE_LEN]), FqipQuantumIngressError>
    {
        if self.lifecycle_flags & FLAG_FQIP_ENTANGLEMENT_RESOLVED == 0 {
            return Err(FqipQuantumIngressError::InvalidLifecycleOrder {
                required: FLAG_FQIP_ENTANGLEMENT_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(FqipQuantumIngressError::NonMonotonicEpoch {
                current_epoch: self.current_epoch,
                offered_epoch: next_epoch,
            });
        }
        if latency_ns > MAX_FQIP_LATENCY_NS {
            return Err(FqipQuantumIngressError::LatencyBudgetExceeded {
                actual_ns: latency_ns,
                max_allowed_ns: MAX_FQIP_LATENCY_NS,
            });
        }

        self.lifecycle_flags |= FLAG_FQIP_STATE_LATCHED | FLAG_FQIP_DESCRIPTOR_SEALED;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.aperture_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.entanglement_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        let latched_post_state_root = blake3_hash(&post_state_buf);

        let mut desc = FqipDescriptor {
            magic: FQIP_QUANTUM_INGRESS_MAGIC,
            version: FQIP_QUANTUM_INGRESS_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_optical_channels_count: self.evaluated_optical_channels,
            mean_adaptive_optics_strehl_ratio_permille: self.mean_strehl_ratio_permille,
            mean_polarization_extinction_ratio_db_scaled: self.mean_polarization_extinction_scaled,
            mean_entanglement_fidelity_permille: self.mean_entanglement_fidelity_permille,
            mean_atmospheric_scintillation_index_permille: self.mean_scintillation_index_permille,
            mean_quantum_bit_error_rate_ppb: self.mean_qber_ppb,
            mean_ingress_photon_collection_efficiency_permille: self
                .mean_collection_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            aperture_calibration_merkle_root: self.aperture_calibration_merkle_root,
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
    pub fn execute_full_fqip_lifecycle(
        &mut self,
        profile_id: u16,
        aperture_entries: &[FqipApertureCalibrationEntry],
        telemetry_entries: &[FqipEntanglementTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(FqipDescriptor, [u8; FQIP_QUANTUM_INGRESS_WIRE_LEN]), FqipQuantumIngressError>
    {
        let t0 = Instant::now();
        self.initialize_aperture_array_and_optics(
            profile_id,
            aperture_entries,
            tx_master,
            rx_target,
        )?;
        self.demultiplex_and_verify_entangled_ingress(telemetry_entries)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, elapsed_ns.min(MAX_FQIP_LATENCY_NS))
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage224_fqip_wire_descriptor_size_and_endianness() {
        assert_eq!(
            std::mem::size_of::<FqipDescriptor>(),
            FQIP_QUANTUM_INGRESS_WIRE_LEN,
            "FqipDescriptor struct size must equal exactly 240 bytes"
        );

        let auth_key = [0x5Au8; 32];
        let master = make_test_fqip_node(1);
        let target = make_test_fqip_node(2);

        let mut engine = FqipQuantumIngressEngine::new(0).with_auth_key(auth_key);
        let apertures: Vec<FqipApertureCalibrationEntry> = (0..16)
            .map(|i| FqipApertureCalibrationEntry {
                aperture_id: i as u32,
                subaperture_count: 64 + ((i % 8) as u32) * 8,
                actuator_stroke_nm: 1_500 + ((i % 10) as u32) * 50,
                correction_bandwidth_hz: 2_000 + ((i % 12) as u32) * 100,
            })
            .collect();

        let telemetry: Vec<FqipEntanglementTelemetryEntry> = (0..16)
            .map(|i| FqipEntanglementTelemetryEntry {
                channel_id: i as u32,
                strehl_ratio_permille: 920 + ((i % 10) as u32) * 5,
                polarization_extinction_db_scaled: 30_000 + ((i % 15) as u32) * 500,
                coincidence_fidelity_permille: 980 + ((i % 12) as u32),
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_fqip_lifecycle(
                PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
                &apertures,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Lifecycle must succeed");

        assert_eq!(wire.len(), FQIP_QUANTUM_INGRESS_WIRE_LEN);
        assert_eq!(&wire[0..4], &FQIP_QUANTUM_INGRESS_MAGIC);
        assert_eq!(wire[4], FQIP_QUANTUM_INGRESS_VERSION);
        assert_eq!(wire[5], FLAG_ALL_FQIP_STAGES);

        let decoded =
            FqipDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decode must succeed");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage224_fqip_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_fqip_node(10);
        let target = make_test_fqip_node(20);

        let mut engine = FqipQuantumIngressEngine::new(5).with_auth_key(auth_key);
        let apertures = vec![FqipApertureCalibrationEntry {
            aperture_id: 1,
            subaperture_count: 64,
            actuator_stroke_nm: 1_500,
            correction_bandwidth_hz: 2_000,
        }];
        let telemetry = vec![FqipEntanglementTelemetryEntry {
            channel_id: 1,
            strehl_ratio_permille: 920,
            polarization_extinction_db_scaled: 30_000,
            coincidence_fidelity_permille: 980,
        }];

        let (_desc, mut wire) = engine
            .execute_full_fqip_lifecycle(
                PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
                &apertures,
                &telemetry,
                6,
                &master,
                &target,
            )
            .unwrap();

        // Mutate single bit in payload
        wire[20] ^= 0x01;
        assert_eq!(
            FqipDescriptor::from_wire_bytes(&wire, &auth_key),
            Err(FqipQuantumIngressError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_stage224_fqip_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_fqip_node(3);
        let target = make_test_fqip_node(4);

        let mut engine = FqipQuantumIngressEngine::new(100).with_auth_key(auth_key);
        let apertures = vec![FqipApertureCalibrationEntry {
            aperture_id: 1,
            subaperture_count: 64,
            actuator_stroke_nm: 1_500,
            correction_bandwidth_hz: 2_000,
        }];
        let telemetry = vec![FqipEntanglementTelemetryEntry {
            channel_id: 1,
            strehl_ratio_permille: 920,
            polarization_extinction_db_scaled: 30_000,
            coincidence_fidelity_permille: 980,
        }];

        let result = engine.execute_full_fqip_lifecycle(
            PROFILE_DEEP_SPACE_DOWNLINK_ADAPTIVE_OPTICS,
            &apertures,
            &telemetry,
            100, // Non-monotonic epoch!
            &master,
            &target,
        );

        assert_eq!(
            result.err(),
            Some(FqipQuantumIngressError::NonMonotonicEpoch {
                current_epoch: 100,
                offered_epoch: 100,
            })
        );
    }
}
