#![forbid(unsafe_code)]
//! # Stage 248: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Capacity Entanglement Swapping & Teleportation Mesh Fabric (`HAES`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Frame Processing & Ingress Offload Validation
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: Wire Layout, Byte Packing & Alignment Invariants
//! - ADR-360: High-Capacity Free-Space Optical Transmission & Spatial Multiplexing
//! - ADR-397: Trans-Atmospheric Spiral Wavefront Correction & Adaptive Optics
//! - ADR-479: Space-Ground Continuous-Variable Entanglement Swapping Teleportation Routing Fabric (Stage 248)
//!
//! Conformance: CONF-230 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 248 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAES" (0x48, 0x41, 0x45, 0x53).
pub const HAES_SWAPPING_FABRIC_MAGIC: [u8; 4] = [0x48, 0x41, 0x45, 0x53];

/// Current Protocol Version for Stage 248.
pub const HAES_SWAPPING_FABRIC_VERSION: u8 = 1;

/// Canonical wire length for Stage 248: strictly 240 bytes.
pub const HAES_SWAPPING_FABRIC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAES_SWAPPING_FABRIC_STR: &str = "HYPERII-V3-HAES-SWAPPING-MESH-V1";

// ============================================================================
// STAGE 248 PROFILES
// ============================================================================

/// Profile 1: Space-to-Ground CV Entanglement Swapping Relay.
pub const PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY: u16 = 1;

/// Profile 2: Inter-Satellite Multi-Hop Teleportation Routing.
pub const PROFILE_INTER_SATELLITE_MULTI_HOP_TELEPORTATION_ROUTING: u16 = 2;

/// Profile 3: Atmospheric Turbulence Adaptive Swapping.
pub const PROFILE_ATMOSPHERIC_TURBULENCE_ADAPTIVE_SWAPPING: u16 = 3;

/// Profile 4: Zero-Trust Non-Local Quantum Network Fabric.
pub const PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC: u16 = 4;

// ============================================================================
// STAGE 248 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAES_SWAPPING_RELAY_INITIALIZED: u8 = 0x01;
pub const FLAG_HAES_SWAPPING_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAES_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAES_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAES_STAGES: u8 = FLAG_HAES_SWAPPING_RELAY_INITIALIZED
    | FLAG_HAES_SWAPPING_TELEMETRY_RESOLVED
    | FLAG_HAES_STATE_LATCHED
    | FLAG_HAES_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 248 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAES_SWAPPING_NODES: u32 = 1;
pub const MAX_HAES_SWAPPING_NODES: u32 = 256;
pub const MIN_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAES_CV_EXCESS_NOISE_PERMILLE: u32 = 1; // 0.001 SNU
pub const MAX_HAES_CV_EXCESS_NOISE_PERMILLE: u32 = 500; // 0.500 SNU
pub const MIN_HAES_CLASSICAL_RELAY_PROPAGATION_US: u32 = 10;
pub const MAX_HAES_CLASSICAL_RELAY_PROPAGATION_US: u32 = 50000;
pub const MIN_HAES_SWAPPING_RATE_KPPS: u32 = 1;
pub const MAX_HAES_SWAPPING_RATE_KPPS: u32 = 10000;
pub const MIN_HAES_MESH_AVAILABILITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAES_MESH_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAES_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single CV entanglement swapping relay node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaesSwappingNodeCalibrationEntry {
    pub node_id: u32,
    pub spatial_beam_divergence_urad: u32,
    pub carrier_optical_frequency_thz: u32,
    pub local_oscillator_power_mw_scaled_100: u32,
}

/// Telemetry entry for swapped fidelity, Bell measurement efficiency, and excess noise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaesSwappingTelemetryEntry {
    pub node_id: u32,
    pub swapped_entanglement_fidelity_permille: u32,
    pub bell_measurement_efficiency_permille: u32,
    pub cv_excess_noise_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 248 HAES Swapping Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaesDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_swapping_nodes_count: u32,
    pub mean_swapped_entanglement_fidelity_permille: u32,
    pub mean_bell_measurement_efficiency_permille: u32,
    pub mean_cv_excess_noise_permille: u32,
    pub mean_classical_relay_propagation_us: u32,
    pub mean_swapping_rate_kpps: u32,
    pub mean_mesh_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub swapping_relay_merkle_root: [u8; 32],
    pub swapping_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaesDescriptor>() == HAES_SWAPPING_FABRIC_WIRE_LEN);

impl HaesDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAES_SWAPPING_FABRIC_WIRE_LEN] {
        let mut bytes = [0u8; HAES_SWAPPING_FABRIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_swapping_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_swapped_entanglement_fidelity_permille
                .to_le_bytes(),
        );
        bytes[20..24]
            .copy_from_slice(&self.mean_bell_measurement_efficiency_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_cv_excess_noise_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_classical_relay_propagation_us.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_swapping_rate_kpps.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_mesh_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.swapping_relay_merkle_root);
        bytes[144..176].copy_from_slice(&self.swapping_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_haes_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAES_SWAPPING_FABRIC_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HaesCvEntanglementSwappingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAES_SWAPPING_FABRIC_MAGIC {
            return Err(HaesCvEntanglementSwappingError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HAES_SWAPPING_FABRIC_VERSION {
            return Err(HaesCvEntanglementSwappingError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAES_STAGES {
            return Err(HaesCvEntanglementSwappingError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY
            ..=PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC)
            .contains(&profile_id)
        {
            return Err(HaesCvEntanglementSwappingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_swapping_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAES_SWAPPING_NODES..=MAX_HAES_SWAPPING_NODES)
            .contains(&evaluated_swapping_nodes_count)
        {
            return Err(HaesCvEntanglementSwappingError::SwappingNodesOutOfBounds {
                count: evaluated_swapping_nodes_count,
            });
        }

        let mean_swapped_entanglement_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE
            ..=MAX_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE)
            .contains(&mean_swapped_entanglement_fidelity_permille)
        {
            return Err(
                HaesCvEntanglementSwappingError::SwappedFidelityOutOfBounds {
                    fidelity_permille: mean_swapped_entanglement_fidelity_permille,
                },
            );
        }

        let mean_bell_measurement_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE
            ..=MAX_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE)
            .contains(&mean_bell_measurement_efficiency_permille)
        {
            return Err(
                HaesCvEntanglementSwappingError::BellMeasurementEfficiencyOutOfBounds {
                    efficiency_permille: mean_bell_measurement_efficiency_permille,
                },
            );
        }

        let mean_cv_excess_noise_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAES_CV_EXCESS_NOISE_PERMILLE..=MAX_HAES_CV_EXCESS_NOISE_PERMILLE)
            .contains(&mean_cv_excess_noise_permille)
        {
            return Err(HaesCvEntanglementSwappingError::ExcessNoiseOutOfBounds {
                excess_noise_permille: mean_cv_excess_noise_permille,
            });
        }

        let mean_classical_relay_propagation_us =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAES_CLASSICAL_RELAY_PROPAGATION_US..=MAX_HAES_CLASSICAL_RELAY_PROPAGATION_US)
            .contains(&mean_classical_relay_propagation_us)
        {
            return Err(
                HaesCvEntanglementSwappingError::RelayPropagationOutOfBounds {
                    propagation_us: mean_classical_relay_propagation_us,
                },
            );
        }

        let mean_swapping_rate_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HAES_SWAPPING_RATE_KPPS..=MAX_HAES_SWAPPING_RATE_KPPS)
            .contains(&mean_swapping_rate_kpps)
        {
            return Err(HaesCvEntanglementSwappingError::SwappingRateOutOfBounds {
                rate_kpps: mean_swapping_rate_kpps,
            });
        }

        let mean_mesh_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HAES_MESH_AVAILABILITY_PERMILLE..=MAX_HAES_MESH_AVAILABILITY_PERMILLE)
            .contains(&mean_mesh_availability_permille)
        {
            return Err(
                HaesCvEntanglementSwappingError::MeshAvailabilityOutOfBounds {
                    availability_permille: mean_mesh_availability_permille,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAES_LATENCY_NS {
            return Err(HaesCvEntanglementSwappingError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HaesCvEntanglementSwappingError::EndpointIdentityCollision);
        }

        let mut swapping_relay_merkle_root = [0u8; 32];
        swapping_relay_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut swapping_telemetry_digest = [0u8; 32];
        swapping_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_swapping_nodes_count,
            mean_swapped_entanglement_fidelity_permille,
            mean_bell_measurement_efficiency_permille,
            mean_cv_excess_noise_permille,
            mean_classical_relay_propagation_us,
            mean_swapping_rate_kpps,
            mean_mesh_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            swapping_relay_merkle_root,
            swapping_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HaesCvEntanglementSwappingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 248 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaesCvEntanglementSwappingError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    SwappingNodesOutOfBounds {
        count: u32,
    },
    SwappedFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    BellMeasurementEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    ExcessNoiseOutOfBounds {
        excess_noise_permille: u32,
    },
    RelayPropagationOutOfBounds {
        propagation_us: u32,
    },
    SwappingRateOutOfBounds {
        rate_kpps: u32,
    },
    MeshAvailabilityOutOfBounds {
        availability_permille: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for HaesCvEntanglementSwappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HAES magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HAES version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HAES flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAES profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Swapping node calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Swapping telemetry entries cannot be empty")
            }
            Self::SwappingNodesOutOfBounds { count } => {
                write!(f, "Swapping node count out of bounds: {}", count)
            }
            Self::SwappedFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Swapped entanglement fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::BellMeasurementEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Bell measurement efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::ExcessNoiseOutOfBounds {
                excess_noise_permille,
            } => {
                write!(
                    f,
                    "CV excess noise out of bounds: {} permille",
                    excess_noise_permille
                )
            }
            Self::RelayPropagationOutOfBounds { propagation_us } => {
                write!(
                    f,
                    "Classical relay propagation out of bounds: {} us",
                    propagation_us
                )
            }
            Self::SwappingRateOutOfBounds { rate_kpps } => {
                write!(f, "Swapping rate out of bounds: {} kpps", rate_kpps)
            }
            Self::MeshAvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Mesh availability out of bounds: {} permille",
                    availability_permille
                )
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Mismatched entry counts: calibration={}, telemetry={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(
                    f,
                    "Non-monotonic epoch: current={}, attempted={}",
                    current, next
                )
            }
            Self::EndpointIdentityCollision => {
                write!(
                    f,
                    "Endpoint identity collision: tx_master_hgei == rx_target_hgei"
                )
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(
                    f,
                    "Execution latency {} ns exceeds budget {} ns",
                    latency_ns, MAX_HAES_LATENCY_NS
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: requires flag 0x{:02x}, current=0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for HaesCvEntanglementSwappingError {}

// ============================================================================
// STAGE 248 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_haes_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAES_SWAPPING_FABRIC_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAES_SWAPPING_FABRIC_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_haes_merkle_root(entries: &[HaesSwappingNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.spatial_beam_divergence_urad.to_le_bytes());
            buf[8..12].copy_from_slice(&e.carrier_optical_frequency_thz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.local_oscillator_power_mw_scaled_100.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_hashes.len() > 1 {
        let mut next_hashes = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_hashes.push(blake3_hash(&combined));
            } else {
                next_hashes.push(chunk[0]);
            }
        }
        current_hashes = next_hashes;
    }

    current_hashes[0]
}

pub fn make_test_haes_node(id: u32) -> HaesSwappingNodeCalibrationEntry {
    HaesSwappingNodeCalibrationEntry {
        node_id: id,
        spatial_beam_divergence_urad: 15 + (id % 10) * 2,
        carrier_optical_frequency_thz: 193 + (id % 16),
        local_oscillator_power_mw_scaled_100: 1500 + (id % 12) * 50,
    }
}

// ============================================================================
// STAGE 248 SWAPPING FABRIC ENGINE STATE MACHINE
// ============================================================================

pub struct HaesCvEntanglementSwappingEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_swapping_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub swapping_relay_merkle_root: [u8; 32],
    pub swapping_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_swapped_entanglement_fidelity_permille: u32,
    pub mean_bell_measurement_efficiency_permille: u32,
    pub mean_cv_excess_noise_permille: u32,
    pub mean_classical_relay_propagation_us: u32,
    pub mean_swapping_rate_kpps: u32,
    pub mean_mesh_availability_permille: u32,
}

impl HaesCvEntanglementSwappingEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_swapping_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            swapping_relay_merkle_root: [0u8; 32],
            swapping_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_swapped_entanglement_fidelity_permille: 0,
            mean_bell_measurement_efficiency_permille: 0,
            mean_cv_excess_noise_permille: 0,
            mean_classical_relay_propagation_us: 0,
            mean_swapping_rate_kpps: 0,
            mean_mesh_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize swapping relay calibration, beam divergence, and optical frequency.
    pub fn initialize_swapping_relay_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HaesSwappingNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HaesCvEntanglementSwappingError> {
        if !(PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY
            ..=PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC)
            .contains(&profile_id)
        {
            return Err(HaesCvEntanglementSwappingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HaesCvEntanglementSwappingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAES_SWAPPING_NODES..=MAX_HAES_SWAPPING_NODES).contains(&count) {
            return Err(HaesCvEntanglementSwappingError::SwappingNodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HaesCvEntanglementSwappingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_swapping_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY => {
                self.mean_classical_relay_propagation_us = 120; // 120 us
                self.mean_swapping_rate_kpps = 500; // 500 kpps
                self.mean_mesh_availability_permille = 985; // 98.5%
            }
            PROFILE_INTER_SATELLITE_MULTI_HOP_TELEPORTATION_ROUTING => {
                self.mean_classical_relay_propagation_us = 45; // 45 us
                self.mean_swapping_rate_kpps = 1500; // 1500 kpps
                self.mean_mesh_availability_permille = 992; // 99.2%
            }
            PROFILE_ATMOSPHERIC_TURBULENCE_ADAPTIVE_SWAPPING => {
                self.mean_classical_relay_propagation_us = 220; // 220 us
                self.mean_swapping_rate_kpps = 350; // 350 kpps
                self.mean_mesh_availability_permille = 975; // 97.5%
            }
            PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC => {
                self.mean_classical_relay_propagation_us = 85; // 85 us
                self.mean_swapping_rate_kpps = 2500; // 2500 kpps
                self.mean_mesh_availability_permille = 996; // 99.6%
            }
            _ => {
                self.mean_classical_relay_propagation_us = 300;
                self.mean_swapping_rate_kpps = 200;
                self.mean_mesh_availability_permille = 950;
            }
        }

        let root = compute_haes_merkle_root(entries);
        self.swapping_relay_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAES_SWAPPING_RELAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce swapping telemetry, swapped fidelity, and excess noise.
    pub fn resolve_swapping_telemetry_and_measurement(
        &mut self,
        telemetry: &[HaesSwappingTelemetryEntry],
    ) -> Result<[u8; 32], HaesCvEntanglementSwappingError> {
        if (self.lifecycle_flags & FLAG_HAES_SWAPPING_RELAY_INITIALIZED) == 0 {
            return Err(HaesCvEntanglementSwappingError::InvalidLifecycleOrder {
                required: FLAG_HAES_SWAPPING_RELAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HaesCvEntanglementSwappingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_swapping_nodes {
            return Err(HaesCvEntanglementSwappingError::MismatchedEntryCount {
                calibration_count: self.evaluated_swapping_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_eff = 0u64;
        let mut sum_noise = 0u64;

        for t in telemetry {
            if !(MIN_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE
                ..=MAX_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE)
                .contains(&t.swapped_entanglement_fidelity_permille)
            {
                return Err(
                    HaesCvEntanglementSwappingError::SwappedFidelityOutOfBounds {
                        fidelity_permille: t.swapped_entanglement_fidelity_permille,
                    },
                );
            }
            if !(MIN_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE
                ..=MAX_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE)
                .contains(&t.bell_measurement_efficiency_permille)
            {
                return Err(
                    HaesCvEntanglementSwappingError::BellMeasurementEfficiencyOutOfBounds {
                        efficiency_permille: t.bell_measurement_efficiency_permille,
                    },
                );
            }
            if !(MIN_HAES_CV_EXCESS_NOISE_PERMILLE..=MAX_HAES_CV_EXCESS_NOISE_PERMILLE)
                .contains(&t.cv_excess_noise_permille)
            {
                return Err(HaesCvEntanglementSwappingError::ExcessNoiseOutOfBounds {
                    excess_noise_permille: t.cv_excess_noise_permille,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.swapped_entanglement_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.bell_measurement_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.cv_excess_noise_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.swapped_entanglement_fidelity_permille as u64;
            sum_eff += t.bell_measurement_efficiency_permille as u64;
            sum_noise += t.cv_excess_noise_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_eff = (sum_eff / n) as u32;
        let avg_noise = (sum_noise / n) as u32;

        self.mean_swapped_entanglement_fidelity_permille = avg_fid.clamp(
            MIN_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE,
            MAX_HAES_SWAPPED_ENTANGLEMENT_FIDELITY_PERMILLE,
        );
        self.mean_bell_measurement_efficiency_permille = avg_eff.clamp(
            MIN_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE,
            MAX_HAES_BELL_MEASUREMENT_EFFICIENCY_PERMILLE,
        );
        self.mean_cv_excess_noise_permille = avg_noise.clamp(
            MIN_HAES_CV_EXCESS_NOISE_PERMILLE,
            MAX_HAES_CV_EXCESS_NOISE_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.swapping_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAES_SWAPPING_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HaesDescriptor, [u8; HAES_SWAPPING_FABRIC_WIRE_LEN]),
        HaesCvEntanglementSwappingError,
    > {
        if (self.lifecycle_flags & FLAG_HAES_SWAPPING_TELEMETRY_RESOLVED) == 0 {
            return Err(HaesCvEntanglementSwappingError::InvalidLifecycleOrder {
                required: FLAG_HAES_SWAPPING_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HaesCvEntanglementSwappingError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAES_LATENCY_NS {
            return Err(HaesCvEntanglementSwappingError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAES_STATE_LATCHED | FLAG_HAES_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and swapped fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.swapping_relay_merkle_root);
        state_buf[36..68].copy_from_slice(&self.swapping_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(
            &self
                .mean_swapped_entanglement_fidelity_permille
                .to_le_bytes(),
        );
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HaesDescriptor {
            magic: HAES_SWAPPING_FABRIC_MAGIC,
            version: HAES_SWAPPING_FABRIC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_swapping_nodes_count: self.evaluated_swapping_nodes,
            mean_swapped_entanglement_fidelity_permille: self
                .mean_swapped_entanglement_fidelity_permille,
            mean_bell_measurement_efficiency_permille: self
                .mean_bell_measurement_efficiency_permille,
            mean_cv_excess_noise_permille: self.mean_cv_excess_noise_permille,
            mean_classical_relay_propagation_us: self.mean_classical_relay_propagation_us,
            mean_swapping_rate_kpps: self.mean_swapping_rate_kpps,
            mean_mesh_availability_permille: self.mean_mesh_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            swapping_relay_merkle_root: self.swapping_relay_merkle_root,
            swapping_telemetry_digest: self.swapping_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_haes_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HaesSwappingNodeCalibrationEntry],
        telemetry: &[HaesSwappingTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<
        (HaesDescriptor, [u8; HAES_SWAPPING_FABRIC_WIRE_LEN]),
        HaesCvEntanglementSwappingError,
    > {
        let t0 = Instant::now();
        self.initialize_swapping_relay_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_swapping_telemetry_and_measurement(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    pub fn verify_descriptor(
        desc: &HaesDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<(), HaesCvEntanglementSwappingError> {
        let wire_bytes = desc.to_wire_bytes();
        let parsed = HaesDescriptor::from_wire_bytes(&wire_bytes, auth_key)?;
        if parsed != *desc {
            return Err(HaesCvEntanglementSwappingError::MacVerificationFailed);
        }
        Ok(())
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 Unit Tests)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_auth_key() -> [u8; 32] {
        [0x5Au8; 32]
    }

    fn sample_tx_rx() -> ([u8; 32], [u8; 32]) {
        let mut tx = [0u8; 32];
        let mut rx = [0u8; 32];
        tx[0] = 0xAA;
        rx[0] = 0xBB;
        (tx, rx)
    }

    #[test]
    fn test_stage248_haes_descriptor_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<HaesDescriptor>(),
            HAES_SWAPPING_FABRIC_WIRE_LEN
        );
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(sample_auth_key());

        let nodes = (0..8).map(make_test_haes_node).collect::<Vec<_>>();
        let root = engine
            .initialize_swapping_relay_and_calibration(
                PROFILE_SPACE_GROUND_CV_ENTANGLEMENT_SWAPPING_RELAY,
                &nodes,
                &tx,
                &rx,
            )
            .expect("initialize calibration");
        assert_ne!(root, [0u8; 32]);

        let telemetry = (0..8)
            .map(|i| HaesSwappingTelemetryEntry {
                node_id: i,
                swapped_entanglement_fidelity_permille: 955,
                bell_measurement_efficiency_permille: 960,
                cv_excess_noise_permille: 20,
            })
            .collect::<Vec<_>>();

        let tel_digest = engine
            .resolve_swapping_telemetry_and_measurement(&telemetry)
            .expect("resolve telemetry");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine.latch_state(1, 100_000).expect("latch state");
        assert_eq!(desc.magic, HAES_SWAPPING_FABRIC_MAGIC);
        assert_eq!(desc.version, HAES_SWAPPING_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAES_STAGES);
        assert!(desc.verify_mac(&sample_auth_key()));

        let parsed =
            HaesDescriptor::from_wire_bytes(&wire, &sample_auth_key()).expect("parse wire");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage248_haes_tamper_rejection() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaesCvEntanglementSwappingEngine::new(0).with_auth_key(sample_auth_key());

        let nodes = (0..4).map(make_test_haes_node).collect::<Vec<_>>();
        engine
            .initialize_swapping_relay_and_calibration(
                PROFILE_INTER_SATELLITE_MULTI_HOP_TELEPORTATION_ROUTING,
                &nodes,
                &tx,
                &rx,
            )
            .expect("init");

        let telemetry = (0..4)
            .map(|i| HaesSwappingTelemetryEntry {
                node_id: i,
                swapped_entanglement_fidelity_permille: 940,
                bell_measurement_efficiency_permille: 950,
                cv_excess_noise_permille: 25,
            })
            .collect::<Vec<_>>();
        engine
            .resolve_swapping_telemetry_and_measurement(&telemetry)
            .expect("telemetry");

        let (desc, _) = engine.latch_state(1, 150_000).expect("latch");
        let mut wire = desc.to_wire_bytes();

        // Tamper magic
        wire[0] ^= 0xFF;
        assert!(HaesDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[0] ^= 0xFF;

        // Tamper version
        wire[4] ^= 0xFF;
        assert!(HaesDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[4] ^= 0xFF;

        // Tamper flags
        wire[5] ^= 0xFF;
        assert!(HaesDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[5] ^= 0xFF;

        // Tamper MAC
        wire[239] ^= 0xFF;
        assert!(HaesDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
    }

    #[test]
    fn test_stage248_haes_lifecycle_order_and_bounds() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaesCvEntanglementSwappingEngine::new(1).with_auth_key(sample_auth_key());

        // Step 2 before Step 1 must fail
        let telemetry = vec![HaesSwappingTelemetryEntry {
            node_id: 0,
            swapped_entanglement_fidelity_permille: 950,
            bell_measurement_efficiency_permille: 950,
            cv_excess_noise_permille: 20,
        }];
        assert!(engine
            .resolve_swapping_telemetry_and_measurement(&telemetry)
            .is_err());

        // Step 3 before Step 2 must fail
        assert!(engine.latch_state(2, 50_000).is_err());

        // Endpoint collision must fail
        let nodes = (0..4).map(make_test_haes_node).collect::<Vec<_>>();
        assert!(engine
            .initialize_swapping_relay_and_calibration(
                PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_NETWORK_FABRIC,
                &nodes,
                &tx,
                &tx,
            )
            .is_err());

        // Non-monotonic epoch must fail
        let mut engine2 = HaesCvEntanglementSwappingEngine::new(5).with_auth_key(sample_auth_key());
        engine2
            .initialize_swapping_relay_and_calibration(
                PROFILE_ATMOSPHERIC_TURBULENCE_ADAPTIVE_SWAPPING,
                &nodes,
                &tx,
                &rx,
            )
            .unwrap();
        let tel4 = (0..4)
            .map(|i| HaesSwappingTelemetryEntry {
                node_id: i,
                swapped_entanglement_fidelity_permille: 960,
                bell_measurement_efficiency_permille: 950,
                cv_excess_noise_permille: 15,
            })
            .collect::<Vec<_>>();
        engine2
            .resolve_swapping_telemetry_and_measurement(&tel4)
            .unwrap();
        assert!(engine2.latch_state(4, 50_000).is_err()); // 4 <= 5
    }
}
