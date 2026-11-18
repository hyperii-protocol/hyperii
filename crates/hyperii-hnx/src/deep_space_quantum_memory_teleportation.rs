#![forbid(unsafe_code)]
//! # Stage 246: Deep-Space Orbital High-Capacity Quantum Memory Relayed Continuous-Variable Continuous-Time Teleportation & Dynamic Routing Fabric (`HAQT`)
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
//! - ADR-477: Deep-Space Orbital Quantum Memory Continuous-Variable Teleportation Fabric (Stage 246)
//!
//! Conformance: CONF-228 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 246 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAQT" (0x48, 0x41, 0x51, 0x54).
pub const HAQT_QUANTUM_TELEPORTATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x51, 0x54];

/// Current Protocol Version for Stage 246.
pub const HAQT_QUANTUM_TELEPORTATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 246: strictly 240 bytes.
pub const HAQT_QUANTUM_TELEPORTATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAQT_QUANTUM_TELEPORTATION_STR: &str = "HYPERII-V3-HAQT-QUANTUM-TELEPORTATION-V1";

// ============================================================================
// STAGE 246 PROFILES
// ============================================================================

/// Profile 1: Deep-Space Orbital CV Quantum Memory Relay.
pub const PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY: u16 = 1;

/// Profile 2: Continuous-Time Unconditional CV Teleportation Trunk.
pub const PROFILE_CONTINUOUS_TIME_UNCONDITIONAL_CV_TELEPORTATION_TRUNK: u16 = 2;

/// Profile 3: Dynamic Space-Ground Quantum-Assisted Routing Fabric.
pub const PROFILE_DYNAMIC_SPACE_GROUND_QUANTUM_ASSISTED_ROUTING_FABRIC: u16 = 3;

/// Profile 4: Inter-Constellation Entanglement Swapping Teleportation Mesh.
pub const PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH: u16 = 4;

// ============================================================================
// STAGE 246 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAQT_MEMORY_RELAY_INITIALIZED: u8 = 0x01;
pub const FLAG_HAQT_TELEPORTATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAQT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAQT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAQT_STAGES: u8 = FLAG_HAQT_MEMORY_RELAY_INITIALIZED
    | FLAG_HAQT_TELEPORTATION_TELEMETRY_RESOLVED
    | FLAG_HAQT_STATE_LATCHED
    | FLAG_HAQT_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 246 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAQT_MEMORY_CHANNELS: u32 = 1;
pub const MAX_HAQT_MEMORY_CHANNELS: u32 = 256;
pub const MIN_HAQT_TELEPORTATION_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAQT_TELEPORTATION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS: u32 = 1; // 1 ms
pub const MAX_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS: u32 = 10000; // 10,000 ms
pub const MIN_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100: u32 = 300; // 3.00 dB
pub const MAX_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100: u32 = 2500; // 25.00 dB
pub const MIN_HAQT_CLASSICAL_FEEDFORWARD_LATENCY_NS: u32 = 10; // 10 ns
pub const MAX_HAQT_CLASSICAL_FEEDFORWARD_LATENCY_NS: u32 = 100000; // 100,000 ns
pub const MIN_HAQT_DYNAMIC_ROUTING_THROUGHPUT_MPPS: u32 = 1; // 1 Mpps
pub const MAX_HAQT_DYNAMIC_ROUTING_THROUGHPUT_MPPS: u32 = 1000; // 1000 Mpps
pub const MIN_HAQT_ORBITAL_LINK_AVAILABILITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAQT_ORBITAL_LINK_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAQT_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for an orbital quantum memory relay channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqtMemoryChannelCalibrationEntry {
    pub channel_id: u32,
    pub storage_cell_index: u32,
    pub storage_wavelength_nm_scaled_10: u32,
    pub write_laser_power_mw_scaled_100: u32,
}

/// Telemetry entry for teleportation fidelity, coherence time, and CV squeezing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqtTeleportationTelemetryEntry {
    pub channel_id: u32,
    pub teleportation_fidelity_permille: u32,
    pub quantum_memory_coherence_time_ms: u32,
    pub cv_squeezing_db_scaled_100: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 246 HAQT Quantum Teleportation Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqtDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_memory_channels_count: u32,
    pub mean_teleportation_fidelity_permille: u32,
    pub mean_quantum_memory_coherence_time_ms: u32,
    pub mean_continuous_variable_squeezing_db_scaled_100: u32,
    pub mean_classical_feedforward_latency_ns: u32,
    pub mean_dynamic_routing_throughput_mpps: u32,
    pub mean_orbital_link_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub memory_relay_merkle_root: [u8; 32],
    pub teleportation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () =
    assert!(core::mem::size_of::<HaqtDescriptor>() == HAQT_QUANTUM_TELEPORTATION_WIRE_LEN);

impl HaqtDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAQT_QUANTUM_TELEPORTATION_WIRE_LEN] {
        let mut bytes = [0u8; HAQT_QUANTUM_TELEPORTATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_memory_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_teleportation_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_quantum_memory_coherence_time_ms.to_le_bytes());
        bytes[24..28].copy_from_slice(
            &self
                .mean_continuous_variable_squeezing_db_scaled_100
                .to_le_bytes(),
        );
        bytes[28..32].copy_from_slice(&self.mean_classical_feedforward_latency_ns.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_dynamic_routing_throughput_mpps.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_orbital_link_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.memory_relay_merkle_root);
        bytes[144..176].copy_from_slice(&self.teleportation_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_haqt_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAQT_QUANTUM_TELEPORTATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HaqtCvTeleportationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAQT_QUANTUM_TELEPORTATION_MAGIC {
            return Err(HaqtCvTeleportationError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HAQT_QUANTUM_TELEPORTATION_VERSION {
            return Err(HaqtCvTeleportationError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAQT_STAGES {
            return Err(HaqtCvTeleportationError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY
            ..=PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH)
            .contains(&profile_id)
        {
            return Err(HaqtCvTeleportationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_memory_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAQT_MEMORY_CHANNELS..=MAX_HAQT_MEMORY_CHANNELS)
            .contains(&evaluated_memory_channels_count)
        {
            return Err(HaqtCvTeleportationError::MemoryChannelsOutOfBounds {
                count: evaluated_memory_channels_count,
            });
        }

        let mean_teleportation_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAQT_TELEPORTATION_FIDELITY_PERMILLE..=MAX_HAQT_TELEPORTATION_FIDELITY_PERMILLE)
            .contains(&mean_teleportation_fidelity_permille)
        {
            return Err(HaqtCvTeleportationError::TeleportationFidelityOutOfBounds {
                fidelity_permille: mean_teleportation_fidelity_permille,
            });
        }

        let mean_quantum_memory_coherence_time_ms =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS..=MAX_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS)
            .contains(&mean_quantum_memory_coherence_time_ms)
        {
            return Err(HaqtCvTeleportationError::MemoryCoherenceTimeOutOfBounds {
                coherence_ms: mean_quantum_memory_coherence_time_ms,
            });
        }

        let mean_continuous_variable_squeezing_db_scaled_100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100
            ..=MAX_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100)
            .contains(&mean_continuous_variable_squeezing_db_scaled_100)
        {
            return Err(HaqtCvTeleportationError::SqueezingOutOfBounds {
                squeezing_db_scaled_100: mean_continuous_variable_squeezing_db_scaled_100,
            });
        }

        let mean_classical_feedforward_latency_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAQT_CLASSICAL_FEEDFORWARD_LATENCY_NS..=MAX_HAQT_CLASSICAL_FEEDFORWARD_LATENCY_NS)
            .contains(&mean_classical_feedforward_latency_ns)
        {
            return Err(HaqtCvTeleportationError::FeedforwardLatencyOutOfBounds {
                latency_ns: mean_classical_feedforward_latency_ns,
            });
        }

        let mean_dynamic_routing_throughput_mpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HAQT_DYNAMIC_ROUTING_THROUGHPUT_MPPS..=MAX_HAQT_DYNAMIC_ROUTING_THROUGHPUT_MPPS)
            .contains(&mean_dynamic_routing_throughput_mpps)
        {
            return Err(HaqtCvTeleportationError::RoutingThroughputOutOfBounds {
                throughput_mpps: mean_dynamic_routing_throughput_mpps,
            });
        }

        let mean_orbital_link_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HAQT_ORBITAL_LINK_AVAILABILITY_PERMILLE
            ..=MAX_HAQT_ORBITAL_LINK_AVAILABILITY_PERMILLE)
            .contains(&mean_orbital_link_availability_permille)
        {
            return Err(HaqtCvTeleportationError::LinkAvailabilityOutOfBounds {
                availability_permille: mean_orbital_link_availability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAQT_LATENCY_NS {
            return Err(HaqtCvTeleportationError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HaqtCvTeleportationError::EndpointIdentityCollision);
        }

        let mut memory_relay_merkle_root = [0u8; 32];
        memory_relay_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut teleportation_telemetry_digest = [0u8; 32];
        teleportation_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_memory_channels_count,
            mean_teleportation_fidelity_permille,
            mean_quantum_memory_coherence_time_ms,
            mean_continuous_variable_squeezing_db_scaled_100,
            mean_classical_feedforward_latency_ns,
            mean_dynamic_routing_throughput_mpps,
            mean_orbital_link_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            memory_relay_merkle_root,
            teleportation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HaqtCvTeleportationError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 246 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaqtCvTeleportationError {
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
    MemoryChannelsOutOfBounds {
        count: u32,
    },
    TeleportationFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    MemoryCoherenceTimeOutOfBounds {
        coherence_ms: u32,
    },
    SqueezingOutOfBounds {
        squeezing_db_scaled_100: u32,
    },
    FeedforwardLatencyOutOfBounds {
        latency_ns: u32,
    },
    RoutingThroughputOutOfBounds {
        throughput_mpps: u32,
    },
    LinkAvailabilityOutOfBounds {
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

impl fmt::Display for HaqtCvTeleportationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HAQT magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HAQT version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HAQT flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAQT profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Memory channel calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Teleportation telemetry entries cannot be empty")
            }
            Self::MemoryChannelsOutOfBounds { count } => {
                write!(f, "Memory channel count out of bounds: {}", count)
            }
            Self::TeleportationFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Teleportation fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::MemoryCoherenceTimeOutOfBounds { coherence_ms } => {
                write!(
                    f,
                    "Memory coherence time out of bounds: {} ms",
                    coherence_ms
                )
            }
            Self::SqueezingOutOfBounds {
                squeezing_db_scaled_100,
            } => {
                write!(
                    f,
                    "Squeezing out of bounds: {} dB/100",
                    squeezing_db_scaled_100
                )
            }
            Self::FeedforwardLatencyOutOfBounds { latency_ns } => {
                write!(f, "Feedforward latency out of bounds: {} ns", latency_ns)
            }
            Self::RoutingThroughputOutOfBounds { throughput_mpps } => {
                write!(
                    f,
                    "Dynamic routing throughput out of bounds: {} Mpps",
                    throughput_mpps
                )
            }
            Self::LinkAvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Orbital link availability out of bounds: {} permille",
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
                    latency_ns, MAX_HAQT_LATENCY_NS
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

impl std::error::Error for HaqtCvTeleportationError {}

// ============================================================================
// STAGE 246 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_haqt_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAQT_QUANTUM_TELEPORTATION_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAQT_QUANTUM_TELEPORTATION_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_haqt_merkle_root(channels: &[HaqtMemoryChannelCalibrationEntry]) -> [u8; 32] {
    if channels.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = channels
        .iter()
        .map(|ch| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&ch.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&ch.storage_cell_index.to_le_bytes());
            buf[8..12].copy_from_slice(&ch.storage_wavelength_nm_scaled_10.to_le_bytes());
            buf[12..16].copy_from_slice(&ch.write_laser_power_mw_scaled_100.to_le_bytes());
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

pub fn make_test_haqt_channel(id: u32) -> HaqtMemoryChannelCalibrationEntry {
    HaqtMemoryChannelCalibrationEntry {
        channel_id: id,
        storage_cell_index: id * 2,
        storage_wavelength_nm_scaled_10: 15500 + (id % 16) * 8, // ~1550.0 nm
        write_laser_power_mw_scaled_100: 2500 + (id % 10) * 50, // 25.00 mW
    }
}

// ============================================================================
// STAGE 246 QUANTUM TELEPORTATION ENGINE STATE MACHINE
// ============================================================================

pub struct HaqtCvTeleportationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_memory_channels: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub memory_relay_merkle_root: [u8; 32],
    pub teleportation_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_teleportation_fidelity_permille: u32,
    pub mean_quantum_memory_coherence_time_ms: u32,
    pub mean_continuous_variable_squeezing_db_scaled_100: u32,
    pub mean_classical_feedforward_latency_ns: u32,
    pub mean_dynamic_routing_throughput_mpps: u32,
    pub mean_orbital_link_availability_permille: u32,
}

impl HaqtCvTeleportationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_memory_channels: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            memory_relay_merkle_root: [0u8; 32],
            teleportation_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_teleportation_fidelity_permille: 0,
            mean_quantum_memory_coherence_time_ms: 0,
            mean_continuous_variable_squeezing_db_scaled_100: 0,
            mean_classical_feedforward_latency_ns: 0,
            mean_dynamic_routing_throughput_mpps: 0,
            mean_orbital_link_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize quantum memory relay calibration and channel allocation.
    pub fn initialize_memory_relay_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HaqtMemoryChannelCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HaqtCvTeleportationError> {
        if !(PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY
            ..=PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH)
            .contains(&profile_id)
        {
            return Err(HaqtCvTeleportationError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HaqtCvTeleportationError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAQT_MEMORY_CHANNELS..=MAX_HAQT_MEMORY_CHANNELS).contains(&count) {
            return Err(HaqtCvTeleportationError::MemoryChannelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HaqtCvTeleportationError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_memory_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY => {
                self.mean_classical_feedforward_latency_ns = 250; // 250 ns
                self.mean_dynamic_routing_throughput_mpps = 100; // 100 Mpps
                self.mean_orbital_link_availability_permille = 985; // 98.5%
            }
            PROFILE_CONTINUOUS_TIME_UNCONDITIONAL_CV_TELEPORTATION_TRUNK => {
                self.mean_classical_feedforward_latency_ns = 120; // 120 ns
                self.mean_dynamic_routing_throughput_mpps = 350; // 350 Mpps
                self.mean_orbital_link_availability_permille = 992; // 99.2%
            }
            PROFILE_DYNAMIC_SPACE_GROUND_QUANTUM_ASSISTED_ROUTING_FABRIC => {
                self.mean_classical_feedforward_latency_ns = 450; // 450 ns
                self.mean_dynamic_routing_throughput_mpps = 500; // 500 Mpps
                self.mean_orbital_link_availability_permille = 978; // 97.8%
            }
            PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH => {
                self.mean_classical_feedforward_latency_ns = 320; // 320 ns
                self.mean_dynamic_routing_throughput_mpps = 800; // 800 Mpps
                self.mean_orbital_link_availability_permille = 995; // 99.5%
            }
            _ => {
                self.mean_classical_feedforward_latency_ns = 500;
                self.mean_dynamic_routing_throughput_mpps = 50;
                self.mean_orbital_link_availability_permille = 950;
            }
        }

        let root = compute_haqt_merkle_root(entries);
        self.memory_relay_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAQT_MEMORY_RELAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce teleportation fidelity, coherence time, and continuous-variable squeezing.
    pub fn resolve_teleportation_telemetry_and_routing(
        &mut self,
        telemetry: &[HaqtTeleportationTelemetryEntry],
    ) -> Result<[u8; 32], HaqtCvTeleportationError> {
        if (self.lifecycle_flags & FLAG_HAQT_MEMORY_RELAY_INITIALIZED) == 0 {
            return Err(HaqtCvTeleportationError::InvalidLifecycleOrder {
                required: FLAG_HAQT_MEMORY_RELAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HaqtCvTeleportationError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_memory_channels {
            return Err(HaqtCvTeleportationError::MismatchedEntryCount {
                calibration_count: self.evaluated_memory_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_coh = 0u64;
        let mut sum_sqz = 0u64;

        for t in telemetry {
            if !(MIN_HAQT_TELEPORTATION_FIDELITY_PERMILLE
                ..=MAX_HAQT_TELEPORTATION_FIDELITY_PERMILLE)
                .contains(&t.teleportation_fidelity_permille)
            {
                return Err(HaqtCvTeleportationError::TeleportationFidelityOutOfBounds {
                    fidelity_permille: t.teleportation_fidelity_permille,
                });
            }
            if !(MIN_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS
                ..=MAX_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS)
                .contains(&t.quantum_memory_coherence_time_ms)
            {
                return Err(HaqtCvTeleportationError::MemoryCoherenceTimeOutOfBounds {
                    coherence_ms: t.quantum_memory_coherence_time_ms,
                });
            }
            if !(MIN_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100
                ..=MAX_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100)
                .contains(&t.cv_squeezing_db_scaled_100)
            {
                return Err(HaqtCvTeleportationError::SqueezingOutOfBounds {
                    squeezing_db_scaled_100: t.cv_squeezing_db_scaled_100,
                });
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.teleportation_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.quantum_memory_coherence_time_ms.to_le_bytes());
            buf[12..16].copy_from_slice(&t.cv_squeezing_db_scaled_100.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.teleportation_fidelity_permille as u64;
            sum_coh += t.quantum_memory_coherence_time_ms as u64;
            sum_sqz += t.cv_squeezing_db_scaled_100 as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_coh = (sum_coh / n) as u32;
        let avg_sqz = (sum_sqz / n) as u32;

        self.mean_teleportation_fidelity_permille = avg_fid.clamp(
            MIN_HAQT_TELEPORTATION_FIDELITY_PERMILLE,
            MAX_HAQT_TELEPORTATION_FIDELITY_PERMILLE,
        );
        self.mean_quantum_memory_coherence_time_ms = avg_coh.clamp(
            MIN_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS,
            MAX_HAQT_QUANTUM_MEMORY_COHERENCE_TIME_MS,
        );
        self.mean_continuous_variable_squeezing_db_scaled_100 = avg_sqz.clamp(
            MIN_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100,
            MAX_HAQT_CONTINUOUS_VARIABLE_SQUEEZING_DB_SCALED_100,
        );

        let digest = blake3_hash(&telem_bytes);
        self.teleportation_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAQT_TELEPORTATION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HaqtDescriptor, [u8; HAQT_QUANTUM_TELEPORTATION_WIRE_LEN]), HaqtCvTeleportationError>
    {
        if (self.lifecycle_flags & FLAG_HAQT_TELEPORTATION_TELEMETRY_RESOLVED) == 0 {
            return Err(HaqtCvTeleportationError::InvalidLifecycleOrder {
                required: FLAG_HAQT_TELEPORTATION_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HaqtCvTeleportationError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAQT_LATENCY_NS {
            return Err(HaqtCvTeleportationError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAQT_STATE_LATCHED | FLAG_HAQT_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.memory_relay_merkle_root);
        state_buf[36..68].copy_from_slice(&self.teleportation_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_teleportation_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HaqtDescriptor {
            magic: HAQT_QUANTUM_TELEPORTATION_MAGIC,
            version: HAQT_QUANTUM_TELEPORTATION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_memory_channels_count: self.evaluated_memory_channels,
            mean_teleportation_fidelity_permille: self.mean_teleportation_fidelity_permille,
            mean_quantum_memory_coherence_time_ms: self.mean_quantum_memory_coherence_time_ms,
            mean_continuous_variable_squeezing_db_scaled_100: self
                .mean_continuous_variable_squeezing_db_scaled_100,
            mean_classical_feedforward_latency_ns: self.mean_classical_feedforward_latency_ns,
            mean_dynamic_routing_throughput_mpps: self.mean_dynamic_routing_throughput_mpps,
            mean_orbital_link_availability_permille: self.mean_orbital_link_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            memory_relay_merkle_root: self.memory_relay_merkle_root,
            teleportation_telemetry_digest: self.teleportation_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_haqt_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HaqtMemoryChannelCalibrationEntry],
        telemetry: &[HaqtTeleportationTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HaqtDescriptor, [u8; HAQT_QUANTUM_TELEPORTATION_WIRE_LEN]), HaqtCvTeleportationError>
    {
        let t0 = Instant::now();
        self.initialize_memory_relay_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_teleportation_telemetry_and_routing(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }

    pub fn verify_descriptor(
        desc: &HaqtDescriptor,
        auth_key: &[u8; 32],
    ) -> Result<(), HaqtCvTeleportationError> {
        let wire_bytes = desc.to_wire_bytes();
        let parsed = HaqtDescriptor::from_wire_bytes(&wire_bytes, auth_key)?;
        if parsed != *desc {
            return Err(HaqtCvTeleportationError::MacVerificationFailed);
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
    fn test_stage246_haqt_descriptor_wire_layout_and_size() {
        assert_eq!(
            core::mem::size_of::<HaqtDescriptor>(),
            HAQT_QUANTUM_TELEPORTATION_WIRE_LEN
        );
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaqtCvTeleportationEngine::new(0).with_auth_key(sample_auth_key());

        let channels = (0..8).map(make_test_haqt_channel).collect::<Vec<_>>();
        let root = engine
            .initialize_memory_relay_and_calibration(
                PROFILE_DEEP_SPACE_ORBITAL_CV_QUANTUM_MEMORY_RELAY,
                &channels,
                &tx,
                &rx,
            )
            .expect("initialize calibration");
        assert_ne!(root, [0u8; 32]);

        let telemetry = (0..8)
            .map(|i| HaqtTeleportationTelemetryEntry {
                channel_id: i,
                teleportation_fidelity_permille: 960,
                quantum_memory_coherence_time_ms: 1500,
                cv_squeezing_db_scaled_100: 1200,
            })
            .collect::<Vec<_>>();

        let tel_digest = engine
            .resolve_teleportation_telemetry_and_routing(&telemetry)
            .expect("resolve telemetry");
        assert_ne!(tel_digest, [0u8; 32]);

        let (desc, wire) = engine.latch_state(1, 100_000).expect("latch state");
        assert_eq!(desc.magic, HAQT_QUANTUM_TELEPORTATION_MAGIC);
        assert_eq!(desc.version, HAQT_QUANTUM_TELEPORTATION_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAQT_STAGES);
        assert!(desc.verify_mac(&sample_auth_key()));

        let parsed =
            HaqtDescriptor::from_wire_bytes(&wire, &sample_auth_key()).expect("parse wire");
        assert_eq!(parsed, desc);
    }

    #[test]
    fn test_stage246_haqt_tamper_rejection() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaqtCvTeleportationEngine::new(0).with_auth_key(sample_auth_key());

        let channels = (0..4).map(make_test_haqt_channel).collect::<Vec<_>>();
        engine
            .initialize_memory_relay_and_calibration(
                PROFILE_CONTINUOUS_TIME_UNCONDITIONAL_CV_TELEPORTATION_TRUNK,
                &channels,
                &tx,
                &rx,
            )
            .expect("init");

        let telemetry = (0..4)
            .map(|i| HaqtTeleportationTelemetryEntry {
                channel_id: i,
                teleportation_fidelity_permille: 950,
                quantum_memory_coherence_time_ms: 2000,
                cv_squeezing_db_scaled_100: 1400,
            })
            .collect::<Vec<_>>();
        engine
            .resolve_teleportation_telemetry_and_routing(&telemetry)
            .expect("telemetry");

        let (desc, _) = engine.latch_state(1, 150_000).expect("latch");
        let mut wire = desc.to_wire_bytes();

        // Tamper magic
        wire[0] ^= 0xFF;
        assert!(HaqtDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[0] ^= 0xFF;

        // Tamper version
        wire[4] ^= 0xFF;
        assert!(HaqtDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[4] ^= 0xFF;

        // Tamper flags
        wire[5] ^= 0xFF;
        assert!(HaqtDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
        wire[5] ^= 0xFF;

        // Tamper MAC
        wire[239] ^= 0xFF;
        assert!(HaqtDescriptor::from_wire_bytes(&wire, &sample_auth_key()).is_err());
    }

    #[test]
    fn test_stage246_haqt_lifecycle_order_and_bounds() {
        let (tx, rx) = sample_tx_rx();
        let mut engine = HaqtCvTeleportationEngine::new(1).with_auth_key(sample_auth_key());

        // Step 2 before Step 1 must fail
        let telemetry = vec![HaqtTeleportationTelemetryEntry {
            channel_id: 0,
            teleportation_fidelity_permille: 950,
            quantum_memory_coherence_time_ms: 1000,
            cv_squeezing_db_scaled_100: 1000,
        }];
        assert!(engine
            .resolve_teleportation_telemetry_and_routing(&telemetry)
            .is_err());

        // Step 3 before Step 2 must fail
        assert!(engine.latch_state(2, 50_000).is_err());

        // Endpoint collision must fail
        let channels = (0..4).map(make_test_haqt_channel).collect::<Vec<_>>();
        assert!(engine
            .initialize_memory_relay_and_calibration(
                PROFILE_DYNAMIC_SPACE_GROUND_QUANTUM_ASSISTED_ROUTING_FABRIC,
                &channels,
                &tx,
                &tx,
            )
            .is_err());

        // Non-monotonic epoch must fail
        let mut engine2 = HaqtCvTeleportationEngine::new(5).with_auth_key(sample_auth_key());
        engine2
            .initialize_memory_relay_and_calibration(
                PROFILE_INTER_CONSTELLATION_ENTANGLEMENT_SWAPPING_TELEPORTATION_MESH,
                &channels,
                &tx,
                &rx,
            )
            .unwrap();
        let tel4 = (0..4)
            .map(|i| HaqtTeleportationTelemetryEntry {
                channel_id: i,
                teleportation_fidelity_permille: 960,
                quantum_memory_coherence_time_ms: 1200,
                cv_squeezing_db_scaled_100: 1100,
            })
            .collect::<Vec<_>>();
        engine2
            .resolve_teleportation_telemetry_and_routing(&tel4)
            .unwrap();
        assert!(engine2.latch_state(4, 50_000).is_err()); // 4 <= 5
    }
}
