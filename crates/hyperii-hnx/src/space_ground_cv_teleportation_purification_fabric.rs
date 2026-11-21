#![forbid(unsafe_code)]
//! # Stage 250: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Capacity Quantum State Teleportation & Entanglement Purification Mesh Fabric (`HATP`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-397: Free-Space Optical High-Precision Quantum Entanglement & Atmospheric Channel Correction
//! - ADR-481: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable High-Capacity Quantum State Teleportation & Entanglement Purification Mesh Fabric (Stage 250)
//!
//! Conformance: CONF-232 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 250 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HATP" (0x48, 0x41, 0x54, 0x50).
pub const HATP_TELEPORTATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x54, 0x50];

/// Current Protocol Version for Stage 250.
pub const HATP_TELEPORTATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 250: strictly 240 bytes.
pub const HATP_TELEPORTATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HATP_TELEPORTATION_STR: &str = "HYPERII-V3-HATP-TELEPORTATION-V1";

// ============================================================================
// STAGE 250 PROFILES
// ============================================================================

/// Profile 1: Space-Ground Coherent Continuous-Variable Quantum State Teleportation Relay.
pub const PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY: u16 = 1;

/// Profile 2: Inter-Orbital High-Capacity Quantum Memory Swapping Mesh.
pub const PROFILE_INTER_ORBITAL_QUANTUM_MEMORY_SWAPPING_MESH: u16 = 2;

/// Profile 3: Atmospheric Turbulence Immune Entanglement Purification Fabric.
pub const PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_PURIFICATION_FABRIC: u16 = 3;

/// Profile 4: Zero-Trust Non-Local Quantum Cloud Teleportation Gateway.
pub const PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY: u16 = 4;

// ============================================================================
// STAGE 250 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HATP_TELEPORTATION_CHANNEL_INITIALIZED: u8 = 0x01;
pub const FLAG_HATP_PURIFICATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HATP_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HATP_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HATP_STAGES: u8 = FLAG_HATP_TELEPORTATION_CHANNEL_INITIALIZED
    | FLAG_HATP_PURIFICATION_TELEMETRY_RESOLVED
    | FLAG_HATP_STATE_LATCHED
    | FLAG_HATP_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 250 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HATP_TELEPORTATION_CHANNELS: u32 = 1;
pub const MAX_HATP_TELEPORTATION_CHANNELS: u32 = 1024;
pub const MIN_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE: u32 = 850; // 85.0%
pub const MAX_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HATP_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HATP_HOMODYNE_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HATP_PURIFICATION_GAIN_PERMILLE: u32 = 100; // 10.0%
pub const MAX_HATP_PURIFICATION_GAIN_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HATP_FEEDFORWARD_DELAY_NS: u32 = 10;
pub const MAX_HATP_FEEDFORWARD_DELAY_NS: u32 = 5000;
pub const MIN_HATP_TELEPORTATION_THROUGHPUT_KPPS: u32 = 10;
pub const MAX_HATP_TELEPORTATION_THROUGHPUT_KPPS: u32 = 10000;
pub const MIN_HATP_LINK_AVAILABILITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HATP_LINK_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HATP_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single teleportation channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HatpChannelCalibrationEntry {
    pub channel_id: u32,
    pub carrier_frequency_thz: u32,
    pub beam_waist_radius_mm: u32,
    pub squeezing_factor_permille: u32,
}

/// Telemetry entry for teleportation fidelity, homodyne efficiency, and purification gain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HatpTeleportationTelemetryEntry {
    pub channel_id: u32,
    pub teleported_fidelity_permille: u32,
    pub homodyne_efficiency_permille: u32,
    pub purification_gain_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 250 HATP Teleportation Fabric.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HatpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_teleportation_channels_count: u32,
    pub mean_teleported_quantum_state_fidelity_permille: u32,
    pub mean_cv_homodyne_detection_efficiency_permille: u32,
    pub mean_purification_gain_permille: u32,
    pub mean_feedforward_classical_delay_ns: u32,
    pub mean_teleportation_throughput_kpps: u32,
    pub mean_space_ground_link_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub teleportation_channel_merkle_root: [u8; 32],
    pub purification_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

impl HatpDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HATP_TELEPORTATION_WIRE_LEN] {
        let mut bytes = [0u8; HATP_TELEPORTATION_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_teleportation_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(
            &self
                .mean_teleported_quantum_state_fidelity_permille
                .to_le_bytes(),
        );
        bytes[20..24].copy_from_slice(
            &self
                .mean_cv_homodyne_detection_efficiency_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(&self.mean_purification_gain_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_feedforward_classical_delay_ns.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_teleportation_throughput_kpps.to_le_bytes());
        bytes[36..40].copy_from_slice(
            &self
                .mean_space_ground_link_availability_permille
                .to_le_bytes(),
        );
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.teleportation_channel_merkle_root);
        bytes[144..176].copy_from_slice(&self.purification_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HATP_TELEPORTATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HatpCvTeleportationPurificationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HATP_TELEPORTATION_MAGIC {
            return Err(HatpCvTeleportationPurificationError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HATP_TELEPORTATION_VERSION {
            return Err(HatpCvTeleportationPurificationError::UnsupportedVersion {
                found: version,
            });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HATP_STAGES {
            return Err(HatpCvTeleportationPurificationError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY
            ..=PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY)
            .contains(&profile_id)
        {
            return Err(HatpCvTeleportationPurificationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_teleportation_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HATP_TELEPORTATION_CHANNELS..=MAX_HATP_TELEPORTATION_CHANNELS)
            .contains(&evaluated_teleportation_channels_count)
        {
            return Err(
                HatpCvTeleportationPurificationError::TeleportationChannelsOutOfBounds {
                    count: evaluated_teleportation_channels_count,
                },
            );
        }

        let mean_teleported_quantum_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE
            ..=MAX_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE)
            .contains(&mean_teleported_quantum_state_fidelity_permille)
        {
            return Err(
                HatpCvTeleportationPurificationError::TeleportedFidelityOutOfBounds {
                    fidelity_permille: mean_teleported_quantum_state_fidelity_permille,
                },
            );
        }

        let mean_cv_homodyne_detection_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HATP_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HATP_HOMODYNE_EFFICIENCY_PERMILLE)
            .contains(&mean_cv_homodyne_detection_efficiency_permille)
        {
            return Err(
                HatpCvTeleportationPurificationError::HomodyneEfficiencyOutOfBounds {
                    efficiency_permille: mean_cv_homodyne_detection_efficiency_permille,
                },
            );
        }

        let mean_purification_gain_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HATP_PURIFICATION_GAIN_PERMILLE..=MAX_HATP_PURIFICATION_GAIN_PERMILLE)
            .contains(&mean_purification_gain_permille)
        {
            return Err(
                HatpCvTeleportationPurificationError::PurificationGainOutOfBounds {
                    gain_permille: mean_purification_gain_permille,
                },
            );
        }

        let mean_feedforward_classical_delay_ns =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HATP_FEEDFORWARD_DELAY_NS..=MAX_HATP_FEEDFORWARD_DELAY_NS)
            .contains(&mean_feedforward_classical_delay_ns)
        {
            return Err(
                HatpCvTeleportationPurificationError::FeedforwardDelayOutOfBounds {
                    delay_ns: mean_feedforward_classical_delay_ns,
                },
            );
        }

        let mean_teleportation_throughput_kpps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HATP_TELEPORTATION_THROUGHPUT_KPPS..=MAX_HATP_TELEPORTATION_THROUGHPUT_KPPS)
            .contains(&mean_teleportation_throughput_kpps)
        {
            return Err(
                HatpCvTeleportationPurificationError::TeleportationThroughputOutOfBounds {
                    throughput_kpps: mean_teleportation_throughput_kpps,
                },
            );
        }

        let mean_space_ground_link_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HATP_LINK_AVAILABILITY_PERMILLE..=MAX_HATP_LINK_AVAILABILITY_PERMILLE)
            .contains(&mean_space_ground_link_availability_permille)
        {
            return Err(
                HatpCvTeleportationPurificationError::LinkAvailabilityOutOfBounds {
                    availability_permille: mean_space_ground_link_availability_permille,
                },
            );
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HATP_LATENCY_NS {
            return Err(
                HatpCvTeleportationPurificationError::ExecutionLatencyExceeded {
                    latency_ns: execution_latency_ns,
                },
            );
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HatpCvTeleportationPurificationError::EndpointIdentityCollision);
        }

        let mut teleportation_channel_merkle_root = [0u8; 32];
        teleportation_channel_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut purification_telemetry_digest = [0u8; 32];
        purification_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let expected_mac = compute_hatp_mac(&bytes[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HatpCvTeleportationPurificationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_teleportation_channels_count,
            mean_teleported_quantum_state_fidelity_permille,
            mean_cv_homodyne_detection_efficiency_permille,
            mean_purification_gain_permille,
            mean_feedforward_classical_delay_ns,
            mean_teleportation_throughput_kpps,
            mean_space_ground_link_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            teleportation_channel_merkle_root,
            purification_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 250 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HatpCvTeleportationPurificationError {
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
    TeleportationChannelsOutOfBounds {
        count: u32,
    },
    TeleportedFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    HomodyneEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    PurificationGainOutOfBounds {
        gain_permille: u32,
    },
    FeedforwardDelayOutOfBounds {
        delay_ns: u32,
    },
    TeleportationThroughputOutOfBounds {
        throughput_kpps: u32,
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

impl fmt::Display for HatpCvTeleportationPurificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HATP magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HATP version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HATP flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HATP profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(
                    f,
                    "Teleportation channel calibration entries cannot be empty"
                )
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Purification telemetry entries cannot be empty")
            }
            Self::TeleportationChannelsOutOfBounds { count } => {
                write!(f, "Teleportation channels count out of bounds: {}", count)
            }
            Self::TeleportedFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Teleported fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::HomodyneEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Homodyne efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::PurificationGainOutOfBounds { gain_permille } => {
                write!(
                    f,
                    "Purification gain out of bounds: {} permille",
                    gain_permille
                )
            }
            Self::FeedforwardDelayOutOfBounds { delay_ns } => {
                write!(f, "Feedforward delay out of bounds: {} ns", delay_ns)
            }
            Self::TeleportationThroughputOutOfBounds { throughput_kpps } => {
                write!(
                    f,
                    "Teleportation throughput out of bounds: {} kpps",
                    throughput_kpps
                )
            }
            Self::LinkAvailabilityOutOfBounds {
                availability_permille,
            } => {
                write!(
                    f,
                    "Link availability out of bounds: {} permille",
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
                    latency_ns, MAX_HATP_LATENCY_NS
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

impl std::error::Error for HatpCvTeleportationPurificationError {}

// ============================================================================
// STAGE 250 MERKLE & MAC UTILITIES
// ============================================================================

pub fn compute_hatp_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HATP_TELEPORTATION_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HATP_TELEPORTATION_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hatp_merkle_root(entries: &[HatpChannelCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.carrier_frequency_thz.to_le_bytes());
            buf[8..12].copy_from_slice(&e.beam_waist_radius_mm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.squeezing_factor_permille.to_le_bytes());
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

pub fn make_test_hatp_channel(id: u32) -> HatpChannelCalibrationEntry {
    HatpChannelCalibrationEntry {
        channel_id: id,
        carrier_frequency_thz: 193 + (id % 12),
        beam_waist_radius_mm: 50 + (id % 8) * 5,
        squeezing_factor_permille: 750 + (id % 10) * 15,
    }
}

// ============================================================================
// STAGE 250 TELEPORTATION PURIFICATION ENGINE STATE MACHINE
// ============================================================================

pub struct HatpCvTeleportationPurificationEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_teleportation_channels: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub teleportation_channel_merkle_root: [u8; 32],
    pub purification_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_teleported_quantum_state_fidelity_permille: u32,
    pub mean_cv_homodyne_detection_efficiency_permille: u32,
    pub mean_purification_gain_permille: u32,
    pub mean_feedforward_classical_delay_ns: u32,
    pub mean_teleportation_throughput_kpps: u32,
    pub mean_space_ground_link_availability_permille: u32,
}

impl HatpCvTeleportationPurificationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_teleportation_channels: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            teleportation_channel_merkle_root: [0u8; 32],
            purification_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_teleported_quantum_state_fidelity_permille: 0,
            mean_cv_homodyne_detection_efficiency_permille: 0,
            mean_purification_gain_permille: 0,
            mean_feedforward_classical_delay_ns: 0,
            mean_teleportation_throughput_kpps: 0,
            mean_space_ground_link_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize teleportation channel calibration, frequency, and beam waist.
    pub fn initialize_teleportation_channel_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HatpChannelCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HatpCvTeleportationPurificationError> {
        if !(PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY
            ..=PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY)
            .contains(&profile_id)
        {
            return Err(HatpCvTeleportationPurificationError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HatpCvTeleportationPurificationError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HATP_TELEPORTATION_CHANNELS..=MAX_HATP_TELEPORTATION_CHANNELS).contains(&count) {
            return Err(
                HatpCvTeleportationPurificationError::TeleportationChannelsOutOfBounds { count },
            );
        }
        if tx_master == rx_target {
            return Err(HatpCvTeleportationPurificationError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_teleportation_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        match profile_id {
            PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY => {
                self.mean_feedforward_classical_delay_ns = 250; // 250 ns feedforward
                self.mean_teleportation_throughput_kpps = 1200; // 1200 kpps
                self.mean_space_ground_link_availability_permille = 985; // 98.5%
            }
            PROFILE_INTER_ORBITAL_QUANTUM_MEMORY_SWAPPING_MESH => {
                self.mean_feedforward_classical_delay_ns = 120; // 120 ns
                self.mean_teleportation_throughput_kpps = 3500; // 3500 kpps
                self.mean_space_ground_link_availability_permille = 992; // 99.2%
            }
            PROFILE_ATMOSPHERIC_TURBULENCE_IMMUNE_PURIFICATION_FABRIC => {
                self.mean_feedforward_classical_delay_ns = 450; // 450 ns
                self.mean_teleportation_throughput_kpps = 850; // 850 kpps
                self.mean_space_ground_link_availability_permille = 975; // 97.5%
            }
            PROFILE_ZERO_TRUST_NON_LOCAL_QUANTUM_CLOUD_GATEWAY => {
                self.mean_feedforward_classical_delay_ns = 180; // 180 ns
                self.mean_teleportation_throughput_kpps = 5000; // 5000 kpps
                self.mean_space_ground_link_availability_permille = 996; // 99.6%
            }
            _ => {
                self.mean_feedforward_classical_delay_ns = 500;
                self.mean_teleportation_throughput_kpps = 500;
                self.mean_space_ground_link_availability_permille = 950;
            }
        }

        let root = compute_hatp_merkle_root(entries);
        self.teleportation_channel_merkle_root = root;
        self.lifecycle_flags |= FLAG_HATP_TELEPORTATION_CHANNEL_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce teleportation telemetry, fidelity, homodyne efficiency, and purification gain.
    pub fn resolve_teleportation_telemetry_and_purification(
        &mut self,
        telemetry: &[HatpTeleportationTelemetryEntry],
    ) -> Result<[u8; 32], HatpCvTeleportationPurificationError> {
        if (self.lifecycle_flags & FLAG_HATP_TELEPORTATION_CHANNEL_INITIALIZED) == 0 {
            return Err(
                HatpCvTeleportationPurificationError::InvalidLifecycleOrder {
                    required: FLAG_HATP_TELEPORTATION_CHANNEL_INITIALIZED,
                    current: self.lifecycle_flags,
                },
            );
        }
        if telemetry.is_empty() {
            return Err(HatpCvTeleportationPurificationError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_teleportation_channels {
            return Err(HatpCvTeleportationPurificationError::MismatchedEntryCount {
                calibration_count: self.evaluated_teleportation_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_eff = 0u64;
        let mut sum_gain = 0u64;

        for t in telemetry {
            if !(MIN_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE
                ..=MAX_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE)
                .contains(&t.teleported_fidelity_permille)
            {
                return Err(
                    HatpCvTeleportationPurificationError::TeleportedFidelityOutOfBounds {
                        fidelity_permille: t.teleported_fidelity_permille,
                    },
                );
            }
            if !(MIN_HATP_HOMODYNE_EFFICIENCY_PERMILLE..=MAX_HATP_HOMODYNE_EFFICIENCY_PERMILLE)
                .contains(&t.homodyne_efficiency_permille)
            {
                return Err(
                    HatpCvTeleportationPurificationError::HomodyneEfficiencyOutOfBounds {
                        efficiency_permille: t.homodyne_efficiency_permille,
                    },
                );
            }
            if !(MIN_HATP_PURIFICATION_GAIN_PERMILLE..=MAX_HATP_PURIFICATION_GAIN_PERMILLE)
                .contains(&t.purification_gain_permille)
            {
                return Err(
                    HatpCvTeleportationPurificationError::PurificationGainOutOfBounds {
                        gain_permille: t.purification_gain_permille,
                    },
                );
            }

            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.teleported_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.homodyne_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.purification_gain_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.teleported_fidelity_permille as u64;
            sum_eff += t.homodyne_efficiency_permille as u64;
            sum_gain += t.purification_gain_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_eff = (sum_eff / n) as u32;
        let avg_gain = (sum_gain / n) as u32;

        self.mean_teleported_quantum_state_fidelity_permille = avg_fid.clamp(
            MIN_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE,
            MAX_HATP_TELEPORTED_STATE_FIDELITY_PERMILLE,
        );
        self.mean_cv_homodyne_detection_efficiency_permille = avg_eff.clamp(
            MIN_HATP_HOMODYNE_EFFICIENCY_PERMILLE,
            MAX_HATP_HOMODYNE_EFFICIENCY_PERMILLE,
        );
        self.mean_purification_gain_permille = avg_gain.clamp(
            MIN_HATP_PURIFICATION_GAIN_PERMILLE,
            MAX_HATP_PURIFICATION_GAIN_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.purification_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HATP_PURIFICATION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HatpDescriptor, [u8; HATP_TELEPORTATION_WIRE_LEN]),
        HatpCvTeleportationPurificationError,
    > {
        if (self.lifecycle_flags & FLAG_HATP_PURIFICATION_TELEMETRY_RESOLVED) == 0 {
            return Err(
                HatpCvTeleportationPurificationError::InvalidLifecycleOrder {
                    required: FLAG_HATP_PURIFICATION_TELEMETRY_RESOLVED,
                    current: self.lifecycle_flags,
                },
            );
        }
        if next_epoch <= self.current_epoch {
            return Err(HatpCvTeleportationPurificationError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HATP_LATENCY_NS {
            return Err(
                HatpCvTeleportationPurificationError::ExecutionLatencyExceeded { latency_ns },
            );
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HATP_STATE_LATCHED | FLAG_HATP_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and teleported fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.teleportation_channel_merkle_root);
        state_buf[36..68].copy_from_slice(&self.purification_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(
            &self
                .mean_teleported_quantum_state_fidelity_permille
                .to_le_bytes(),
        );
        let latched_root = blake3_hash(&state_buf);

        let mut desc = HatpDescriptor {
            magic: HATP_TELEPORTATION_MAGIC,
            version: HATP_TELEPORTATION_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_teleportation_channels_count: self.evaluated_teleportation_channels,
            mean_teleported_quantum_state_fidelity_permille: self
                .mean_teleported_quantum_state_fidelity_permille,
            mean_cv_homodyne_detection_efficiency_permille: self
                .mean_cv_homodyne_detection_efficiency_permille,
            mean_purification_gain_permille: self.mean_purification_gain_permille,
            mean_feedforward_classical_delay_ns: self.mean_feedforward_classical_delay_ns,
            mean_teleportation_throughput_kpps: self.mean_teleportation_throughput_kpps,
            mean_space_ground_link_availability_permille: self
                .mean_space_ground_link_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            teleportation_channel_merkle_root: self.teleportation_channel_merkle_root,
            purification_telemetry_digest: self.purification_telemetry_digest,
            latched_post_state_root: latched_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_wire = desc.to_wire_bytes();
        let mac = compute_hatp_mac(&unsigned_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Single-step execution helper for tests, simulation, and CLI.
    pub fn execute_full_hatp_lifecycle(
        &mut self,
        profile_id: u16,
        entries: &[HatpChannelCalibrationEntry],
        telemetry: &[HatpTeleportationTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HatpDescriptor, [u8; HATP_TELEPORTATION_WIRE_LEN]),
        HatpCvTeleportationPurificationError,
    > {
        let t0 = Instant::now();
        self.initialize_teleportation_channel_and_calibration(
            profile_id, entries, tx_master, rx_target,
        )?;
        self.resolve_teleportation_telemetry_and_purification(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 250 IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hatp_descriptor_size_and_magic() {
        assert_eq!(
            core::mem::size_of::<HatpDescriptor>(),
            HATP_TELEPORTATION_WIRE_LEN
        );
        assert_eq!(HATP_TELEPORTATION_WIRE_LEN, 240);
        assert_eq!(HATP_TELEPORTATION_MAGIC, [0x48, 0x41, 0x54, 0x50]);
    }

    #[test]
    fn test_hatp_lifecycle_and_mac_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = [0x55u8; 32];
        let target = [0x66u8; 32];
        let mut engine = HatpCvTeleportationPurificationEngine::new(0).with_auth_key(auth_key);

        let channels: Vec<_> = (1..=16).map(make_test_hatp_channel).collect();
        let telemetry: Vec<_> = (1..=16)
            .map(|i| HatpTeleportationTelemetryEntry {
                channel_id: i,
                teleported_fidelity_permille: 965 + (i % 6) * 4,
                homodyne_efficiency_permille: 950 + (i % 8) * 5,
                purification_gain_permille: 600 + (i % 10) * 20,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hatp_lifecycle(
                PROFILE_SPACE_GROUND_COHERENT_CV_TELEPORTATION_RELAY,
                &channels,
                &telemetry,
                &master,
                &target,
                1,
            )
            .expect("HATP lifecycle execution failure");

        assert_eq!(desc.epoch, 1);
        assert_eq!(wire.len(), 240);
        assert_eq!(&wire[0..4], &HATP_TELEPORTATION_MAGIC);

        let decoded = HatpDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("HATP descriptor from wire bytes decoding failure");
        assert_eq!(decoded.epoch, 1);
        assert_eq!(decoded.evaluated_teleportation_channels_count, 16);
        assert_eq!(decoded.mean_feedforward_classical_delay_ns, 250);
        assert_eq!(decoded.tx_master_hgei, master);
        assert_eq!(decoded.rx_target_hgei, target);
    }

    #[test]
    fn test_hatp_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let master = [0x33u8; 32];
        let target = [0x44u8; 32];
        let mut engine = HatpCvTeleportationPurificationEngine::new(0).with_auth_key(auth_key);

        let channels: Vec<_> = (1..=8).map(make_test_hatp_channel).collect();
        let telemetry: Vec<_> = (1..=8)
            .map(|i| HatpTeleportationTelemetryEntry {
                channel_id: i,
                teleported_fidelity_permille: 975,
                homodyne_efficiency_permille: 960,
                purification_gain_permille: 650,
            })
            .collect();

        let (_desc, mut wire) = engine
            .execute_full_hatp_lifecycle(
                PROFILE_INTER_ORBITAL_QUANTUM_MEMORY_SWAPPING_MESH,
                &channels,
                &telemetry,
                &master,
                &target,
                3,
            )
            .expect("HATP lifecycle failed");

        // Tamper with payload byte
        wire[20] ^= 0x01;
        let err = HatpDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect_err("Should reject tampered payload");
        assert_eq!(
            err,
            HatpCvTeleportationPurificationError::MacVerificationFailed
        );
    }
}
