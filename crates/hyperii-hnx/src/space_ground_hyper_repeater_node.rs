#![forbid(unsafe_code)]
//! # Stage 238: Trans-Atmospheric Coherent Space-to-Ground High-Dimensional Hyper-Entangled Quantum Repeater Node Fabric (`HAQR`)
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
//! - ADR-469: Trans-Atmospheric High-Dimensional Hyper-Entangled Quantum Repeater Node Fabric (Stage 238)
//!
//! Conformance: CONF-220 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 238 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAQR" (0x48, 0x41, 0x51, 0x52).
pub const HAQR_REPEATER_FABRIC_MAGIC: [u8; 4] = [0x48, 0x41, 0x51, 0x52];

/// Current Protocol Version for Stage 238.
pub const HAQR_REPEATER_FABRIC_VERSION: u8 = 1;

/// Canonical wire length for Stage 238: strictly 240 bytes.
pub const HAQR_REPEATER_FABRIC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAQR_REPEATER_FABRIC_STR: &str = "HYPERII-V3-HAQR-REPEATER-FABRIC-V1";

// ============================================================================
// STAGE 238 PROFILES
// ============================================================================

/// Profile 1: LEO to Ground Entanglement Purification Repeater.
pub const PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER: u16 = 1;

/// Profile 2: GEO Synchronous Long-Coherence Quantum Memory.
pub const PROFILE_GEO_SYNCHRONOUS_LONG_COHERENCE_QUANTUM_MEMORY: u16 = 2;

/// Profile 3: Ground Station Adaptive Bell-State Purification.
pub const PROFILE_GROUND_STATION_ADAPTIVE_BELL_STATE_PURIFICATION: u16 = 3;

/// Profile 4: Deep Space Interplanetary Multi-Hop Repeater.
pub const PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER: u16 = 4;

// ============================================================================
// STAGE 238 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAQR_REPEATER_TOPOLOGY_INITIALIZED: u8 = 0x01;
pub const FLAG_HAQR_PURIFICATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAQR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAQR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAQR_STAGES: u8 = FLAG_HAQR_REPEATER_TOPOLOGY_INITIALIZED
    | FLAG_HAQR_PURIFICATION_TELEMETRY_RESOLVED
    | FLAG_HAQR_STATE_LATCHED
    | FLAG_HAQR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 238 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAQR_REPEATER_NODES: u32 = 1;
pub const MAX_HAQR_REPEATER_NODES: u32 = 1024;
pub const MIN_HAQR_SWAP_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAQR_SWAP_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAQR_PURIFICATION_GAIN_SCALED_100: u32 = 100; // 1.00x
pub const MAX_HAQR_PURIFICATION_GAIN_SCALED_100: u32 = 500; // 5.00x
pub const MIN_HAQR_MEMORY_COHERENCE_TIME_US: u32 = 10;
pub const MAX_HAQR_MEMORY_COHERENCE_TIME_US: u32 = 1_000_000; // 1 second
pub const MIN_HAQR_SECRET_KEY_RATE_KBPS: u32 = 1;
pub const MAX_HAQR_SECRET_KEY_RATE_KBPS: u32 = 100_000;
pub const MAX_HAQR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single trans-atmospheric hyper-entangled quantum repeater node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqrNodeCalibrationEntry {
    pub node_id: u32,
    pub optical_wavelength_nm: u32,
    pub memory_storage_time_us: u32,
    pub purification_rounds: u32,
}

/// Telemetry entry for entanglement swapping fidelity, purification gain, and memory coherence time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqrPurificationTelemetryEntry {
    pub node_id: u32,
    pub entanglement_swap_fidelity_permille: u32,
    pub purification_gain_scaled_100: u32,
    pub quantum_memory_coherence_us: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 238 HAQR Repeater Node Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaqrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_swap_fidelity_permille: u32,
    pub mean_purification_gain_scaled_100: u32,
    pub mean_memory_coherence_time_us: u32,
    pub mean_secret_key_rate_kbps: u32,
    pub mean_entanglement_degrees_of_freedom: u32,
    pub mean_repeater_throughput_mbps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub repeater_topology_merkle_root: [u8; 32],
    pub purification_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaqrDescriptor>() == HAQR_REPEATER_FABRIC_WIRE_LEN);

impl HaqrDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAQR_REPEATER_FABRIC_WIRE_LEN] {
        let mut bytes = [0u8; HAQR_REPEATER_FABRIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_swap_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_purification_gain_scaled_100.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_memory_coherence_time_us.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_secret_key_rate_kbps.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_entanglement_degrees_of_freedom.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_repeater_throughput_mbps.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.repeater_topology_merkle_root);
        bytes[144..176].copy_from_slice(&self.purification_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_haqr_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAQR_REPEATER_FABRIC_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HaqrRepeaterError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAQR_REPEATER_FABRIC_MAGIC {
            return Err(HaqrRepeaterError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HAQR_REPEATER_FABRIC_VERSION {
            return Err(HaqrRepeaterError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAQR_STAGES {
            return Err(HaqrRepeaterError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER
            ..=PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER)
            .contains(&profile_id)
        {
            return Err(HaqrRepeaterError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAQR_REPEATER_NODES..=MAX_HAQR_REPEATER_NODES).contains(&evaluated_nodes_count) {
            return Err(HaqrRepeaterError::NodesOutOfBounds {
                count: evaluated_nodes_count,
            });
        }

        let mean_swap_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAQR_SWAP_FIDELITY_PERMILLE..=MAX_HAQR_SWAP_FIDELITY_PERMILLE)
            .contains(&mean_swap_fidelity_permille)
        {
            return Err(HaqrRepeaterError::FidelityOutOfBounds {
                fidelity_permille: mean_swap_fidelity_permille,
            });
        }

        let mean_purification_gain_scaled_100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAQR_PURIFICATION_GAIN_SCALED_100..=MAX_HAQR_PURIFICATION_GAIN_SCALED_100)
            .contains(&mean_purification_gain_scaled_100)
        {
            return Err(HaqrRepeaterError::PurificationGainOutOfBounds {
                gain_scaled: mean_purification_gain_scaled_100,
            });
        }

        let mean_memory_coherence_time_us =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAQR_MEMORY_COHERENCE_TIME_US..=MAX_HAQR_MEMORY_COHERENCE_TIME_US)
            .contains(&mean_memory_coherence_time_us)
        {
            return Err(HaqrRepeaterError::MemoryCoherenceOutOfBounds {
                coherence_us: mean_memory_coherence_time_us,
            });
        }

        let mean_secret_key_rate_kbps =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAQR_SECRET_KEY_RATE_KBPS..=MAX_HAQR_SECRET_KEY_RATE_KBPS)
            .contains(&mean_secret_key_rate_kbps)
        {
            return Err(HaqrRepeaterError::SecretKeyRateOutOfBounds {
                rate_kbps: mean_secret_key_rate_kbps,
            });
        }

        let mean_entanglement_degrees_of_freedom =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_repeater_throughput_mbps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAQR_LATENCY_NS {
            return Err(HaqrRepeaterError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HaqrRepeaterError::EndpointIdentityCollision);
        }

        let mut repeater_topology_merkle_root = [0u8; 32];
        repeater_topology_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut purification_telemetry_digest = [0u8; 32];
        purification_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_nodes_count,
            mean_swap_fidelity_permille,
            mean_purification_gain_scaled_100,
            mean_memory_coherence_time_us,
            mean_secret_key_rate_kbps,
            mean_entanglement_degrees_of_freedom,
            mean_repeater_throughput_mbps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            repeater_topology_merkle_root,
            purification_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HaqrRepeaterError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 238 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaqrRepeaterError {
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
    NodesOutOfBounds {
        count: u32,
    },
    FidelityOutOfBounds {
        fidelity_permille: u32,
    },
    PurificationGainOutOfBounds {
        gain_scaled: u32,
    },
    MemoryCoherenceOutOfBounds {
        coherence_us: u32,
    },
    SecretKeyRateOutOfBounds {
        rate_kbps: u32,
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

impl fmt::Display for HaqrRepeaterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid HAQR magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HAQR version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HAQR flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAQR profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Repeater calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Purification telemetry entries cannot be empty")
            }
            Self::NodesOutOfBounds { count } => write!(f, "Node count out of bounds: {}", count),
            Self::FidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Swap fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::PurificationGainOutOfBounds { gain_scaled } => {
                write!(f, "Purification gain out of bounds: {}", gain_scaled)
            }
            Self::MemoryCoherenceOutOfBounds { coherence_us } => {
                write!(f, "Memory coherence out of bounds: {} us", coherence_us)
            }
            Self::SecretKeyRateOutOfBounds { rate_kbps } => {
                write!(f, "Secret key rate out of bounds: {} kbps", rate_kbps)
            }
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => {
                write!(
                    f,
                    "Entry count mismatch: cal={}, telem={}",
                    calibration_count, telemetry_count
                )
            }
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current={}, next={}", current, next)
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Tx master and Rx target identities cannot be identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency exceeded SLO: {} ns", latency_ns)
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => {
                write!(
                    f,
                    "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                    required, current
                )
            }
        }
    }
}

impl std::error::Error for HaqrRepeaterError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_haqr_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAQR_REPEATER_FABRIC_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAQR_REPEATER_FABRIC_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_haqr_merkle_root(entries: &[HaqrNodeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.optical_wavelength_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.memory_storage_time_us.to_le_bytes());
            buf[12..16].copy_from_slice(&e.purification_rounds.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&combined));
            } else {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[0]);
                next_layer.push(blake3_hash(&combined));
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_haqr_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xFB;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 238 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 238 HAQR Repeater Node Fabric Engine.
pub struct HaqrRepeaterNodeFabricEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_nodes: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    repeater_topology_merkle_root: [u8; 32],
    purification_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_swap_fidelity_permille: u32,
    pub mean_purification_gain_scaled_100: u32,
    pub mean_memory_coherence_time_us: u32,
    pub mean_secret_key_rate_kbps: u32,
    pub mean_entanglement_degrees_of_freedom: u32,
    pub mean_repeater_throughput_mbps: u32,
}

impl HaqrRepeaterNodeFabricEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            repeater_topology_merkle_root: [0u8; 32],
            purification_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_swap_fidelity_permille: 0,
            mean_purification_gain_scaled_100: 0,
            mean_memory_coherence_time_us: 0,
            mean_secret_key_rate_kbps: 0,
            mean_entanglement_degrees_of_freedom: 0,
            mean_repeater_throughput_mbps: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize space-ground repeater node topology, memory storage, and purification settings.
    pub fn initialize_repeater_topology(
        &mut self,
        profile_id: u16,
        entries: &[HaqrNodeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HaqrRepeaterError> {
        if !(PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER
            ..=PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER)
            .contains(&profile_id)
        {
            return Err(HaqrRepeaterError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HaqrRepeaterError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAQR_REPEATER_NODES..=MAX_HAQR_REPEATER_NODES).contains(&count) {
            return Err(HaqrRepeaterError::NodesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HaqrRepeaterError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_nodes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set DoF and baseline throughput based on profile
        match profile_id {
            PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER => {
                self.mean_entanglement_degrees_of_freedom = 2; // Polarization + Time-Bin
                self.mean_repeater_throughput_mbps = 6000;
                self.mean_secret_key_rate_kbps = 3200;
            }
            PROFILE_GEO_SYNCHRONOUS_LONG_COHERENCE_QUANTUM_MEMORY => {
                self.mean_entanglement_degrees_of_freedom = 3; // Polarization + Time-Bin + Frequency-Bin
                self.mean_repeater_throughput_mbps = 12000;
                self.mean_secret_key_rate_kbps = 5400;
            }
            PROFILE_GROUND_STATION_ADAPTIVE_BELL_STATE_PURIFICATION => {
                self.mean_entanglement_degrees_of_freedom = 4; // Polarization + Time-Bin + OAM + Frequency
                self.mean_repeater_throughput_mbps = 18000;
                self.mean_secret_key_rate_kbps = 7500;
            }
            PROFILE_DEEP_SPACE_INTERPLANETARY_MULTI_HOP_REPEATER => {
                self.mean_entanglement_degrees_of_freedom = 2; // Polarization + Time-Bin
                self.mean_repeater_throughput_mbps = 1500;
                self.mean_secret_key_rate_kbps = 800;
            }
            _ => {
                self.mean_entanglement_degrees_of_freedom = 2;
                self.mean_repeater_throughput_mbps = 5000;
                self.mean_secret_key_rate_kbps = 2000;
            }
        }

        let root = compute_haqr_merkle_root(entries);
        self.repeater_topology_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAQR_REPEATER_TOPOLOGY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce entanglement swapping fidelity, purification gain, and quantum memory coherence time.
    pub fn resolve_purification_telemetry(
        &mut self,
        telemetry: &[HaqrPurificationTelemetryEntry],
    ) -> Result<[u8; 32], HaqrRepeaterError> {
        if (self.lifecycle_flags & FLAG_HAQR_REPEATER_TOPOLOGY_INITIALIZED) == 0 {
            return Err(HaqrRepeaterError::InvalidLifecycleOrder {
                required: FLAG_HAQR_REPEATER_TOPOLOGY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HaqrRepeaterError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_nodes {
            return Err(HaqrRepeaterError::MismatchedEntryCount {
                calibration_count: self.evaluated_nodes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fidelity = 0u64;
        let mut sum_gain = 0u64;
        let mut sum_coherence = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.entanglement_swap_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.purification_gain_scaled_100.to_le_bytes());
            buf[12..16].copy_from_slice(&t.quantum_memory_coherence_us.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fidelity += t.entanglement_swap_fidelity_permille as u64;
            sum_gain += t.purification_gain_scaled_100 as u64;
            sum_coherence += t.quantum_memory_coherence_us as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fidelity = (sum_fidelity / n) as u32;
        let avg_gain = (sum_gain / n) as u32;
        let avg_coherence = (sum_coherence / n) as u32;

        self.mean_swap_fidelity_permille = avg_fidelity.clamp(
            MIN_HAQR_SWAP_FIDELITY_PERMILLE,
            MAX_HAQR_SWAP_FIDELITY_PERMILLE,
        );
        self.mean_purification_gain_scaled_100 = avg_gain.clamp(
            MIN_HAQR_PURIFICATION_GAIN_SCALED_100,
            MAX_HAQR_PURIFICATION_GAIN_SCALED_100,
        );
        self.mean_memory_coherence_time_us = avg_coherence.clamp(
            MIN_HAQR_MEMORY_COHERENCE_TIME_US,
            MAX_HAQR_MEMORY_COHERENCE_TIME_US,
        );

        let digest = blake3_hash(&telem_bytes);
        self.purification_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAQR_PURIFICATION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HaqrDescriptor, [u8; HAQR_REPEATER_FABRIC_WIRE_LEN]), HaqrRepeaterError> {
        if (self.lifecycle_flags & FLAG_HAQR_PURIFICATION_TELEMETRY_RESOLVED) == 0 {
            return Err(HaqrRepeaterError::InvalidLifecycleOrder {
                required: FLAG_HAQR_PURIFICATION_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HaqrRepeaterError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAQR_LATENCY_NS {
            return Err(HaqrRepeaterError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAQR_STATE_LATCHED | FLAG_HAQR_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and swap fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.repeater_topology_merkle_root);
        state_buf[36..68].copy_from_slice(&self.purification_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_swap_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HaqrDescriptor {
            magic: HAQR_REPEATER_FABRIC_MAGIC,
            version: HAQR_REPEATER_FABRIC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_nodes_count: self.evaluated_nodes,
            mean_swap_fidelity_permille: self.mean_swap_fidelity_permille,
            mean_purification_gain_scaled_100: self.mean_purification_gain_scaled_100,
            mean_memory_coherence_time_us: self.mean_memory_coherence_time_us,
            mean_secret_key_rate_kbps: self.mean_secret_key_rate_kbps,
            mean_entanglement_degrees_of_freedom: self.mean_entanglement_degrees_of_freedom,
            mean_repeater_throughput_mbps: self.mean_repeater_throughput_mbps,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            repeater_topology_merkle_root: self.repeater_topology_merkle_root,
            purification_telemetry_digest: self.purification_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_haqr_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HaqrNodeCalibrationEntry],
        telemetry: &[HaqrPurificationTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HaqrDescriptor, [u8; HAQR_REPEATER_FABRIC_WIRE_LEN]), HaqrRepeaterError> {
        let t0 = Instant::now();
        self.initialize_repeater_topology(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_purification_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage238_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<HaqrDescriptor>(),
            HAQR_REPEATER_FABRIC_WIRE_LEN,
            "HaqrDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage238_merkle_root_single_and_odd() {
        let single = vec![HaqrNodeCalibrationEntry {
            node_id: 1,
            optical_wavelength_nm: 1550,
            memory_storage_time_us: 1000,
            purification_rounds: 3,
        }];
        let r1 = compute_haqr_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            HaqrNodeCalibrationEntry {
                node_id: 2,
                optical_wavelength_nm: 1552,
                memory_storage_time_us: 1200,
                purification_rounds: 4,
            },
            HaqrNodeCalibrationEntry {
                node_id: 3,
                optical_wavelength_nm: 1554,
                memory_storage_time_us: 1400,
                purification_rounds: 5,
            },
        ];
        let r_odd = compute_haqr_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage238_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_haqr_node(0x11);
        let target = make_test_haqr_node(0x22);

        let calibration = vec![
            HaqrNodeCalibrationEntry {
                node_id: 1,
                optical_wavelength_nm: 1550,
                memory_storage_time_us: 1000,
                purification_rounds: 3,
            },
            HaqrNodeCalibrationEntry {
                node_id: 2,
                optical_wavelength_nm: 1552,
                memory_storage_time_us: 1200,
                purification_rounds: 4,
            },
        ];

        let telemetry = vec![
            HaqrPurificationTelemetryEntry {
                node_id: 1,
                entanglement_swap_fidelity_permille: 981,
                purification_gain_scaled_100: 240,
                quantum_memory_coherence_us: 50_000,
            },
            HaqrPurificationTelemetryEntry {
                node_id: 2,
                entanglement_swap_fidelity_permille: 983,
                purification_gain_scaled_100: 250,
                quantum_memory_coherence_us: 52_000,
            },
        ];

        let mut engine = HaqrRepeaterNodeFabricEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_haqr_lifecycle(
                PROFILE_LEO_GROUND_ENTANGLEMENT_PURIFICATION_REPEATER,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 238 HAQR lifecycle failed");

        assert_eq!(desc.magic, HAQR_REPEATER_FABRIC_MAGIC);
        assert_eq!(desc.version, HAQR_REPEATER_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAQR_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_swap_fidelity_permille, 982);
        assert_eq!(desc.mean_purification_gain_scaled_100, 245);
        assert_eq!(desc.mean_memory_coherence_time_us, 51_000);
        assert_eq!(desc.mean_entanglement_degrees_of_freedom, 2);
        assert_eq!(desc.mean_repeater_throughput_mbps, 6000);
        assert_eq!(desc.mean_secret_key_rate_kbps, 3200);
        assert_eq!(wire.len(), HAQR_REPEATER_FABRIC_WIRE_LEN);

        let decoded =
            HaqrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
