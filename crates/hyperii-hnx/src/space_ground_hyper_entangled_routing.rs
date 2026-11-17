#![forbid(unsafe_code)]
//! # Stage 236: Trans-Atmospheric Coherent Space-to-Ground Hyper-Entangled High-Capacity Routing Mesh Fabric (`HAHR`)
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
//! - ADR-467: Trans-Atmospheric Space-to-Ground Hyper-Entangled High-Capacity Routing Mesh Fabric (Stage 236)
//!
//! Conformance: CONF-218 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 236 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAHR" (0x48, 0x41, 0x48, 0x52).
pub const HAHR_ROUTING_FABRIC_MAGIC: [u8; 4] = [0x48, 0x41, 0x48, 0x52];

/// Current Protocol Version for Stage 236.
pub const HAHR_ROUTING_FABRIC_VERSION: u8 = 1;

/// Canonical wire length for Stage 236: strictly 240 bytes.
pub const HAHR_ROUTING_FABRIC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAHR_ROUTING_FABRIC_STR: &str = "HYPERII-V3-HAHR-ROUTING-FABRIC-V1";

// ============================================================================
// STAGE 236 PROFILES
// ============================================================================

/// Profile 1: LEO to Ground Polarization & Time-Bin Hyper-Entangled Routing.
pub const PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING: u16 = 1;

/// Profile 2: GEO Feeder Multi-Band Hyper-Entanglement Mesh.
pub const PROFILE_GEO_FEEDER_MULTI_BAND_HYPER_ENTANGLEMENT_MESH: u16 = 2;

/// Profile 3: Ground Station Adaptive Hyper-Entangled Quantum State Sorting.
pub const PROFILE_GROUND_STATION_ADAPTIVE_HYPER_ENTANGLED_SORTING: u16 = 3;

/// Profile 4: Deep Space Long-Baseline Hyper-Entangled Relay.
pub const PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY: u16 = 4;

// ============================================================================
// STAGE 236 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAHR_CHANNEL_FABRIC_INITIALIZED: u8 = 0x01;
pub const FLAG_HAHR_HYPER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAHR_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAHR_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAHR_STAGES: u8 = FLAG_HAHR_CHANNEL_FABRIC_INITIALIZED
    | FLAG_HAHR_HYPER_TELEMETRY_RESOLVED
    | FLAG_HAHR_STATE_LATCHED
    | FLAG_HAHR_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 236 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAHR_CHANNELS: u32 = 1;
pub const MAX_HAHR_CHANNELS: u32 = 1024;
pub const MIN_HAHR_CHSH_SCALED_100: u32 = 200; // 2.00 classical limit
pub const MAX_HAHR_CHSH_SCALED_100: u32 = 283; // 2.83 Tsirelson bound
pub const MIN_HAHR_HYPER_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAHR_HYPER_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAHR_QBER_PERMILLE: u32 = 1; // 0.1%
pub const MAX_HAHR_QBER_PERMILLE: u32 = 110; // 11.0% Shor-Preskill limit
pub const MIN_HAHR_SECRET_KEY_RATE_KBPS: u32 = 1;
pub const MAX_HAHR_SECRET_KEY_RATE_KBPS: u32 = 100_000;
pub const MAX_HAHR_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single trans-atmospheric hyper-entanglement channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahrChannelCalibrationEntry {
    pub channel_id: u32,
    pub optical_wavelength_nm: u32,
    pub time_bin_spacing_ps: u32,
    pub oam_topological_charge: u32,
}

/// Telemetry entry for CHSH violation, hyper-entanglement fidelity, and QBER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahrHyperTelemetryEntry {
    pub channel_id: u32,
    pub chsh_parameter_scaled_100: u32,
    pub hyper_fidelity_permille: u32,
    pub qber_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 236 HAHR Routing Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HahrDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channels_count: u32,
    pub mean_chsh_parameter_scaled_100: u32,
    pub mean_hyper_fidelity_permille: u32,
    pub mean_qber_permille: u32,
    pub mean_secret_key_rate_kbps: u32,
    pub mean_entanglement_degrees_of_freedom: u32,
    pub mean_routing_throughput_mbps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub channel_fabric_merkle_root: [u8; 32],
    pub hyper_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HahrDescriptor>() == HAHR_ROUTING_FABRIC_WIRE_LEN);

impl HahrDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAHR_ROUTING_FABRIC_WIRE_LEN] {
        let mut bytes = [0u8; HAHR_ROUTING_FABRIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_chsh_parameter_scaled_100.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_hyper_fidelity_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_qber_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_secret_key_rate_kbps.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_entanglement_degrees_of_freedom.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_routing_throughput_mbps.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.channel_fabric_merkle_root);
        bytes[144..176].copy_from_slice(&self.hyper_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_hahr_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HAHR_ROUTING_FABRIC_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HahrRoutingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAHR_ROUTING_FABRIC_MAGIC {
            return Err(HahrRoutingError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HAHR_ROUTING_FABRIC_VERSION {
            return Err(HahrRoutingError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HAHR_STAGES {
            return Err(HahrRoutingError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING
            ..=PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY)
            .contains(&profile_id)
        {
            return Err(HahrRoutingError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HAHR_CHANNELS..=MAX_HAHR_CHANNELS).contains(&evaluated_channels_count) {
            return Err(HahrRoutingError::ChannelsOutOfBounds {
                count: evaluated_channels_count,
            });
        }

        let mean_chsh_parameter_scaled_100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HAHR_CHSH_SCALED_100..=MAX_HAHR_CHSH_SCALED_100)
            .contains(&mean_chsh_parameter_scaled_100)
        {
            return Err(HahrRoutingError::ChshOutOfBounds {
                chsh_scaled: mean_chsh_parameter_scaled_100,
            });
        }

        let mean_hyper_fidelity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HAHR_HYPER_FIDELITY_PERMILLE..=MAX_HAHR_HYPER_FIDELITY_PERMILLE)
            .contains(&mean_hyper_fidelity_permille)
        {
            return Err(HahrRoutingError::FidelityOutOfBounds {
                fidelity_permille: mean_hyper_fidelity_permille,
            });
        }

        let mean_qber_permille = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HAHR_QBER_PERMILLE..=MAX_HAHR_QBER_PERMILLE).contains(&mean_qber_permille) {
            return Err(HahrRoutingError::QberOutOfBounds {
                qber_permille: mean_qber_permille,
            });
        }

        let mean_secret_key_rate_kbps =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HAHR_SECRET_KEY_RATE_KBPS..=MAX_HAHR_SECRET_KEY_RATE_KBPS)
            .contains(&mean_secret_key_rate_kbps)
        {
            return Err(HahrRoutingError::SecretKeyRateOutOfBounds {
                rate_kbps: mean_secret_key_rate_kbps,
            });
        }

        let mean_entanglement_degrees_of_freedom =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_routing_throughput_mbps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAHR_LATENCY_NS {
            return Err(HahrRoutingError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HahrRoutingError::EndpointIdentityCollision);
        }

        let mut channel_fabric_merkle_root = [0u8; 32];
        channel_fabric_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut hyper_telemetry_digest = [0u8; 32];
        hyper_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_channels_count,
            mean_chsh_parameter_scaled_100,
            mean_hyper_fidelity_permille,
            mean_qber_permille,
            mean_secret_key_rate_kbps,
            mean_entanglement_degrees_of_freedom,
            mean_routing_throughput_mbps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            channel_fabric_merkle_root,
            hyper_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HahrRoutingError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 236 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HahrRoutingError {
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
    ChannelsOutOfBounds {
        count: u32,
    },
    ChshOutOfBounds {
        chsh_scaled: u32,
    },
    FidelityOutOfBounds {
        fidelity_permille: u32,
    },
    QberOutOfBounds {
        qber_permille: u32,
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

impl fmt::Display for HahrRoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid HAHR magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HAHR version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HAHR flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAHR profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Channel calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => write!(f, "Hyper telemetry entries cannot be empty"),
            Self::ChannelsOutOfBounds { count } => {
                write!(f, "Channel count out of bounds: {}", count)
            }
            Self::ChshOutOfBounds { chsh_scaled } => {
                write!(f, "CHSH parameter out of bounds: {}", chsh_scaled)
            }
            Self::FidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Hyper fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::QberOutOfBounds { qber_permille } => {
                write!(f, "QBER out of bounds: {} permille", qber_permille)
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

impl std::error::Error for HahrRoutingError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_hahr_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HAHR_ROUTING_FABRIC_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HAHR_ROUTING_FABRIC_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hahr_merkle_root(entries: &[HahrChannelCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.optical_wavelength_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.time_bin_spacing_ps.to_le_bytes());
            buf[12..16].copy_from_slice(&e.oam_topological_charge.to_le_bytes());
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

pub fn make_test_hahr_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xEA;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 236 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 236 HAHR Routing Fabric Engine.
pub struct HahrRoutingFabricEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_channels: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    channel_fabric_merkle_root: [u8; 32],
    hyper_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_chsh_parameter_scaled_100: u32,
    pub mean_hyper_fidelity_permille: u32,
    pub mean_qber_permille: u32,
    pub mean_secret_key_rate_kbps: u32,
    pub mean_entanglement_degrees_of_freedom: u32,
    pub mean_routing_throughput_mbps: u32,
}

impl HahrRoutingFabricEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_channels: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            channel_fabric_merkle_root: [0u8; 32],
            hyper_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_chsh_parameter_scaled_100: 0,
            mean_hyper_fidelity_permille: 0,
            mean_qber_permille: 0,
            mean_secret_key_rate_kbps: 0,
            mean_entanglement_degrees_of_freedom: 0,
            mean_routing_throughput_mbps: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize space-ground channel fabric, wavelengths, and degree of freedom settings.
    pub fn initialize_channel_fabric(
        &mut self,
        profile_id: u16,
        entries: &[HahrChannelCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HahrRoutingError> {
        if !(PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING
            ..=PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY)
            .contains(&profile_id)
        {
            return Err(HahrRoutingError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HahrRoutingError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HAHR_CHANNELS..=MAX_HAHR_CHANNELS).contains(&count) {
            return Err(HahrRoutingError::ChannelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HahrRoutingError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set DoF and baseline throughput based on profile
        match profile_id {
            PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING => {
                self.mean_entanglement_degrees_of_freedom = 2; // Polarization + Time-Bin
                self.mean_routing_throughput_mbps = 5000;
                self.mean_secret_key_rate_kbps = 2400;
            }
            PROFILE_GEO_FEEDER_MULTI_BAND_HYPER_ENTANGLEMENT_MESH => {
                self.mean_entanglement_degrees_of_freedom = 3; // Polarization + Time-Bin + Frequency-Bin
                self.mean_routing_throughput_mbps = 10000;
                self.mean_secret_key_rate_kbps = 4800;
            }
            PROFILE_GROUND_STATION_ADAPTIVE_HYPER_ENTANGLED_SORTING => {
                self.mean_entanglement_degrees_of_freedom = 4; // Polarization + Time-Bin + OAM + Frequency
                self.mean_routing_throughput_mbps = 15000;
                self.mean_secret_key_rate_kbps = 6200;
            }
            PROFILE_DEEP_SPACE_LONG_BASELINE_HYPER_ENTANGLED_RELAY => {
                self.mean_entanglement_degrees_of_freedom = 2; // Polarization + Time-Bin
                self.mean_routing_throughput_mbps = 1200;
                self.mean_secret_key_rate_kbps = 600;
            }
            _ => {
                self.mean_entanglement_degrees_of_freedom = 2;
                self.mean_routing_throughput_mbps = 5000;
                self.mean_secret_key_rate_kbps = 2000;
            }
        }

        let root = compute_hahr_merkle_root(entries);
        self.channel_fabric_merkle_root = root;
        self.lifecycle_flags |= FLAG_HAHR_CHANNEL_FABRIC_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce hyper-entanglement telemetry, CHSH inequality violation, and QBER.
    pub fn resolve_hyper_telemetry_and_routing(
        &mut self,
        telemetry: &[HahrHyperTelemetryEntry],
    ) -> Result<[u8; 32], HahrRoutingError> {
        if (self.lifecycle_flags & FLAG_HAHR_CHANNEL_FABRIC_INITIALIZED) == 0 {
            return Err(HahrRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAHR_CHANNEL_FABRIC_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HahrRoutingError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_channels {
            return Err(HahrRoutingError::MismatchedEntryCount {
                calibration_count: self.evaluated_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_chsh = 0u64;
        let mut sum_fidelity = 0u64;
        let mut sum_qber = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.chsh_parameter_scaled_100.to_le_bytes());
            buf[8..12].copy_from_slice(&t.hyper_fidelity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.qber_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_chsh += t.chsh_parameter_scaled_100 as u64;
            sum_fidelity += t.hyper_fidelity_permille as u64;
            sum_qber += t.qber_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_chsh = (sum_chsh / n) as u32;
        let avg_fidelity = (sum_fidelity / n) as u32;
        let avg_qber = (sum_qber / n) as u32;

        self.mean_chsh_parameter_scaled_100 =
            avg_chsh.clamp(MIN_HAHR_CHSH_SCALED_100, MAX_HAHR_CHSH_SCALED_100);
        self.mean_hyper_fidelity_permille = avg_fidelity.clamp(
            MIN_HAHR_HYPER_FIDELITY_PERMILLE,
            MAX_HAHR_HYPER_FIDELITY_PERMILLE,
        );
        self.mean_qber_permille = avg_qber.clamp(MIN_HAHR_QBER_PERMILLE, MAX_HAHR_QBER_PERMILLE);

        let digest = blake3_hash(&telem_bytes);
        self.hyper_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAHR_HYPER_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HahrDescriptor, [u8; HAHR_ROUTING_FABRIC_WIRE_LEN]), HahrRoutingError> {
        if (self.lifecycle_flags & FLAG_HAHR_HYPER_TELEMETRY_RESOLVED) == 0 {
            return Err(HahrRoutingError::InvalidLifecycleOrder {
                required: FLAG_HAHR_HYPER_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HahrRoutingError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HAHR_LATENCY_NS {
            return Err(HahrRoutingError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HAHR_STATE_LATCHED | FLAG_HAHR_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and hyper fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.channel_fabric_merkle_root);
        state_buf[36..68].copy_from_slice(&self.hyper_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_hyper_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HahrDescriptor {
            magic: HAHR_ROUTING_FABRIC_MAGIC,
            version: HAHR_ROUTING_FABRIC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_channels_count: self.evaluated_channels,
            mean_chsh_parameter_scaled_100: self.mean_chsh_parameter_scaled_100,
            mean_hyper_fidelity_permille: self.mean_hyper_fidelity_permille,
            mean_qber_permille: self.mean_qber_permille,
            mean_secret_key_rate_kbps: self.mean_secret_key_rate_kbps,
            mean_entanglement_degrees_of_freedom: self.mean_entanglement_degrees_of_freedom,
            mean_routing_throughput_mbps: self.mean_routing_throughput_mbps,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            channel_fabric_merkle_root: self.channel_fabric_merkle_root,
            hyper_telemetry_digest: self.hyper_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_hahr_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HahrChannelCalibrationEntry],
        telemetry: &[HahrHyperTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HahrDescriptor, [u8; HAHR_ROUTING_FABRIC_WIRE_LEN]), HahrRoutingError> {
        let t0 = Instant::now();
        self.initialize_channel_fabric(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_hyper_telemetry_and_routing(telemetry)?;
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
    fn test_stage236_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<HahrDescriptor>(),
            HAHR_ROUTING_FABRIC_WIRE_LEN,
            "HahrDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage236_merkle_root_single_and_odd() {
        let single = vec![HahrChannelCalibrationEntry {
            channel_id: 1,
            optical_wavelength_nm: 1550,
            time_bin_spacing_ps: 200,
            oam_topological_charge: 1,
        }];
        let r1 = compute_hahr_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            HahrChannelCalibrationEntry {
                channel_id: 2,
                optical_wavelength_nm: 1552,
                time_bin_spacing_ps: 210,
                oam_topological_charge: 2,
            },
            HahrChannelCalibrationEntry {
                channel_id: 3,
                optical_wavelength_nm: 1554,
                time_bin_spacing_ps: 220,
                oam_topological_charge: 3,
            },
        ];
        let r_odd = compute_hahr_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage236_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_hahr_node(0x11);
        let target = make_test_hahr_node(0x22);

        let calibration = vec![
            HahrChannelCalibrationEntry {
                channel_id: 1,
                optical_wavelength_nm: 1550,
                time_bin_spacing_ps: 200,
                oam_topological_charge: 1,
            },
            HahrChannelCalibrationEntry {
                channel_id: 2,
                optical_wavelength_nm: 1552,
                time_bin_spacing_ps: 210,
                oam_topological_charge: 2,
            },
        ];

        let telemetry = vec![
            HahrHyperTelemetryEntry {
                channel_id: 1,
                chsh_parameter_scaled_100: 272,
                hyper_fidelity_permille: 982,
                qber_permille: 18,
            },
            HahrHyperTelemetryEntry {
                channel_id: 2,
                chsh_parameter_scaled_100: 274,
                hyper_fidelity_permille: 984,
                qber_permille: 16,
            },
        ];

        let mut engine = HahrRoutingFabricEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hahr_lifecycle(
                PROFILE_LEO_GROUND_POLARIZATION_TIME_BIN_HYPER_ROUTING,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 236 HAHR lifecycle failed");

        assert_eq!(desc.magic, HAHR_ROUTING_FABRIC_MAGIC);
        assert_eq!(desc.version, HAHR_ROUTING_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAHR_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_channels_count, 2);
        assert_eq!(desc.mean_chsh_parameter_scaled_100, 273);
        assert_eq!(desc.mean_hyper_fidelity_permille, 983);
        assert_eq!(desc.mean_qber_permille, 17);
        assert_eq!(desc.mean_entanglement_degrees_of_freedom, 2);
        assert_eq!(desc.mean_routing_throughput_mbps, 5000);
        assert_eq!(desc.mean_secret_key_rate_kbps, 2400);
        assert_eq!(wire.len(), HAHR_ROUTING_FABRIC_WIRE_LEN);

        let decoded =
            HahrDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
