#![forbid(unsafe_code)]
//! # Stage 232: Trans-Atmospheric Coherent Space-to-Ground Entangled Photon Bell-State Analyzer & Polarization Compensation Mesh Fabric (`ABSA`)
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
//! - ADR-397: Trans-Atmospheric Wavefront & Dynamic Polarization Drift Compensation
//! - ADR-463: Space-to-Ground Entangled Photon Bell-State Analyzer & Polarization Compensation Fabric (Stage 232)
//!
//! Conformance: CONF-214 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 232 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "ABSA" (0x41, 0x42, 0x53, 0x41).
pub const ABSA_BELL_STATE_ANALYZER_MAGIC: [u8; 4] = [0x41, 0x42, 0x53, 0x41];

/// Current Protocol Version for Stage 232.
pub const ABSA_BELL_STATE_ANALYZER_VERSION: u8 = 1;

/// Canonical wire length for Stage 232: strictly 240 bytes.
pub const ABSA_BELL_STATE_ANALYZER_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_ABSA_BELL_STATE_ANALYZER_STR: &str = "HYPERII-V3-ABSA-BELL-STATE-ANALYZER-V1";

// ============================================================================
// STAGE 232 PROFILES
// ============================================================================

/// Profile 1: LEO Downlink Bell-State Analyzer (trans-atmospheric Doppler and atmospheric birefringence tracking).
pub const PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER: u16 = 1;

/// Profile 2: GEO Feeder Inter-Satellite Polarization Mesh (high-altitude inter-satellite quantum polarization mesh).
pub const PROFILE_GEO_FEEDER_INTERSATELLITE_POLARIZATION_MESH: u16 = 2;

/// Profile 3: Ground Station Turbulence-Compensating Analyzer (adaptive optics wavefront and polarization phase conjugate).
pub const PROFILE_GROUND_STATION_TURBULENCE_COMPENSATING_ANALYZER: u16 = 3;

/// Profile 4: Deep-Space Lunar Gateway Entanglement Router (cislunar long-baseline Bell-state entanglement relay).
pub const PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER: u16 = 4;

// ============================================================================
// STAGE 232 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_ABSA_POLARIZATION_CALIBRATED: u8 = 0x01;
pub const FLAG_ABSA_BELL_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_ABSA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_ABSA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_ABSA_STAGES: u8 = FLAG_ABSA_POLARIZATION_CALIBRATED
    | FLAG_ABSA_BELL_TELEMETRY_RESOLVED
    | FLAG_ABSA_STATE_LATCHED
    | FLAG_ABSA_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 232 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_ABSA_CHANNELS: u32 = 1;
pub const MAX_ABSA_CHANNELS: u32 = 1024;
pub const MIN_ABSA_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_ABSA_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100: u32 = 1000; // 10.00 dB
pub const MAX_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100: u32 = 6000; // 60.00 dB
pub const MIN_ABSA_COINCIDENCE_WINDOW_PS: u32 = 10; // 10 ps
pub const MAX_ABSA_COINCIDENCE_WINDOW_PS: u32 = 2000; // 2000 ps
pub const MIN_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_ABSA_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single polarization compensation channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsaPolarizationCalibrationEntry {
    pub coincidence_channel_id: u32,
    pub polarization_basis_angle_mrad: u32,
    pub liquid_crystal_retardance_nm: u32,
    pub fast_axis_orientation_mrad: u32,
}

/// Telemetry entry for coincidence Bell-state fidelity and two-photon interference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsaTelemetryEntry {
    pub detector_pair_id: u32,
    pub bell_fidelity_permille: u32,
    pub polarization_contrast_db_scaled_100: u32,
    pub two_photon_visibility_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 232 ABSA Bell State Analyzer Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_coincidence_channels_count: u32,
    pub mean_bell_state_fidelity_permille: u32,
    pub mean_polarization_contrast_db_scaled_100: u32,
    pub mean_coincidence_window_ps: u32,
    pub mean_two_photon_interference_visibility_permille: u32,
    pub mean_entanglement_swap_rate_cps: u32,
    pub mean_tracking_bandwidth_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub polarization_calibration_merkle_root: [u8; 32],
    pub bell_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<AbsaDescriptor>() == ABSA_BELL_STATE_ANALYZER_WIRE_LEN);

impl AbsaDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; ABSA_BELL_STATE_ANALYZER_WIRE_LEN] {
        let mut bytes = [0u8; ABSA_BELL_STATE_ANALYZER_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_coincidence_channels_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_bell_state_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_polarization_contrast_db_scaled_100.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_coincidence_window_ps.to_le_bytes());
        bytes[28..32].copy_from_slice(
            &self
                .mean_two_photon_interference_visibility_permille
                .to_le_bytes(),
        );
        bytes[32..36].copy_from_slice(&self.mean_entanglement_swap_rate_cps.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_tracking_bandwidth_hz.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.polarization_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.bell_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_absa_mac(&wire[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let computed = self.compute_mac(auth_key);
        computed == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; ABSA_BELL_STATE_ANALYZER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, AbsaBellStateAnalyzerError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != ABSA_BELL_STATE_ANALYZER_MAGIC {
            return Err(AbsaBellStateAnalyzerError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != ABSA_BELL_STATE_ANALYZER_VERSION {
            return Err(AbsaBellStateAnalyzerError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_ABSA_STAGES {
            return Err(AbsaBellStateAnalyzerError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER
            ..=PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER)
            .contains(&profile_id)
        {
            return Err(AbsaBellStateAnalyzerError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_coincidence_channels_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_ABSA_CHANNELS..=MAX_ABSA_CHANNELS).contains(&evaluated_coincidence_channels_count)
        {
            return Err(AbsaBellStateAnalyzerError::ChannelsOutOfBounds {
                count: evaluated_coincidence_channels_count,
            });
        }

        let mean_bell_state_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_ABSA_FIDELITY_PERMILLE..=MAX_ABSA_FIDELITY_PERMILLE)
            .contains(&mean_bell_state_fidelity_permille)
        {
            return Err(AbsaBellStateAnalyzerError::FidelityOutOfBounds {
                fidelity_permille: mean_bell_state_fidelity_permille,
            });
        }

        let mean_polarization_contrast_db_scaled_100 =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100
            ..=MAX_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100)
            .contains(&mean_polarization_contrast_db_scaled_100)
        {
            return Err(
                AbsaBellStateAnalyzerError::PolarizationContrastOutOfBounds {
                    contrast_scaled: mean_polarization_contrast_db_scaled_100,
                },
            );
        }

        let mean_coincidence_window_ps =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_ABSA_COINCIDENCE_WINDOW_PS..=MAX_ABSA_COINCIDENCE_WINDOW_PS)
            .contains(&mean_coincidence_window_ps)
        {
            return Err(AbsaBellStateAnalyzerError::CoincidenceWindowOutOfBounds {
                window_ps: mean_coincidence_window_ps,
            });
        }

        let mean_two_photon_interference_visibility_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE..=MAX_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE)
            .contains(&mean_two_photon_interference_visibility_permille)
        {
            return Err(AbsaBellStateAnalyzerError::VisibilityOutOfBounds {
                visibility_permille: mean_two_photon_interference_visibility_permille,
            });
        }

        let mean_entanglement_swap_rate_cps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_tracking_bandwidth_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_ABSA_LATENCY_NS {
            return Err(AbsaBellStateAnalyzerError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(AbsaBellStateAnalyzerError::EndpointIdentityCollision);
        }

        let mut polarization_calibration_merkle_root = [0u8; 32];
        polarization_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut bell_telemetry_digest = [0u8; 32];
        bell_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_coincidence_channels_count,
            mean_bell_state_fidelity_permille,
            mean_polarization_contrast_db_scaled_100,
            mean_coincidence_window_ps,
            mean_two_photon_interference_visibility_permille,
            mean_entanglement_swap_rate_cps,
            mean_tracking_bandwidth_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            polarization_calibration_merkle_root,
            bell_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(AbsaBellStateAnalyzerError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 232 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbsaBellStateAnalyzerError {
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
    FidelityOutOfBounds {
        fidelity_permille: u32,
    },
    PolarizationContrastOutOfBounds {
        contrast_scaled: u32,
    },
    CoincidenceWindowOutOfBounds {
        window_ps: u32,
    },
    VisibilityOutOfBounds {
        visibility_permille: u32,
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

impl fmt::Display for AbsaBellStateAnalyzerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid ABSA magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported ABSA version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid ABSA flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid ABSA profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::ChannelsOutOfBounds { count } => {
                write!(f, "Channels count out of bounds: {}", count)
            }
            Self::FidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Bell-state fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::PolarizationContrastOutOfBounds { contrast_scaled } => {
                write!(
                    f,
                    "Polarization contrast out of bounds: {} (scaled)",
                    contrast_scaled
                )
            }
            Self::CoincidenceWindowOutOfBounds { window_ps } => {
                write!(f, "Coincidence window out of bounds: {} ps", window_ps)
            }
            Self::VisibilityOutOfBounds {
                visibility_permille,
            } => {
                write!(
                    f,
                    "Two-photon visibility out of bounds: {} permille",
                    visibility_permille
                )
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

impl std::error::Error for AbsaBellStateAnalyzerError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_absa_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_ABSA_BELL_STATE_ANALYZER_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_ABSA_BELL_STATE_ANALYZER_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_absa_merkle_root(entries: &[AbsaPolarizationCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.coincidence_channel_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.polarization_basis_angle_mrad.to_le_bytes());
            buf[8..12].copy_from_slice(&e.liquid_crystal_retardance_nm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.fast_axis_orientation_mrad.to_le_bytes());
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

pub fn make_test_absa_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xAA;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 232 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 232 ABSA Bell State Analyzer.
pub struct AbsaBellStateAnalyzerEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_channels: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    polarization_calibration_merkle_root: [u8; 32],
    bell_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_bell_state_fidelity_permille: u32,
    pub mean_polarization_contrast_db_scaled_100: u32,
    pub mean_coincidence_window_ps: u32,
    pub mean_two_photon_interference_visibility_permille: u32,
    pub mean_entanglement_swap_rate_cps: u32,
    pub mean_tracking_bandwidth_hz: u32,
}

impl AbsaBellStateAnalyzerEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_channels: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            polarization_calibration_merkle_root: [0u8; 32],
            bell_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_bell_state_fidelity_permille: 0,
            mean_polarization_contrast_db_scaled_100: 0,
            mean_coincidence_window_ps: 0,
            mean_two_photon_interference_visibility_permille: 0,
            mean_entanglement_swap_rate_cps: 0,
            mean_tracking_bandwidth_hz: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize polarization calibration, liquid-crystal retarders, and basis tracking.
    pub fn initialize_polarization_calibration_and_mesh(
        &mut self,
        profile_id: u16,
        entries: &[AbsaPolarizationCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], AbsaBellStateAnalyzerError> {
        if !(PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER
            ..=PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER)
            .contains(&profile_id)
        {
            return Err(AbsaBellStateAnalyzerError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(AbsaBellStateAnalyzerError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_ABSA_CHANNELS..=MAX_ABSA_CHANNELS).contains(&count) {
            return Err(AbsaBellStateAnalyzerError::ChannelsOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(AbsaBellStateAnalyzerError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_channels = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set tracking bandwidth and coincidence window based on profile
        match profile_id {
            PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER => {
                self.mean_tracking_bandwidth_hz = 10_000;
                self.mean_coincidence_window_ps = 200;
                self.mean_entanglement_swap_rate_cps = 25_000;
            }
            PROFILE_GEO_FEEDER_INTERSATELLITE_POLARIZATION_MESH => {
                self.mean_tracking_bandwidth_hz = 5_000;
                self.mean_coincidence_window_ps = 150;
                self.mean_entanglement_swap_rate_cps = 50_000;
            }
            PROFILE_GROUND_STATION_TURBULENCE_COMPENSATING_ANALYZER => {
                self.mean_tracking_bandwidth_hz = 8_000;
                self.mean_coincidence_window_ps = 250;
                self.mean_entanglement_swap_rate_cps = 20_000;
            }
            PROFILE_DEEP_SPACE_LUNAR_GATEWAY_ENTANGLEMENT_ROUTER => {
                self.mean_tracking_bandwidth_hz = 2_000;
                self.mean_coincidence_window_ps = 100;
                self.mean_entanglement_swap_rate_cps = 5_000;
            }
            _ => {
                self.mean_tracking_bandwidth_hz = 5_000;
                self.mean_coincidence_window_ps = 200;
                self.mean_entanglement_swap_rate_cps = 10_000;
            }
        }

        let root = compute_absa_merkle_root(entries);
        self.polarization_calibration_merkle_root = root;
        self.lifecycle_flags |= FLAG_ABSA_POLARIZATION_CALIBRATED;
        Ok(root)
    }

    /// Step 2: Transduce coincidence Bell-state fidelity, polarization contrast, and visibility.
    pub fn transduce_bell_state_telemetry(
        &mut self,
        telemetry: &[AbsaTelemetryEntry],
    ) -> Result<[u8; 32], AbsaBellStateAnalyzerError> {
        if (self.lifecycle_flags & FLAG_ABSA_POLARIZATION_CALIBRATED) == 0 {
            return Err(AbsaBellStateAnalyzerError::InvalidLifecycleOrder {
                required: FLAG_ABSA_POLARIZATION_CALIBRATED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(AbsaBellStateAnalyzerError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_channels {
            return Err(AbsaBellStateAnalyzerError::MismatchedEntryCount {
                calibration_count: self.evaluated_channels as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fidelity = 0u64;
        let mut sum_contrast = 0u64;
        let mut sum_visibility = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.detector_pair_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.bell_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.polarization_contrast_db_scaled_100.to_le_bytes());
            buf[12..16].copy_from_slice(&t.two_photon_visibility_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fidelity += t.bell_fidelity_permille as u64;
            sum_contrast += t.polarization_contrast_db_scaled_100 as u64;
            sum_visibility += t.two_photon_visibility_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fidelity = (sum_fidelity / n) as u32;
        let avg_contrast = (sum_contrast / n) as u32;
        let avg_visibility = (sum_visibility / n) as u32;

        self.mean_bell_state_fidelity_permille =
            avg_fidelity.clamp(MIN_ABSA_FIDELITY_PERMILLE, MAX_ABSA_FIDELITY_PERMILLE);
        self.mean_polarization_contrast_db_scaled_100 = avg_contrast.clamp(
            MIN_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100,
            MAX_ABSA_POLARIZATION_CONTRAST_DB_SCALED_100,
        );
        self.mean_two_photon_interference_visibility_permille = avg_visibility.clamp(
            MIN_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE,
            MAX_ABSA_TWO_PHOTON_VISIBILITY_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.bell_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_ABSA_BELL_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(AbsaDescriptor, [u8; ABSA_BELL_STATE_ANALYZER_WIRE_LEN]), AbsaBellStateAnalyzerError>
    {
        if (self.lifecycle_flags & FLAG_ABSA_BELL_TELEMETRY_RESOLVED) == 0 {
            return Err(AbsaBellStateAnalyzerError::InvalidLifecycleOrder {
                required: FLAG_ABSA_BELL_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(AbsaBellStateAnalyzerError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_ABSA_LATENCY_NS {
            return Err(AbsaBellStateAnalyzerError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_ABSA_STATE_LATCHED | FLAG_ABSA_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, and endpoints
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.polarization_calibration_merkle_root);
        state_buf[36..68].copy_from_slice(&self.bell_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_bell_state_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = AbsaDescriptor {
            magic: ABSA_BELL_STATE_ANALYZER_MAGIC,
            version: ABSA_BELL_STATE_ANALYZER_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_coincidence_channels_count: self.evaluated_channels,
            mean_bell_state_fidelity_permille: self.mean_bell_state_fidelity_permille,
            mean_polarization_contrast_db_scaled_100: self.mean_polarization_contrast_db_scaled_100,
            mean_coincidence_window_ps: self.mean_coincidence_window_ps,
            mean_two_photon_interference_visibility_permille: self
                .mean_two_photon_interference_visibility_permille,
            mean_entanglement_swap_rate_cps: self.mean_entanglement_swap_rate_cps,
            mean_tracking_bandwidth_hz: self.mean_tracking_bandwidth_hz,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            polarization_calibration_merkle_root: self.polarization_calibration_merkle_root,
            bell_telemetry_digest: self.bell_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_absa_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[AbsaPolarizationCalibrationEntry],
        telemetry: &[AbsaTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(AbsaDescriptor, [u8; ABSA_BELL_STATE_ANALYZER_WIRE_LEN]), AbsaBellStateAnalyzerError>
    {
        let t0 = Instant::now();
        self.initialize_polarization_calibration_and_mesh(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.transduce_bell_state_telemetry(telemetry)?;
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
    fn test_stage232_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<AbsaDescriptor>(),
            ABSA_BELL_STATE_ANALYZER_WIRE_LEN,
            "AbsaDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage232_merkle_root_single_and_odd() {
        let single = vec![AbsaPolarizationCalibrationEntry {
            coincidence_channel_id: 1,
            polarization_basis_angle_mrad: 785,
            liquid_crystal_retardance_nm: 250,
            fast_axis_orientation_mrad: 392,
        }];
        let r1 = compute_absa_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            AbsaPolarizationCalibrationEntry {
                coincidence_channel_id: 2,
                polarization_basis_angle_mrad: 1570,
                liquid_crystal_retardance_nm: 260,
                fast_axis_orientation_mrad: 785,
            },
            AbsaPolarizationCalibrationEntry {
                coincidence_channel_id: 3,
                polarization_basis_angle_mrad: 2356,
                liquid_crystal_retardance_nm: 270,
                fast_axis_orientation_mrad: 1178,
            },
        ];
        let r_odd = compute_absa_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage232_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_absa_node(0x11);
        let target = make_test_absa_node(0x22);

        let calibration = vec![
            AbsaPolarizationCalibrationEntry {
                coincidence_channel_id: 1,
                polarization_basis_angle_mrad: 785,
                liquid_crystal_retardance_nm: 250,
                fast_axis_orientation_mrad: 392,
            },
            AbsaPolarizationCalibrationEntry {
                coincidence_channel_id: 2,
                polarization_basis_angle_mrad: 1570,
                liquid_crystal_retardance_nm: 255,
                fast_axis_orientation_mrad: 785,
            },
        ];

        let telemetry = vec![
            AbsaTelemetryEntry {
                detector_pair_id: 1,
                bell_fidelity_permille: 985,
                polarization_contrast_db_scaled_100: 3500,
                two_photon_visibility_permille: 960,
            },
            AbsaTelemetryEntry {
                detector_pair_id: 2,
                bell_fidelity_permille: 990,
                polarization_contrast_db_scaled_100: 3600,
                two_photon_visibility_permille: 970,
            },
        ];

        let mut engine = AbsaBellStateAnalyzerEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_absa_lifecycle(
                PROFILE_LEO_DOWNLINK_BELL_STATE_ANALYZER,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 232 ABSA lifecycle failed");

        assert_eq!(desc.magic, ABSA_BELL_STATE_ANALYZER_MAGIC);
        assert_eq!(desc.version, ABSA_BELL_STATE_ANALYZER_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_ABSA_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_coincidence_channels_count, 2);
        assert_eq!(desc.mean_bell_state_fidelity_permille, 987);
        assert_eq!(desc.mean_polarization_contrast_db_scaled_100, 3550);
        assert_eq!(desc.mean_two_photon_interference_visibility_permille, 965);
        assert_eq!(desc.mean_coincidence_window_ps, 200);
        assert_eq!(wire.len(), ABSA_BELL_STATE_ANALYZER_WIRE_LEN);

        let decoded =
            AbsaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
