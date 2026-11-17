#![forbid(unsafe_code)]
//! # Stage 240: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Quantum Key Distribution Mesh Fabric (`HACV`)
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
//! - ADR-471: Trans-Atmospheric Continuous-Variable Quantum Key Distribution Mesh Fabric (Stage 240)
//!
//! Conformance: CONF-222 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 240 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HACV" (0x48, 0x41, 0x43, 0x56).
pub const HACV_CVQKD_MESH_MAGIC: [u8; 4] = [0x48, 0x41, 0x43, 0x56];

/// Current Protocol Version for Stage 240.
pub const HACV_CVQKD_MESH_VERSION: u8 = 1;

/// Canonical wire length for Stage 240: strictly 240 bytes.
pub const HACV_CVQKD_MESH_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HACV_CVQKD_MESH_STR: &str = "HYPERII-V3-HACV-CVQKD-MESH-FABRIC-V1";

// ============================================================================
// STAGE 240 PROFILES
// ============================================================================

/// Profile 1: LEO Satellite Direct Downlink Gaussian-Modulated CV-QKD.
pub const PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD: u16 = 1;

/// Profile 2: MEO Atmospheric Turbulence Compensated CV-QKD Mesh.
pub const PROFILE_MEO_TURBULENCE_COMPENSATED_CVQKD_MESH: u16 = 2;

/// Profile 3: GEO High-Altitude Continuous-Variable Optical Relay.
pub const PROFILE_GEO_CONTINUOUS_VARIABLE_HIGH_ALTITUDE_RELAY: u16 = 3;

/// Profile 4: Multi-Orbital Coherent CV-QKD Mesh Grid Fabric.
pub const PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC: u16 = 4;

// ============================================================================
// STAGE 240 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HACV_MESH_TOPOLOGY_INITIALIZED: u8 = 0x01;
pub const FLAG_HACV_RECONCILIATION_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HACV_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HACV_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HACV_STAGES: u8 = FLAG_HACV_MESH_TOPOLOGY_INITIALIZED
    | FLAG_HACV_RECONCILIATION_TELEMETRY_RESOLVED
    | FLAG_HACV_STATE_LATCHED
    | FLAG_HACV_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 240 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HACV_LINKS: u32 = 1;
pub const MAX_HACV_LINKS: u32 = 1024;
pub const MIN_HACV_SECRET_KEY_RATE_KBPS: u32 = 1;
pub const MAX_HACV_SECRET_KEY_RATE_KBPS: u32 = 500_000;
pub const MIN_HACV_EXCESS_NOISE_PERMILLE: u32 = 1; // 0.001 SNU
pub const MAX_HACV_EXCESS_NOISE_PERMILLE: u32 = 1000; // 1.000 SNU
pub const MIN_HACV_CHANNEL_TRANSMITTANCE_PERMILLE: u32 = 10; // 1.0%
pub const MAX_HACV_CHANNEL_TRANSMITTANCE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HACV_RECONCILIATION_EFFICIENCY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HACV_RECONCILIATION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HACV_SCINTILLATION_MITIGATION_RATIO_SCALED_100: u32 = 100; // 1.00x
pub const MAX_HACV_SCINTILLATION_MITIGATION_RATIO_SCALED_100: u32 = 1000; // 10.00x
pub const MIN_HACV_AVAILABILITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HACV_AVAILABILITY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HACV_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single trans-atmospheric CV-QKD link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacvLinkCalibrationEntry {
    pub link_id: u32,
    pub carrier_wavelength_nm: u32,
    pub modulation_variance_sn_ratio: u32,
    pub pilot_tone_frequency_khz: u32,
}

/// Telemetry entry for secret key rate, excess noise, and channel transmittance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacvReconciliationTelemetryEntry {
    pub link_id: u32,
    pub asymptotic_secret_key_rate_kbps: u32,
    pub excess_noise_sub_shot_noise_permille: u32,
    pub channel_transmittance_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 240 HACV CV-QKD Mesh Fabric Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HacvDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_links_count: u32,
    pub mean_asymptotic_secret_key_rate_kbps: u32,
    pub mean_excess_noise_sub_shot_noise_permille: u32,
    pub mean_channel_transmittance_permille: u32,
    pub mean_reconciliation_efficiency_permille: u32,
    pub mean_scintillation_mitigation_ratio_scaled_100: u32,
    pub mean_mesh_availability_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub mesh_topology_merkle_root: [u8; 32],
    pub reconciliation_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HacvDescriptor>() == HACV_CVQKD_MESH_WIRE_LEN);

impl HacvDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HACV_CVQKD_MESH_WIRE_LEN] {
        let mut bytes = [0u8; HACV_CVQKD_MESH_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_links_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_asymptotic_secret_key_rate_kbps.to_le_bytes());
        bytes[20..24]
            .copy_from_slice(&self.mean_excess_noise_sub_shot_noise_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_channel_transmittance_permille.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_reconciliation_efficiency_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_scintillation_mitigation_ratio_scaled_100
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_mesh_availability_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.mesh_topology_merkle_root);
        bytes[144..176].copy_from_slice(&self.reconciliation_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_hacv_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; HACV_CVQKD_MESH_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HacvCvQkdMeshError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HACV_CVQKD_MESH_MAGIC {
            return Err(HacvCvQkdMeshError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != HACV_CVQKD_MESH_VERSION {
            return Err(HacvCvQkdMeshError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_HACV_STAGES {
            return Err(HacvCvQkdMeshError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD
            ..=PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC)
            .contains(&profile_id)
        {
            return Err(HacvCvQkdMeshError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_links_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_HACV_LINKS..=MAX_HACV_LINKS).contains(&evaluated_links_count) {
            return Err(HacvCvQkdMeshError::LinksOutOfBounds {
                count: evaluated_links_count,
            });
        }

        let mean_asymptotic_secret_key_rate_kbps =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_HACV_SECRET_KEY_RATE_KBPS..=MAX_HACV_SECRET_KEY_RATE_KBPS)
            .contains(&mean_asymptotic_secret_key_rate_kbps)
        {
            return Err(HacvCvQkdMeshError::SecretKeyRateOutOfBounds {
                rate_kbps: mean_asymptotic_secret_key_rate_kbps,
            });
        }

        let mean_excess_noise_sub_shot_noise_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_HACV_EXCESS_NOISE_PERMILLE..=MAX_HACV_EXCESS_NOISE_PERMILLE)
            .contains(&mean_excess_noise_sub_shot_noise_permille)
        {
            return Err(HacvCvQkdMeshError::ExcessNoiseOutOfBounds {
                noise_permille: mean_excess_noise_sub_shot_noise_permille,
            });
        }

        let mean_channel_transmittance_permille =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_HACV_CHANNEL_TRANSMITTANCE_PERMILLE..=MAX_HACV_CHANNEL_TRANSMITTANCE_PERMILLE)
            .contains(&mean_channel_transmittance_permille)
        {
            return Err(HacvCvQkdMeshError::TransmittanceOutOfBounds {
                transmittance_permille: mean_channel_transmittance_permille,
            });
        }

        let mean_reconciliation_efficiency_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_HACV_RECONCILIATION_EFFICIENCY_PERMILLE
            ..=MAX_HACV_RECONCILIATION_EFFICIENCY_PERMILLE)
            .contains(&mean_reconciliation_efficiency_permille)
        {
            return Err(HacvCvQkdMeshError::ReconciliationEfficiencyOutOfBounds {
                efficiency_permille: mean_reconciliation_efficiency_permille,
            });
        }

        let mean_scintillation_mitigation_ratio_scaled_100 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_HACV_SCINTILLATION_MITIGATION_RATIO_SCALED_100
            ..=MAX_HACV_SCINTILLATION_MITIGATION_RATIO_SCALED_100)
            .contains(&mean_scintillation_mitigation_ratio_scaled_100)
        {
            return Err(HacvCvQkdMeshError::ScintillationMitigationOutOfBounds {
                mitigation_scaled_100: mean_scintillation_mitigation_ratio_scaled_100,
            });
        }

        let mean_mesh_availability_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_HACV_AVAILABILITY_PERMILLE..=MAX_HACV_AVAILABILITY_PERMILLE)
            .contains(&mean_mesh_availability_permille)
        {
            return Err(HacvCvQkdMeshError::AvailabilityOutOfBounds {
                availability_permille: mean_mesh_availability_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HACV_LATENCY_NS {
            return Err(HacvCvQkdMeshError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HacvCvQkdMeshError::EndpointIdentityCollision);
        }

        let mut mesh_topology_merkle_root = [0u8; 32];
        mesh_topology_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut reconciliation_telemetry_digest = [0u8; 32];
        reconciliation_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_links_count,
            mean_asymptotic_secret_key_rate_kbps,
            mean_excess_noise_sub_shot_noise_permille,
            mean_channel_transmittance_permille,
            mean_reconciliation_efficiency_permille,
            mean_scintillation_mitigation_ratio_scaled_100,
            mean_mesh_availability_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            mesh_topology_merkle_root,
            reconciliation_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(HacvCvQkdMeshError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 240 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HacvCvQkdMeshError {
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
    LinksOutOfBounds {
        count: u32,
    },
    SecretKeyRateOutOfBounds {
        rate_kbps: u32,
    },
    ExcessNoiseOutOfBounds {
        noise_permille: u32,
    },
    TransmittanceOutOfBounds {
        transmittance_permille: u32,
    },
    ReconciliationEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    ScintillationMitigationOutOfBounds {
        mitigation_scaled_100: u32,
    },
    AvailabilityOutOfBounds {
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

impl fmt::Display for HacvCvQkdMeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid HACV magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported HACV version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid HACV flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HACV profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Link calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Reconciliation telemetry entries cannot be empty")
            }
            Self::LinksOutOfBounds { count } => {
                write!(f, "Link count out of bounds: {}", count)
            }
            Self::SecretKeyRateOutOfBounds { rate_kbps } => {
                write!(f, "Secret key rate out of bounds: {} kbps", rate_kbps)
            }
            Self::ExcessNoiseOutOfBounds { noise_permille } => {
                write!(f, "Excess noise out of bounds: {} permille", noise_permille)
            }
            Self::TransmittanceOutOfBounds {
                transmittance_permille,
            } => {
                write!(
                    f,
                    "Channel transmittance out of bounds: {} permille",
                    transmittance_permille
                )
            }
            Self::ReconciliationEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Reconciliation efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::ScintillationMitigationOutOfBounds {
                mitigation_scaled_100,
            } => {
                write!(
                    f,
                    "Scintillation mitigation ratio out of bounds: {} (scaled x100)",
                    mitigation_scaled_100
                )
            }
            Self::AvailabilityOutOfBounds {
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

impl std::error::Error for HacvCvQkdMeshError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_hacv_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_HACV_CVQKD_MESH_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_HACV_CVQKD_MESH_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_hacv_merkle_root(entries: &[HacvLinkCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.carrier_wavelength_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.modulation_variance_sn_ratio.to_le_bytes());
            buf[12..16].copy_from_slice(&e.pilot_tone_frequency_khz.to_le_bytes());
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

pub fn make_test_hacv_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xEA;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 240 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 240 HACV CV-QKD Mesh Fabric Engine.
pub struct HacvCvQkdMeshFabricEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_links: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    mesh_topology_merkle_root: [u8; 32],
    reconciliation_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_asymptotic_secret_key_rate_kbps: u32,
    pub mean_excess_noise_sub_shot_noise_permille: u32,
    pub mean_channel_transmittance_permille: u32,
    pub mean_reconciliation_efficiency_permille: u32,
    pub mean_scintillation_mitigation_ratio_scaled_100: u32,
    pub mean_mesh_availability_permille: u32,
}

impl HacvCvQkdMeshFabricEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_links: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            mesh_topology_merkle_root: [0u8; 32],
            reconciliation_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_asymptotic_secret_key_rate_kbps: 0,
            mean_excess_noise_sub_shot_noise_permille: 0,
            mean_channel_transmittance_permille: 0,
            mean_reconciliation_efficiency_permille: 0,
            mean_scintillation_mitigation_ratio_scaled_100: 0,
            mean_mesh_availability_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize mesh topology, modulation variances, and carrier wavelengths.
    pub fn initialize_mesh_topology_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[HacvLinkCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HacvCvQkdMeshError> {
        if !(PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD
            ..=PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC)
            .contains(&profile_id)
        {
            return Err(HacvCvQkdMeshError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(HacvCvQkdMeshError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_HACV_LINKS..=MAX_HACV_LINKS).contains(&count) {
            return Err(HacvCvQkdMeshError::LinksOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(HacvCvQkdMeshError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_links = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set reconciliation efficiency, scintillation mitigation, and availability based on profile
        match profile_id {
            PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD => {
                self.mean_reconciliation_efficiency_permille = 955; // 95.5%
                self.mean_scintillation_mitigation_ratio_scaled_100 = 350; // 3.50x
                self.mean_mesh_availability_permille = 988; // 98.8%
            }
            PROFILE_MEO_TURBULENCE_COMPENSATED_CVQKD_MESH => {
                self.mean_reconciliation_efficiency_permille = 965; // 96.5%
                self.mean_scintillation_mitigation_ratio_scaled_100 = 420; // 4.20x
                self.mean_mesh_availability_permille = 992; // 99.2%
            }
            PROFILE_GEO_CONTINUOUS_VARIABLE_HIGH_ALTITUDE_RELAY => {
                self.mean_reconciliation_efficiency_permille = 970; // 97.0%
                self.mean_scintillation_mitigation_ratio_scaled_100 = 500; // 5.00x
                self.mean_mesh_availability_permille = 996; // 99.6%
            }
            PROFILE_DEEP_SPACE_MULTI_ORBITAL_CVQKD_FABRIC => {
                self.mean_reconciliation_efficiency_permille = 985; // 98.5%
                self.mean_scintillation_mitigation_ratio_scaled_100 = 650; // 6.50x
                self.mean_mesh_availability_permille = 999; // 99.9%
            }
            _ => {
                self.mean_reconciliation_efficiency_permille = 920;
                self.mean_scintillation_mitigation_ratio_scaled_100 = 200;
                self.mean_mesh_availability_permille = 950;
            }
        }

        let root = compute_hacv_merkle_root(entries);
        self.mesh_topology_merkle_root = root;
        self.lifecycle_flags |= FLAG_HACV_MESH_TOPOLOGY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce reconciliation telemetry, asymptotic key rate, excess noise, and channel transmittance.
    pub fn resolve_reconciliation_telemetry(
        &mut self,
        telemetry: &[HacvReconciliationTelemetryEntry],
    ) -> Result<[u8; 32], HacvCvQkdMeshError> {
        if (self.lifecycle_flags & FLAG_HACV_MESH_TOPOLOGY_INITIALIZED) == 0 {
            return Err(HacvCvQkdMeshError::InvalidLifecycleOrder {
                required: FLAG_HACV_MESH_TOPOLOGY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(HacvCvQkdMeshError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_links {
            return Err(HacvCvQkdMeshError::MismatchedEntryCount {
                calibration_count: self.evaluated_links as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_rate = 0u64;
        let mut sum_noise = 0u64;
        let mut sum_trans = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.link_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.asymptotic_secret_key_rate_kbps.to_le_bytes());
            buf[8..12].copy_from_slice(&t.excess_noise_sub_shot_noise_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.channel_transmittance_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_rate += t.asymptotic_secret_key_rate_kbps as u64;
            sum_noise += t.excess_noise_sub_shot_noise_permille as u64;
            sum_trans += t.channel_transmittance_permille as u64;
        }

        let n = telemetry.len() as u64;
        let avg_rate = (sum_rate / n) as u32;
        let avg_noise = (sum_noise / n) as u32;
        let avg_trans = (sum_trans / n) as u32;

        self.mean_asymptotic_secret_key_rate_kbps =
            avg_rate.clamp(MIN_HACV_SECRET_KEY_RATE_KBPS, MAX_HACV_SECRET_KEY_RATE_KBPS);
        self.mean_excess_noise_sub_shot_noise_permille = avg_noise.clamp(
            MIN_HACV_EXCESS_NOISE_PERMILLE,
            MAX_HACV_EXCESS_NOISE_PERMILLE,
        );
        self.mean_channel_transmittance_permille = avg_trans.clamp(
            MIN_HACV_CHANNEL_TRANSMITTANCE_PERMILLE,
            MAX_HACV_CHANNEL_TRANSMITTANCE_PERMILLE,
        );

        let digest = blake3_hash(&telem_bytes);
        self.reconciliation_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HACV_RECONCILIATION_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(HacvDescriptor, [u8; HACV_CVQKD_MESH_WIRE_LEN]), HacvCvQkdMeshError> {
        if (self.lifecycle_flags & FLAG_HACV_RECONCILIATION_TELEMETRY_RESOLVED) == 0 {
            return Err(HacvCvQkdMeshError::InvalidLifecycleOrder {
                required: FLAG_HACV_RECONCILIATION_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HacvCvQkdMeshError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_HACV_LATENCY_NS {
            return Err(HacvCvQkdMeshError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_HACV_STATE_LATCHED | FLAG_HACV_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and secret key rate
        let mut state_buf = [104u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.mesh_topology_merkle_root);
        state_buf[36..68].copy_from_slice(&self.reconciliation_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104]
            .copy_from_slice(&self.mean_asymptotic_secret_key_rate_kbps.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = HacvDescriptor {
            magic: HACV_CVQKD_MESH_MAGIC,
            version: HACV_CVQKD_MESH_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_links_count: self.evaluated_links,
            mean_asymptotic_secret_key_rate_kbps: self.mean_asymptotic_secret_key_rate_kbps,
            mean_excess_noise_sub_shot_noise_permille: self
                .mean_excess_noise_sub_shot_noise_permille,
            mean_channel_transmittance_permille: self.mean_channel_transmittance_permille,
            mean_reconciliation_efficiency_permille: self.mean_reconciliation_efficiency_permille,
            mean_scintillation_mitigation_ratio_scaled_100: self
                .mean_scintillation_mitigation_ratio_scaled_100,
            mean_mesh_availability_permille: self.mean_mesh_availability_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            mesh_topology_merkle_root: self.mesh_topology_merkle_root,
            reconciliation_telemetry_digest: self.reconciliation_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_hacv_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HacvLinkCalibrationEntry],
        telemetry: &[HacvReconciliationTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(HacvDescriptor, [u8; HACV_CVQKD_MESH_WIRE_LEN]), HacvCvQkdMeshError> {
        let t0 = Instant::now();
        self.initialize_mesh_topology_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_reconciliation_telemetry(telemetry)?;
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
    fn test_stage240_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<HacvDescriptor>(),
            HACV_CVQKD_MESH_WIRE_LEN,
            "HacvDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage240_merkle_root_single_and_odd() {
        let single = vec![HacvLinkCalibrationEntry {
            link_id: 1,
            carrier_wavelength_nm: 1550,
            modulation_variance_sn_ratio: 4,
            pilot_tone_frequency_khz: 100,
        }];
        let r1 = compute_hacv_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            HacvLinkCalibrationEntry {
                link_id: 1,
                carrier_wavelength_nm: 1550,
                modulation_variance_sn_ratio: 4,
                pilot_tone_frequency_khz: 100,
            },
            HacvLinkCalibrationEntry {
                link_id: 2,
                carrier_wavelength_nm: 1551,
                modulation_variance_sn_ratio: 5,
                pilot_tone_frequency_khz: 105,
            },
            HacvLinkCalibrationEntry {
                link_id: 3,
                carrier_wavelength_nm: 1552,
                modulation_variance_sn_ratio: 6,
                pilot_tone_frequency_khz: 110,
            },
        ];
        let r_odd = compute_hacv_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage240_lifecycle_and_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let tx = make_test_hacv_node(0x31);
        let rx = make_test_hacv_node(0x32);

        let cal = vec![
            HacvLinkCalibrationEntry {
                link_id: 1,
                carrier_wavelength_nm: 1550,
                modulation_variance_sn_ratio: 4,
                pilot_tone_frequency_khz: 100,
            },
            HacvLinkCalibrationEntry {
                link_id: 2,
                carrier_wavelength_nm: 1551,
                modulation_variance_sn_ratio: 5,
                pilot_tone_frequency_khz: 105,
            },
        ];

        let telem = vec![
            HacvReconciliationTelemetryEntry {
                link_id: 1,
                asymptotic_secret_key_rate_kbps: 4500,
                excess_noise_sub_shot_noise_permille: 15,
                channel_transmittance_permille: 350,
            },
            HacvReconciliationTelemetryEntry {
                link_id: 2,
                asymptotic_secret_key_rate_kbps: 4800,
                excess_noise_sub_shot_noise_permille: 12,
                channel_transmittance_permille: 380,
            },
        ];

        let mut engine = HacvCvQkdMeshFabricEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_hacv_lifecycle(
                PROFILE_LEO_DIRECT_DOWNLINK_GAUSSIAN_MODULATED_CVQKD,
                &cal,
                &telem,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle failed");

        assert_eq!(desc.magic, HACV_CVQKD_MESH_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_links_count, 2);

        let parsed =
            HacvDescriptor::from_wire_bytes(&wire, &auth_key).expect("Parsing wire bytes failed");
        assert_eq!(parsed, desc);

        // Tamper test
        let mut tampered = wire;
        tampered[24] ^= 0xFF;
        let err = HacvDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(err.is_err());
    }
}
