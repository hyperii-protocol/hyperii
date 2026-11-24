#![forbid(unsafe_code)]
//! # Stage 278: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Flux Optical Array Carrier Wavefront Orchestration Fabric (`HAMO`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes (< 10.00 ms)
//! - ADR-005: Line-Rate Ingress Processing & Dynamic Scheduling Architecture
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-309: AEAD Wire Session Protocols & Transport Level Anti-Replay
//! - ADR-398: Trans-Atmospheric Optical Crosslink & Multi-Beam Relay Fabric
//! - ADR-509: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Flux Optical Array Carrier Wavefront Orchestration Fabric (Stage 278)
//!
//! Conformance: CONF-260 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 278 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMO" (0x48, 0x41, 0x4D, 0x46).
pub const HAMO_CARRIER_ORCHESTRATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x46];

/// Current Protocol Version for Stage 278.
pub const HAMO_CARRIER_ORCHESTRATION_VERSION: u8 = 1;

/// Canonical wire length for Stage 278: strictly 240 bytes.
pub const HAMO_CARRIER_ORCHESTRATION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMO_CARRIER_ORCHESTRATION_STR: &str =
    "HYPERII-V3-HAMO-INTERPLANETARY-CARRIER-ORCHESTRATION-V1";

// ============================================================================
// STAGE 278 PROFILES
// ============================================================================

/// Profile 1: Interplanetary High-Flux Optical Array Engine.
pub const PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY: u16 = 1;

/// Profile 2: Relativistic Doppler Wavefront Synchronization Engine.
pub const PROFILE_RELATIVISTIC_DOPPLER_WAVEFRONT_SYNCHRONIZATION: u16 = 2;

/// Profile 3: Astronomical Unit Optical Feeder Mesh Engine.
pub const PROFILE_ASTRONOMICAL_UNIT_OPTICAL_FEEDER_MESH: u16 = 3;

/// Profile 4: Deep-Space Continuous-Variable Carrier Director Engine.
pub const PROFILE_DEEP_SPACE_CONTINUOUS_VARIABLE_CARRIER_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 278 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMO_CARRIER_ORCHESTRATION_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMO_CARRIER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMO_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMO_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMO_STAGES: u8 = FLAG_HAMO_CARRIER_ORCHESTRATION_INITIALIZED
    | FLAG_HAMO_CARRIER_TELEMETRY_RESOLVED
    | FLAG_HAMO_STATE_LATCHED
    | FLAG_HAMO_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 278 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMO_CARRIER_NODES: u32 = 1;
pub const MAX_HAMO_CARRIER_NODES: u32 = 1024;
pub const MIN_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000;
pub const MAX_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000_000;
pub const MIN_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE: u32 = 750; // 75.0%
pub const MAX_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMO_DOPPLER_PHASE_RESIDUAL_URAD: u32 = 1;
pub const MAX_HAMO_DOPPLER_PHASE_RESIDUAL_URAD: u32 = 500; // 500 urad
pub const MIN_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE: u32 = 100; // 0.100 AU
pub const MAX_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE: u32 = 50_000; // 50.000 AU
pub const MIN_HAMO_BEAM_POINTING_JITTER_NRAD: u32 = 5; // 5 nrad
pub const MAX_HAMO_BEAM_POINTING_JITTER_NRAD: u32 = 300; // 300 nrad
pub const MIN_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS: u32 = 10; // 0.1 W
pub const MAX_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS: u32 = 100_000; // 1 kW
pub const MAX_HAMO_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single deep-space carrier wavefront node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamoCarrierCalibrationEntry {
    pub node_id: u32,
    pub interplanetary_baseline_au_permille: u32,
    pub optical_carrier_power_centiwatts: u32,
    pub beam_pointing_jitter_nrad: u32,
}

/// Telemetry entry for optical flux, Strehl ratio, and Doppler phase residual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamoCarrierTelemetryEntry {
    pub node_id: u32,
    pub optical_flux_photons_per_sec: u32,
    pub wavefront_strehl_ratio_permille: u32,
    pub doppler_phase_residual_urad: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamoDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_carrier_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_wavefront_strehl_ratio_permille: u32,
    pub mean_doppler_phase_residual_urad: u32,
    pub mean_interplanetary_baseline_au_permille: u32,
    pub mean_optical_carrier_power_centiwatts: u32,
    pub mean_beam_pointing_jitter_nrad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub carrier_calibration_merkle_root: [u8; 32],
    pub carrier_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () =
    assert!(core::mem::size_of::<HamoDescriptor>() == HAMO_CARRIER_ORCHESTRATION_WIRE_LEN);

impl HamoDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMO_CARRIER_ORCHESTRATION_WIRE_LEN] {
        let mut out = [0u8; HAMO_CARRIER_ORCHESTRATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_carrier_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_wavefront_strehl_ratio_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_doppler_phase_residual_urad.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_interplanetary_baseline_au_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_optical_carrier_power_centiwatts.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_beam_pointing_jitter_nrad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.carrier_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.carrier_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMO_CARRIER_ORCHESTRATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamoCarrierOrchestrationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMO_CARRIER_ORCHESTRATION_MAGIC {
            return Err(HamoCarrierOrchestrationError::InvalidMagic {
                expected: HAMO_CARRIER_ORCHESTRATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMO_CARRIER_ORCHESTRATION_VERSION {
            return Err(HamoCarrierOrchestrationError::UnsupportedVersion {
                expected: HAMO_CARRIER_ORCHESTRATION_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if flags & FLAG_ALL_HAMO_STAGES != FLAG_ALL_HAMO_STAGES {
            return Err(HamoCarrierOrchestrationError::IncompleteLifecycleFlags { actual: flags });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamoCarrierOrchestrationError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_carrier_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMO_CARRIER_NODES..=MAX_HAMO_CARRIER_NODES)
            .contains(&evaluated_carrier_nodes_count)
        {
            return Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds {
                count: evaluated_carrier_nodes_count,
            });
        }

        let mean_optical_flux_photons_per_sec =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC)
            .contains(&mean_optical_flux_photons_per_sec)
        {
            return Err(HamoCarrierOrchestrationError::OpticalFluxOutOfBounds {
                flux: mean_optical_flux_photons_per_sec,
            });
        }

        let mean_wavefront_strehl_ratio_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE..=MAX_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE)
            .contains(&mean_wavefront_strehl_ratio_permille)
        {
            return Err(HamoCarrierOrchestrationError::StrehlRatioOutOfBounds {
                strehl_permille: mean_wavefront_strehl_ratio_permille,
            });
        }

        let mean_doppler_phase_residual_urad =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMO_DOPPLER_PHASE_RESIDUAL_URAD..=MAX_HAMO_DOPPLER_PHASE_RESIDUAL_URAD)
            .contains(&mean_doppler_phase_residual_urad)
        {
            return Err(
                HamoCarrierOrchestrationError::DopplerPhaseResidualOutOfBounds {
                    residual_urad: mean_doppler_phase_residual_urad,
                },
            );
        }

        let mean_interplanetary_baseline_au_permille =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE
            ..=MAX_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE)
            .contains(&mean_interplanetary_baseline_au_permille)
        {
            return Err(
                HamoCarrierOrchestrationError::InterplanetaryBaselineOutOfBounds {
                    baseline_au_permille: mean_interplanetary_baseline_au_permille,
                },
            );
        }

        let mean_optical_carrier_power_centiwatts =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS..=MAX_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS)
            .contains(&mean_optical_carrier_power_centiwatts)
        {
            return Err(HamoCarrierOrchestrationError::CarrierPowerOutOfBounds {
                power_centiwatts: mean_optical_carrier_power_centiwatts,
            });
        }

        let mean_beam_pointing_jitter_nrad =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMO_BEAM_POINTING_JITTER_NRAD..=MAX_HAMO_BEAM_POINTING_JITTER_NRAD)
            .contains(&mean_beam_pointing_jitter_nrad)
        {
            return Err(HamoCarrierOrchestrationError::PointingJitterOutOfBounds {
                jitter_nrad: mean_beam_pointing_jitter_nrad,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMO_LATENCY_NS {
            return Err(HamoCarrierOrchestrationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamoCarrierOrchestrationError::IdenticalEndpointIdentities);
        }

        let mut carrier_calibration_merkle_root = [0u8; 32];
        carrier_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut carrier_telemetry_digest = [0u8; 32];
        carrier_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamo_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HamoCarrierOrchestrationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_carrier_nodes_count,
            mean_optical_flux_photons_per_sec,
            mean_wavefront_strehl_ratio_permille,
            mean_doppler_phase_residual_urad,
            mean_interplanetary_baseline_au_permille,
            mean_optical_carrier_power_centiwatts,
            mean_beam_pointing_jitter_nrad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            carrier_calibration_merkle_root,
            carrier_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HASH & MERKLE FUNCTIONS
// ============================================================================

/// Computes keyed BLAKE3 MAC over bytes 0..208 of the wire descriptor.
pub fn compute_hamo_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload =
        Vec::with_capacity(DOMAIN_HAMO_CARRIER_ORCHESTRATION_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAMO_CARRIER_ORCHESTRATION_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

/// Computes pairwise recursive Merkle root of carrier calibration entries.
pub fn compute_hamo_merkle_root(entries: &[HamoCarrierCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.interplanetary_baseline_au_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.optical_carrier_power_centiwatts.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.beam_pointing_jitter_nrad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let next_capacity = current_layer.len().div_ceil(2);
        let mut next_layer = Vec::with_capacity(next_capacity);

        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&concat));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        current_layer = next_layer;
    }

    current_layer[0]
}

/// Generates standard test carrier calibration node.
pub fn make_test_hamo_node(id: u32) -> HamoCarrierCalibrationEntry {
    HamoCarrierCalibrationEntry {
        node_id: id,
        interplanetary_baseline_au_permille: 1000 + (id % 20) * 100, // ~1.0 - 3.0 AU
        optical_carrier_power_centiwatts: 5000 + (id % 15) * 500,    // 50 - 120 W
        beam_pointing_jitter_nrad: 25 + (id % 12) * 5,               // 25 - 80 nrad
    }
}

// ============================================================================
// STAGE 278 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamoCarrierOrchestrationError {
    InvalidMagic { expected: [u8; 4], actual: [u8; 4] },
    UnsupportedVersion { expected: u8, actual: u8 },
    IncompleteLifecycleFlags { actual: u8 },
    InvalidProfileId { profile_id: u16 },
    NodeCountOutOfBounds { count: u32 },
    OpticalFluxOutOfBounds { flux: u32 },
    StrehlRatioOutOfBounds { strehl_permille: u32 },
    DopplerPhaseResidualOutOfBounds { residual_urad: u32 },
    InterplanetaryBaselineOutOfBounds { baseline_au_permille: u32 },
    CarrierPowerOutOfBounds { power_centiwatts: u32 },
    PointingJitterOutOfBounds { jitter_nrad: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamoCarrierOrchestrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { expected, actual } => {
                write!(f, "Invalid magic: expected {expected:?}, got {actual:?}")
            }
            Self::UnsupportedVersion { expected, actual } => {
                write!(f, "Unsupported version: expected {expected}, got {actual}")
            }
            Self::IncompleteLifecycleFlags { actual } => {
                write!(f, "Incomplete lifecycle flags: 0x{actual:02X}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile ID: {profile_id}")
            }
            Self::NodeCountOutOfBounds { count } => {
                write!(f, "Node count out of bounds: {count}")
            }
            Self::OpticalFluxOutOfBounds { flux } => {
                write!(f, "Optical flux out of bounds: {flux} photons/sec")
            }
            Self::StrehlRatioOutOfBounds { strehl_permille } => {
                write!(
                    f,
                    "Wavefront Strehl ratio out of bounds: {strehl_permille} permille"
                )
            }
            Self::DopplerPhaseResidualOutOfBounds { residual_urad } => {
                write!(
                    f,
                    "Doppler phase residual out of bounds: {residual_urad} urad"
                )
            }
            Self::InterplanetaryBaselineOutOfBounds {
                baseline_au_permille,
            } => {
                write!(
                    f,
                    "Interplanetary baseline out of bounds: {baseline_au_permille} milli-AU"
                )
            }
            Self::CarrierPowerOutOfBounds { power_centiwatts } => {
                write!(
                    f,
                    "Optical carrier power out of bounds: {power_centiwatts} cW"
                )
            }
            Self::PointingJitterOutOfBounds { jitter_nrad } => {
                write!(f, "Beam pointing jitter out of bounds: {jitter_nrad} nrad")
            }
            Self::IdenticalEndpointIdentities => {
                write!(f, "TX and RX endpoint identities must be strictly distinct")
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch transition: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded { latency_ns } => {
                write!(f, "Latency SLO budget exceeded: {latency_ns} ns")
            }
            Self::MacVerificationFailed => {
                write!(f, "Keyed BLAKE3 MAC verification failed")
            }
            Self::LifecyclePhaseViolation(msg) => {
                write!(f, "Lifecycle phase violation: {msg}")
            }
        }
    }
}

impl std::error::Error for HamoCarrierOrchestrationError {}

// ============================================================================
// STAGE 278 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamoCarrierOrchestrationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_carrier_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_wavefront_strehl_ratio_permille: u32,
    pub mean_doppler_phase_residual_urad: u32,
    pub mean_interplanetary_baseline_au_permille: u32,
    pub mean_optical_carrier_power_centiwatts: u32,
    pub mean_beam_pointing_jitter_nrad: u32,
    pub carrier_calibration_merkle_root: [u8; 32],
    pub carrier_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamoCarrierOrchestrationEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_carrier_nodes_count: 0,
            mean_optical_flux_photons_per_sec: 0,
            mean_wavefront_strehl_ratio_permille: 0,
            mean_doppler_phase_residual_urad: 0,
            mean_interplanetary_baseline_au_permille: 0,
            mean_optical_carrier_power_centiwatts: 0,
            mean_beam_pointing_jitter_nrad: 0,
            carrier_calibration_merkle_root: [0u8; 32],
            carrier_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize carrier wavefront array mesh and derive calibration Merkle root.
    pub fn initialize_carrier_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamoCarrierCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamoCarrierOrchestrationError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HamoCarrierOrchestrationError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamoCarrierOrchestrationError::IdenticalEndpointIdentities);
        }
        let count = calibration.len() as u32;
        if !(MIN_HAMO_CARRIER_NODES..=MAX_HAMO_CARRIER_NODES).contains(&count) {
            return Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds { count });
        }

        let mut sum_baseline = 0u64;
        let mut sum_power = 0u64;
        let mut sum_jitter = 0u64;

        for entry in calibration {
            if !(MIN_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE
                ..=MAX_HAMO_INTERPLANETARY_BASELINE_AU_PERMILLE)
                .contains(&entry.interplanetary_baseline_au_permille)
            {
                return Err(
                    HamoCarrierOrchestrationError::InterplanetaryBaselineOutOfBounds {
                        baseline_au_permille: entry.interplanetary_baseline_au_permille,
                    },
                );
            }
            if !(MIN_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS
                ..=MAX_HAMO_OPTICAL_CARRIER_POWER_CENTIWATTS)
                .contains(&entry.optical_carrier_power_centiwatts)
            {
                return Err(HamoCarrierOrchestrationError::CarrierPowerOutOfBounds {
                    power_centiwatts: entry.optical_carrier_power_centiwatts,
                });
            }
            if !(MIN_HAMO_BEAM_POINTING_JITTER_NRAD..=MAX_HAMO_BEAM_POINTING_JITTER_NRAD)
                .contains(&entry.beam_pointing_jitter_nrad)
            {
                return Err(HamoCarrierOrchestrationError::PointingJitterOutOfBounds {
                    jitter_nrad: entry.beam_pointing_jitter_nrad,
                });
            }
            sum_baseline += entry.interplanetary_baseline_au_permille as u64;
            sum_power += entry.optical_carrier_power_centiwatts as u64;
            sum_jitter += entry.beam_pointing_jitter_nrad as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_carrier_nodes_count = count;
        self.mean_interplanetary_baseline_au_permille = (sum_baseline / count as u64) as u32;
        self.mean_optical_carrier_power_centiwatts = (sum_power / count as u64) as u32;
        self.mean_beam_pointing_jitter_nrad = (sum_jitter / count as u64) as u32;

        let root = compute_hamo_merkle_root(calibration);
        self.carrier_calibration_merkle_root = root;
        self.flags |= FLAG_HAMO_CARRIER_ORCHESTRATION_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve real-time optical flux, wavefront Strehl ratio, and Doppler phase residual telemetry.
    pub fn resolve_carrier_telemetry(
        &mut self,
        telemetry: &[HamoCarrierTelemetryEntry],
    ) -> Result<[u8; 32], HamoCarrierOrchestrationError> {
        if self.flags & FLAG_HAMO_CARRIER_ORCHESTRATION_INITIALIZED == 0 {
            return Err(HamoCarrierOrchestrationError::LifecyclePhaseViolation(
                "Cannot resolve telemetry before calibration initialization",
            ));
        }
        let count = telemetry.len() as u32;
        if count != self.evaluated_carrier_nodes_count {
            return Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds { count });
        }

        let mut sum_flux = 0u64;
        let mut sum_strehl = 0u64;
        let mut sum_doppler = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMO_OPTICAL_FLUX_PHOTONS_PER_SEC)
                .contains(&entry.optical_flux_photons_per_sec)
            {
                return Err(HamoCarrierOrchestrationError::OpticalFluxOutOfBounds {
                    flux: entry.optical_flux_photons_per_sec,
                });
            }
            if !(MIN_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE
                ..=MAX_HAMO_WAVEFRONT_STREHL_RATIO_PERMILLE)
                .contains(&entry.wavefront_strehl_ratio_permille)
            {
                return Err(HamoCarrierOrchestrationError::StrehlRatioOutOfBounds {
                    strehl_permille: entry.wavefront_strehl_ratio_permille,
                });
            }
            if !(MIN_HAMO_DOPPLER_PHASE_RESIDUAL_URAD..=MAX_HAMO_DOPPLER_PHASE_RESIDUAL_URAD)
                .contains(&entry.doppler_phase_residual_urad)
            {
                return Err(
                    HamoCarrierOrchestrationError::DopplerPhaseResidualOutOfBounds {
                        residual_urad: entry.doppler_phase_residual_urad,
                    },
                );
            }
            sum_flux += entry.optical_flux_photons_per_sec as u64;
            sum_strehl += entry.wavefront_strehl_ratio_permille as u64;
            sum_doppler += entry.doppler_phase_residual_urad as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.optical_flux_photons_per_sec.to_le_bytes());
            digest_payload.extend_from_slice(&entry.wavefront_strehl_ratio_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.doppler_phase_residual_urad.to_le_bytes());
        }

        self.mean_optical_flux_photons_per_sec = (sum_flux / count as u64) as u32;
        self.mean_wavefront_strehl_ratio_permille = (sum_strehl / count as u64) as u32;
        self.mean_doppler_phase_residual_urad = (sum_doppler / count as u64) as u32;

        let digest = blake3_hash(&digest_payload);
        self.carrier_telemetry_digest = digest;
        self.flags |= FLAG_HAMO_CARRIER_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Enforce strict monotonic epoch progression, state latching, and descriptor sealing.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<
        (HamoDescriptor, [u8; HAMO_CARRIER_ORCHESTRATION_WIRE_LEN]),
        HamoCarrierOrchestrationError,
    > {
        if self.flags & FLAG_HAMO_CARRIER_TELEMETRY_RESOLVED == 0 {
            return Err(HamoCarrierOrchestrationError::LifecyclePhaseViolation(
                "Cannot latch state before telemetry resolution",
            ));
        }
        if next_epoch <= self.current_epoch {
            return Err(HamoCarrierOrchestrationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if execution_latency_ns > MAX_HAMO_LATENCY_NS {
            return Err(HamoCarrierOrchestrationError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        self.current_epoch = next_epoch;
        self.flags |= FLAG_HAMO_STATE_LATCHED | FLAG_HAMO_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 104];
        latch_input[0..4].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[4..8].copy_from_slice(&self.evaluated_carrier_nodes_count.to_le_bytes());
        latch_input[8..40].copy_from_slice(&self.carrier_calibration_merkle_root);
        latch_input[40..72].copy_from_slice(&self.carrier_telemetry_digest);
        latch_input[72..104].copy_from_slice(&self.tx_master_hgei);

        let post_state_root = blake3_hash(&latch_input);
        self.latched_post_state_root = post_state_root;

        let mut partial = HamoDescriptor {
            magic: HAMO_CARRIER_ORCHESTRATION_MAGIC,
            version: HAMO_CARRIER_ORCHESTRATION_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_carrier_nodes_count: self.evaluated_carrier_nodes_count,
            mean_optical_flux_photons_per_sec: self.mean_optical_flux_photons_per_sec,
            mean_wavefront_strehl_ratio_permille: self.mean_wavefront_strehl_ratio_permille,
            mean_doppler_phase_residual_urad: self.mean_doppler_phase_residual_urad,
            mean_interplanetary_baseline_au_permille: self.mean_interplanetary_baseline_au_permille,
            mean_optical_carrier_power_centiwatts: self.mean_optical_carrier_power_centiwatts,
            mean_beam_pointing_jitter_nrad: self.mean_beam_pointing_jitter_nrad,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            carrier_calibration_merkle_root: self.carrier_calibration_merkle_root,
            carrier_telemetry_digest: self.carrier_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire_partial = partial.to_wire_bytes();
        let mac = compute_hamo_mac(&self.auth_key, &wire_partial[0..208]);
        partial.keyed_blake3_mac = mac;

        let mut final_wire = wire_partial;
        final_wire[208..240].copy_from_slice(&mac);

        Ok((partial, final_wire))
    }

    /// Full lifecycle convenience execution: Init -> Resolve -> Latch -> Seal.
    pub fn execute_full_hamo_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamoCarrierCalibrationEntry],
        telemetry: &[HamoCarrierTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HamoDescriptor, [u8; HAMO_CARRIER_ORCHESTRATION_WIRE_LEN]),
        HamoCarrierOrchestrationError,
    > {
        let t0 = Instant::now();
        self.initialize_carrier_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_carrier_telemetry(telemetry)?;
        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let latency_ns = if elapsed_ns == 0 { 100 } else { elapsed_ns };
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// STAGE 278 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage278_hamo_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = HamoCarrierOrchestrationEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamoCarrierCalibrationEntry> =
            (1..=16).map(make_test_hamo_node).collect();
        let telemetry: Vec<HamoCarrierTelemetryEntry> = (1..=16)
            .map(|id| HamoCarrierTelemetryEntry {
                node_id: id,
                optical_flux_photons_per_sec: 50_000_000 + id * 1_000_000,
                wavefront_strehl_ratio_permille: 850 + (id % 12) * 10,
                doppler_phase_residual_urad: 50 + (id % 15) * 5,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamo_lifecycle(
                PROFILE_INTERPLANETARY_HIGH_FLUX_OPTICAL_ARRAY,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle failed");

        assert_eq!(wire.len(), HAMO_CARRIER_ORCHESTRATION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMO_CARRIER_ORCHESTRATION_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_carrier_nodes_count, 16);
        assert!(desc.mean_optical_flux_photons_per_sec >= 50_000_000);

        let decoded = HamoDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        // 16-point tamper matrix
        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 144, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xA5;
            assert!(
                HamoDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage278_hamo_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_hamo_node(1), make_test_hamo_node(2)];
        let telemetry = vec![
            HamoCarrierTelemetryEntry {
                node_id: 1,
                optical_flux_photons_per_sec: 100_000_000,
                wavefront_strehl_ratio_permille: 920,
                doppler_phase_residual_urad: 30,
            },
            HamoCarrierTelemetryEntry {
                node_id: 2,
                optical_flux_photons_per_sec: 110_000_000,
                wavefront_strehl_ratio_permille: 925,
                doppler_phase_residual_urad: 28,
            },
        ];

        let mut engine = HamoCarrierOrchestrationEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_carrier_mesh_and_calibration(
                PROFILE_RELATIVISTIC_DOPPLER_WAVEFRONT_SYNCHRONIZATION,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamoCarrierOrchestrationError::IdenticalEndpointIdentities)
        ));

        // Valid init & resolve
        engine
            .initialize_carrier_mesh_and_calibration(
                PROFILE_RELATIVISTIC_DOPPLER_WAVEFRONT_SYNCHRONIZATION,
                &calibration,
                &tx,
                &rx,
            )
            .unwrap();
        engine.resolve_carrier_telemetry(&telemetry).unwrap();

        // Non-monotonic epoch rejected (attempted 5 <= current 5)
        assert!(matches!(
            engine.latch_state(5, 500),
            Err(HamoCarrierOrchestrationError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // Latency SLO violation rejected (> 10 ms)
        assert!(matches!(
            engine.latch_state(6, 10_000_001),
            Err(HamoCarrierOrchestrationError::LatencySloExceeded {
                latency_ns: 10_000_001
            })
        ));

        // Successful latch
        let (desc, _wire) = engine.latch_state(6, 1200).unwrap();
        assert_eq!(desc.epoch, 6);
        assert_eq!(desc.mean_wavefront_strehl_ratio_permille, 922);
    }

    #[test]
    fn test_stage278_hamo_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x55u8; 32];
        let rx = [0x66u8; 32];

        // Empty calibration nodes rejected
        let mut engine = HamoCarrierOrchestrationEngine::new(0).with_auth_key(auth_key);
        assert!(matches!(
            engine.initialize_carrier_mesh_and_calibration(
                PROFILE_ASTRONOMICAL_UNIT_OPTICAL_FEEDER_MESH,
                &[],
                &tx,
                &rx
            ),
            Err(HamoCarrierOrchestrationError::NodeCountOutOfBounds { count: 0 })
        ));

        // Latching before telemetry resolution rejected
        let cal = vec![make_test_hamo_node(1)];
        engine
            .initialize_carrier_mesh_and_calibration(
                PROFILE_ASTRONOMICAL_UNIT_OPTICAL_FEEDER_MESH,
                &cal,
                &tx,
                &rx,
            )
            .unwrap();
        assert!(matches!(
            engine.latch_state(1, 1000),
            Err(HamoCarrierOrchestrationError::LifecyclePhaseViolation(_))
        ));

        // Merkle root reduction consistency across odd and even counts
        let nodes_odd: Vec<HamoCarrierCalibrationEntry> =
            (1..=7).map(make_test_hamo_node).collect();
        let root_odd = compute_hamo_merkle_root(&nodes_odd);
        assert_ne!(root_odd, [0u8; 32]);

        let nodes_even: Vec<HamoCarrierCalibrationEntry> =
            (1..=8).map(make_test_hamo_node).collect();
        let root_even = compute_hamo_merkle_root(&nodes_even);
        assert_ne!(root_even, [0u8; 32]);
        assert_ne!(root_odd, root_even);
    }
}
