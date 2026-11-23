#![forbid(unsafe_code)]
//! # Stage 272: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Constellation Dynamic Optical Wavefront Reconstruction & Turbulence Compensation Mesh Fabric (`HAMW`)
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
//! - ADR-503: Continuous-Variable Topological Anyonic Inter-Constellation Dynamic Optical Wavefront Reconstruction & Turbulence Compensation Mesh Fabric (Stage 272)
//!
//! Conformance: CONF-254 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 272 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "HAMW" (0x48, 0x41, 0x4D, 0x57).
pub const HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x57];

/// Current Protocol Version for Stage 272.
pub const HAMW_WAVEFRONT_RECONSTRUCTION_VERSION: u8 = 1;

/// Canonical wire length for Stage 272: strictly 240 bytes.
pub const HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_HAMW_WAVEFRONT_RECONSTRUCTION_STR: &str =
    "HYPERII-V3-HAMW-WAVEFRONT-RECONSTRUCTION-V1";

// ============================================================================
// STAGE 272 PROFILES
// ============================================================================

/// Profile 1: Dynamic Optical Wavefront Reconstruction Fabric.
pub const PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION: u16 = 1;

/// Profile 2: Turbulence Phase Correction Mesh Fabric.
pub const PROFILE_TURBULENCE_PHASE_CORRECTION_MESH: u16 = 2;

/// Profile 3: Inter-Constellation Coherent Beam Shaping Fabric.
pub const PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING: u16 = 3;

/// Profile 4: High-Altitude Aero-Optical Adaptive Optics Fabric.
pub const PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS: u16 = 4;

// ============================================================================
// STAGE 272 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMW_WAVEFRONT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMW_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMW_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMW_STAGES: u8 = FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED
    | FLAG_HAMW_WAVEFRONT_TELEMETRY_RESOLVED
    | FLAG_HAMW_STATE_LATCHED
    | FLAG_HAMW_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 272 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMW_WAVEFRONT_NODES: u32 = 1;
pub const MAX_HAMW_WAVEFRONT_NODES: u32 = 1024;
pub const MIN_HAMW_STREHL_RATIO_PERMILLE: u32 = 750; // 75.0%
pub const MAX_HAMW_STREHL_RATIO_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMW_WAVEFRONT_RMS_ERROR_NM: u32 = 1;
pub const MAX_HAMW_WAVEFRONT_RMS_ERROR_NM: u32 = 500; // 500 nm
pub const MIN_HAMW_ACTUATOR_RESPONSE_KHZ: u32 = 1;
pub const MAX_HAMW_ACTUATOR_RESPONSE_KHZ: u32 = 100; // 100 kHz
pub const MIN_HAMW_ISOPLANATIC_ANGLE_URAD: u32 = 5;
pub const MAX_HAMW_ISOPLANATIC_ANGLE_URAD: u32 = 200; // 200 urad
pub const MIN_HAMW_SCINTILLATION_INDEX_PERMILLE: u32 = 1;
pub const MAX_HAMW_SCINTILLATION_INDEX_PERMILLE: u32 = 500; // 0.50
pub const MIN_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMW_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single adaptive optics wavefront reconstruction node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamwWavefrontCalibrationEntry {
    pub node_id: u32,
    pub actuator_response_khz: u32,
    pub isoplanatic_angle_urad: u32,
    pub beam_coupling_efficiency_permille: u32,
}

/// Telemetry entry for Strehl ratio, wavefront RMS error, and scintillation index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamwWavefrontTelemetryEntry {
    pub node_id: u32,
    pub strehl_ratio_permille: u32,
    pub wavefront_rms_error_nm: u32,
    pub scintillation_index_permille: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamwDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_wavefront_nodes_count: u32,
    pub mean_strehl_ratio_permille: u32,
    pub mean_wavefront_rms_error_nm: u32,
    pub mean_actuator_response_khz: u32,
    pub mean_isoplanatic_angle_urad: u32,
    pub mean_scintillation_index_permille: u32,
    pub mean_beam_coupling_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub wavefront_calibration_merkle_root: [u8; 32],
    pub wavefront_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () =
    assert!(core::mem::size_of::<HamwDescriptor>() == HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN);

impl HamwDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN] {
        let mut out = [0u8; HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_wavefront_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_strehl_ratio_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_wavefront_rms_error_nm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_actuator_response_khz.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_isoplanatic_angle_urad.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_scintillation_index_permille.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_beam_coupling_efficiency_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.wavefront_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.wavefront_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        bytes: &[u8],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamwWavefrontReconstructionError> {
        if bytes.len() != HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN {
            return Err(HamwWavefrontReconstructionError::InvalidWireLength {
                expected: HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC {
            return Err(HamwWavefrontReconstructionError::InvalidMagic { found: magic });
        }
        let version = bytes[4];
        if version != HAMW_WAVEFRONT_RECONSTRUCTION_VERSION {
            return Err(HamwWavefrontReconstructionError::UnsupportedVersion { version });
        }
        let flags = bytes[5];
        if flags != FLAG_ALL_HAMW_STAGES {
            return Err(HamwWavefrontReconstructionError::InvalidLifecycleFlags { flags });
        }
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION
            ..=PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS)
            .contains(&profile_id)
        {
            return Err(HamwWavefrontReconstructionError::InvalidProfileId { profile_id });
        }

        let expected_mac = compute_hamw_mac(&bytes[0..208], auth_key);
        let mut provided_mac = [0u8; 32];
        provided_mac.copy_from_slice(&bytes[208..240]);

        let mut diff = 0u8;
        for i in 0..32 {
            diff |= expected_mac[i] ^ provided_mac[i];
        }
        if diff != 0 {
            return Err(HamwWavefrontReconstructionError::MacVerificationFailed);
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_wavefront_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_strehl_ratio_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_wavefront_rms_error_nm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_actuator_response_khz =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_isoplanatic_angle_urad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_scintillation_index_permille =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_beam_coupling_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        if execution_latency_ns > MAX_HAMW_LATENCY_NS {
            return Err(HamwWavefrontReconstructionError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                budget_ns: MAX_HAMW_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(HamwWavefrontReconstructionError::IdenticalEndpointIdentities);
        }

        let mut wavefront_calibration_merkle_root = [0u8; 32];
        wavefront_calibration_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut wavefront_telemetry_digest = [0u8; 32];
        wavefront_telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_wavefront_nodes_count,
            mean_strehl_ratio_permille,
            mean_wavefront_rms_error_nm,
            mean_actuator_response_khz,
            mean_isoplanatic_angle_urad,
            mean_scintillation_index_permille,
            mean_beam_coupling_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            wavefront_calibration_merkle_root,
            wavefront_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: provided_mac,
        })
    }
}

// ============================================================================
// CRYPTOGRAPHIC MAC & MERKLE PRIMITIVES
// ============================================================================

/// Compute domain-separated Keyed BLAKE3 MAC over canonical HAMW descriptor prefix.
pub fn compute_hamw_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut payload =
        Vec::with_capacity(DOMAIN_HAMW_WAVEFRONT_RECONSTRUCTION_STR.len() + data.len());
    payload.extend_from_slice(DOMAIN_HAMW_WAVEFRONT_RECONSTRUCTION_STR.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &payload)
}

/// Compute recursive pairwise BLAKE3 Merkle root over wavefront calibration entries.
pub fn compute_hamw_merkle_root(entries: &[HamwWavefrontCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return blake3_hash(b"HYPERII-HAMW-EMPTY-MERKLE-V1");
    }

    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut leaf = [0u8; 16];
            leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            leaf[4..8].copy_from_slice(&entry.actuator_response_khz.to_le_bytes());
            leaf[8..12].copy_from_slice(&entry.isoplanatic_angle_urad.to_le_bytes());
            leaf[12..16].copy_from_slice(&entry.beam_coupling_efficiency_permille.to_le_bytes());
            blake3_hash(&leaf)
        })
        .collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&pair[0]);
            if pair.len() == 2 {
                buf[32..64].copy_from_slice(&pair[1]);
            } else {
                buf[32..64].copy_from_slice(&pair[0]);
            }
            next.push(blake3_hash(&buf));
        }
        level = next;
    }

    level[0]
}

/// Deterministic wavefront calibration node generator for testing & verification sweeps.
pub fn make_test_hamw_node(id: u32) -> HamwWavefrontCalibrationEntry {
    HamwWavefrontCalibrationEntry {
        node_id: id,
        actuator_response_khz: 10 + (id % 15) * 5,
        isoplanatic_angle_urad: 30 + (id % 20) * 5,
        beam_coupling_efficiency_permille: 850 + (id % 10) * 10,
    }
}

// ============================================================================
// ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamwWavefrontReconstructionError {
    InvalidWireLength { expected: usize, actual: usize },
    InvalidMagic { found: [u8; 4] },
    UnsupportedVersion { version: u8 },
    InvalidLifecycleFlags { flags: u8 },
    InvalidProfileId { profile_id: u16 },
    InvalidNodeCount { count: usize },
    ActuatorResponseOutOfBounds { response_khz: u32 },
    IsoplanaticAngleOutOfBounds { angle_urad: u32 },
    BeamCouplingOutOfBounds { coupling_permille: u32 },
    StrehlRatioOutOfBounds { strehl_permille: u32 },
    WavefrontRmsErrorOutOfBounds { rms_nm: u32 },
    ScintillationIndexOutOfBounds { scintillation_permille: u32 },
    IdenticalEndpointIdentities,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64, budget_ns: u64 },
    MacVerificationFailed,
    InvalidLifecycleOrder { required: u8, current: u8 },
}

impl fmt::Display for HamwWavefrontReconstructionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HAMW wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic { found } => write!(f, "Invalid HAMW wire magic: {found:02x?}"),
            Self::UnsupportedVersion { version } => {
                write!(f, "Unsupported HAMW wire version: {version}")
            }
            Self::InvalidLifecycleFlags { flags } => {
                write!(f, "Invalid HAMW lifecycle flags: {flags:#x}")
            }
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid HAMW profile_id: {profile_id}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid HAMW wavefront node count: {count}")
            }
            Self::ActuatorResponseOutOfBounds { response_khz } => {
                write!(
                    f,
                    "Actuator response {response_khz} kHz out of bounds ({MIN_HAMW_ACTUATOR_RESPONSE_KHZ}..={MAX_HAMW_ACTUATOR_RESPONSE_KHZ})"
                )
            }
            Self::IsoplanaticAngleOutOfBounds { angle_urad } => {
                write!(
                    f,
                    "Isoplanatic angle {angle_urad} urad out of bounds ({MIN_HAMW_ISOPLANATIC_ANGLE_URAD}..={MAX_HAMW_ISOPLANATIC_ANGLE_URAD})"
                )
            }
            Self::BeamCouplingOutOfBounds { coupling_permille } => {
                write!(
                    f,
                    "Beam coupling efficiency {coupling_permille} permille out of bounds ({MIN_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE}..={MAX_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE})"
                )
            }
            Self::StrehlRatioOutOfBounds { strehl_permille } => {
                write!(
                    f,
                    "Strehl ratio {strehl_permille} permille out of bounds ({MIN_HAMW_STREHL_RATIO_PERMILLE}..={MAX_HAMW_STREHL_RATIO_PERMILLE})"
                )
            }
            Self::WavefrontRmsErrorOutOfBounds { rms_nm } => {
                write!(
                    f,
                    "Wavefront RMS error {rms_nm} nm out of bounds ({MIN_HAMW_WAVEFRONT_RMS_ERROR_NM}..={MAX_HAMW_WAVEFRONT_RMS_ERROR_NM})"
                )
            }
            Self::ScintillationIndexOutOfBounds {
                scintillation_permille,
            } => {
                write!(
                    f,
                    "Scintillation index {scintillation_permille} permille out of bounds ({MIN_HAMW_SCINTILLATION_INDEX_PERMILLE}..={MAX_HAMW_SCINTILLATION_INDEX_PERMILLE})"
                )
            }
            Self::IdenticalEndpointIdentities => {
                write!(
                    f,
                    "Source master HGEI and target HGEI must be distinct identities"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic HAMW epoch: current={current}, attempted={attempted}"
                )
            }
            Self::LatencySloExceeded {
                latency_ns,
                budget_ns,
            } => {
                write!(
                    f,
                    "HAMW execution latency {latency_ns} ns exceeds SLO budget {budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HAMW Keyed BLAKE3 MAC verification failed")
            }
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid HAMW lifecycle state: required flag {required:#x}, current flags {current:#x}"
            ),
        }
    }
}

impl std::error::Error for HamwWavefrontReconstructionError {}

// ============================================================================
// STAGE 272 STATE MACHINE ENGINE
// ============================================================================

/// Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Constellation Dynamic Optical Wavefront Reconstruction & Turbulence Compensation Mesh Fabric.
#[derive(Debug, Clone)]
pub struct HamwWavefrontReconstructionEngine {
    pub current_epoch: u32,
    pub lifecycle_flags: u8,
    pub profile_id: u16,
    pub evaluated_wavefront_nodes: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub wavefront_calibration_merkle_root: [u8; 32],
    pub wavefront_telemetry_digest: [u8; 32],
    pub auth_key: [u8; 32],
    pub mean_strehl_ratio_permille: u32,
    pub mean_wavefront_rms_error_nm: u32,
    pub mean_actuator_response_khz: u32,
    pub mean_isoplanatic_angle_urad: u32,
    pub mean_scintillation_index_permille: u32,
    pub mean_beam_coupling_efficiency_permille: u32,
    pub last_latched_post_state_root: [u8; 32],
}

impl HamwWavefrontReconstructionEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
            evaluated_wavefront_nodes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            wavefront_calibration_merkle_root: [0u8; 32],
            wavefront_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_strehl_ratio_permille: 0,
            mean_wavefront_rms_error_nm: 0,
            mean_actuator_response_khz: 0,
            mean_isoplanatic_angle_urad: 0,
            mean_scintillation_index_permille: 0,
            mean_beam_coupling_efficiency_permille: 0,
            last_latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize wavefront mesh topology & compute calibration Merkle root.
    pub fn initialize_wavefront_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamwWavefrontCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamwWavefrontReconstructionError> {
        if !(PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION
            ..=PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS)
            .contains(&profile_id)
        {
            return Err(HamwWavefrontReconstructionError::InvalidProfileId { profile_id });
        }
        if tx_master == rx_target {
            return Err(HamwWavefrontReconstructionError::IdenticalEndpointIdentities);
        }
        let count = calibration.len();
        if !(MIN_HAMW_WAVEFRONT_NODES as usize..=MAX_HAMW_WAVEFRONT_NODES as usize).contains(&count)
        {
            return Err(HamwWavefrontReconstructionError::InvalidNodeCount { count });
        }

        let mut sum_act = 0u64;
        let mut sum_iso = 0u64;
        let mut sum_coup = 0u64;

        for entry in calibration {
            if !(MIN_HAMW_ACTUATOR_RESPONSE_KHZ..=MAX_HAMW_ACTUATOR_RESPONSE_KHZ)
                .contains(&entry.actuator_response_khz)
            {
                return Err(
                    HamwWavefrontReconstructionError::ActuatorResponseOutOfBounds {
                        response_khz: entry.actuator_response_khz,
                    },
                );
            }
            if !(MIN_HAMW_ISOPLANATIC_ANGLE_URAD..=MAX_HAMW_ISOPLANATIC_ANGLE_URAD)
                .contains(&entry.isoplanatic_angle_urad)
            {
                return Err(
                    HamwWavefrontReconstructionError::IsoplanaticAngleOutOfBounds {
                        angle_urad: entry.isoplanatic_angle_urad,
                    },
                );
            }
            if !(MIN_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE
                ..=MAX_HAMW_BEAM_COUPLING_EFFICIENCY_PERMILLE)
                .contains(&entry.beam_coupling_efficiency_permille)
            {
                return Err(HamwWavefrontReconstructionError::BeamCouplingOutOfBounds {
                    coupling_permille: entry.beam_coupling_efficiency_permille,
                });
            }
            sum_act += entry.actuator_response_khz as u64;
            sum_iso += entry.isoplanatic_angle_urad as u64;
            sum_coup += entry.beam_coupling_efficiency_permille as u64;
        }

        let merkle_root = compute_hamw_merkle_root(calibration);
        self.profile_id = profile_id;
        self.evaluated_wavefront_nodes = count as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.wavefront_calibration_merkle_root = merkle_root;
        self.mean_actuator_response_khz = (sum_act / count as u64) as u32;
        self.mean_isoplanatic_angle_urad = (sum_iso / count as u64) as u32;
        self.mean_beam_coupling_efficiency_permille = (sum_coup / count as u64) as u32;
        self.lifecycle_flags = FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED;

        Ok(merkle_root)
    }

    /// Step 2: Resolve wavefront telemetry & adaptive optics metrics.
    pub fn resolve_wavefront_telemetry(
        &mut self,
        telemetry: &[HamwWavefrontTelemetryEntry],
    ) -> Result<[u8; 32], HamwWavefrontReconstructionError> {
        if (self.lifecycle_flags & FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED) == 0 {
            return Err(HamwWavefrontReconstructionError::InvalidLifecycleOrder {
                required: FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        let count = telemetry.len();
        if count != self.evaluated_wavefront_nodes as usize {
            return Err(HamwWavefrontReconstructionError::InvalidNodeCount { count });
        }

        let mut sum_strehl = 0u64;
        let mut sum_rms = 0u64;
        let mut sum_scint = 0u64;
        let mut hash_input = Vec::with_capacity(32 + count * 16);
        hash_input.extend_from_slice(&self.wavefront_calibration_merkle_root);

        for entry in telemetry {
            if !(MIN_HAMW_STREHL_RATIO_PERMILLE..=MAX_HAMW_STREHL_RATIO_PERMILLE)
                .contains(&entry.strehl_ratio_permille)
            {
                return Err(HamwWavefrontReconstructionError::StrehlRatioOutOfBounds {
                    strehl_permille: entry.strehl_ratio_permille,
                });
            }
            if !(MIN_HAMW_WAVEFRONT_RMS_ERROR_NM..=MAX_HAMW_WAVEFRONT_RMS_ERROR_NM)
                .contains(&entry.wavefront_rms_error_nm)
            {
                return Err(
                    HamwWavefrontReconstructionError::WavefrontRmsErrorOutOfBounds {
                        rms_nm: entry.wavefront_rms_error_nm,
                    },
                );
            }
            if !(MIN_HAMW_SCINTILLATION_INDEX_PERMILLE..=MAX_HAMW_SCINTILLATION_INDEX_PERMILLE)
                .contains(&entry.scintillation_index_permille)
            {
                return Err(
                    HamwWavefrontReconstructionError::ScintillationIndexOutOfBounds {
                        scintillation_permille: entry.scintillation_index_permille,
                    },
                );
            }

            sum_strehl += entry.strehl_ratio_permille as u64;
            sum_rms += entry.wavefront_rms_error_nm as u64;
            sum_scint += entry.scintillation_index_permille as u64;

            hash_input.extend_from_slice(&entry.node_id.to_le_bytes());
            hash_input.extend_from_slice(&entry.strehl_ratio_permille.to_le_bytes());
            hash_input.extend_from_slice(&entry.wavefront_rms_error_nm.to_le_bytes());
            hash_input.extend_from_slice(&entry.scintillation_index_permille.to_le_bytes());
        }

        let digest = blake3_hash(&hash_input);
        self.mean_strehl_ratio_permille = (sum_strehl / count as u64) as u32;
        self.mean_wavefront_rms_error_nm = (sum_rms / count as u64) as u32;
        self.mean_scintillation_index_permille = (sum_scint / count as u64) as u32;
        self.wavefront_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_HAMW_WAVEFRONT_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Enforce monotonic epoch progression, latch state, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<
        (HamwDescriptor, [u8; HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN]),
        HamwWavefrontReconstructionError,
    > {
        let required =
            FLAG_HAMW_WAVEFRONT_MESH_INITIALIZED | FLAG_HAMW_WAVEFRONT_TELEMETRY_RESOLVED;
        if (self.lifecycle_flags & required) != required {
            return Err(HamwWavefrontReconstructionError::InvalidLifecycleOrder {
                required,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(HamwWavefrontReconstructionError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if latency_ns > MAX_HAMW_LATENCY_NS {
            return Err(HamwWavefrontReconstructionError::LatencySloExceeded {
                latency_ns,
                budget_ns: MAX_HAMW_LATENCY_NS,
            });
        }

        let mut post_input = Vec::with_capacity(32 * 5 + 48);
        post_input.extend_from_slice(DOMAIN_HAMW_WAVEFRONT_RECONSTRUCTION_STR.as_bytes());
        post_input.extend_from_slice(&self.last_latched_post_state_root);
        post_input.extend_from_slice(&self.wavefront_calibration_merkle_root);
        post_input.extend_from_slice(&self.wavefront_telemetry_digest);
        post_input.extend_from_slice(&self.tx_master_hgei);
        post_input.extend_from_slice(&self.rx_target_hgei);
        post_input.extend_from_slice(&next_epoch.to_le_bytes());
        post_input.extend_from_slice(&self.profile_id.to_le_bytes());
        post_input.extend_from_slice(&self.evaluated_wavefront_nodes.to_le_bytes());
        post_input.extend_from_slice(&self.mean_strehl_ratio_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_wavefront_rms_error_nm.to_le_bytes());
        post_input.extend_from_slice(&self.mean_actuator_response_khz.to_le_bytes());
        post_input.extend_from_slice(&self.mean_isoplanatic_angle_urad.to_le_bytes());
        post_input.extend_from_slice(&self.mean_scintillation_index_permille.to_le_bytes());
        post_input.extend_from_slice(&self.mean_beam_coupling_efficiency_permille.to_le_bytes());
        let post_root = blake3_hash(&post_input);

        self.current_epoch = next_epoch;
        self.last_latched_post_state_root = post_root;
        self.lifecycle_flags = FLAG_ALL_HAMW_STAGES;

        let mut descriptor = HamwDescriptor {
            magic: HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC,
            version: HAMW_WAVEFRONT_RECONSTRUCTION_VERSION,
            flags: FLAG_ALL_HAMW_STAGES,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_wavefront_nodes_count: self.evaluated_wavefront_nodes,
            mean_strehl_ratio_permille: self.mean_strehl_ratio_permille,
            mean_wavefront_rms_error_nm: self.mean_wavefront_rms_error_nm,
            mean_actuator_response_khz: self.mean_actuator_response_khz,
            mean_isoplanatic_angle_urad: self.mean_isoplanatic_angle_urad,
            mean_scintillation_index_permille: self.mean_scintillation_index_permille,
            mean_beam_coupling_efficiency_permille: self.mean_beam_coupling_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            wavefront_calibration_merkle_root: self.wavefront_calibration_merkle_root,
            wavefront_telemetry_digest: self.wavefront_telemetry_digest,
            latched_post_state_root: post_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let mut wire = descriptor.to_wire_bytes();
        let mac = compute_hamw_mac(&wire[0..208], &self.auth_key);
        descriptor.keyed_blake3_mac = mac;
        wire[208..240].copy_from_slice(&mac);

        Ok((descriptor, wire))
    }

    /// Execute complete 3-step HAMW lifecycle atomically with execution latency measurement.
    pub fn execute_full_hamw_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamwWavefrontCalibrationEntry],
        telemetry: &[HamwWavefrontTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<
        (HamwDescriptor, [u8; HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN]),
        HamwWavefrontReconstructionError,
    > {
        let t0 = Instant::now();
        self.initialize_wavefront_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_wavefront_telemetry(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS (3 TESTS)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage272_hamw_wire_roundtrip_and_16_point_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];
        let mut engine = HamwWavefrontReconstructionEngine::new(0).with_auth_key(auth_key);

        let calibration: Vec<HamwWavefrontCalibrationEntry> =
            (1..=16).map(make_test_hamw_node).collect();
        let telemetry: Vec<HamwWavefrontTelemetryEntry> = (1..=16)
            .map(|id| HamwWavefrontTelemetryEntry {
                node_id: id,
                strehl_ratio_permille: 920 + (id % 7) * 5,
                wavefront_rms_error_nm: 25 + (id % 15) * 3,
                scintillation_index_permille: 15 + (id % 10) * 2,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hamw_lifecycle(
                PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 272 HAMW lifecycle failed");

        assert_eq!(wire.len(), HAMW_WAVEFRONT_RECONSTRUCTION_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMW_WAVEFRONT_RECONSTRUCTION_MAGIC);
        let decoded = HamwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
        assert_eq!(desc, decoded);

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 112, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HamwDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tamper at offset {offset} must fail validation"
            );
        }
    }

    #[test]
    fn test_stage272_hamw_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x33u8; 32];
        let rx = [0x44u8; 32];
        let calibration = vec![make_test_hamw_node(1), make_test_hamw_node(2)];
        let telemetry = vec![
            HamwWavefrontTelemetryEntry {
                node_id: 1,
                strehl_ratio_permille: 940,
                wavefront_rms_error_nm: 30,
                scintillation_index_permille: 20,
            },
            HamwWavefrontTelemetryEntry {
                node_id: 2,
                strehl_ratio_permille: 945,
                wavefront_rms_error_nm: 28,
                scintillation_index_permille: 18,
            },
        ];

        let mut engine = HamwWavefrontReconstructionEngine::new(5).with_auth_key(auth_key);

        // Identical endpoints rejected
        assert!(matches!(
            engine.initialize_wavefront_mesh_and_calibration(
                PROFILE_TURBULENCE_PHASE_CORRECTION_MESH,
                &calibration,
                &tx,
                &tx,
            ),
            Err(HamwWavefrontReconstructionError::IdenticalEndpointIdentities)
        ));

        // Epoch regression rejected
        assert!(matches!(
            engine.execute_full_hamw_lifecycle(
                PROFILE_TURBULENCE_PHASE_CORRECTION_MESH,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                5,
            ),
            Err(HamwWavefrontReconstructionError::NonMonotonicEpoch {
                current: 5,
                attempted: 5
            })
        ));

        // SLO budget breach rejected
        assert!(matches!(
            engine.latch_state(6, MAX_HAMW_LATENCY_NS + 1),
            Err(HamwWavefrontReconstructionError::LatencySloExceeded { .. })
        ));
    }

    #[test]
    fn test_stage272_hamw_all_four_profiles_validated() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let profiles = [
            PROFILE_DYNAMIC_OPTICAL_WAVEFRONT_RECONSTRUCTION,
            PROFILE_TURBULENCE_PHASE_CORRECTION_MESH,
            PROFILE_INTER_CONSTELLATION_COHERENT_BEAM_SHAPING,
            PROFILE_HIGH_ALTITUDE_AERO_OPTICAL_ADAPTIVE_OPTICS,
        ];

        let calibration: Vec<HamwWavefrontCalibrationEntry> =
            (1..=8).map(make_test_hamw_node).collect();
        let telemetry: Vec<HamwWavefrontTelemetryEntry> = (1..=8)
            .map(|id| HamwWavefrontTelemetryEntry {
                node_id: id,
                strehl_ratio_permille: 910 + id * 5,
                wavefront_rms_error_nm: 20 + id * 3,
                scintillation_index_permille: 10 + id * 2,
            })
            .collect();

        for (idx, &profile) in profiles.iter().enumerate() {
            let mut engine =
                HamwWavefrontReconstructionEngine::new(idx as u32).with_auth_key(auth_key);
            let (desc, wire) = engine
                .execute_full_hamw_lifecycle(
                    profile,
                    &calibration,
                    &telemetry,
                    &tx,
                    &rx,
                    (idx + 1) as u32,
                )
                .expect("Profile lifecycle failed");

            assert_eq!(desc.profile_id, profile);
            assert_eq!(desc.evaluated_wavefront_nodes_count, 8);
            assert!(desc.mean_strehl_ratio_permille >= 910);
            assert!(desc.mean_beam_coupling_efficiency_permille >= 850);
            assert!(desc.execution_latency_ns <= MAX_HAMW_LATENCY_NS);

            let decoded = HamwDescriptor::from_wire_bytes(&wire, &auth_key).expect("Decode failed");
            assert_eq!(desc, decoded);
        }
    }
}
