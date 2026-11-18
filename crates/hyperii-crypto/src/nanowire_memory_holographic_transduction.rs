#![forbid(unsafe_code)]
//! # Stage 241: Superconducting Nanowire Quantum Memory Multiplexed Spatial-Comb Holographic Transduction Engine (`SNMT`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-004: Execution Latency Bounds, Zero-Copy Slab Lifetimes
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-302: Forward-Secure State Latching & Cryptographic Enclaves
//! - ADR-304: Domain Context Cryptographic Separation & BLAKE3 MAC Binding
//! - ADR-338: High-Precision Physical Transduction & Delay-Tolerant Attestation
//! - ADR-381: Energy-Resolving Single-Photon Detection & Kinetic Inductance Nanowires
//! - ADR-472: Superconducting Nanowire Quantum Memory Multiplexed Spatial-Comb Holographic Transduction Engine (Stage 241)
//!
//! Conformance: CONF-223 (IETF draft-hyperii-core-protocol-03)

use crate::{blake3_hash, blake3_keyed_hash};
use core::fmt;
use std::time::Instant;

// ============================================================================
// STAGE 241 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "SNMT" (0x53, 0x4E, 0x4D, 0x54).
pub const SNMT_HOLOGRAPHIC_ENGINE_MAGIC: [u8; 4] = [0x53, 0x4E, 0x4D, 0x54];

/// Current Protocol Version for Stage 241.
pub const SNMT_HOLOGRAPHIC_ENGINE_VERSION: u8 = 1;

/// Canonical wire length for Stage 241: strictly 240 bytes.
pub const SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_SNMT_HOLOGRAPHIC_ENGINE_STR: &str = "HYPERII-V3-SNMT-HOLOGRAPHIC-TRANSDUCTION-V1";

// ============================================================================
// STAGE 241 PROFILES
// ============================================================================

/// Profile 1: Rare-Earth Crystal Multi-Spatial Spin-Wave Memory Transduction.
pub const PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION: u16 = 1;

/// Profile 2: Cryogenic Nanowire Optical Holographic Comb Storage.
pub const PROFILE_CRYOGENIC_NANOWIRE_HOLOGRAPHIC_COMB_STORAGE: u16 = 2;

/// Profile 3: High-Bandwidth Atomic Ensemble Spatial Multiplexed Memory.
pub const PROFILE_HIGH_BANDWIDTH_ATOMIC_ENSEMBLE_SPATIAL_MEMORY: u16 = 3;

/// Profile 4: Sub-Kelvin Multi-Qubit Holographic Quantum Buffer.
pub const PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER: u16 = 4;

// ============================================================================
// STAGE 241 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_SNMT_MEMORY_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_SNMT_HOLOGRAPHIC_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_SNMT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_SNMT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_SNMT_STAGES: u8 = FLAG_SNMT_MEMORY_ARRAY_INITIALIZED
    | FLAG_SNMT_HOLOGRAPHIC_TELEMETRY_RESOLVED
    | FLAG_SNMT_STATE_LATCHED
    | FLAG_SNMT_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 241 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_SNMT_MEMORY_MODES: u32 = 1;
pub const MAX_SNMT_MEMORY_MODES: u32 = 1024;
pub const MIN_SNMT_STORAGE_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_SNMT_STORAGE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_SNMT_SPIN_WAVE_COHERENCE_US: u32 = 10;
pub const MAX_SNMT_SPIN_WAVE_COHERENCE_US: u32 = 1_000_000; // 1 second
pub const MIN_SNMT_SPATIAL_COMB_MODES: u32 = 1;
pub const MAX_SNMT_SPATIAL_COMB_MODES: u32 = 256;
pub const MIN_SNMT_TRANSDUCTION_BANDWIDTH_MHZ: u32 = 10;
pub const MAX_SNMT_TRANSDUCTION_BANDWIDTH_MHZ: u32 = 10_000;
pub const MIN_SNMT_READOUT_CONTRAST_PERMILLE: u32 = 750; // 75.0%
pub const MAX_SNMT_READOUT_CONTRAST_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_SNMT_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single holographic memory mode, spatial pitch, and control beam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmtMemoryModeCalibrationEntry {
    pub mode_id: u32,
    pub optical_wavelength_nm: u32,
    pub control_beam_rabi_freq_mhz: u32,
    pub spatial_grating_pitch_nm: u32,
}

/// Telemetry entry for storage fidelity, diffraction efficiency, and spin-wave coherence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmtHolographicTelemetryEntry {
    pub mode_id: u32,
    pub storage_fidelity_permille: u32,
    pub diffraction_efficiency_permille: u32,
    pub spin_wave_coherence_us: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 241 SNMT Holographic Transduction Engine.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnmtDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_memory_modes_count: u32,
    pub mean_storage_fidelity_permille: u32,
    pub mean_holographic_diffraction_efficiency_permille: u32,
    pub mean_spin_wave_coherence_us: u32,
    pub mean_spatial_comb_modes: u32,
    pub mean_transduction_bandwidth_mhz: u32,
    pub mean_readout_contrast_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub memory_array_merkle_root: [u8; 32],
    pub holographic_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnmtDescriptor>() == SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN);

impl SnmtDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN] {
        let mut bytes = [0u8; SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_memory_modes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_storage_fidelity_permille.to_le_bytes());
        bytes[20..24].copy_from_slice(
            &self
                .mean_holographic_diffraction_efficiency_permille
                .to_le_bytes(),
        );
        bytes[24..28].copy_from_slice(&self.mean_spin_wave_coherence_us.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_spatial_comb_modes.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_transduction_bandwidth_mhz.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_readout_contrast_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.memory_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.holographic_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let bytes = self.to_wire_bytes();
        compute_snmt_mac(&bytes[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        expected == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, SnmtTransductionError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != SNMT_HOLOGRAPHIC_ENGINE_MAGIC {
            return Err(SnmtTransductionError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != SNMT_HOLOGRAPHIC_ENGINE_VERSION {
            return Err(SnmtTransductionError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_SNMT_STAGES {
            return Err(SnmtTransductionError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION
            ..=PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER)
            .contains(&profile_id)
        {
            return Err(SnmtTransductionError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        let evaluated_memory_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_SNMT_MEMORY_MODES..=MAX_SNMT_MEMORY_MODES).contains(&evaluated_memory_modes_count)
        {
            return Err(SnmtTransductionError::MemoryModesOutOfBounds {
                count: evaluated_memory_modes_count,
            });
        }

        let mean_storage_fidelity_permille =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_SNMT_STORAGE_FIDELITY_PERMILLE..=MAX_SNMT_STORAGE_FIDELITY_PERMILLE)
            .contains(&mean_storage_fidelity_permille)
        {
            return Err(SnmtTransductionError::StorageFidelityOutOfBounds {
                fidelity_permille: mean_storage_fidelity_permille,
            });
        }

        let mean_holographic_diffraction_efficiency_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE..=MAX_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE)
            .contains(&mean_holographic_diffraction_efficiency_permille)
        {
            return Err(SnmtTransductionError::DiffractionEfficiencyOutOfBounds {
                efficiency_permille: mean_holographic_diffraction_efficiency_permille,
            });
        }

        let mean_spin_wave_coherence_us =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_SNMT_SPIN_WAVE_COHERENCE_US..=MAX_SNMT_SPIN_WAVE_COHERENCE_US)
            .contains(&mean_spin_wave_coherence_us)
        {
            return Err(SnmtTransductionError::SpinWaveCoherenceOutOfBounds {
                coherence_us: mean_spin_wave_coherence_us,
            });
        }

        let mean_spatial_comb_modes =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        if !(MIN_SNMT_SPATIAL_COMB_MODES..=MAX_SNMT_SPATIAL_COMB_MODES)
            .contains(&mean_spatial_comb_modes)
        {
            return Err(SnmtTransductionError::SpatialCombModesOutOfBounds {
                modes: mean_spatial_comb_modes,
            });
        }

        let mean_transduction_bandwidth_mhz =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        if !(MIN_SNMT_TRANSDUCTION_BANDWIDTH_MHZ..=MAX_SNMT_TRANSDUCTION_BANDWIDTH_MHZ)
            .contains(&mean_transduction_bandwidth_mhz)
        {
            return Err(SnmtTransductionError::TransductionBandwidthOutOfBounds {
                bandwidth_mhz: mean_transduction_bandwidth_mhz,
            });
        }

        let mean_readout_contrast_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_SNMT_READOUT_CONTRAST_PERMILLE..=MAX_SNMT_READOUT_CONTRAST_PERMILLE)
            .contains(&mean_readout_contrast_permille)
        {
            return Err(SnmtTransductionError::ReadoutContrastOutOfBounds {
                contrast_permille: mean_readout_contrast_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_SNMT_LATENCY_NS {
            return Err(SnmtTransductionError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(SnmtTransductionError::EndpointIdentityCollision);
        }

        let mut memory_array_merkle_root = [0u8; 32];
        memory_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut holographic_telemetry_digest = [0u8; 32];
        holographic_telemetry_digest.copy_from_slice(&bytes[144..176]);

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
            evaluated_memory_modes_count,
            mean_storage_fidelity_permille,
            mean_holographic_diffraction_efficiency_permille,
            mean_spin_wave_coherence_us,
            mean_spatial_comb_modes,
            mean_transduction_bandwidth_mhz,
            mean_readout_contrast_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            memory_array_merkle_root,
            holographic_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(SnmtTransductionError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 241 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmtTransductionError {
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
    MemoryModesOutOfBounds {
        count: u32,
    },
    StorageFidelityOutOfBounds {
        fidelity_permille: u32,
    },
    DiffractionEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    SpinWaveCoherenceOutOfBounds {
        coherence_us: u32,
    },
    SpatialCombModesOutOfBounds {
        modes: u32,
    },
    TransductionBandwidthOutOfBounds {
        bandwidth_mhz: u32,
    },
    ReadoutContrastOutOfBounds {
        contrast_permille: u32,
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

impl fmt::Display for SnmtTransductionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => {
                write!(
                    f,
                    "Invalid SNMT magic: 0x{:02x}{:02x}{:02x}{:02x}",
                    found[0], found[1], found[2], found[3]
                )
            }
            Self::UnsupportedVersion { found } => write!(f, "Unsupported SNMT version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid SNMT flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid SNMT profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => {
                write!(f, "Memory mode calibration entries cannot be empty")
            }
            Self::EmptyTelemetryEntries => {
                write!(f, "Holographic telemetry entries cannot be empty")
            }
            Self::MemoryModesOutOfBounds { count } => {
                write!(f, "Memory modes count out of bounds: {}", count)
            }
            Self::StorageFidelityOutOfBounds { fidelity_permille } => {
                write!(
                    f,
                    "Storage fidelity out of bounds: {} permille",
                    fidelity_permille
                )
            }
            Self::DiffractionEfficiencyOutOfBounds {
                efficiency_permille,
            } => {
                write!(
                    f,
                    "Diffraction efficiency out of bounds: {} permille",
                    efficiency_permille
                )
            }
            Self::SpinWaveCoherenceOutOfBounds { coherence_us } => {
                write!(f, "Spin wave coherence out of bounds: {} us", coherence_us)
            }
            Self::SpatialCombModesOutOfBounds { modes } => {
                write!(f, "Spatial comb modes count out of bounds: {}", modes)
            }
            Self::TransductionBandwidthOutOfBounds { bandwidth_mhz } => {
                write!(
                    f,
                    "Transduction bandwidth out of bounds: {} MHz",
                    bandwidth_mhz
                )
            }
            Self::ReadoutContrastOutOfBounds { contrast_permille } => {
                write!(
                    f,
                    "Readout contrast out of bounds: {} permille",
                    contrast_permille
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

impl std::error::Error for SnmtTransductionError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_snmt_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_SNMT_HOLOGRAPHIC_ENGINE_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_SNMT_HOLOGRAPHIC_ENGINE_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_snmt_merkle_root(entries: &[SnmtMemoryModeCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.optical_wavelength_nm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.control_beam_rabi_freq_mhz.to_le_bytes());
            buf[12..16].copy_from_slice(&e.spatial_grating_pitch_nm.to_le_bytes());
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

pub fn make_test_snmt_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xBD;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 241 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 241 SNMT Holographic Transduction Engine.
pub struct SnmtTransductionEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_memory_modes: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    memory_array_merkle_root: [u8; 32],
    holographic_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub mean_storage_fidelity_permille: u32,
    pub mean_holographic_diffraction_efficiency_permille: u32,
    pub mean_spin_wave_coherence_us: u32,
    pub mean_spatial_comb_modes: u32,
    pub mean_transduction_bandwidth_mhz: u32,
    pub mean_readout_contrast_permille: u32,
}

impl SnmtTransductionEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_memory_modes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            memory_array_merkle_root: [0u8; 32],
            holographic_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            mean_storage_fidelity_permille: 0,
            mean_holographic_diffraction_efficiency_permille: 0,
            mean_spin_wave_coherence_us: 0,
            mean_spatial_comb_modes: 0,
            mean_transduction_bandwidth_mhz: 0,
            mean_readout_contrast_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize multi-spatial memory mode array calibration, control beams, and grating pitches.
    pub fn initialize_memory_array_and_calibration(
        &mut self,
        profile_id: u16,
        entries: &[SnmtMemoryModeCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], SnmtTransductionError> {
        if !(PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION
            ..=PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER)
            .contains(&profile_id)
        {
            return Err(SnmtTransductionError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(SnmtTransductionError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_SNMT_MEMORY_MODES..=MAX_SNMT_MEMORY_MODES).contains(&count) {
            return Err(SnmtTransductionError::MemoryModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(SnmtTransductionError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_memory_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        // Set baseline spatial comb modes, bandwidth, and readout contrast based on profile
        match profile_id {
            PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION => {
                self.mean_spatial_comb_modes = 32;
                self.mean_transduction_bandwidth_mhz = 250;
                self.mean_readout_contrast_permille = 960; // 96.0%
            }
            PROFILE_CRYOGENIC_NANOWIRE_HOLOGRAPHIC_COMB_STORAGE => {
                self.mean_spatial_comb_modes = 64;
                self.mean_transduction_bandwidth_mhz = 500;
                self.mean_readout_contrast_permille = 980; // 98.0%
            }
            PROFILE_HIGH_BANDWIDTH_ATOMIC_ENSEMBLE_SPATIAL_MEMORY => {
                self.mean_spatial_comb_modes = 48;
                self.mean_transduction_bandwidth_mhz = 800;
                self.mean_readout_contrast_permille = 945; // 94.5%
            }
            PROFILE_SUB_KELVIN_MULTI_QUBIT_HOLOGRAPHIC_BUFFER => {
                self.mean_spatial_comb_modes = 128;
                self.mean_transduction_bandwidth_mhz = 1200;
                self.mean_readout_contrast_permille = 990; // 99.0%
            }
            _ => {
                self.mean_spatial_comb_modes = 16;
                self.mean_transduction_bandwidth_mhz = 100;
                self.mean_readout_contrast_permille = 900;
            }
        }

        let root = compute_snmt_merkle_root(entries);
        self.memory_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_SNMT_MEMORY_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Transduce holographic telemetry, storage fidelity, diffraction efficiency, and spin-wave coherence.
    pub fn resolve_holographic_telemetry_and_transduction(
        &mut self,
        telemetry: &[SnmtHolographicTelemetryEntry],
    ) -> Result<[u8; 32], SnmtTransductionError> {
        if (self.lifecycle_flags & FLAG_SNMT_MEMORY_ARRAY_INITIALIZED) == 0 {
            return Err(SnmtTransductionError::InvalidLifecycleOrder {
                required: FLAG_SNMT_MEMORY_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(SnmtTransductionError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_memory_modes {
            return Err(SnmtTransductionError::MismatchedEntryCount {
                calibration_count: self.evaluated_memory_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_fid = 0u64;
        let mut sum_diff = 0u64;
        let mut sum_coh = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&t.storage_fidelity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.diffraction_efficiency_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&t.spin_wave_coherence_us.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_fid += t.storage_fidelity_permille as u64;
            sum_diff += t.diffraction_efficiency_permille as u64;
            sum_coh += t.spin_wave_coherence_us as u64;
        }

        let n = telemetry.len() as u64;
        let avg_fid = (sum_fid / n) as u32;
        let avg_diff = (sum_diff / n) as u32;
        let avg_coh = (sum_coh / n) as u32;

        self.mean_storage_fidelity_permille = avg_fid.clamp(
            MIN_SNMT_STORAGE_FIDELITY_PERMILLE,
            MAX_SNMT_STORAGE_FIDELITY_PERMILLE,
        );
        self.mean_holographic_diffraction_efficiency_permille = avg_diff.clamp(
            MIN_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE,
            MAX_SNMT_DIFFRACTION_EFFICIENCY_PERMILLE,
        );
        self.mean_spin_wave_coherence_us = avg_coh.clamp(
            MIN_SNMT_SPIN_WAVE_COHERENCE_US,
            MAX_SNMT_SPIN_WAVE_COHERENCE_US,
        );

        let digest = blake3_hash(&telem_bytes);
        self.holographic_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_SNMT_HOLOGRAPHIC_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(SnmtDescriptor, [u8; SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN]), SnmtTransductionError>
    {
        if (self.lifecycle_flags & FLAG_SNMT_HOLOGRAPHIC_TELEMETRY_RESOLVED) == 0 {
            return Err(SnmtTransductionError::InvalidLifecycleOrder {
                required: FLAG_SNMT_HOLOGRAPHIC_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(SnmtTransductionError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_SNMT_LATENCY_NS {
            return Err(SnmtTransductionError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_SNMT_STATE_LATCHED | FLAG_SNMT_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, endpoints, and storage fidelity
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.memory_array_merkle_root);
        state_buf[36..68].copy_from_slice(&self.holographic_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.mean_storage_fidelity_permille.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = SnmtDescriptor {
            magic: SNMT_HOLOGRAPHIC_ENGINE_MAGIC,
            version: SNMT_HOLOGRAPHIC_ENGINE_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_memory_modes_count: self.evaluated_memory_modes,
            mean_storage_fidelity_permille: self.mean_storage_fidelity_permille,
            mean_holographic_diffraction_efficiency_permille: self
                .mean_holographic_diffraction_efficiency_permille,
            mean_spin_wave_coherence_us: self.mean_spin_wave_coherence_us,
            mean_spatial_comb_modes: self.mean_spatial_comb_modes,
            mean_transduction_bandwidth_mhz: self.mean_transduction_bandwidth_mhz,
            mean_readout_contrast_permille: self.mean_readout_contrast_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            memory_array_merkle_root: self.memory_array_merkle_root,
            holographic_telemetry_digest: self.holographic_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_snmt_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[SnmtMemoryModeCalibrationEntry],
        telemetry: &[SnmtHolographicTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(SnmtDescriptor, [u8; SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN]), SnmtTransductionError>
    {
        let t0 = Instant::now();
        self.initialize_memory_array_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.resolve_holographic_telemetry_and_transduction(telemetry)?;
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
    fn test_stage241_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<SnmtDescriptor>(),
            SNMT_HOLOGRAPHIC_ENGINE_WIRE_LEN,
            "SnmtDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage241_merkle_root_single_and_odd() {
        let single = vec![SnmtMemoryModeCalibrationEntry {
            mode_id: 1,
            optical_wavelength_nm: 1536,
            control_beam_rabi_freq_mhz: 25,
            spatial_grating_pitch_nm: 450,
        }];
        let r1 = compute_snmt_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            SnmtMemoryModeCalibrationEntry {
                mode_id: 1,
                optical_wavelength_nm: 1536,
                control_beam_rabi_freq_mhz: 25,
                spatial_grating_pitch_nm: 450,
            },
            SnmtMemoryModeCalibrationEntry {
                mode_id: 2,
                optical_wavelength_nm: 1537,
                control_beam_rabi_freq_mhz: 26,
                spatial_grating_pitch_nm: 455,
            },
            SnmtMemoryModeCalibrationEntry {
                mode_id: 3,
                optical_wavelength_nm: 1538,
                control_beam_rabi_freq_mhz: 27,
                spatial_grating_pitch_nm: 460,
            },
        ];
        let r_odd = compute_snmt_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage241_lifecycle_and_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let tx = make_test_snmt_node(0x21);
        let rx = make_test_snmt_node(0x22);

        let cal = vec![
            SnmtMemoryModeCalibrationEntry {
                mode_id: 1,
                optical_wavelength_nm: 1536,
                control_beam_rabi_freq_mhz: 25,
                spatial_grating_pitch_nm: 450,
            },
            SnmtMemoryModeCalibrationEntry {
                mode_id: 2,
                optical_wavelength_nm: 1537,
                control_beam_rabi_freq_mhz: 26,
                spatial_grating_pitch_nm: 455,
            },
        ];

        let telem = vec![
            SnmtHolographicTelemetryEntry {
                mode_id: 1,
                storage_fidelity_permille: 985,
                diffraction_efficiency_permille: 890,
                spin_wave_coherence_us: 15_000,
            },
            SnmtHolographicTelemetryEntry {
                mode_id: 2,
                storage_fidelity_permille: 980,
                diffraction_efficiency_permille: 895,
                spin_wave_coherence_us: 16_000,
            },
        ];

        let mut engine = SnmtTransductionEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_snmt_lifecycle(
                PROFILE_RARE_EARTH_CRYSTAL_SPIN_WAVE_TRANSDUCTION,
                &cal,
                &telem,
                1,
                &tx,
                &rx,
            )
            .expect("Lifecycle failed");

        assert_eq!(desc.magic, SNMT_HOLOGRAPHIC_ENGINE_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_memory_modes_count, 2);

        let parsed =
            SnmtDescriptor::from_wire_bytes(&wire, &auth_key).expect("Parsing wire bytes failed");
        assert_eq!(parsed, desc);

        // Tamper test
        let mut tampered = wire;
        tampered[24] ^= 0xFF;
        let err = SnmtDescriptor::from_wire_bytes(&tampered, &auth_key);
        assert!(err.is_err());
    }
}
