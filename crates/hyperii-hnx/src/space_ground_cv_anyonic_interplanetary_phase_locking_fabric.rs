#![forbid(unsafe_code)]

//! Stage 282: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Flux Optical Phase Locking & Quantum Coherence Stabilization Mesh Fabric (HAML)
//!
//! Standards & Frameworks:
//! - RFC 8439: ChaCha20 and Poly1305 / Keyed MAC
//! - BLAKE3 Cryptographic Hash Specification
//! - ADR-001: Cryptographic Primitives & Domain Separation
//! - ADR-004: Memory Safety & Zero-Copy Architecture
//! - ADR-005: Frame Encapsulation & Multiplexing
//! - ADR-011: Cryptographic Agility & Wire Encodings
//! - ADR-302: Post-Quantum Ephemeral Session Ratchets
//! - ADR-304: Domain Separation Catalogue
//! - ADR-309: Wire Formats & Zero-Copy Encoding
//! - ADR-398: Trans-Atmospheric Laser Ground Stations & Space-Ground Coherent Optical Arrays
//! - ADR-513: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Flux Optical Phase Locking & Quantum Coherence Stabilization Mesh Fabric (Stage 282)
//!
//! Conformance: CONF-264 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 282 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'L' (0x48, 0x41, 0x4D, 0x4C).
pub const HAML_PHASE_LOCK_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x4C];

/// Canonical wire length: strictly 240 bytes.
pub const HAML_PHASE_LOCK_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAML_PHASE_LOCK_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const DOMAIN_HAML_INTERPLANETARY_PHASE_LOCKING_STR: &str =
    "HYPERII-V3-HAML-INTERPLANETARY-PHASE-LOCKING-V1";

// ============================================================================
// STAGE 282 PROFILES
// ============================================================================

/// Profile 1: Interplanetary Optical Phase-Locked Loop (OPLL) Engine.
pub const PROFILE_INTERPLANETARY_OPTICAL_PHASE_LOCKED_LOOP: u16 = 1;

/// Profile 2: Quantum Quadrature Coherence Stabilization Fabric.
pub const PROFILE_QUANTUM_QUADRATURE_COHERENCE_STABILIZATION: u16 = 2;

/// Profile 3: Relativistic Doppler Tracking Filter Mesh.
pub const PROFILE_RELATIVISTIC_DOPPLER_TRACKING_FILTER: u16 = 3;

/// Profile 4: Deep-Space Phase Stability Director.
pub const PROFILE_DEEP_SPACE_PHASE_STABILITY_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 282 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAML_PHASE_LOCK_INITIALIZED: u8 = 0x01;
pub const FLAG_HAML_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAML_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAML_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAML_STAGES: u8 = FLAG_HAML_PHASE_LOCK_INITIALIZED
    | FLAG_HAML_TELEMETRY_RESOLVED
    | FLAG_HAML_STATE_LATCHED
    | FLAG_HAML_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 282 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAML_LOCK_NODES: u32 = 1;
pub const MAX_HAML_LOCK_NODES: u32 = 1024;
pub const MIN_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000;
pub const MAX_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000_000; // 1B photons/sec
pub const MIN_HAML_QUADRATURE_PHASE_ERROR_URAD: u32 = 1; // 1 urad
pub const MAX_HAML_QUADRATURE_PHASE_ERROR_URAD: u32 = 500; // 500 urad
pub const MIN_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS: u32 = 10; // 10 fs
pub const MAX_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS: u32 = 2_000; // 2000 fs
pub const MIN_HAML_LOOP_BANDWIDTH_KHZ: u32 = 10; // 10 kHz
pub const MAX_HAML_LOOP_BANDWIDTH_KHZ: u32 = 50_000; // 50 MHz
pub const MIN_HAML_COHERENCE_FIDELITY_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAML_COHERENCE_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAML_CHANNEL_ATTENUATION_DB_TENTHS: u32 = 5; // 0.5 dB
pub const MAX_HAML_CHANNEL_ATTENUATION_DB_TENTHS: u32 = 600; // 60.0 dB
pub const MAX_HAML_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for an interplanetary optical phase lock node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamlPhaseLockCalibrationEntry {
    pub node_id: u32,
    pub loop_bandwidth_khz: u32,
    pub coherence_fidelity_permille: u32,
    pub channel_attenuation_db_tenths: u32,
}

/// Telemetry entry for flux, quadrature phase error, and phase jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamlPhaseLockTelemetryEntry {
    pub node_id: u32,
    pub optical_flux_photons_sec: u32,
    pub quadrature_phase_error_urad: u32,
    pub residual_phase_jitter_femtoseconds: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamlDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_lock_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_quadrature_phase_error_urad: u32,
    pub mean_residual_phase_jitter_femtoseconds: u32,
    pub mean_loop_bandwidth_khz: u32,
    pub mean_coherence_fidelity_permille: u32,
    pub mean_channel_attenuation_db_tenths: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub phase_lock_calibration_merkle_root: [u8; 32],
    pub phase_locking_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamlDescriptor>() == HAML_PHASE_LOCK_WIRE_LEN);

impl HamlDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAML_PHASE_LOCK_WIRE_LEN] {
        let mut out = [0u8; HAML_PHASE_LOCK_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_lock_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_quadrature_phase_error_urad.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_residual_phase_jitter_femtoseconds.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_loop_bandwidth_khz.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_coherence_fidelity_permille.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_channel_attenuation_db_tenths.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.phase_lock_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.phase_locking_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAML_PHASE_LOCK_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamlPhaseLockError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAML_PHASE_LOCK_MAGIC {
            return Err(HamlPhaseLockError::MagicMismatch {
                expected: HAML_PHASE_LOCK_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAML_PHASE_LOCK_VERSION {
            return Err(HamlPhaseLockError::VersionMismatch {
                expected: HAML_PHASE_LOCK_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_lock_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAML_LOCK_NODES..=MAX_HAML_LOCK_NODES).contains(&evaluated_lock_nodes_count) {
            return Err(HamlPhaseLockError::InvalidLockNodeCount {
                count: evaluated_lock_nodes_count,
            });
        }

        let mean_optical_flux_photons_per_sec =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC)
            .contains(&mean_optical_flux_photons_per_sec)
        {
            return Err(HamlPhaseLockError::FluxOutOfRange {
                flux: mean_optical_flux_photons_per_sec,
            });
        }

        let mean_quadrature_phase_error_urad =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAML_QUADRATURE_PHASE_ERROR_URAD..=MAX_HAML_QUADRATURE_PHASE_ERROR_URAD)
            .contains(&mean_quadrature_phase_error_urad)
        {
            return Err(HamlPhaseLockError::QuadraturePhaseErrorOutOfRange {
                phase_error_urad: mean_quadrature_phase_error_urad,
            });
        }

        let mean_residual_phase_jitter_femtoseconds =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS
            ..=MAX_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS)
            .contains(&mean_residual_phase_jitter_femtoseconds)
        {
            return Err(HamlPhaseLockError::PhaseJitterOutOfRange {
                jitter_fs: mean_residual_phase_jitter_femtoseconds,
            });
        }

        let mean_loop_bandwidth_khz = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAML_LOOP_BANDWIDTH_KHZ..=MAX_HAML_LOOP_BANDWIDTH_KHZ)
            .contains(&mean_loop_bandwidth_khz)
        {
            return Err(HamlPhaseLockError::LoopBandwidthOutOfRange {
                bandwidth_khz: mean_loop_bandwidth_khz,
            });
        }

        let mean_coherence_fidelity_permille =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAML_COHERENCE_FIDELITY_PERMILLE..=MAX_HAML_COHERENCE_FIDELITY_PERMILLE)
            .contains(&mean_coherence_fidelity_permille)
        {
            return Err(HamlPhaseLockError::CoherenceFidelityOutOfRange {
                fidelity: mean_coherence_fidelity_permille,
            });
        }

        let mean_channel_attenuation_db_tenths =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAML_CHANNEL_ATTENUATION_DB_TENTHS..=MAX_HAML_CHANNEL_ATTENUATION_DB_TENTHS)
            .contains(&mean_channel_attenuation_db_tenths)
        {
            return Err(HamlPhaseLockError::ChannelAttenuationOutOfRange {
                attenuation_tenths: mean_channel_attenuation_db_tenths,
            });
        }

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAML_LATENCY_NS {
            return Err(HamlPhaseLockError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamlPhaseLockError::IdenticalEndpoints);
        }

        let mut phase_lock_calibration_merkle_root = [0u8; 32];
        phase_lock_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut phase_locking_telemetry_digest = [0u8; 32];
        phase_locking_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_haml_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HamlPhaseLockError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_lock_nodes_count,
            mean_optical_flux_photons_per_sec,
            mean_quadrature_phase_error_urad,
            mean_residual_phase_jitter_femtoseconds,
            mean_loop_bandwidth_khz,
            mean_coherence_fidelity_permille,
            mean_channel_attenuation_db_tenths,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            phase_lock_calibration_merkle_root,
            phase_locking_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_haml_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload =
        Vec::with_capacity(DOMAIN_HAML_INTERPLANETARY_PHASE_LOCKING_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAML_INTERPLANETARY_PHASE_LOCKING_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

pub fn compute_haml_merkle_root(entries: &[HamlPhaseLockCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.loop_bandwidth_khz.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.coherence_fidelity_permille.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.channel_attenuation_db_tenths.to_le_bytes());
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

pub fn make_test_haml_node(id: u32) -> HamlPhaseLockCalibrationEntry {
    HamlPhaseLockCalibrationEntry {
        node_id: id,
        loop_bandwidth_khz: 1_000 + id * 500,
        coherence_fidelity_permille: 950 + (id % 40),
        channel_attenuation_db_tenths: 10 + (id % 50),
    }
}

// ============================================================================
// STAGE 282 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum HamlPhaseLockError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidLockNodeCount { count: u32 },
    FluxOutOfRange { flux: u32 },
    QuadraturePhaseErrorOutOfRange { phase_error_urad: u32 },
    PhaseJitterOutOfRange { jitter_fs: u32 },
    LoopBandwidthOutOfRange { bandwidth_khz: u32 },
    CoherenceFidelityOutOfRange { fidelity: u32 },
    ChannelAttenuationOutOfRange { attenuation_tenths: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamlPhaseLockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidLockNodeCount { count } => {
                write!(f, "Invalid phase lock node count: {count}")
            }
            Self::FluxOutOfRange { flux } => {
                write!(f, "Optical flux out of range: {flux} photons/sec")
            }
            Self::QuadraturePhaseErrorOutOfRange { phase_error_urad } => {
                write!(
                    f,
                    "Quadrature phase error out of range: {phase_error_urad} urad"
                )
            }
            Self::PhaseJitterOutOfRange { jitter_fs } => {
                write!(f, "Residual phase jitter out of range: {jitter_fs} fs")
            }
            Self::LoopBandwidthOutOfRange { bandwidth_khz } => {
                write!(f, "Loop bandwidth out of range: {bandwidth_khz} kHz")
            }
            Self::CoherenceFidelityOutOfRange { fidelity } => {
                write!(f, "Coherence fidelity out of range: {fidelity} permille")
            }
            Self::ChannelAttenuationOutOfRange { attenuation_tenths } => {
                write!(
                    f,
                    "Channel attenuation out of range: {attenuation_tenths} dB tenths"
                )
            }
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "TX master and RX target identities must be strictly distinct"
                )
            }
            Self::NonMonotonicEpoch { current, attempted } => {
                write!(
                    f,
                    "Non-monotonic epoch progression: current={current}, attempted={attempted}"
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

impl std::error::Error for HamlPhaseLockError {}

// ============================================================================
// STAGE 282 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamlPhaseLockEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_lock_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_quadrature_phase_error_urad: u32,
    pub mean_residual_phase_jitter_femtoseconds: u32,
    pub mean_loop_bandwidth_khz: u32,
    pub mean_coherence_fidelity_permille: u32,
    pub mean_channel_attenuation_db_tenths: u32,
    pub phase_lock_calibration_merkle_root: [u8; 32],
    pub phase_locking_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamlPhaseLockEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_INTERPLANETARY_OPTICAL_PHASE_LOCKED_LOOP,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_lock_nodes_count: 0,
            mean_optical_flux_photons_per_sec: 0,
            mean_quadrature_phase_error_urad: 0,
            mean_residual_phase_jitter_femtoseconds: 0,
            mean_loop_bandwidth_khz: 0,
            mean_coherence_fidelity_permille: 0,
            mean_channel_attenuation_db_tenths: 0,
            phase_lock_calibration_merkle_root: [0u8; 32],
            phase_locking_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_phase_lock_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamlPhaseLockCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamlPhaseLockError> {
        if tx_master == rx_target {
            return Err(HamlPhaseLockError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAML_LOCK_NODES..=MAX_HAML_LOCK_NODES).contains(&count) {
            return Err(HamlPhaseLockError::InvalidLockNodeCount { count });
        }

        let mut sum_bw = 0u64;
        let mut sum_fidelity = 0u64;
        let mut sum_attenuation = 0u64;

        for entry in calibration {
            if !(MIN_HAML_LOOP_BANDWIDTH_KHZ..=MAX_HAML_LOOP_BANDWIDTH_KHZ)
                .contains(&entry.loop_bandwidth_khz)
            {
                return Err(HamlPhaseLockError::LoopBandwidthOutOfRange {
                    bandwidth_khz: entry.loop_bandwidth_khz,
                });
            }
            if !(MIN_HAML_COHERENCE_FIDELITY_PERMILLE..=MAX_HAML_COHERENCE_FIDELITY_PERMILLE)
                .contains(&entry.coherence_fidelity_permille)
            {
                return Err(HamlPhaseLockError::CoherenceFidelityOutOfRange {
                    fidelity: entry.coherence_fidelity_permille,
                });
            }
            if !(MIN_HAML_CHANNEL_ATTENUATION_DB_TENTHS..=MAX_HAML_CHANNEL_ATTENUATION_DB_TENTHS)
                .contains(&entry.channel_attenuation_db_tenths)
            {
                return Err(HamlPhaseLockError::ChannelAttenuationOutOfRange {
                    attenuation_tenths: entry.channel_attenuation_db_tenths,
                });
            }

            sum_bw += entry.loop_bandwidth_khz as u64;
            sum_fidelity += entry.coherence_fidelity_permille as u64;
            sum_attenuation += entry.channel_attenuation_db_tenths as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_lock_nodes_count = count;
        self.mean_loop_bandwidth_khz = (sum_bw / count as u64) as u32;
        self.mean_coherence_fidelity_permille = (sum_fidelity / count as u64) as u32;
        self.mean_channel_attenuation_db_tenths = (sum_attenuation / count as u64) as u32;

        let root = compute_haml_merkle_root(calibration);
        self.phase_lock_calibration_merkle_root = root;
        self.flags |= FLAG_HAML_PHASE_LOCK_INITIALIZED;

        Ok(self.phase_lock_calibration_merkle_root)
    }

    pub fn record_phase_locking_telemetry(
        &mut self,
        telemetry: &[HamlPhaseLockTelemetryEntry],
    ) -> Result<[u8; 32], HamlPhaseLockError> {
        if self.flags & FLAG_HAML_PHASE_LOCK_INITIALIZED == 0 {
            return Err(HamlPhaseLockError::LifecyclePhaseViolation(
                "Phase lock mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_lock_nodes_count {
            return Err(HamlPhaseLockError::InvalidLockNodeCount { count });
        }

        let mut sum_flux = 0u64;
        let mut sum_phase_err = 0u64;
        let mut sum_jitter = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAML_OPTICAL_FLUX_PHOTONS_PER_SEC)
                .contains(&entry.optical_flux_photons_sec)
            {
                return Err(HamlPhaseLockError::FluxOutOfRange {
                    flux: entry.optical_flux_photons_sec,
                });
            }
            if !(MIN_HAML_QUADRATURE_PHASE_ERROR_URAD..=MAX_HAML_QUADRATURE_PHASE_ERROR_URAD)
                .contains(&entry.quadrature_phase_error_urad)
            {
                return Err(HamlPhaseLockError::QuadraturePhaseErrorOutOfRange {
                    phase_error_urad: entry.quadrature_phase_error_urad,
                });
            }
            if !(MIN_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS
                ..=MAX_HAML_RESIDUAL_PHASE_JITTER_FEMTOSECONDS)
                .contains(&entry.residual_phase_jitter_femtoseconds)
            {
                return Err(HamlPhaseLockError::PhaseJitterOutOfRange {
                    jitter_fs: entry.residual_phase_jitter_femtoseconds,
                });
            }

            sum_flux += entry.optical_flux_photons_sec as u64;
            sum_phase_err += entry.quadrature_phase_error_urad as u64;
            sum_jitter += entry.residual_phase_jitter_femtoseconds as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.optical_flux_photons_sec.to_le_bytes());
            digest_payload.extend_from_slice(&entry.quadrature_phase_error_urad.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.residual_phase_jitter_femtoseconds.to_le_bytes());
        }

        self.mean_optical_flux_photons_per_sec = (sum_flux / count as u64) as u32;
        self.mean_quadrature_phase_error_urad = (sum_phase_err / count as u64) as u32;
        self.mean_residual_phase_jitter_femtoseconds = (sum_jitter / count as u64) as u32;

        self.phase_locking_telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_HAML_TELEMETRY_RESOLVED;

        Ok(self.phase_locking_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamlDescriptor), HamlPhaseLockError> {
        if self.flags & (FLAG_HAML_PHASE_LOCK_INITIALIZED | FLAG_HAML_TELEMETRY_RESOLVED)
            != (FLAG_HAML_PHASE_LOCK_INITIALIZED | FLAG_HAML_TELEMETRY_RESOLVED)
        {
            return Err(HamlPhaseLockError::LifecyclePhaseViolation(
                "Phase lock mesh initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamlPhaseLockError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_HAML_STATE_LATCHED | FLAG_HAML_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.phase_lock_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.phase_locking_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_quadrature_phase_error_urad.to_le_bytes());
        latch_input[76..80]
            .copy_from_slice(&self.mean_residual_phase_jitter_femtoseconds.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_loop_bandwidth_khz.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_coherence_fidelity_permille.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_channel_attenuation_db_tenths.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_lock_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = HamlDescriptor {
            magic: HAML_PHASE_LOCK_MAGIC,
            version: HAML_PHASE_LOCK_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_lock_nodes_count: self.evaluated_lock_nodes_count,
            mean_optical_flux_photons_per_sec: self.mean_optical_flux_photons_per_sec,
            mean_quadrature_phase_error_urad: self.mean_quadrature_phase_error_urad,
            mean_residual_phase_jitter_femtoseconds: self.mean_residual_phase_jitter_femtoseconds,
            mean_loop_bandwidth_khz: self.mean_loop_bandwidth_khz,
            mean_coherence_fidelity_permille: self.mean_coherence_fidelity_permille,
            mean_channel_attenuation_db_tenths: self.mean_channel_attenuation_db_tenths,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            phase_lock_calibration_merkle_root: self.phase_lock_calibration_merkle_root,
            phase_locking_telemetry_digest: self.phase_locking_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_haml_mac(&self.auth_key, &pre_mac_bytes[0..208]);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_haml_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamlPhaseLockCalibrationEntry],
        telemetry: &[HamlPhaseLockTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamlDescriptor, [u8; HAML_PHASE_LOCK_WIRE_LEN]), HamlPhaseLockError> {
        let start = Instant::now();
        self.initialize_phase_lock_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_phase_locking_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_HAML_LATENCY_NS {
            return Err(HamlPhaseLockError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_haml_mac(&self.auth_key, &wire[0..208]);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 282 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage282_haml_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamlPhaseLockEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_haml_node(1),
            make_test_haml_node(2),
            make_test_haml_node(3),
        ];

        let telemetry = vec![
            HamlPhaseLockTelemetryEntry {
                node_id: 1,
                optical_flux_photons_sec: 10_000_000,
                quadrature_phase_error_urad: 50,
                residual_phase_jitter_femtoseconds: 120,
            },
            HamlPhaseLockTelemetryEntry {
                node_id: 2,
                optical_flux_photons_sec: 12_000_000,
                quadrature_phase_error_urad: 40,
                residual_phase_jitter_femtoseconds: 110,
            },
            HamlPhaseLockTelemetryEntry {
                node_id: 3,
                optical_flux_photons_sec: 14_000_000,
                quadrature_phase_error_urad: 60,
                residual_phase_jitter_femtoseconds: 130,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_haml_lifecycle(
                PROFILE_INTERPLANETARY_OPTICAL_PHASE_LOCKED_LOOP,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), HAML_PHASE_LOCK_WIRE_LEN);
        let decoded = HamlDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage282_haml_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamlPhaseLockEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_haml_node(1)];
        let telemetry = vec![HamlPhaseLockTelemetryEntry {
            node_id: 1,
            optical_flux_photons_sec: 50_000_000,
            quadrature_phase_error_urad: 25,
            residual_phase_jitter_femtoseconds: 80,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_haml_lifecycle(
                PROFILE_QUANTUM_QUADRATURE_COHERENCE_STABILIZATION,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Baseline execution should succeed");

        let offsets = [
            0, 4, 5, 7, 10, 15, 20, 25, 30, 35, 45, 60, 90, 120, 180, 230,
        ];
        for &offset in &offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0xFF;
            assert!(
                HamlDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage282_haml_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5).map(make_test_haml_node).collect();
        let root = compute_haml_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_haml_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
