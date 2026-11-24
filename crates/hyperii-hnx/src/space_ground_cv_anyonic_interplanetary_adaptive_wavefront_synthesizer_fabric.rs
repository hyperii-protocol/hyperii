#![forbid(unsafe_code)]

//! Stage 280: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Adaptive Optical Constellation Wavefront Synthesizer Fabric (HAMA)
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
//! - ADR-511: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Adaptive Optical Constellation Wavefront Synthesizer Fabric (Stage 280)
//!
//! Conformance: CONF-262 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 280 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'A' (0x48, 0x41, 0x4D, 0x41).
pub const HAMA_SYNTHESIS_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x41];

/// Canonical wire length: strictly 240 bytes.
pub const HAMA_SYNTHESIS_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMA_SYNTHESIS_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const DOMAIN_HAMA_ADAPTIVE_WAVEFRONT_SYNTHESIS_STR: &str =
    "HYPERII-V3-HAMA-ADAPTIVE-WAVEFRONT-SYNTHESIS-V1";

// ============================================================================
// STAGE 280 PROFILES
// ============================================================================

/// Profile 1: Interplanetary Adaptive Wavefront Synthesizer Fabric.
pub const PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER: u16 = 1;

/// Profile 2: Constellation Coherent Beam Phasing Engine.
pub const PROFILE_CONSTELLATION_COHERENT_BEAM_PHASING: u16 = 2;

/// Profile 3: Deep-Space Dynamic Orbital Drift Compensation Mesh.
pub const PROFILE_DEEP_SPACE_DYNAMIC_ORBITAL_DRIFT_COMPENSATION: u16 = 3;

/// Profile 4: Multi-Collector Aperture Synthesis Director.
pub const PROFILE_MULTI_COLLECTOR_APERTURE_SYNTHESIS_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 280 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMA_SYNTHESIS_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMA_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMA_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMA_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMA_STAGES: u8 = FLAG_HAMA_SYNTHESIS_INITIALIZED
    | FLAG_HAMA_TELEMETRY_RESOLVED
    | FLAG_HAMA_STATE_LATCHED
    | FLAG_HAMA_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 280 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMA_CONSTELLATION_NODES: u32 = 1;
pub const MAX_HAMA_CONSTELLATION_NODES: u32 = 1024;
pub const MIN_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE: u32 = 750; // 75.0%
pub const MAX_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD: u32 = 10; // 10 mrad
pub const MAX_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD: u32 = 500; // 500 mrad
pub const MIN_HAMA_CONSTELLATION_BASELINE_KM: u32 = 1_000; // 1,000 km
pub const MAX_HAMA_CONSTELLATION_BASELINE_KM: u32 = 50_000_000; // 50M km
pub const MIN_HAMA_OPTICAL_APERTURE_DIAMETER_CM: u32 = 10; // 10 cm
pub const MAX_HAMA_OPTICAL_APERTURE_DIAMETER_CM: u32 = 5_000; // 50 m
pub const MIN_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000;
pub const MAX_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000_000; // 1B photons/sec
pub const MIN_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS: u32 = 1; // 1 ps
pub const MAX_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS: u32 = 500; // 500 ps
pub const MAX_HAMA_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single interplanetary constellation synthesizer node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamaConstellationCalibrationEntry {
    pub node_id: u32,
    pub constellation_baseline_km: u32,
    pub optical_aperture_diameter_cm: u32,
    pub phase_stability_margin_millirad: u32,
}

/// Telemetry entry for flux, Strehl ratio, and wavefront piston error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamaSynthesisTelemetryEntry {
    pub node_id: u32,
    pub synthesis_flux_photons_per_sec: u32,
    pub synthesis_strehl_ratio_permille: u32,
    pub wavefront_piston_error_picoseconds: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamaDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_constellation_nodes_count: u32,
    pub mean_synthesis_flux_photons_per_sec: u32,
    pub mean_synthesis_strehl_ratio_permille: u32,
    pub mean_wavefront_piston_error_picoseconds: u32,
    pub mean_constellation_baseline_km: u32,
    pub mean_optical_aperture_diameter_cm: u32,
    pub mean_phase_stability_margin_millirad: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub constellation_calibration_merkle_root: [u8; 32],
    pub synthesis_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamaDescriptor>() == HAMA_SYNTHESIS_WIRE_LEN);

impl HamaDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMA_SYNTHESIS_WIRE_LEN] {
        let mut out = [0u8; HAMA_SYNTHESIS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_constellation_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_synthesis_flux_photons_per_sec.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_synthesis_strehl_ratio_permille.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_wavefront_piston_error_picoseconds.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_constellation_baseline_km.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_optical_aperture_diameter_cm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_phase_stability_margin_millirad.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.constellation_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.synthesis_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMA_SYNTHESIS_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamaSynthesisError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMA_SYNTHESIS_MAGIC {
            return Err(HamaSynthesisError::MagicMismatch {
                expected: HAMA_SYNTHESIS_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMA_SYNTHESIS_VERSION {
            return Err(HamaSynthesisError::VersionMismatch {
                expected: HAMA_SYNTHESIS_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_constellation_nodes_count =
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMA_CONSTELLATION_NODES..=MAX_HAMA_CONSTELLATION_NODES)
            .contains(&evaluated_constellation_nodes_count)
        {
            return Err(HamaSynthesisError::InvalidConstellationNodeCount {
                count: evaluated_constellation_nodes_count,
            });
        }

        let mean_synthesis_flux_photons_per_sec =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC..=MAX_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC)
            .contains(&mean_synthesis_flux_photons_per_sec)
        {
            return Err(HamaSynthesisError::FluxOutOfRange {
                flux: mean_synthesis_flux_photons_per_sec,
            });
        }

        let mean_synthesis_strehl_ratio_permille =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE..=MAX_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE)
            .contains(&mean_synthesis_strehl_ratio_permille)
        {
            return Err(HamaSynthesisError::StrehlRatioOutOfRange {
                strehl: mean_synthesis_strehl_ratio_permille,
            });
        }

        let mean_wavefront_piston_error_picoseconds =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS
            ..=MAX_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS)
            .contains(&mean_wavefront_piston_error_picoseconds)
        {
            return Err(HamaSynthesisError::PistonErrorOutOfRange {
                piston_ps: mean_wavefront_piston_error_picoseconds,
            });
        }

        let mean_constellation_baseline_km =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMA_CONSTELLATION_BASELINE_KM..=MAX_HAMA_CONSTELLATION_BASELINE_KM)
            .contains(&mean_constellation_baseline_km)
        {
            return Err(HamaSynthesisError::BaselineOutOfRange {
                baseline_km: mean_constellation_baseline_km,
            });
        }

        let mean_optical_aperture_diameter_cm =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMA_OPTICAL_APERTURE_DIAMETER_CM..=MAX_HAMA_OPTICAL_APERTURE_DIAMETER_CM)
            .contains(&mean_optical_aperture_diameter_cm)
        {
            return Err(HamaSynthesisError::ApertureDiameterOutOfRange {
                diameter_cm: mean_optical_aperture_diameter_cm,
            });
        }

        let mean_phase_stability_margin_millirad =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD..=MAX_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD)
            .contains(&mean_phase_stability_margin_millirad)
        {
            return Err(HamaSynthesisError::PhaseStabilityOutOfRange {
                stability_mrad: mean_phase_stability_margin_millirad,
            });
        }

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAMA_LATENCY_NS {
            return Err(HamaSynthesisError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamaSynthesisError::IdenticalEndpoints);
        }

        let mut constellation_calibration_merkle_root = [0u8; 32];
        constellation_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut synthesis_telemetry_digest = [0u8; 32];
        synthesis_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hama_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HamaSynthesisError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_constellation_nodes_count,
            mean_synthesis_flux_photons_per_sec,
            mean_synthesis_strehl_ratio_permille,
            mean_wavefront_piston_error_picoseconds,
            mean_constellation_baseline_km,
            mean_optical_aperture_diameter_cm,
            mean_phase_stability_margin_millirad,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            constellation_calibration_merkle_root,
            synthesis_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hama_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload =
        Vec::with_capacity(DOMAIN_HAMA_ADAPTIVE_WAVEFRONT_SYNTHESIS_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAMA_ADAPTIVE_WAVEFRONT_SYNTHESIS_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

pub fn compute_hama_merkle_root(entries: &[HamaConstellationCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.constellation_baseline_km.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.optical_aperture_diameter_cm.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.phase_stability_margin_millirad.to_le_bytes());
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

pub fn make_test_hama_node(id: u32) -> HamaConstellationCalibrationEntry {
    HamaConstellationCalibrationEntry {
        node_id: id,
        constellation_baseline_km: 10_000 + id * 5_000,
        optical_aperture_diameter_cm: 100 + (id % 10) * 20,
        phase_stability_margin_millirad: 50 + (id % 20) * 10,
    }
}

// ============================================================================
// STAGE 280 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum HamaSynthesisError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidConstellationNodeCount { count: u32 },
    FluxOutOfRange { flux: u32 },
    StrehlRatioOutOfRange { strehl: u32 },
    PistonErrorOutOfRange { piston_ps: u32 },
    BaselineOutOfRange { baseline_km: u32 },
    ApertureDiameterOutOfRange { diameter_cm: u32 },
    PhaseStabilityOutOfRange { stability_mrad: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamaSynthesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidConstellationNodeCount { count } => {
                write!(f, "Invalid constellation node count: {count}")
            }
            Self::FluxOutOfRange { flux } => {
                write!(f, "Synthesis optical flux out of range: {flux} photons/sec")
            }
            Self::StrehlRatioOutOfRange { strehl } => {
                write!(f, "Synthesis Strehl ratio out of range: {strehl} permille")
            }
            Self::PistonErrorOutOfRange { piston_ps } => {
                write!(f, "Wavefront piston error out of range: {piston_ps} ps")
            }
            Self::BaselineOutOfRange { baseline_km } => {
                write!(f, "Constellation baseline out of range: {baseline_km} km")
            }
            Self::ApertureDiameterOutOfRange { diameter_cm } => {
                write!(
                    f,
                    "Optical aperture diameter out of range: {diameter_cm} cm"
                )
            }
            Self::PhaseStabilityOutOfRange { stability_mrad } => {
                write!(
                    f,
                    "Phase stability margin out of range: {stability_mrad} mrad"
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

impl std::error::Error for HamaSynthesisError {}

// ============================================================================
// STAGE 280 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamaSynthesisEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_constellation_nodes_count: u32,
    pub mean_synthesis_flux_photons_per_sec: u32,
    pub mean_synthesis_strehl_ratio_permille: u32,
    pub mean_wavefront_piston_error_picoseconds: u32,
    pub mean_constellation_baseline_km: u32,
    pub mean_optical_aperture_diameter_cm: u32,
    pub mean_phase_stability_margin_millirad: u32,
    pub constellation_calibration_merkle_root: [u8; 32],
    pub synthesis_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamaSynthesisEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_constellation_nodes_count: 0,
            mean_synthesis_flux_photons_per_sec: 0,
            mean_synthesis_strehl_ratio_permille: 0,
            mean_wavefront_piston_error_picoseconds: 0,
            mean_constellation_baseline_km: 0,
            mean_optical_aperture_diameter_cm: 0,
            mean_phase_stability_margin_millirad: 0,
            constellation_calibration_merkle_root: [0u8; 32],
            synthesis_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_constellation_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamaConstellationCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamaSynthesisError> {
        if tx_master == rx_target {
            return Err(HamaSynthesisError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAMA_CONSTELLATION_NODES..=MAX_HAMA_CONSTELLATION_NODES).contains(&count) {
            return Err(HamaSynthesisError::InvalidConstellationNodeCount { count });
        }

        let mut sum_baseline = 0u64;
        let mut sum_aperture = 0u64;
        let mut sum_margin = 0u64;

        for entry in calibration {
            if !(MIN_HAMA_CONSTELLATION_BASELINE_KM..=MAX_HAMA_CONSTELLATION_BASELINE_KM)
                .contains(&entry.constellation_baseline_km)
            {
                return Err(HamaSynthesisError::BaselineOutOfRange {
                    baseline_km: entry.constellation_baseline_km,
                });
            }
            if !(MIN_HAMA_OPTICAL_APERTURE_DIAMETER_CM..=MAX_HAMA_OPTICAL_APERTURE_DIAMETER_CM)
                .contains(&entry.optical_aperture_diameter_cm)
            {
                return Err(HamaSynthesisError::ApertureDiameterOutOfRange {
                    diameter_cm: entry.optical_aperture_diameter_cm,
                });
            }
            if !(MIN_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD
                ..=MAX_HAMA_PHASE_STABILITY_MARGIN_MILLIRAD)
                .contains(&entry.phase_stability_margin_millirad)
            {
                return Err(HamaSynthesisError::PhaseStabilityOutOfRange {
                    stability_mrad: entry.phase_stability_margin_millirad,
                });
            }

            sum_baseline += entry.constellation_baseline_km as u64;
            sum_aperture += entry.optical_aperture_diameter_cm as u64;
            sum_margin += entry.phase_stability_margin_millirad as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_constellation_nodes_count = count;
        self.mean_constellation_baseline_km = (sum_baseline / count as u64) as u32;
        self.mean_optical_aperture_diameter_cm = (sum_aperture / count as u64) as u32;
        self.mean_phase_stability_margin_millirad = (sum_margin / count as u64) as u32;

        let root = compute_hama_merkle_root(calibration);
        self.constellation_calibration_merkle_root = root;
        self.flags |= FLAG_HAMA_SYNTHESIS_INITIALIZED;

        Ok(self.constellation_calibration_merkle_root)
    }

    pub fn record_synthesis_telemetry(
        &mut self,
        telemetry: &[HamaSynthesisTelemetryEntry],
    ) -> Result<[u8; 32], HamaSynthesisError> {
        if self.flags & FLAG_HAMA_SYNTHESIS_INITIALIZED == 0 {
            return Err(HamaSynthesisError::LifecyclePhaseViolation(
                "Constellation mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_constellation_nodes_count {
            return Err(HamaSynthesisError::InvalidConstellationNodeCount { count });
        }

        let mut sum_flux = 0u64;
        let mut sum_strehl = 0u64;
        let mut sum_piston = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC..=MAX_HAMA_SYNTHESIS_FLUX_PHOTONS_PER_SEC)
                .contains(&entry.synthesis_flux_photons_per_sec)
            {
                return Err(HamaSynthesisError::FluxOutOfRange {
                    flux: entry.synthesis_flux_photons_per_sec,
                });
            }
            if !(MIN_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE
                ..=MAX_HAMA_SYNTHESIS_STREHL_RATIO_PERMILLE)
                .contains(&entry.synthesis_strehl_ratio_permille)
            {
                return Err(HamaSynthesisError::StrehlRatioOutOfRange {
                    strehl: entry.synthesis_strehl_ratio_permille,
                });
            }
            if !(MIN_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS
                ..=MAX_HAMA_WAVEFRONT_PISTON_ERROR_PICOSECONDS)
                .contains(&entry.wavefront_piston_error_picoseconds)
            {
                return Err(HamaSynthesisError::PistonErrorOutOfRange {
                    piston_ps: entry.wavefront_piston_error_picoseconds,
                });
            }

            sum_flux += entry.synthesis_flux_photons_per_sec as u64;
            sum_strehl += entry.synthesis_strehl_ratio_permille as u64;
            sum_piston += entry.wavefront_piston_error_picoseconds as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.synthesis_flux_photons_per_sec.to_le_bytes());
            digest_payload.extend_from_slice(&entry.synthesis_strehl_ratio_permille.to_le_bytes());
            digest_payload
                .extend_from_slice(&entry.wavefront_piston_error_picoseconds.to_le_bytes());
        }

        self.mean_synthesis_flux_photons_per_sec = (sum_flux / count as u64) as u32;
        self.mean_synthesis_strehl_ratio_permille = (sum_strehl / count as u64) as u32;
        self.mean_wavefront_piston_error_picoseconds = (sum_piston / count as u64) as u32;

        self.synthesis_telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_HAMA_TELEMETRY_RESOLVED;

        Ok(self.synthesis_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamaDescriptor), HamaSynthesisError> {
        if self.flags & (FLAG_HAMA_SYNTHESIS_INITIALIZED | FLAG_HAMA_TELEMETRY_RESOLVED)
            != (FLAG_HAMA_SYNTHESIS_INITIALIZED | FLAG_HAMA_TELEMETRY_RESOLVED)
        {
            return Err(HamaSynthesisError::LifecyclePhaseViolation(
                "Constellation initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamaSynthesisError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_HAMA_STATE_LATCHED | FLAG_HAMA_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.constellation_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.synthesis_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72]
            .copy_from_slice(&self.mean_synthesis_flux_photons_per_sec.to_le_bytes());
        latch_input[72..76]
            .copy_from_slice(&self.mean_synthesis_strehl_ratio_permille.to_le_bytes());
        latch_input[76..80]
            .copy_from_slice(&self.mean_wavefront_piston_error_picoseconds.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_constellation_baseline_km.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_optical_aperture_diameter_cm.to_le_bytes());
        latch_input[88..92]
            .copy_from_slice(&self.mean_phase_stability_margin_millirad.to_le_bytes());
        latch_input[92..96]
            .copy_from_slice(&self.evaluated_constellation_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = HamaDescriptor {
            magic: HAMA_SYNTHESIS_MAGIC,
            version: HAMA_SYNTHESIS_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_constellation_nodes_count: self.evaluated_constellation_nodes_count,
            mean_synthesis_flux_photons_per_sec: self.mean_synthesis_flux_photons_per_sec,
            mean_synthesis_strehl_ratio_permille: self.mean_synthesis_strehl_ratio_permille,
            mean_wavefront_piston_error_picoseconds: self.mean_wavefront_piston_error_picoseconds,
            mean_constellation_baseline_km: self.mean_constellation_baseline_km,
            mean_optical_aperture_diameter_cm: self.mean_optical_aperture_diameter_cm,
            mean_phase_stability_margin_millirad: self.mean_phase_stability_margin_millirad,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            constellation_calibration_merkle_root: self.constellation_calibration_merkle_root,
            synthesis_telemetry_digest: self.synthesis_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hama_mac(&self.auth_key, &pre_mac_bytes[0..208]);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hama_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamaConstellationCalibrationEntry],
        telemetry: &[HamaSynthesisTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamaDescriptor, [u8; HAMA_SYNTHESIS_WIRE_LEN]), HamaSynthesisError> {
        let start = Instant::now();
        self.initialize_constellation_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_synthesis_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_HAMA_LATENCY_NS {
            return Err(HamaSynthesisError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hama_mac(&self.auth_key, &wire[0..208]);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 280 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage280_hama_canonical_wire_roundtrip_and_tamper_detection() {
        let auth_key = [0x5Au8; 32];
        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let mut engine = HamaSynthesisEngine::new(0).with_auth_key(auth_key);
        let calibration: Vec<HamaConstellationCalibrationEntry> =
            (1..=16).map(make_test_hama_node).collect();
        let telemetry: Vec<HamaSynthesisTelemetryEntry> = (1..=16)
            .map(|i| HamaSynthesisTelemetryEntry {
                node_id: i,
                synthesis_flux_photons_per_sec: 50_000_000 + i * 1_000_000,
                synthesis_strehl_ratio_permille: 850 + (i % 12) * 10,
                wavefront_piston_error_picoseconds: 20 + (i % 15) * 5,
            })
            .collect();

        let (desc, wire) = engine
            .execute_full_hama_lifecycle(
                PROFILE_INTERPLANETARY_ADAPTIVE_WAVEFRONT_SYNTHESIZER,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Lifecycle execution failed");

        assert_eq!(wire.len(), HAMA_SYNTHESIS_WIRE_LEN);
        assert_eq!(&wire[0..4], &HAMA_SYNTHESIS_MAGIC);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_constellation_nodes_count, 16);
        assert!(desc.mean_synthesis_strehl_ratio_permille >= 850);
        assert!(desc.execution_latency_ns <= MAX_HAMA_LATENCY_NS);

        let decoded =
            HamaDescriptor::from_wire_bytes(&wire, &auth_key).expect("Wire decoding failed");
        assert_eq!(desc, decoded);

        let mut tampered = wire;
        tampered[208] ^= 0xFF;
        assert!(
            HamaDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
            "MAC tamper must be rejected"
        );
    }

    #[test]
    fn test_stage280_hama_epoch_monotonicity_endpoints_and_slo_guard() {
        let auth_key = [0x5Au8; 32];
        let endpoint = [0x77u8; 32];
        let mut engine = HamaSynthesisEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![make_test_hama_node(1), make_test_hama_node(2)];
        let telemetry = vec![
            HamaSynthesisTelemetryEntry {
                node_id: 1,
                synthesis_flux_photons_per_sec: 100_000_000,
                synthesis_strehl_ratio_permille: 900,
                wavefront_piston_error_picoseconds: 25,
            },
            HamaSynthesisTelemetryEntry {
                node_id: 2,
                synthesis_flux_photons_per_sec: 110_000_000,
                synthesis_strehl_ratio_permille: 920,
                wavefront_piston_error_picoseconds: 30,
            },
        ];

        let err_endpoints = engine.execute_full_hama_lifecycle(
            PROFILE_CONSTELLATION_COHERENT_BEAM_PHASING,
            &calibration,
            &telemetry,
            &endpoint,
            &endpoint,
            11,
        );
        assert_eq!(
            err_endpoints.unwrap_err(),
            HamaSynthesisError::IdenticalEndpoints
        );

        let tx = [0x12u8; 32];
        let rx = [0x34u8; 32];
        let err_epoch = engine.execute_full_hama_lifecycle(
            PROFILE_CONSTELLATION_COHERENT_BEAM_PHASING,
            &calibration,
            &telemetry,
            &tx,
            &rx,
            10,
        );
        assert!(matches!(
            err_epoch.unwrap_err(),
            HamaSynthesisError::NonMonotonicEpoch {
                current: 10,
                attempted: 10
            }
        ));
    }

    #[test]
    fn test_stage280_hama_merkle_reduction_and_lifecycle_phase_order() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamaSynthesisEngine::new(0).with_auth_key(auth_key);

        let early_telemetry = vec![HamaSynthesisTelemetryEntry {
            node_id: 1,
            synthesis_flux_photons_per_sec: 100_000_000,
            synthesis_strehl_ratio_permille: 900,
            wavefront_piston_error_picoseconds: 25,
        }];
        assert!(engine.record_synthesis_telemetry(&early_telemetry).is_err());
        assert!(engine.latch_state(1).is_err());

        let cal = vec![make_test_hama_node(1)];
        let root_1 = compute_hama_merkle_root(&cal);
        assert_ne!(root_1, [0u8; 32]);

        let odd_nodes: Vec<HamaConstellationCalibrationEntry> =
            (1..=7).map(make_test_hama_node).collect();
        let root_odd = compute_hama_merkle_root(&odd_nodes);
        assert_ne!(root_odd, [0u8; 32]);

        let even_nodes: Vec<HamaConstellationCalibrationEntry> =
            (1..=8).map(make_test_hama_node).collect();
        let root_even = compute_hama_merkle_root(&even_nodes);
        assert_ne!(root_even, [0u8; 32]);
    }
}
