#![forbid(unsafe_code)]

//! Stage 284: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Autonomous Quantum Constellation Ephemeris Tracking & Relativistic Trajectory Stabilization Fabric (HAMT)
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
//! - ADR-515: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Autonomous Quantum Constellation Ephemeris Tracking & Relativistic Trajectory Stabilization Fabric (Stage 284)
//!
//! Conformance: CONF-266 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 284 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'T' (0x48, 0x41, 0x4D, 0x54).
pub const HAMT_EPHEMERIS_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x54];

/// Canonical wire length: strictly 240 bytes.
pub const HAMT_EPHEMERIS_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMT_EPHEMERIS_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const DOMAIN_HAMT_EPHEMERIS_TRAJECTORY_STR: &str =
    "HYPERII-V3-HAMT-EPHEMERIS-TRAJECTORY-STABILIZATION-V1";

// ============================================================================
// STAGE 284 PROFILES
// ============================================================================

/// Profile 1: Interplanetary Autonomous Ephemeris Tracking Engine.
pub const PROFILE_INTERPLANETARY_AUTONOMOUS_EPHEMERIS_TRACKING: u16 = 1;

/// Profile 2: Relativistic Trajectory Stabilization Fabric.
pub const PROFILE_RELATIVISTIC_TRAJECTORY_STABILIZATION: u16 = 2;

/// Profile 3: Deep-Space Orbital Drift Filter Mesh.
pub const PROFILE_DEEP_SPACE_ORBITAL_DRIFT_FILTER: u16 = 3;

/// Profile 4: Constellation Trajectory Director.
pub const PROFILE_CONSTELLATION_TRAJECTORY_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 284 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMT_EPHEMERIS_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMT_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMT_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMT_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMT_STAGES: u8 = FLAG_HAMT_EPHEMERIS_INITIALIZED
    | FLAG_HAMT_TELEMETRY_RESOLVED
    | FLAG_HAMT_STATE_LATCHED
    | FLAG_HAMT_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 284 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMT_EPHEMERIS_NODES: u32 = 1;
pub const MAX_HAMT_EPHEMERIS_NODES: u32 = 1024;
pub const MIN_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000;
pub const MAX_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000_000; // 1B photons/sec
pub const MIN_HAMT_POSITIONING_ACCURACY_MM: u32 = 1; // 1 mm
pub const MAX_HAMT_POSITIONING_ACCURACY_MM: u32 = 500; // 500 mm
pub const MIN_HAMT_VELOCITY_DRIFT_MM_PER_SEC: u32 = 1; // 1 mm/s
pub const MAX_HAMT_VELOCITY_DRIFT_MM_PER_SEC: u32 = 200; // 200 mm/s
pub const MIN_HAMT_ORBITAL_RADIUS_KM: u32 = 10_000; // 10,000 km
pub const MAX_HAMT_ORBITAL_RADIUS_KM: u32 = 500_000_000; // 500M km
pub const MIN_HAMT_RELATIVISTIC_DOPPLER_PPM: u32 = 1; // 1 ppm
pub const MAX_HAMT_RELATIVISTIC_DOPPLER_PPM: u32 = 10_000; // 10,000 ppm
pub const MIN_HAMT_TRACKING_CONFIDENCE_PERMILLE: u32 = 800; // 80.0%
pub const MAX_HAMT_TRACKING_CONFIDENCE_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_HAMT_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for an interplanetary constellation ephemeris tracking node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamtEphemerisCalibrationEntry {
    pub node_id: u32,
    pub orbital_radius_km: u32,
    pub relativistic_doppler_ppm: u32,
    pub tracking_confidence_permille: u32,
}

/// Telemetry entry for flux, positioning accuracy, and velocity drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamtTrajectoryTelemetryEntry {
    pub node_id: u32,
    pub optical_flux_photons_sec: u32,
    pub positioning_accuracy_mm: u32,
    pub velocity_drift_mm_per_sec: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamtDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_positioning_accuracy_mm: u32,
    pub mean_velocity_drift_mm_per_sec: u32,
    pub mean_orbital_radius_km: u32,
    pub mean_relativistic_doppler_ppm: u32,
    pub mean_tracking_confidence_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub trajectory_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamtDescriptor>() == HAMT_EPHEMERIS_WIRE_LEN);

impl HamtDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMT_EPHEMERIS_WIRE_LEN] {
        let mut out = [0u8; HAMT_EPHEMERIS_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_positioning_accuracy_mm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_velocity_drift_mm_per_sec.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_orbital_radius_km.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_relativistic_doppler_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_tracking_confidence_permille.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.trajectory_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMT_EPHEMERIS_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamtEphemerisError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMT_EPHEMERIS_MAGIC {
            return Err(HamtEphemerisError::MagicMismatch {
                expected: HAMT_EPHEMERIS_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMT_EPHEMERIS_VERSION {
            return Err(HamtEphemerisError::VersionMismatch {
                expected: HAMT_EPHEMERIS_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMT_EPHEMERIS_NODES..=MAX_HAMT_EPHEMERIS_NODES).contains(&evaluated_nodes_count) {
            return Err(HamtEphemerisError::InvalidEphemerisNodeCount {
                count: evaluated_nodes_count,
            });
        }

        let mean_optical_flux_photons_per_sec =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC)
            .contains(&mean_optical_flux_photons_per_sec)
        {
            return Err(HamtEphemerisError::FluxOutOfRange {
                flux: mean_optical_flux_photons_per_sec,
            });
        }

        let mean_positioning_accuracy_mm =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMT_POSITIONING_ACCURACY_MM..=MAX_HAMT_POSITIONING_ACCURACY_MM)
            .contains(&mean_positioning_accuracy_mm)
        {
            return Err(HamtEphemerisError::PositioningAccuracyOutOfRange {
                accuracy_mm: mean_positioning_accuracy_mm,
            });
        }

        let mean_velocity_drift_mm_per_sec =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMT_VELOCITY_DRIFT_MM_PER_SEC..=MAX_HAMT_VELOCITY_DRIFT_MM_PER_SEC)
            .contains(&mean_velocity_drift_mm_per_sec)
        {
            return Err(HamtEphemerisError::VelocityDriftOutOfRange {
                drift_mm_s: mean_velocity_drift_mm_per_sec,
            });
        }

        let mean_orbital_radius_km = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMT_ORBITAL_RADIUS_KM..=MAX_HAMT_ORBITAL_RADIUS_KM)
            .contains(&mean_orbital_radius_km)
        {
            return Err(HamtEphemerisError::OrbitalRadiusOutOfRange {
                radius_km: mean_orbital_radius_km,
            });
        }

        let mean_relativistic_doppler_ppm =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMT_RELATIVISTIC_DOPPLER_PPM..=MAX_HAMT_RELATIVISTIC_DOPPLER_PPM)
            .contains(&mean_relativistic_doppler_ppm)
        {
            return Err(HamtEphemerisError::RelativisticDopplerOutOfRange {
                doppler_ppm: mean_relativistic_doppler_ppm,
            });
        }

        let mean_tracking_confidence_permille =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMT_TRACKING_CONFIDENCE_PERMILLE..=MAX_HAMT_TRACKING_CONFIDENCE_PERMILLE)
            .contains(&mean_tracking_confidence_permille)
        {
            return Err(HamtEphemerisError::TrackingConfidenceOutOfRange {
                confidence: mean_tracking_confidence_permille,
            });
        }

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAMT_LATENCY_NS {
            return Err(HamtEphemerisError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamtEphemerisError::IdenticalEndpoints);
        }

        let mut ephemeris_calibration_merkle_root = [0u8; 32];
        ephemeris_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut trajectory_telemetry_digest = [0u8; 32];
        trajectory_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamt_mac(auth_key, &wire[0..208]);
        if keyed_blake3_mac != expected_mac {
            return Err(HamtEphemerisError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_optical_flux_photons_per_sec,
            mean_positioning_accuracy_mm,
            mean_velocity_drift_mm_per_sec,
            mean_orbital_radius_km,
            mean_relativistic_doppler_ppm,
            mean_tracking_confidence_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ephemeris_calibration_merkle_root,
            trajectory_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hamt_mac(auth_key: &[u8; 32], payload_208: &[u8]) -> [u8; 32] {
    let mut payload =
        Vec::with_capacity(DOMAIN_HAMT_EPHEMERIS_TRAJECTORY_STR.len() + payload_208.len());
    payload.extend_from_slice(DOMAIN_HAMT_EPHEMERIS_TRAJECTORY_STR.as_bytes());
    payload.extend_from_slice(payload_208);
    blake3_keyed_hash(auth_key, &payload)
}

pub fn compute_hamt_merkle_root(entries: &[HamtEphemerisCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|entry| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&entry.orbital_radius_km.to_le_bytes());
            buf[8..12].copy_from_slice(&entry.relativistic_doppler_ppm.to_le_bytes());
            buf[12..16].copy_from_slice(&entry.tracking_confidence_permille.to_le_bytes());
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

pub fn make_test_hamt_node(id: u32) -> HamtEphemerisCalibrationEntry {
    HamtEphemerisCalibrationEntry {
        node_id: id,
        orbital_radius_km: 100_000 + id * 50_000,
        relativistic_doppler_ppm: 50 + (id % 40) * 10,
        tracking_confidence_permille: 950 + (id % 40),
    }
}

// ============================================================================
// STAGE 284 ERROR ENUM
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum HamtEphemerisError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidEphemerisNodeCount { count: u32 },
    FluxOutOfRange { flux: u32 },
    PositioningAccuracyOutOfRange { accuracy_mm: u32 },
    VelocityDriftOutOfRange { drift_mm_s: u32 },
    OrbitalRadiusOutOfRange { radius_km: u32 },
    RelativisticDopplerOutOfRange { doppler_ppm: u32 },
    TrackingConfidenceOutOfRange { confidence: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamtEphemerisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidEphemerisNodeCount { count } => {
                write!(f, "Invalid ephemeris node count: {count}")
            }
            Self::FluxOutOfRange { flux } => {
                write!(f, "Optical flux out of range: {flux} photons/sec")
            }
            Self::PositioningAccuracyOutOfRange { accuracy_mm } => {
                write!(f, "Positioning accuracy out of range: {accuracy_mm} mm")
            }
            Self::VelocityDriftOutOfRange { drift_mm_s } => {
                write!(f, "Velocity drift out of range: {drift_mm_s} mm/s")
            }
            Self::OrbitalRadiusOutOfRange { radius_km } => {
                write!(f, "Orbital radius out of range: {radius_km} km")
            }
            Self::RelativisticDopplerOutOfRange { doppler_ppm } => {
                write!(f, "Relativistic Doppler out of range: {doppler_ppm} ppm")
            }
            Self::TrackingConfidenceOutOfRange { confidence } => {
                write!(f, "Tracking confidence out of range: {confidence} permille")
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

impl std::error::Error for HamtEphemerisError {}

// ============================================================================
// STAGE 284 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamtEphemerisEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_nodes_count: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_positioning_accuracy_mm: u32,
    pub mean_velocity_drift_mm_per_sec: u32,
    pub mean_orbital_radius_km: u32,
    pub mean_relativistic_doppler_ppm: u32,
    pub mean_tracking_confidence_permille: u32,
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub trajectory_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamtEphemerisEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_INTERPLANETARY_AUTONOMOUS_EPHEMERIS_TRACKING,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_nodes_count: 0,
            mean_optical_flux_photons_per_sec: 0,
            mean_positioning_accuracy_mm: 0,
            mean_velocity_drift_mm_per_sec: 0,
            mean_orbital_radius_km: 0,
            mean_relativistic_doppler_ppm: 0,
            mean_tracking_confidence_permille: 0,
            ephemeris_calibration_merkle_root: [0u8; 32],
            trajectory_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_ephemeris_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamtEphemerisCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamtEphemerisError> {
        if tx_master == rx_target {
            return Err(HamtEphemerisError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAMT_EPHEMERIS_NODES..=MAX_HAMT_EPHEMERIS_NODES).contains(&count) {
            return Err(HamtEphemerisError::InvalidEphemerisNodeCount { count });
        }

        let mut sum_radius = 0u64;
        let mut sum_doppler = 0u64;
        let mut sum_confidence = 0u64;

        for entry in calibration {
            if !(MIN_HAMT_ORBITAL_RADIUS_KM..=MAX_HAMT_ORBITAL_RADIUS_KM)
                .contains(&entry.orbital_radius_km)
            {
                return Err(HamtEphemerisError::OrbitalRadiusOutOfRange {
                    radius_km: entry.orbital_radius_km,
                });
            }
            if !(MIN_HAMT_RELATIVISTIC_DOPPLER_PPM..=MAX_HAMT_RELATIVISTIC_DOPPLER_PPM)
                .contains(&entry.relativistic_doppler_ppm)
            {
                return Err(HamtEphemerisError::RelativisticDopplerOutOfRange {
                    doppler_ppm: entry.relativistic_doppler_ppm,
                });
            }
            if !(MIN_HAMT_TRACKING_CONFIDENCE_PERMILLE..=MAX_HAMT_TRACKING_CONFIDENCE_PERMILLE)
                .contains(&entry.tracking_confidence_permille)
            {
                return Err(HamtEphemerisError::TrackingConfidenceOutOfRange {
                    confidence: entry.tracking_confidence_permille,
                });
            }

            sum_radius += entry.orbital_radius_km as u64;
            sum_doppler += entry.relativistic_doppler_ppm as u64;
            sum_confidence += entry.tracking_confidence_permille as u64;
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_nodes_count = count;
        self.mean_orbital_radius_km = (sum_radius / count as u64) as u32;
        self.mean_relativistic_doppler_ppm = (sum_doppler / count as u64) as u32;
        self.mean_tracking_confidence_permille = (sum_confidence / count as u64) as u32;

        let root = compute_hamt_merkle_root(calibration);
        self.ephemeris_calibration_merkle_root = root;
        self.flags |= FLAG_HAMT_EPHEMERIS_INITIALIZED;

        Ok(self.ephemeris_calibration_merkle_root)
    }

    pub fn record_trajectory_telemetry(
        &mut self,
        telemetry: &[HamtTrajectoryTelemetryEntry],
    ) -> Result<[u8; 32], HamtEphemerisError> {
        if self.flags & FLAG_HAMT_EPHEMERIS_INITIALIZED == 0 {
            return Err(HamtEphemerisError::LifecyclePhaseViolation(
                "Ephemeris mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_nodes_count {
            return Err(HamtEphemerisError::InvalidEphemerisNodeCount { count });
        }

        let mut sum_flux = 0u64;
        let mut sum_accuracy = 0u64;
        let mut sum_drift = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMT_OPTICAL_FLUX_PHOTONS_PER_SEC)
                .contains(&entry.optical_flux_photons_sec)
            {
                return Err(HamtEphemerisError::FluxOutOfRange {
                    flux: entry.optical_flux_photons_sec,
                });
            }
            if !(MIN_HAMT_POSITIONING_ACCURACY_MM..=MAX_HAMT_POSITIONING_ACCURACY_MM)
                .contains(&entry.positioning_accuracy_mm)
            {
                return Err(HamtEphemerisError::PositioningAccuracyOutOfRange {
                    accuracy_mm: entry.positioning_accuracy_mm,
                });
            }
            if !(MIN_HAMT_VELOCITY_DRIFT_MM_PER_SEC..=MAX_HAMT_VELOCITY_DRIFT_MM_PER_SEC)
                .contains(&entry.velocity_drift_mm_per_sec)
            {
                return Err(HamtEphemerisError::VelocityDriftOutOfRange {
                    drift_mm_s: entry.velocity_drift_mm_per_sec,
                });
            }

            sum_flux += entry.optical_flux_photons_sec as u64;
            sum_accuracy += entry.positioning_accuracy_mm as u64;
            sum_drift += entry.velocity_drift_mm_per_sec as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.optical_flux_photons_sec.to_le_bytes());
            digest_payload.extend_from_slice(&entry.positioning_accuracy_mm.to_le_bytes());
            digest_payload.extend_from_slice(&entry.velocity_drift_mm_per_sec.to_le_bytes());
        }

        self.mean_optical_flux_photons_per_sec = (sum_flux / count as u64) as u32;
        self.mean_positioning_accuracy_mm = (sum_accuracy / count as u64) as u32;
        self.mean_velocity_drift_mm_per_sec = (sum_drift / count as u64) as u32;

        self.trajectory_telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_HAMT_TELEMETRY_RESOLVED;

        Ok(self.trajectory_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamtDescriptor), HamtEphemerisError> {
        if self.flags & (FLAG_HAMT_EPHEMERIS_INITIALIZED | FLAG_HAMT_TELEMETRY_RESOLVED)
            != (FLAG_HAMT_EPHEMERIS_INITIALIZED | FLAG_HAMT_TELEMETRY_RESOLVED)
        {
            return Err(HamtEphemerisError::LifecyclePhaseViolation(
                "Ephemeris initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamtEphemerisError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_HAMT_STATE_LATCHED | FLAG_HAMT_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.trajectory_telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_positioning_accuracy_mm.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_velocity_drift_mm_per_sec.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_orbital_radius_km.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_relativistic_doppler_ppm.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_tracking_confidence_permille.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = HamtDescriptor {
            magic: HAMT_EPHEMERIS_MAGIC,
            version: HAMT_EPHEMERIS_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_optical_flux_photons_per_sec: self.mean_optical_flux_photons_per_sec,
            mean_positioning_accuracy_mm: self.mean_positioning_accuracy_mm,
            mean_velocity_drift_mm_per_sec: self.mean_velocity_drift_mm_per_sec,
            mean_orbital_radius_km: self.mean_orbital_radius_km,
            mean_relativistic_doppler_ppm: self.mean_relativistic_doppler_ppm,
            mean_tracking_confidence_permille: self.mean_tracking_confidence_permille,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ephemeris_calibration_merkle_root: self.ephemeris_calibration_merkle_root,
            trajectory_telemetry_digest: self.trajectory_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamt_mac(&self.auth_key, &pre_mac_bytes[0..208]);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hamt_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamtEphemerisCalibrationEntry],
        telemetry: &[HamtTrajectoryTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamtDescriptor, [u8; HAMT_EPHEMERIS_WIRE_LEN]), HamtEphemerisError> {
        let start = Instant::now();
        self.initialize_ephemeris_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_trajectory_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        if elapsed > MAX_HAMT_LATENCY_NS {
            return Err(HamtEphemerisError::LatencySloExceeded {
                latency_ns: elapsed,
            });
        }
        desc.execution_latency_ns = elapsed;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamt_mac(&self.auth_key, &wire[0..208]);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 284 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage284_hamt_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamtEphemerisEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamt_node(1),
            make_test_hamt_node(2),
            make_test_hamt_node(3),
        ];

        let telemetry = vec![
            HamtTrajectoryTelemetryEntry {
                node_id: 1,
                optical_flux_photons_sec: 10_000_000,
                positioning_accuracy_mm: 20,
                velocity_drift_mm_per_sec: 15,
            },
            HamtTrajectoryTelemetryEntry {
                node_id: 2,
                optical_flux_photons_sec: 12_000_000,
                positioning_accuracy_mm: 25,
                velocity_drift_mm_per_sec: 18,
            },
            HamtTrajectoryTelemetryEntry {
                node_id: 3,
                optical_flux_photons_sec: 14_000_000,
                positioning_accuracy_mm: 18,
                velocity_drift_mm_per_sec: 12,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hamt_lifecycle(
                PROFILE_INTERPLANETARY_AUTONOMOUS_EPHEMERIS_TRACKING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), HAMT_EPHEMERIS_WIRE_LEN);
        let decoded = HamtDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage284_hamt_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamtEphemerisEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamt_node(1)];
        let telemetry = vec![HamtTrajectoryTelemetryEntry {
            node_id: 1,
            optical_flux_photons_sec: 50_000_000,
            positioning_accuracy_mm: 15,
            velocity_drift_mm_per_sec: 10,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_hamt_lifecycle(
                PROFILE_RELATIVISTIC_TRAJECTORY_STABILIZATION,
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
                HamtDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage284_hamt_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5).map(make_test_hamt_node).collect();
        let root = compute_hamt_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_hamt_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
