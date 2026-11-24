#![forbid(unsafe_code)]

//! Stage 294: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Intersatellite Optical Laser Crosslink & Relativistic Pointing-Acquisition-Tracking (PAT) Mesh Fabric (HAMJ)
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
//! - ADR-525: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Intersatellite Optical Laser Crosslink & Relativistic Pointing-Acquisition-Tracking (PAT) Mesh Fabric (Stage 294)
//!
//! Conformance: CONF-276 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 294 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'J' (0x48, 0x41, 0x4D, 0x4A).
pub const HAMJ_CROSSLINK_PAT_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x4A];

/// Canonical wire length: strictly 240 bytes.
pub const HAMJ_CROSSLINK_PAT_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMJ_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMJ_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMJ-OPTICAL-CROSSLINK-PAT-V1";
pub const DOMAIN_HAMJ_OPTICAL_CROSSLINK_PAT_STR: &str = HAMJ_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 294 PROFILES
// ============================================================================

/// Profile 1: Intersatellite Optical Crosslink PAT Routine.
pub const PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT: u16 = 1;

/// Profile 2: Relativistic Line-of-Sight Tracking Routine.
pub const PROFILE_RELATIVISTIC_LINE_OF_SIGHT_TRACKING: u16 = 2;

/// Profile 3: Deep-Space Coherent Beam Acquisition Routine.
pub const PROFILE_DEEP_SPACE_COHERENT_BEAM_ACQUISITION: u16 = 3;

/// Profile 4: Autonomous Interplanetary PAT Director.
pub const PROFILE_AUTONOMOUS_INTERPLANETARY_PAT_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 294 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMJ_PAT_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMJ_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMJ_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMJ_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMJ_STAGES: u8 = FLAG_HAMJ_PAT_INITIALIZED
    | FLAG_HAMJ_TELEMETRY_RESOLVED
    | FLAG_HAMJ_STATE_LATCHED
    | FLAG_HAMJ_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 294 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMJ_CROSSLINK_NODES: u32 = 1;
pub const MAX_HAMJ_CROSSLINK_NODES: u32 = 1024;
pub const MIN_HAMJ_PAT_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMJ_PAT_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMJ_TRACKING_ACCURACY_NURAD: u32 = 1; // 1 nanoradian
pub const MAX_HAMJ_TRACKING_ACCURACY_NURAD: u32 = 50_000; // 50 microradians
pub const MIN_HAMJ_INTERSATELLITE_DISTANCE_KM: u32 = 200; // 200 km
pub const MAX_HAMJ_INTERSATELLITE_DISTANCE_KM: u32 = 400_000_000; // 400M km
pub const MIN_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000; // 1M photons/sec
pub const MAX_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC: u32 = 1_000_000_000; // 1B photons/sec
pub const MIN_HAMJ_POINTING_JITTER_NURAD: u32 = 1; // 1 nanoradian
pub const MAX_HAMJ_POINTING_JITTER_NURAD: u32 = 5_000; // 5 microradians
pub const MIN_HAMJ_ACQUISITION_TIME_US: u32 = 1; // 1 us
pub const MAX_HAMJ_ACQUISITION_TIME_US: u32 = 50_000; // 50 ms
pub const MAX_HAMJ_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single optical crosslink pointing node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamjCrosslinkCalibrationEntry {
    pub node_id: u32,
    pub intersatellite_distance_km: u32,
    pub optical_flux_photons_per_sec: u32,
    pub acquisition_time_us: u32,
}

/// Telemetry entry for PAT fidelity, tracking accuracy, and pointing jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamjPatTelemetryEntry {
    pub node_id: u32,
    pub pat_fidelity_permille: u32,
    pub tracking_accuracy_nurad: u32,
    pub pointing_jitter_nurad: u32,
}

pub type HamjCalibrationEntry = HamjCrosslinkCalibrationEntry;
pub type HamjTelemetryEntry = HamjPatTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamjDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_pat_fidelity_permille: u32,
    pub mean_tracking_accuracy_nurad: u32,
    pub mean_intersatellite_distance_km: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_pointing_jitter_nurad: u32,
    pub mean_acquisition_time_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub crosslink_calibration_merkle_root: [u8; 32],
    pub pat_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamjDescriptor>() == HAMJ_CROSSLINK_PAT_WIRE_LEN);

impl HamjDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMJ_CROSSLINK_PAT_WIRE_LEN] {
        let mut out = [0u8; HAMJ_CROSSLINK_PAT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_pat_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_tracking_accuracy_nurad.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_intersatellite_distance_km.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_optical_flux_photons_per_sec.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_pointing_jitter_nurad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_acquisition_time_us.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.crosslink_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.pat_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMJ_CROSSLINK_PAT_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamjPatError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMJ_CROSSLINK_PAT_MAGIC {
            return Err(HamjPatError::MagicMismatch {
                expected: HAMJ_CROSSLINK_PAT_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMJ_WIRE_VERSION {
            return Err(HamjPatError::VersionMismatch {
                expected: HAMJ_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_HAMJ_STAGES) != FLAG_ALL_HAMJ_STAGES {
            return Err(HamjPatError::MissingFlags {
                expected: FLAG_ALL_HAMJ_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamjPatError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMJ_CROSSLINK_NODES..=MAX_HAMJ_CROSSLINK_NODES).contains(&evaluated_nodes_count) {
            return Err(HamjPatError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_pat_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMJ_PAT_FIDELITY_PERMILLE..=MAX_HAMJ_PAT_FIDELITY_PERMILLE)
            .contains(&mean_pat_fidelity_permille)
        {
            return Err(HamjPatError::OutOfBoundsPatFidelity(
                mean_pat_fidelity_permille,
            ));
        }

        let mean_tracking_accuracy_nurad =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMJ_TRACKING_ACCURACY_NURAD..=MAX_HAMJ_TRACKING_ACCURACY_NURAD)
            .contains(&mean_tracking_accuracy_nurad)
        {
            return Err(HamjPatError::OutOfBoundsTrackingAccuracy(
                mean_tracking_accuracy_nurad,
            ));
        }

        let mean_intersatellite_distance_km =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMJ_INTERSATELLITE_DISTANCE_KM..=MAX_HAMJ_INTERSATELLITE_DISTANCE_KM)
            .contains(&mean_intersatellite_distance_km)
        {
            return Err(HamjPatError::OutOfBoundsIntersatelliteDistance(
                mean_intersatellite_distance_km,
            ));
        }

        let mean_optical_flux_photons_per_sec =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC)
            .contains(&mean_optical_flux_photons_per_sec)
        {
            return Err(HamjPatError::OutOfBoundsOpticalFlux(
                mean_optical_flux_photons_per_sec,
            ));
        }

        let mean_pointing_jitter_nurad =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMJ_POINTING_JITTER_NURAD..=MAX_HAMJ_POINTING_JITTER_NURAD)
            .contains(&mean_pointing_jitter_nurad)
        {
            return Err(HamjPatError::OutOfBoundsPointingJitter(
                mean_pointing_jitter_nurad,
            ));
        }

        let mean_acquisition_time_us = u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMJ_ACQUISITION_TIME_US..=MAX_HAMJ_ACQUISITION_TIME_US)
            .contains(&mean_acquisition_time_us)
        {
            return Err(HamjPatError::OutOfBoundsAcquisitionTime(
                mean_acquisition_time_us,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMJ_LATENCY_NS {
            return Err(HamjPatError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamjPatError::IdenticalEndpoints);
        }

        let mut crosslink_calibration_merkle_root = [0u8; 32];
        crosslink_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut pat_telemetry_digest = [0u8; 32];
        pat_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamj_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HamjPatError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_pat_fidelity_permille,
            mean_tracking_accuracy_nurad,
            mean_intersatellite_distance_km,
            mean_optical_flux_photons_per_sec,
            mean_pointing_jitter_nurad,
            mean_acquisition_time_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            crosslink_calibration_merkle_root,
            pat_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hamj_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(HAMJ_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_hamj_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while current_layer.len() > 1 {
        let parent_count = current_layer.len().div_ceil(2);
        let mut next_layer = Vec::with_capacity(parent_count);
        for chunk in current_layer.chunks(2) {
            let mut buf = [0u8; 64];
            buf[0..32].copy_from_slice(&chunk[0]);
            if chunk.len() == 2 {
                buf[32..64].copy_from_slice(&chunk[1]);
            } else {
                buf[32..64].copy_from_slice(&chunk[0]);
            }
            next_layer.push(blake3_hash(&buf));
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_hamj_node(id: u32) -> HamjCrosslinkCalibrationEntry {
    HamjCrosslinkCalibrationEntry {
        node_id: id,
        intersatellite_distance_km: 1_000 + (id % 50) * 100,
        optical_flux_photons_per_sec: 10_000_000 + (id % 20) * 1_000_000,
        acquisition_time_us: 100 + (id % 30) * 10,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamjPatError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsPatFidelity(u32),
    OutOfBoundsTrackingAccuracy(u32),
    OutOfBoundsIntersatelliteDistance(u32),
    OutOfBoundsOpticalFlux(u32),
    OutOfBoundsPointingJitter(u32),
    OutOfBoundsAcquisitionTime(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for HamjPatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::MissingFlags { expected, actual } => {
                write!(
                    f,
                    "Missing flags: expected 0x{expected:02X}, got 0x{actual:02X}"
                )
            }
            Self::InvalidProfile(id) => write!(f, "Invalid profile ID: {id}"),
            Self::NonMonotonicEpoch { current, attempted } => write!(
                f,
                "Non-monotonic epoch progression: current {current}, attempted {attempted}"
            ),
            Self::IdenticalEndpoints => write!(f, "Identical master and target endpoints"),
            Self::EmptyNodeList => write!(f, "Empty crosslink calibration node list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsPatFidelity(pf) => {
                write!(f, "Out of bounds PAT fidelity permille: {pf}")
            }
            Self::OutOfBoundsTrackingAccuracy(ta) => {
                write!(f, "Out of bounds tracking accuracy nanorad: {ta}")
            }
            Self::OutOfBoundsIntersatelliteDistance(id) => {
                write!(f, "Out of bounds intersatellite distance km: {id}")
            }
            Self::OutOfBoundsOpticalFlux(of) => {
                write!(f, "Out of bounds optical flux photons/sec: {of}")
            }
            Self::OutOfBoundsPointingJitter(pj) => {
                write!(f, "Out of bounds pointing jitter nanorad: {pj}")
            }
            Self::OutOfBoundsAcquisitionTime(at) => {
                write!(f, "Out of bounds acquisition time us: {at}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_HAMJ_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for HamjPatError {}

// ============================================================================
// STAGE 294 ENGINE
// ============================================================================

pub struct HamjPatMeshEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_pat_fidelity_permille: u32,
    pub mean_tracking_accuracy_nurad: u32,
    pub mean_intersatellite_distance_km: u32,
    pub mean_optical_flux_photons_per_sec: u32,
    pub mean_pointing_jitter_nurad: u32,
    pub mean_acquisition_time_us: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub crosslink_calibration_merkle_root: [u8; 32],
    pub pat_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl HamjPatMeshEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_pat_fidelity_permille: 0,
            mean_tracking_accuracy_nurad: 0,
            mean_intersatellite_distance_km: 0,
            mean_optical_flux_photons_per_sec: 0,
            mean_pointing_jitter_nurad: 0,
            mean_acquisition_time_us: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            crosslink_calibration_merkle_root: [0u8; 32],
            pat_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize optical crosslink mesh, validate calibration nodes, and derive Merkle Root.
    pub fn initialize_crosslink_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration_nodes: &[HamjCrosslinkCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamjPatError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(HamjPatError::InvalidProfile(profile_id));
        }
        if calibration_nodes.is_empty() {
            return Err(HamjPatError::EmptyNodeList);
        }
        let count = calibration_nodes.len() as u32;
        if !(MIN_HAMJ_CROSSLINK_NODES..=MAX_HAMJ_CROSSLINK_NODES).contains(&count) {
            return Err(HamjPatError::OutOfBoundsEvaluatedNodes(count));
        }
        if tx_master == rx_target {
            return Err(HamjPatError::IdenticalEndpoints);
        }

        let mut sum_dist = 0u64;
        let mut sum_flux = 0u64;
        let mut sum_acq = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration_nodes.len());
        for node in calibration_nodes {
            if !(MIN_HAMJ_INTERSATELLITE_DISTANCE_KM..=MAX_HAMJ_INTERSATELLITE_DISTANCE_KM)
                .contains(&node.intersatellite_distance_km)
            {
                return Err(HamjPatError::OutOfBoundsIntersatelliteDistance(
                    node.intersatellite_distance_km,
                ));
            }
            if !(MIN_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC..=MAX_HAMJ_OPTICAL_FLUX_PHOTONS_PER_SEC)
                .contains(&node.optical_flux_photons_per_sec)
            {
                return Err(HamjPatError::OutOfBoundsOpticalFlux(
                    node.optical_flux_photons_per_sec,
                ));
            }
            if !(MIN_HAMJ_ACQUISITION_TIME_US..=MAX_HAMJ_ACQUISITION_TIME_US)
                .contains(&node.acquisition_time_us)
            {
                return Err(HamjPatError::OutOfBoundsAcquisitionTime(
                    node.acquisition_time_us,
                ));
            }

            sum_dist += node.intersatellite_distance_km as u64;
            sum_flux += node.optical_flux_photons_per_sec as u64;
            sum_acq += node.acquisition_time_us as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&node.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&node.intersatellite_distance_km.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&node.optical_flux_photons_per_sec.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&node.acquisition_time_us.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        let root = compute_hamj_merkle_root(&leaf_hashes);

        self.profile_id = profile_id;
        self.evaluated_nodes_count = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.mean_intersatellite_distance_km = (sum_dist / count as u64) as u32;
        self.mean_optical_flux_photons_per_sec = (sum_flux / count as u64) as u32;
        self.mean_acquisition_time_us = (sum_acq / count as u64) as u32;
        self.crosslink_calibration_merkle_root = root;
        self.flags |= FLAG_HAMJ_PAT_INITIALIZED;

        Ok(root)
    }

    /// Step 2: Record PAT telemetry, validate fidelity/accuracy bounds, and derive telemetry digest.
    pub fn record_pat_telemetry(
        &mut self,
        telemetry_entries: &[HamjPatTelemetryEntry],
    ) -> Result<[u8; 32], HamjPatError> {
        if (self.flags & FLAG_HAMJ_PAT_INITIALIZED) == 0 {
            return Err(HamjPatError::LifecycleOrderViolation(
                "Must initialize crosslink mesh before recording PAT telemetry",
            ));
        }
        if telemetry_entries.len() != self.evaluated_nodes_count as usize {
            return Err(HamjPatError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry_entries.len(),
            });
        }

        let mut sum_fidelity = 0u64;
        let mut sum_acc = 0u64;
        let mut sum_jitter = 0u64;

        let mut leaf_hashes = Vec::with_capacity(telemetry_entries.len());
        for t in telemetry_entries {
            if !(MIN_HAMJ_PAT_FIDELITY_PERMILLE..=MAX_HAMJ_PAT_FIDELITY_PERMILLE)
                .contains(&t.pat_fidelity_permille)
            {
                return Err(HamjPatError::OutOfBoundsPatFidelity(
                    t.pat_fidelity_permille,
                ));
            }
            if !(MIN_HAMJ_TRACKING_ACCURACY_NURAD..=MAX_HAMJ_TRACKING_ACCURACY_NURAD)
                .contains(&t.tracking_accuracy_nurad)
            {
                return Err(HamjPatError::OutOfBoundsTrackingAccuracy(
                    t.tracking_accuracy_nurad,
                ));
            }
            if !(MIN_HAMJ_POINTING_JITTER_NURAD..=MAX_HAMJ_POINTING_JITTER_NURAD)
                .contains(&t.pointing_jitter_nurad)
            {
                return Err(HamjPatError::OutOfBoundsPointingJitter(
                    t.pointing_jitter_nurad,
                ));
            }

            sum_fidelity += t.pat_fidelity_permille as u64;
            sum_acc += t.tracking_accuracy_nurad as u64;
            sum_jitter += t.pointing_jitter_nurad as u64;

            let mut t_bytes = [0u8; 16];
            t_bytes[0..4].copy_from_slice(&t.node_id.to_le_bytes());
            t_bytes[4..8].copy_from_slice(&t.pat_fidelity_permille.to_le_bytes());
            t_bytes[8..12].copy_from_slice(&t.tracking_accuracy_nurad.to_le_bytes());
            t_bytes[12..16].copy_from_slice(&t.pointing_jitter_nurad.to_le_bytes());
            leaf_hashes.push(blake3_hash(&t_bytes));
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_pat_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_tracking_accuracy_nurad = (sum_acc / count) as u32;
        self.mean_pointing_jitter_nurad = (sum_jitter / count) as u32;

        let digest = compute_hamj_merkle_root(&leaf_hashes);
        self.pat_telemetry_digest = digest;
        self.flags |= FLAG_HAMJ_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root, verify strictly monotonic epoch progression, and seal canonical 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        new_epoch: u32,
        execution_latency_ns: u64,
    ) -> Result<(HamjDescriptor, [u8; HAMJ_CROSSLINK_PAT_WIRE_LEN]), HamjPatError> {
        if (self.flags & FLAG_HAMJ_TELEMETRY_RESOLVED) == 0 {
            return Err(HamjPatError::LifecycleOrderViolation(
                "Must resolve PAT telemetry before latching state",
            ));
        }
        if new_epoch <= self.current_epoch {
            return Err(HamjPatError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: new_epoch,
            });
        }
        if execution_latency_ns > MAX_HAMJ_LATENCY_NS {
            return Err(HamjPatError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(execution_latency_ns);

        if elapsed_ns > MAX_HAMJ_LATENCY_NS {
            return Err(HamjPatError::ExecutionLatencyBudgetExceeded(elapsed_ns));
        }

        self.current_epoch = new_epoch;
        self.flags |= FLAG_HAMJ_STATE_LATCHED | FLAG_HAMJ_DESCRIPTOR_SEALED;

        // Derive post-state root
        let mut state_bytes = Vec::with_capacity(128);
        state_bytes.extend_from_slice(&self.crosslink_calibration_merkle_root);
        state_bytes.extend_from_slice(&self.pat_telemetry_digest);
        state_bytes.extend_from_slice(&self.tx_master_hgei);
        state_bytes.extend_from_slice(&self.rx_target_hgei);
        state_bytes.extend_from_slice(&new_epoch.to_le_bytes());
        let post_state_root = blake3_hash(&state_bytes);
        self.latched_post_state_root = post_state_root;

        let mut desc = HamjDescriptor {
            magic: HAMJ_CROSSLINK_PAT_MAGIC,
            version: HAMJ_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: new_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_pat_fidelity_permille: self.mean_pat_fidelity_permille,
            mean_tracking_accuracy_nurad: self.mean_tracking_accuracy_nurad,
            mean_intersatellite_distance_km: self.mean_intersatellite_distance_km,
            mean_optical_flux_photons_per_sec: self.mean_optical_flux_photons_per_sec,
            mean_pointing_jitter_nurad: self.mean_pointing_jitter_nurad,
            mean_acquisition_time_us: self.mean_acquisition_time_us,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            crosslink_calibration_merkle_root: self.crosslink_calibration_merkle_root,
            pat_telemetry_digest: self.pat_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let partial_wire = desc.to_wire_bytes();
        let mac = compute_hamj_mac(&partial_wire[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;
        let full_wire = desc.to_wire_bytes();

        Ok((desc, full_wire))
    }

    /// Complete 3-step lifecycle execution in a single atomic invocation.
    pub fn execute_full_hamj_lifecycle(
        &mut self,
        profile_id: u16,
        calibration_nodes: &[HamjCrosslinkCalibrationEntry],
        telemetry_entries: &[HamjPatTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        new_epoch: u32,
    ) -> Result<(HamjDescriptor, [u8; HAMJ_CROSSLINK_PAT_WIRE_LEN]), HamjPatError> {
        self.initialize_crosslink_mesh_and_calibration(
            profile_id,
            calibration_nodes,
            tx_master,
            rx_target,
        )?;
        self.record_pat_telemetry(telemetry_entries)?;
        self.latch_state(new_epoch, 0)
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hamj_descriptor_size_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamjPatMeshEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamj_node(1), make_test_hamj_node(2)];
        let telemetry = vec![
            HamjPatTelemetryEntry {
                node_id: 1,
                pat_fidelity_permille: 960,
                tracking_accuracy_nurad: 250,
                pointing_jitter_nurad: 80,
            },
            HamjPatTelemetryEntry {
                node_id: 2,
                pat_fidelity_permille: 975,
                tracking_accuracy_nurad: 200,
                pointing_jitter_nurad: 60,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hamj_lifecycle(
                PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Full HAMJ lifecycle execution must succeed");

        assert_eq!(wire.len(), HAMJ_CROSSLINK_PAT_WIRE_LEN);
        assert_eq!(desc.magic, HAMJ_CROSSLINK_PAT_MAGIC);
        assert_eq!(desc.version, HAMJ_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAMJ_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.tx_master_hgei, tx_master);
        assert_eq!(desc.rx_target_hgei, rx_target);

        let decoded = HamjDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire bytes must succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_hamj_non_monotonic_epoch_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamjPatMeshEngine::new(3).with_auth_key(auth_key);

        let calibration = vec![make_test_hamj_node(1)];
        let telemetry = vec![HamjPatTelemetryEntry {
            node_id: 1,
            pat_fidelity_permille: 980,
            tracking_accuracy_nurad: 150,
            pointing_jitter_nurad: 50,
        }];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        // Stale epoch = 3 (must be > 3)
        let err = engine.execute_full_hamj_lifecycle(
            PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
            &calibration,
            &telemetry,
            &tx_master,
            &rx_target,
            3,
        );
        assert!(matches!(
            err,
            Err(HamjPatError::NonMonotonicEpoch {
                current: 3,
                attempted: 3
            })
        ));
    }

    #[test]
    fn test_hamj_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamjPatMeshEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamj_node(1), make_test_hamj_node(2)];
        let telemetry = vec![
            HamjPatTelemetryEntry {
                node_id: 1,
                pat_fidelity_permille: 950,
                tracking_accuracy_nurad: 300,
                pointing_jitter_nurad: 100,
            },
            HamjPatTelemetryEntry {
                node_id: 2,
                pat_fidelity_permille: 965,
                tracking_accuracy_nurad: 220,
                pointing_jitter_nurad: 70,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (_desc, wire) = engine
            .execute_full_hamj_lifecycle(
                PROFILE_INTERSATELLITE_OPTICAL_CROSSLINK_PAT,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                1,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = HamjDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail validation"
            );
        }
    }
}
