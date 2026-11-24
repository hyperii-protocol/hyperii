#![forbid(unsafe_code)]

//! Stage 288: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Geometric Wavefront Guiding & Relativistic Dispersion Correction Mesh Fabric (HAMG)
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
//! - ADR-519: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Geometric Wavefront Guiding & Relativistic Dispersion Correction Mesh Fabric (Stage 288)
//!
//! Conformance: CONF-270 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 288 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'G' (0x48, 0x41, 0x4D, 0x47).
pub const HAMG_GUIDING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x47];

/// Canonical wire length: strictly 240 bytes.
pub const HAMG_GUIDING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMG_GUIDING_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const DOMAIN_HAMG_GEOMETRIC_DISPERSION_STR: &str =
    "HYPERII-V3-HAMG-GEOMETRIC-DISPERSION-CORRECTION-V1";

// ============================================================================
// STAGE 288 PROFILES
// ============================================================================

/// Profile 1: Geometric Wavefront Guiding Engine.
pub const PROFILE_GEOMETRIC_WAVEFRONT_GUIDING: u16 = 1;

/// Profile 2: Relativistic Dispersion Compensation Mesh.
pub const PROFILE_RELATIVISTIC_DISPERSION_COMPENSATION: u16 = 2;

/// Profile 3: Continuous-Variable Topological Stabilization.
pub const PROFILE_CONTINUOUS_VARIABLE_TOPOLOGICAL_STABILIZATION: u16 = 3;

/// Profile 4: Autonomous Interplanetary Fabric Director.
pub const PROFILE_AUTONOMOUS_INTERPLANETARY_FABRIC_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 288 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMG_GUIDING_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMG_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMG_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMG_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMG_STAGES: u8 = FLAG_HAMG_GUIDING_INITIALIZED
    | FLAG_HAMG_TELEMETRY_RESOLVED
    | FLAG_HAMG_STATE_LATCHED
    | FLAG_HAMG_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 288 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMG_GUIDING_NODES: u32 = 1;
pub const MAX_HAMG_GUIDING_NODES: u32 = 1024;
pub const MIN_HAMG_WAVEFRONT_STREHL_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMG_WAVEFRONT_STREHL_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMG_DISPERSION_PPM: u32 = 1;
pub const MAX_HAMG_DISPERSION_PPM: u32 = 20_000;
pub const MIN_HAMG_APERTURE_DIAMETER_CM: u32 = 10;
pub const MAX_HAMG_APERTURE_DIAMETER_CM: u32 = 2_000;
pub const MIN_HAMG_TURBULENCE_CORRELATION_MS: u32 = 1;
pub const MAX_HAMG_TURBULENCE_CORRELATION_MS: u32 = 1_000;
pub const MIN_HAMG_ACTUATION_BANDWIDTH_KHZ: u32 = 1;
pub const MAX_HAMG_ACTUATION_BANDWIDTH_KHZ: u32 = 500;
pub const MIN_HAMG_CARRIER_WAVELENGTH_NM: u32 = 800;
pub const MAX_HAMG_CARRIER_WAVELENGTH_NM: u32 = 2_200;
pub const MAX_HAMG_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single geometric wavefront guiding node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamgGuidingCalibrationEntry {
    pub node_id: u32,
    pub aperture_diameter_cm: u32,
    pub actuation_bandwidth_khz: u32,
    pub carrier_wavelength_nm: u32,
}

/// Telemetry entry for wavefront Strehl ratio, dispersion, and turbulence correlation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamgDispersionTelemetryEntry {
    pub node_id: u32,
    pub wavefront_strehl_permille: u32,
    pub dispersion_ppm: u32,
    pub turbulence_correlation_ms: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamgDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_wavefront_strehl_permille: u32,
    pub mean_dispersion_ppm: u32,
    pub mean_aperture_diameter_cm: u32,
    pub mean_turbulence_correlation_ms: u32,
    pub mean_actuation_bandwidth_khz: u32,
    pub mean_carrier_wavelength_nm: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub guiding_calibration_merkle_root: [u8; 32],
    pub dispersion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamgDescriptor>() == HAMG_GUIDING_WIRE_LEN);

impl HamgDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMG_GUIDING_WIRE_LEN] {
        let mut out = [0u8; HAMG_GUIDING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_wavefront_strehl_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_dispersion_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_aperture_diameter_cm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_turbulence_correlation_ms.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_actuation_bandwidth_khz.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_carrier_wavelength_nm.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.guiding_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.dispersion_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMG_GUIDING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamgGuidingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMG_GUIDING_MAGIC {
            return Err(HamgGuidingError::MagicMismatch {
                expected: HAMG_GUIDING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMG_GUIDING_VERSION {
            return Err(HamgGuidingError::VersionMismatch {
                expected: HAMG_GUIDING_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_HAMG_STAGES) != FLAG_ALL_HAMG_STAGES {
            return Err(HamgGuidingError::MissingFlags {
                expected: FLAG_ALL_HAMG_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamgGuidingError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMG_GUIDING_NODES..=MAX_HAMG_GUIDING_NODES).contains(&evaluated_nodes_count) {
            return Err(HamgGuidingError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_wavefront_strehl_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMG_WAVEFRONT_STREHL_PERMILLE..=MAX_HAMG_WAVEFRONT_STREHL_PERMILLE)
            .contains(&mean_wavefront_strehl_permille)
        {
            return Err(HamgGuidingError::OutOfBoundsWavefrontStrehl(
                mean_wavefront_strehl_permille,
            ));
        }

        let mean_dispersion_ppm = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMG_DISPERSION_PPM..=MAX_HAMG_DISPERSION_PPM).contains(&mean_dispersion_ppm) {
            return Err(HamgGuidingError::OutOfBoundsDispersion(mean_dispersion_ppm));
        }

        let mean_aperture_diameter_cm =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMG_APERTURE_DIAMETER_CM..=MAX_HAMG_APERTURE_DIAMETER_CM)
            .contains(&mean_aperture_diameter_cm)
        {
            return Err(HamgGuidingError::OutOfBoundsApertureDiameter(
                mean_aperture_diameter_cm,
            ));
        }

        let mean_turbulence_correlation_ms =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMG_TURBULENCE_CORRELATION_MS..=MAX_HAMG_TURBULENCE_CORRELATION_MS)
            .contains(&mean_turbulence_correlation_ms)
        {
            return Err(HamgGuidingError::OutOfBoundsTurbulenceCorrelation(
                mean_turbulence_correlation_ms,
            ));
        }

        let mean_actuation_bandwidth_khz =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMG_ACTUATION_BANDWIDTH_KHZ..=MAX_HAMG_ACTUATION_BANDWIDTH_KHZ)
            .contains(&mean_actuation_bandwidth_khz)
        {
            return Err(HamgGuidingError::OutOfBoundsActuationBandwidth(
                mean_actuation_bandwidth_khz,
            ));
        }

        let mean_carrier_wavelength_nm =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMG_CARRIER_WAVELENGTH_NM..=MAX_HAMG_CARRIER_WAVELENGTH_NM)
            .contains(&mean_carrier_wavelength_nm)
        {
            return Err(HamgGuidingError::OutOfBoundsCarrierWavelength(
                mean_carrier_wavelength_nm,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMG_LATENCY_NS {
            return Err(HamgGuidingError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamgGuidingError::IdenticalEndpoints);
        }

        let mut guiding_calibration_merkle_root = [0u8; 32];
        guiding_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut dispersion_telemetry_digest = [0u8; 32];
        dispersion_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamg_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HamgGuidingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_wavefront_strehl_permille,
            mean_dispersion_ppm,
            mean_aperture_diameter_cm,
            mean_turbulence_correlation_ms,
            mean_actuation_bandwidth_khz,
            mean_carrier_wavelength_nm,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            guiding_calibration_merkle_root,
            dispersion_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hamg_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(DOMAIN_HAMG_GEOMETRIC_DISPERSION_STR.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_hamg_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_hamg_node(id: u32) -> HamgGuidingCalibrationEntry {
    HamgGuidingCalibrationEntry {
        node_id: id,
        aperture_diameter_cm: 50 + (id % 10) * 10,
        actuation_bandwidth_khz: 10 + (id % 5) * 5,
        carrier_wavelength_nm: 1064 + (id % 4) * 100,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamgGuidingError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsWavefrontStrehl(u32),
    OutOfBoundsDispersion(u32),
    OutOfBoundsApertureDiameter(u32),
    OutOfBoundsTurbulenceCorrelation(u32),
    OutOfBoundsActuationBandwidth(u32),
    OutOfBoundsCarrierWavelength(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for HamgGuidingError {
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
            Self::EmptyNodeList => write!(f, "Empty guiding node calibration list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsWavefrontStrehl(s) => {
                write!(f, "Out of bounds wavefront Strehl permille: {s}")
            }
            Self::OutOfBoundsDispersion(d) => write!(f, "Out of bounds dispersion ppm: {d}"),
            Self::OutOfBoundsApertureDiameter(a) => {
                write!(f, "Out of bounds aperture diameter cm: {a}")
            }
            Self::OutOfBoundsTurbulenceCorrelation(t) => {
                write!(f, "Out of bounds turbulence correlation ms: {t}")
            }
            Self::OutOfBoundsActuationBandwidth(b) => {
                write!(f, "Out of bounds actuation bandwidth kHz: {b}")
            }
            Self::OutOfBoundsCarrierWavelength(w) => {
                write!(f, "Out of bounds carrier wavelength nm: {w}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_HAMG_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for HamgGuidingError {}

// ============================================================================
// STAGE 288 MESH ENGINE
// ============================================================================

pub struct HamgGuidingMeshEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub state_flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_wavefront_strehl_permille: u32,
    pub mean_dispersion_ppm: u32,
    pub mean_aperture_diameter_cm: u32,
    pub mean_turbulence_correlation_ms: u32,
    pub mean_actuation_bandwidth_khz: u32,
    pub mean_carrier_wavelength_nm: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub guiding_calibration_merkle_root: [u8; 32],
    pub dispersion_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl HamgGuidingMeshEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            state_flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_wavefront_strehl_permille: 0,
            mean_dispersion_ppm: 0,
            mean_aperture_diameter_cm: 0,
            mean_turbulence_correlation_ms: 0,
            mean_actuation_bandwidth_khz: 0,
            mean_carrier_wavelength_nm: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            guiding_calibration_merkle_root: [0u8; 32],
            dispersion_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn step1_initialize_guiding(
        &mut self,
        profile_id: u16,
        calibration: &[HamgGuidingCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(), HamgGuidingError> {
        self.execution_start_time = Some(Instant::now());

        if target_epoch <= self.current_epoch {
            return Err(HamgGuidingError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        if !(1..=4).contains(&profile_id) {
            return Err(HamgGuidingError::InvalidProfile(profile_id));
        }

        if tx_master == rx_target {
            return Err(HamgGuidingError::IdenticalEndpoints);
        }

        if calibration.is_empty() {
            return Err(HamgGuidingError::EmptyNodeList);
        }

        let node_count = calibration.len() as u32;
        if !(MIN_HAMG_GUIDING_NODES..=MAX_HAMG_GUIDING_NODES).contains(&node_count) {
            return Err(HamgGuidingError::OutOfBoundsEvaluatedNodes(node_count));
        }

        let mut sum_aperture: u64 = 0;
        let mut sum_bandwidth: u64 = 0;
        let mut sum_wavelength: u64 = 0;
        let mut leaf_hashes = Vec::with_capacity(calibration.len());

        for c in calibration {
            if !(MIN_HAMG_APERTURE_DIAMETER_CM..=MAX_HAMG_APERTURE_DIAMETER_CM)
                .contains(&c.aperture_diameter_cm)
            {
                return Err(HamgGuidingError::OutOfBoundsApertureDiameter(
                    c.aperture_diameter_cm,
                ));
            }
            if !(MIN_HAMG_ACTUATION_BANDWIDTH_KHZ..=MAX_HAMG_ACTUATION_BANDWIDTH_KHZ)
                .contains(&c.actuation_bandwidth_khz)
            {
                return Err(HamgGuidingError::OutOfBoundsActuationBandwidth(
                    c.actuation_bandwidth_khz,
                ));
            }
            if !(MIN_HAMG_CARRIER_WAVELENGTH_NM..=MAX_HAMG_CARRIER_WAVELENGTH_NM)
                .contains(&c.carrier_wavelength_nm)
            {
                return Err(HamgGuidingError::OutOfBoundsCarrierWavelength(
                    c.carrier_wavelength_nm,
                ));
            }

            sum_aperture += c.aperture_diameter_cm as u64;
            sum_bandwidth += c.actuation_bandwidth_khz as u64;
            sum_wavelength += c.carrier_wavelength_nm as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&c.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&c.aperture_diameter_cm.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&c.actuation_bandwidth_khz.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&c.carrier_wavelength_nm.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        self.guiding_calibration_merkle_root = compute_hamg_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.current_epoch = target_epoch;
        self.evaluated_nodes_count = node_count;
        self.mean_aperture_diameter_cm = (sum_aperture / node_count as u64) as u32;
        self.mean_actuation_bandwidth_khz = (sum_bandwidth / node_count as u64) as u32;
        self.mean_carrier_wavelength_nm = (sum_wavelength / node_count as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.state_flags |= FLAG_HAMG_GUIDING_INITIALIZED;

        Ok(())
    }

    pub fn step2_resolve_telemetry(
        &mut self,
        telemetry: &[HamgDispersionTelemetryEntry],
    ) -> Result<(), HamgGuidingError> {
        if (self.state_flags & FLAG_HAMG_GUIDING_INITIALIZED) == 0 {
            return Err(HamgGuidingError::LifecycleOrderViolation(
                "Guiding initialization must precede telemetry resolution",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(HamgGuidingError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let mut sum_strehl: u64 = 0;
        let mut sum_dispersion: u64 = 0;
        let mut sum_turb: u64 = 0;
        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for t in telemetry {
            if !(MIN_HAMG_WAVEFRONT_STREHL_PERMILLE..=MAX_HAMG_WAVEFRONT_STREHL_PERMILLE)
                .contains(&t.wavefront_strehl_permille)
            {
                return Err(HamgGuidingError::OutOfBoundsWavefrontStrehl(
                    t.wavefront_strehl_permille,
                ));
            }
            if !(MIN_HAMG_DISPERSION_PPM..=MAX_HAMG_DISPERSION_PPM).contains(&t.dispersion_ppm) {
                return Err(HamgGuidingError::OutOfBoundsDispersion(t.dispersion_ppm));
            }
            if !(MIN_HAMG_TURBULENCE_CORRELATION_MS..=MAX_HAMG_TURBULENCE_CORRELATION_MS)
                .contains(&t.turbulence_correlation_ms)
            {
                return Err(HamgGuidingError::OutOfBoundsTurbulenceCorrelation(
                    t.turbulence_correlation_ms,
                ));
            }

            sum_strehl += t.wavefront_strehl_permille as u64;
            sum_dispersion += t.dispersion_ppm as u64;
            sum_turb += t.turbulence_correlation_ms as u64;

            telem_bytes.extend_from_slice(&t.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&t.wavefront_strehl_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&t.dispersion_ppm.to_le_bytes());
            telem_bytes.extend_from_slice(&t.turbulence_correlation_ms.to_le_bytes());
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_wavefront_strehl_permille = (sum_strehl / count) as u32;
        self.mean_dispersion_ppm = (sum_dispersion / count) as u32;
        self.mean_turbulence_correlation_ms = (sum_turb / count) as u32;
        self.dispersion_telemetry_digest = blake3_hash(&telem_bytes);
        self.state_flags |= FLAG_HAMG_TELEMETRY_RESOLVED;

        Ok(())
    }

    pub fn step3_latch_post_state_and_seal(
        &mut self,
    ) -> Result<([u8; 32], HamgDescriptor), HamgGuidingError> {
        if (self.state_flags & FLAG_HAMG_TELEMETRY_RESOLVED) == 0 {
            return Err(HamgGuidingError::LifecycleOrderViolation(
                "Telemetry resolution must precede state latching",
            ));
        }

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.guiding_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.dispersion_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        self.latched_post_state_root = blake3_hash(&post_state_buf);

        self.state_flags |= FLAG_HAMG_STATE_LATCHED;
        self.state_flags |= FLAG_HAMG_DESCRIPTOR_SEALED;

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);

        if elapsed_ns > MAX_HAMG_LATENCY_NS {
            return Err(HamgGuidingError::ExecutionLatencyBudgetExceeded(elapsed_ns));
        }

        let mut desc = HamgDescriptor {
            magic: HAMG_GUIDING_MAGIC,
            version: HAMG_GUIDING_VERSION,
            flags: self.state_flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_wavefront_strehl_permille: self.mean_wavefront_strehl_permille,
            mean_dispersion_ppm: self.mean_dispersion_ppm,
            mean_aperture_diameter_cm: self.mean_aperture_diameter_cm,
            mean_turbulence_correlation_ms: self.mean_turbulence_correlation_ms,
            mean_actuation_bandwidth_khz: self.mean_actuation_bandwidth_khz,
            mean_carrier_wavelength_nm: self.mean_carrier_wavelength_nm,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            guiding_calibration_merkle_root: self.guiding_calibration_merkle_root,
            dispersion_telemetry_digest: self.dispersion_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamg_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hamg_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamgGuidingCalibrationEntry],
        telemetry: &[HamgDispersionTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamgDescriptor, [u8; HAMG_GUIDING_WIRE_LEN]), HamgGuidingError> {
        let t0 = Instant::now();
        self.step1_initialize_guiding(profile_id, calibration, tx_master, rx_target, target_epoch)?;
        self.step2_resolve_telemetry(telemetry)?;
        let (_state, mut desc) = self.step3_latch_post_state_and_seal()?;

        let execution_latency_ns = t0.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_HAMG_LATENCY_NS {
            return Err(HamgGuidingError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamg_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 288 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage288_hamg_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamgGuidingMeshEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamg_node(1),
            make_test_hamg_node(2),
            make_test_hamg_node(3),
        ];

        let telemetry = vec![
            HamgDispersionTelemetryEntry {
                node_id: 1,
                wavefront_strehl_permille: 950,
                dispersion_ppm: 50,
                turbulence_correlation_ms: 10,
            },
            HamgDispersionTelemetryEntry {
                node_id: 2,
                wavefront_strehl_permille: 960,
                dispersion_ppm: 40,
                turbulence_correlation_ms: 15,
            },
            HamgDispersionTelemetryEntry {
                node_id: 3,
                wavefront_strehl_permille: 940,
                dispersion_ppm: 60,
                turbulence_correlation_ms: 12,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hamg_lifecycle(
                PROFILE_GEOMETRIC_WAVEFRONT_GUIDING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), HAMG_GUIDING_WIRE_LEN);
        let decoded = HamgDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage288_hamg_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamgGuidingMeshEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamg_node(1)];
        let telemetry = vec![HamgDispersionTelemetryEntry {
            node_id: 1,
            wavefront_strehl_permille: 960,
            dispersion_ppm: 35,
            turbulence_correlation_ms: 20,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_hamg_lifecycle(
                PROFILE_RELATIVISTIC_DISPERSION_COMPENSATION,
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
                HamgDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage288_hamg_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                blake3_hash(&b)
            })
            .collect();
        let root = compute_hamg_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_hamg_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
