#![forbid(unsafe_code)]

//! Stage 296: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Atmospheric Turbulence Scintillation Mitigation & Phase-Screen Compensation Fabric (HAMK)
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
//! - ADR-527: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Atmospheric Turbulence Scintillation Mitigation & Phase-Screen Compensation Fabric (Stage 296)
//!
//! Conformance: CONF-278 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 296 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'K' (0x48, 0x41, 0x4D, 0x4B).
pub const HAMK_SCINTILLATION_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x4B];

/// Canonical wire length: strictly 240 bytes.
pub const HAMK_SCINTILLATION_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMK_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMK_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMK-SCINTILLATION-COMPENSATION-V1";
pub const DOMAIN_HAMK_SCINTILLATION_COMPENSATION_STR: &str = HAMK_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 296 PROFILES
// ============================================================================

/// Profile 1: Atmospheric Scintillation Mitigation Routine.
pub const PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION: u16 = 1;

/// Profile 2: Anisoplanatic Phase Screen Matrix Correction Routine.
pub const PROFILE_ANISOPLANATIC_PHASE_SCREEN_CORRECTION: u16 = 2;

/// Profile 3: Multi-Aperture Diversity Combining Routine.
pub const PROFILE_MULTI_APERTURE_DIVERSITY_COMBINING: u16 = 3;

/// Profile 4: Interplanetary Deep-Space Downlink Heterodyne Receiver Fabric.
pub const PROFILE_INTERPLANETARY_DEEP_SPACE_DOWNLINK: u16 = 4;

// ============================================================================
// STAGE 296 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMK_SCINTILLATION_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMK_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMK_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMK_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMK_STAGES: u8 = FLAG_HAMK_SCINTILLATION_INITIALIZED
    | FLAG_HAMK_TELEMETRY_RESOLVED
    | FLAG_HAMK_STATE_LATCHED
    | FLAG_HAMK_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 296 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMK_NODES: u32 = 1;
pub const MAX_HAMK_NODES: u32 = 1024;
pub const MIN_HAMK_SCINTILLATION_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMK_SCINTILLATION_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMK_SCINTILLATION_SUPPRESSION_DB: u32 = 10; // 10 dB
pub const MAX_HAMK_SCINTILLATION_SUPPRESSION_DB: u32 = 60; // 60 dB
pub const MIN_HAMK_R0_FRIED_PARAMETER_CM: u32 = 1;
pub const MAX_HAMK_R0_FRIED_PARAMETER_CM: u32 = 200;
pub const MIN_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM: u32 = 800;
pub const MAX_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM: u32 = 2200;
pub const MIN_HAMK_ZENITH_ANGLE_MRAD: u32 = 0;
pub const MAX_HAMK_ZENITH_ANGLE_MRAD: u32 = 1571; // ~90 deg
pub const MIN_HAMK_HETERODYNE_SNR_MARGIN_DB: u32 = 1;
pub const MAX_HAMK_HETERODYNE_SNR_MARGIN_DB: u32 = 50;
pub const MAX_HAMK_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for atmospheric turbulence / Fried parameter profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamkScintillationCalibrationEntry {
    pub node_id: u32,
    pub r0_fried_parameter_cm: u32,
    pub optical_carrier_wavelength_nm: u32,
    pub zenith_angle_mrad: u32,
}

/// Telemetry entry for scintillation mitigation, suppression, and heterodyne SNR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamkPhaseScreenTelemetryEntry {
    pub node_id: u32,
    pub scintillation_fidelity_permille: u32,
    pub scintillation_suppression_db: u32,
    pub heterodyne_snr_margin_db: u32,
}

pub type HamkCalibrationEntry = HamkScintillationCalibrationEntry;
pub type HamkTelemetryEntry = HamkPhaseScreenTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamkDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_scintillation_fidelity_permille: u32,
    pub mean_scintillation_suppression_db: u32,
    pub mean_r0_fried_parameter_cm: u32,
    pub mean_optical_carrier_wavelength_nm: u32,
    pub mean_zenith_angle_mrad: u32,
    pub mean_heterodyne_snr_margin_db: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub scintillation_calibration_merkle_root: [u8; 32],
    pub phase_screen_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamkDescriptor>() == HAMK_SCINTILLATION_WIRE_LEN);

impl HamkDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMK_SCINTILLATION_WIRE_LEN] {
        let mut out = [0u8; HAMK_SCINTILLATION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_scintillation_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_scintillation_suppression_db.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_r0_fried_parameter_cm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_optical_carrier_wavelength_nm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_zenith_angle_mrad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_heterodyne_snr_margin_db.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.scintillation_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.phase_screen_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMK_SCINTILLATION_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamkScintillationError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMK_SCINTILLATION_MAGIC {
            return Err(HamkScintillationError::MagicMismatch {
                expected: HAMK_SCINTILLATION_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMK_WIRE_VERSION {
            return Err(HamkScintillationError::VersionMismatch {
                expected: HAMK_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_HAMK_STAGES) != FLAG_ALL_HAMK_STAGES {
            return Err(HamkScintillationError::MissingFlags {
                expected: FLAG_ALL_HAMK_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamkScintillationError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMK_NODES..=MAX_HAMK_NODES).contains(&evaluated_nodes_count) {
            return Err(HamkScintillationError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_scintillation_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMK_SCINTILLATION_FIDELITY_PERMILLE..=MAX_HAMK_SCINTILLATION_FIDELITY_PERMILLE)
            .contains(&mean_scintillation_fidelity_permille)
        {
            return Err(HamkScintillationError::OutOfBoundsScintillationFidelity(
                mean_scintillation_fidelity_permille,
            ));
        }

        let mean_scintillation_suppression_db =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMK_SCINTILLATION_SUPPRESSION_DB..=MAX_HAMK_SCINTILLATION_SUPPRESSION_DB)
            .contains(&mean_scintillation_suppression_db)
        {
            return Err(HamkScintillationError::OutOfBoundsScintillationSuppression(
                mean_scintillation_suppression_db,
            ));
        }

        let mean_r0_fried_parameter_cm =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMK_R0_FRIED_PARAMETER_CM..=MAX_HAMK_R0_FRIED_PARAMETER_CM)
            .contains(&mean_r0_fried_parameter_cm)
        {
            return Err(HamkScintillationError::OutOfBoundsFriedParameter(
                mean_r0_fried_parameter_cm,
            ));
        }

        let mean_optical_carrier_wavelength_nm =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM..=MAX_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM)
            .contains(&mean_optical_carrier_wavelength_nm)
        {
            return Err(HamkScintillationError::OutOfBoundsWavelength(
                mean_optical_carrier_wavelength_nm,
            ));
        }

        let mean_zenith_angle_mrad = u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMK_ZENITH_ANGLE_MRAD..=MAX_HAMK_ZENITH_ANGLE_MRAD)
            .contains(&mean_zenith_angle_mrad)
        {
            return Err(HamkScintillationError::OutOfBoundsZenithAngle(
                mean_zenith_angle_mrad,
            ));
        }

        let mean_heterodyne_snr_margin_db =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMK_HETERODYNE_SNR_MARGIN_DB..=MAX_HAMK_HETERODYNE_SNR_MARGIN_DB)
            .contains(&mean_heterodyne_snr_margin_db)
        {
            return Err(HamkScintillationError::OutOfBoundsHeterodyneSnr(
                mean_heterodyne_snr_margin_db,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMK_LATENCY_NS {
            return Err(HamkScintillationError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamkScintillationError::IdenticalEndpoints);
        }

        let mut scintillation_calibration_merkle_root = [0u8; 32];
        scintillation_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut phase_screen_telemetry_digest = [0u8; 32];
        phase_screen_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamk_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HamkScintillationError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_scintillation_fidelity_permille,
            mean_scintillation_suppression_db,
            mean_r0_fried_parameter_cm,
            mean_optical_carrier_wavelength_nm,
            mean_zenith_angle_mrad,
            mean_heterodyne_snr_margin_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            scintillation_calibration_merkle_root,
            phase_screen_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamkScintillationError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsScintillationFidelity(u32),
    OutOfBoundsScintillationSuppression(u32),
    OutOfBoundsFriedParameter(u32),
    OutOfBoundsWavelength(u32),
    OutOfBoundsZenithAngle(u32),
    OutOfBoundsHeterodyneSnr(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for HamkScintillationError {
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
            Self::EmptyNodeList => write!(f, "Empty scintillation calibration node list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsScintillationFidelity(sf) => {
                write!(f, "Out of bounds scintillation fidelity permille: {sf}")
            }
            Self::OutOfBoundsScintillationSuppression(ss) => {
                write!(f, "Out of bounds scintillation suppression dB: {ss}")
            }
            Self::OutOfBoundsFriedParameter(r0) => {
                write!(f, "Out of bounds r0 Fried parameter cm: {r0}")
            }
            Self::OutOfBoundsWavelength(w) => {
                write!(f, "Out of bounds optical carrier wavelength nm: {w}")
            }
            Self::OutOfBoundsZenithAngle(za) => {
                write!(f, "Out of bounds zenith angle mrad: {za}")
            }
            Self::OutOfBoundsHeterodyneSnr(snr) => {
                write!(f, "Out of bounds heterodyne SNR margin dB: {snr}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency budget exceeded: {lat} ns > {MAX_HAMK_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(step) => {
                write!(f, "Lifecycle ordering violation at step: {step}")
            }
        }
    }
}

impl std::error::Error for HamkScintillationError {}

// ============================================================================
// CRYPTOGRAPHIC HELPER FUNCTIONS
// ============================================================================

/// Computes a binary Merkle tree root over calibration nodes using .div_ceil(2) pairwise hashing.
pub fn compute_hamk_merkle_root(entries: &[HamkScintillationCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }

    let mut current_level: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.node_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.r0_fried_parameter_cm.to_le_bytes());
            buf[8..12].copy_from_slice(&e.optical_carrier_wavelength_nm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.zenith_angle_mrad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_level.len() > 1 {
        let parent_count = current_level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(parent_count);

        for chunk in current_level.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&combined));
            } else {
                next_level.push(chunk[0]);
            }
        }

        current_level = next_level;
    }

    current_level[0]
}

/// Computes keyed BLAKE3 MAC over bytes `0..208` under domain separation context.
pub fn compute_hamk_mac(data: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(HAMK_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(HAMK_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(key, &payload)
}

// ============================================================================
// ENGINE IMPLEMENTATION
// ============================================================================

pub struct HamkScintillationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_scintillation_fidelity_permille: u32,
    pub mean_scintillation_suppression_db: u32,
    pub mean_r0_fried_parameter_cm: u32,
    pub mean_optical_carrier_wavelength_nm: u32,
    pub mean_zenith_angle_mrad: u32,
    pub mean_heterodyne_snr_margin_db: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub scintillation_calibration_merkle_root: [u8; 32],
    pub phase_screen_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamkScintillationEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_scintillation_fidelity_permille: 0,
            mean_scintillation_suppression_db: 0,
            mean_r0_fried_parameter_cm: 0,
            mean_optical_carrier_wavelength_nm: 0,
            mean_zenith_angle_mrad: 0,
            mean_heterodyne_snr_margin_db: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            scintillation_calibration_merkle_root: [0u8; 32],
            phase_screen_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize scintillation mesh and derive calibration Merkle root.
    pub fn initialize_scintillation_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamkScintillationCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamkScintillationError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HamkScintillationError::InvalidProfile(profile_id));
        }

        if calibration.is_empty() {
            return Err(HamkScintillationError::EmptyNodeList);
        }

        let n = calibration.len() as u32;
        if !(MIN_HAMK_NODES..=MAX_HAMK_NODES).contains(&n) {
            return Err(HamkScintillationError::OutOfBoundsEvaluatedNodes(n));
        }

        if tx_master == rx_target {
            return Err(HamkScintillationError::IdenticalEndpoints);
        }

        let mut sum_r0: u64 = 0;
        let mut sum_wl: u64 = 0;
        let mut sum_za: u64 = 0;

        for entry in calibration {
            if !(MIN_HAMK_R0_FRIED_PARAMETER_CM..=MAX_HAMK_R0_FRIED_PARAMETER_CM)
                .contains(&entry.r0_fried_parameter_cm)
            {
                return Err(HamkScintillationError::OutOfBoundsFriedParameter(
                    entry.r0_fried_parameter_cm,
                ));
            }
            if !(MIN_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM..=MAX_HAMK_OPTICAL_CARRIER_WAVELENGTH_NM)
                .contains(&entry.optical_carrier_wavelength_nm)
            {
                return Err(HamkScintillationError::OutOfBoundsWavelength(
                    entry.optical_carrier_wavelength_nm,
                ));
            }
            if !(MIN_HAMK_ZENITH_ANGLE_MRAD..=MAX_HAMK_ZENITH_ANGLE_MRAD)
                .contains(&entry.zenith_angle_mrad)
            {
                return Err(HamkScintillationError::OutOfBoundsZenithAngle(
                    entry.zenith_angle_mrad,
                ));
            }

            sum_r0 += entry.r0_fried_parameter_cm as u64;
            sum_wl += entry.optical_carrier_wavelength_nm as u64;
            sum_za += entry.zenith_angle_mrad as u64;
        }

        self.profile_id = profile_id;
        self.evaluated_nodes_count = n;
        self.mean_r0_fried_parameter_cm = (sum_r0 / n as u64) as u32;
        self.mean_optical_carrier_wavelength_nm = (sum_wl / n as u64) as u32;
        self.mean_zenith_angle_mrad = (sum_za / n as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let root = compute_hamk_merkle_root(calibration);
        self.scintillation_calibration_merkle_root = root;
        self.flags |= FLAG_HAMK_SCINTILLATION_INITIALIZED;

        Ok(root)
    }

    /// Step 2: Record phase-screen telemetry and derive state digest.
    pub fn record_phase_screen_telemetry(
        &mut self,
        telemetry: &[HamkPhaseScreenTelemetryEntry],
    ) -> Result<[u8; 32], HamkScintillationError> {
        if (self.flags & FLAG_HAMK_SCINTILLATION_INITIALIZED) == 0 {
            return Err(HamkScintillationError::LifecycleOrderViolation(
                "Must initialize scintillation mesh before recording telemetry",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(HamkScintillationError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let n = telemetry.len() as u64;
        let mut sum_fidelity: u64 = 0;
        let mut sum_suppression: u64 = 0;
        let mut sum_snr: u64 = 0;

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for entry in telemetry {
            if !(MIN_HAMK_SCINTILLATION_FIDELITY_PERMILLE
                ..=MAX_HAMK_SCINTILLATION_FIDELITY_PERMILLE)
                .contains(&entry.scintillation_fidelity_permille)
            {
                return Err(HamkScintillationError::OutOfBoundsScintillationFidelity(
                    entry.scintillation_fidelity_permille,
                ));
            }
            if !(MIN_HAMK_SCINTILLATION_SUPPRESSION_DB..=MAX_HAMK_SCINTILLATION_SUPPRESSION_DB)
                .contains(&entry.scintillation_suppression_db)
            {
                return Err(HamkScintillationError::OutOfBoundsScintillationSuppression(
                    entry.scintillation_suppression_db,
                ));
            }
            if !(MIN_HAMK_HETERODYNE_SNR_MARGIN_DB..=MAX_HAMK_HETERODYNE_SNR_MARGIN_DB)
                .contains(&entry.heterodyne_snr_margin_db)
            {
                return Err(HamkScintillationError::OutOfBoundsHeterodyneSnr(
                    entry.heterodyne_snr_margin_db,
                ));
            }

            sum_fidelity += entry.scintillation_fidelity_permille as u64;
            sum_suppression += entry.scintillation_suppression_db as u64;
            sum_snr += entry.heterodyne_snr_margin_db as u64;

            telem_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.scintillation_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.scintillation_suppression_db.to_le_bytes());
            telem_bytes.extend_from_slice(&entry.heterodyne_snr_margin_db.to_le_bytes());
        }

        self.mean_scintillation_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_scintillation_suppression_db = (sum_suppression / n) as u32;
        self.mean_heterodyne_snr_margin_db = (sum_snr / n) as u32;

        let digest = blake3_hash(&telem_bytes);
        self.phase_screen_telemetry_digest = digest;
        self.flags |= FLAG_HAMK_TELEMETRY_RESOLVED;

        Ok(digest)
    }

    /// Step 3: Latch post-state root and enforce strictly monotonic epoch progression.
    pub fn latch_scintillation_state(
        &mut self,
        new_epoch: u32,
    ) -> Result<[u8; 32], HamkScintillationError> {
        if (self.flags & FLAG_HAMK_TELEMETRY_RESOLVED) == 0 {
            return Err(HamkScintillationError::LifecycleOrderViolation(
                "Must resolve telemetry before latching scintillation state",
            ));
        }

        if new_epoch <= self.current_epoch {
            return Err(HamkScintillationError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: new_epoch,
            });
        }

        let mut latch_preimage = [0u8; 72];
        latch_preimage[0..32].copy_from_slice(&self.scintillation_calibration_merkle_root);
        latch_preimage[32..64].copy_from_slice(&self.phase_screen_telemetry_digest);
        latch_preimage[64..68].copy_from_slice(&new_epoch.to_le_bytes());
        latch_preimage[68..70].copy_from_slice(&self.profile_id.to_le_bytes());
        latch_preimage[70..72].copy_from_slice(&[0x48, 0x41]);

        let state_root = blake3_hash(&latch_preimage);
        self.latched_post_state_root = state_root;
        self.current_epoch = new_epoch;
        self.flags |= FLAG_HAMK_STATE_LATCHED;

        Ok(state_root)
    }

    /// Complete automated 3-step lifecycle execution.
    pub fn execute_full_hamk_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamkScintillationCalibrationEntry],
        telemetry: &[HamkPhaseScreenTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        new_epoch: u32,
    ) -> Result<(HamkDescriptor, [u8; HAMK_SCINTILLATION_WIRE_LEN]), HamkScintillationError> {
        let t0 = Instant::now();

        self.initialize_scintillation_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_phase_screen_telemetry(telemetry)?;
        self.latch_scintillation_state(new_epoch)?;

        self.flags |= FLAG_HAMK_DESCRIPTOR_SEALED;

        let elapsed_ns = t0.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed_ns == 0 { 1 } else { elapsed_ns };

        if execution_latency_ns > MAX_HAMK_LATENCY_NS {
            return Err(HamkScintillationError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut desc = HamkDescriptor {
            magic: HAMK_SCINTILLATION_MAGIC,
            version: HAMK_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_scintillation_fidelity_permille: self.mean_scintillation_fidelity_permille,
            mean_scintillation_suppression_db: self.mean_scintillation_suppression_db,
            mean_r0_fried_parameter_cm: self.mean_r0_fried_parameter_cm,
            mean_optical_carrier_wavelength_nm: self.mean_optical_carrier_wavelength_nm,
            mean_zenith_angle_mrad: self.mean_zenith_angle_mrad,
            mean_heterodyne_snr_margin_db: self.mean_heterodyne_snr_margin_db,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            scintillation_calibration_merkle_root: self.scintillation_calibration_merkle_root,
            phase_screen_telemetry_digest: self.phase_screen_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned_bytes = desc.to_wire_bytes();
        let mac = compute_hamk_mac(&unsigned_bytes[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }
}

// ============================================================================
// TEST HELPER
// ============================================================================

pub fn make_test_hamk_node(id: u32) -> HamkScintillationCalibrationEntry {
    HamkScintillationCalibrationEntry {
        node_id: id,
        r0_fried_parameter_cm: 10 + (id % 40),
        optical_carrier_wavelength_nm: 1064 + (id % 10) * 50,
        zenith_angle_mrad: 200 + (id % 20) * 30,
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage296_hamk_full_lifecycle_success() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = HamkScintillationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamk_node(1),
            make_test_hamk_node(2),
            make_test_hamk_node(3),
            make_test_hamk_node(4),
        ];

        let telemetry = vec![
            HamkPhaseScreenTelemetryEntry {
                node_id: 1,
                scintillation_fidelity_permille: 950,
                scintillation_suppression_db: 30,
                heterodyne_snr_margin_db: 20,
            },
            HamkPhaseScreenTelemetryEntry {
                node_id: 2,
                scintillation_fidelity_permille: 960,
                scintillation_suppression_db: 35,
                heterodyne_snr_margin_db: 25,
            },
            HamkPhaseScreenTelemetryEntry {
                node_id: 3,
                scintillation_fidelity_permille: 940,
                scintillation_suppression_db: 28,
                heterodyne_snr_margin_db: 18,
            },
            HamkPhaseScreenTelemetryEntry {
                node_id: 4,
                scintillation_fidelity_permille: 970,
                scintillation_suppression_db: 40,
                heterodyne_snr_margin_db: 22,
            },
        ];

        let (desc, wire) = engine
            .execute_full_hamk_lifecycle(
                PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Stage 296 HAMK lifecycle execution failed");

        assert_eq!(wire.len(), HAMK_SCINTILLATION_WIRE_LEN);
        assert_eq!(desc.magic, HAMK_SCINTILLATION_MAGIC);
        assert_eq!(desc.version, HAMK_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAMK_STAGES);
        assert_eq!(
            desc.profile_id,
            PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION
        );
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 4);
        assert!(desc.mean_scintillation_fidelity_permille >= 900);
        assert!(desc.mean_scintillation_suppression_db >= 10);
        assert!(desc.execution_latency_ns <= MAX_HAMK_LATENCY_NS);

        let decoded = HamkDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding HAMK descriptor from wire failed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage296_hamk_epoch_regression_and_endpoint_collision() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];

        let mut engine = HamkScintillationEngine::new(5).with_auth_key(auth_key);

        let calib = vec![make_test_hamk_node(1)];
        let telem = vec![HamkPhaseScreenTelemetryEntry {
            node_id: 1,
            scintillation_fidelity_permille: 950,
            scintillation_suppression_db: 30,
            heterodyne_snr_margin_db: 20,
        }];

        // Epoch regression test
        let res = engine.execute_full_hamk_lifecycle(
            PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
            &calib,
            &telem,
            &tx,
            &[0x22u8; 32],
            5, // Same as initial epoch -> must fail
        );
        assert!(matches!(
            res,
            Err(HamkScintillationError::NonMonotonicEpoch { .. })
        ));

        // Endpoint collision test
        let res_col = engine.execute_full_hamk_lifecycle(
            PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
            &calib,
            &telem,
            &tx,
            &tx, // tx == rx -> must fail
            6,
        );
        assert!(matches!(
            res_col,
            Err(HamkScintillationError::IdenticalEndpoints)
        ));
    }

    #[test]
    fn test_stage296_hamk_16_point_adversarial_tamper_matrix() {
        let auth_key = [0x5Au8; 32];
        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        let mut engine = HamkScintillationEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamk_node(1), make_test_hamk_node(2)];
        let telemetry = vec![
            HamkPhaseScreenTelemetryEntry {
                node_id: 1,
                scintillation_fidelity_permille: 950,
                scintillation_suppression_db: 30,
                heterodyne_snr_margin_db: 20,
            },
            HamkPhaseScreenTelemetryEntry {
                node_id: 2,
                scintillation_fidelity_permille: 960,
                scintillation_suppression_db: 35,
                heterodyne_snr_margin_db: 25,
            },
        ];

        let (_desc, wire) = engine
            .execute_full_hamk_lifecycle(
                PROFILE_ATMOSPHERIC_SCINTILLATION_MITIGATION,
                &calibration,
                &telemetry,
                &tx,
                &rx,
                1,
            )
            .expect("Lifecycle execution failed");

        let tamper_offsets = [0, 4, 5, 6, 8, 12, 16, 20, 24, 28, 32, 36, 40, 48, 80, 208];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x5A;
            let res = HamkDescriptor::from_wire_bytes(&tampered, &auth_key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail verification"
            );
        }
    }
}
