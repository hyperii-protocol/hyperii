#![forbid(unsafe_code)]

//! Stage 292: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Orbital Ephemeris Carrier Multiplexing & Relativistic Time-Transfer Mesh Fabric (HAMI)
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
//! - ADR-523: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Orbital Ephemeris Carrier Multiplexing & Relativistic Time-Transfer Mesh Fabric (Stage 292)
//!
//! Conformance: CONF-274 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 292 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'I' (0x48, 0x41, 0x4D, 0x49).
pub const HAMI_TIME_TRANSFER_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x49];

/// Canonical wire length: strictly 240 bytes.
pub const HAMI_TIME_TRANSFER_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMI_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMI_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMI-EPHEMERIS-CARRIER-TIME-TRANSFER-V1";
pub const DOMAIN_HAMI_EPHEMERIS_CARRIER_TIME_TRANSFER_STR: &str = HAMI_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 292 PROFILES
// ============================================================================

/// Profile 1: Ephemeris Carrier Multiplexing Routine.
pub const PROFILE_EPHEMERIS_CARRIER_MULTIPLEXING: u16 = 1;

/// Profile 2: Relativistic Time-Transfer Routine.
pub const PROFILE_RELATIVISTIC_TIME_TRANSFER: u16 = 2;

/// Profile 3: Deep-Space Time Sync Mesh.
pub const PROFILE_DEEP_SPACE_TIME_SYNC_MESH: u16 = 3;

/// Profile 4: Autonomous Interplanetary Clock Director.
pub const PROFILE_AUTONOMOUS_INTERPLANETARY_CLOCK_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 292 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMI_SYNC_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMI_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMI_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMI_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMI_STAGES: u8 = FLAG_HAMI_SYNC_INITIALIZED
    | FLAG_HAMI_TELEMETRY_RESOLVED
    | FLAG_HAMI_STATE_LATCHED
    | FLAG_HAMI_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 292 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMI_SYNC_NODES: u32 = 1;
pub const MAX_HAMI_SYNC_NODES: u32 = 1024;
pub const MIN_HAMI_SYNC_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMI_SYNC_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMI_TIME_ACCURACY_PICOSECONDS: u32 = 1; // 1 ps
pub const MAX_HAMI_TIME_ACCURACY_PICOSECONDS: u32 = 50_000; // 50 ns
pub const MIN_HAMI_ORBITAL_SLANT_RANGE_KM: u32 = 200; // 200 km
pub const MAX_HAMI_ORBITAL_SLANT_RANGE_KM: u32 = 400_000_000; // 400M km
pub const MIN_HAMI_OPTICAL_CARRIER_FREQ_THZ: u32 = 100; // 100 THz
pub const MAX_HAMI_OPTICAL_CARRIER_FREQ_THZ: u32 = 400; // 400 THz
pub const MIN_HAMI_DOPPLER_COMPENSATION_PPM: u32 = 1; // 1 ppm
pub const MAX_HAMI_DOPPLER_COMPENSATION_PPM: u32 = 50_000; // 50,000 ppm
pub const MIN_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS: u32 = 1; // 1 fs
pub const MAX_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS: u32 = 5_000; // 5,000 fs
pub const MAX_HAMI_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single orbital ephemeris carrier time-transfer node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamiEphemerisCalibrationEntry {
    pub node_id: u32,
    pub orbital_slant_range_km: u32,
    pub optical_carrier_freq_thz: u32,
    pub doppler_compensation_ppm: u32,
}

/// Telemetry entry for sync fidelity, time accuracy, and relativistic jitter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamiTimeTransferTelemetryEntry {
    pub node_id: u32,
    pub sync_fidelity_permille: u32,
    pub time_accuracy_picoseconds: u32,
    pub relativistic_jitter_femtoseconds: u32,
}

pub type HamiCalibrationEntry = HamiEphemerisCalibrationEntry;
pub type HamiTelemetryEntry = HamiTimeTransferTelemetryEntry;

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamiDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_sync_fidelity_permille: u32,
    pub mean_time_accuracy_picoseconds: u32,
    pub mean_orbital_slant_range_km: u32,
    pub mean_optical_carrier_freq_thz: u32,
    pub mean_doppler_compensation_ppm: u32,
    pub mean_relativistic_jitter_femtoseconds: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub time_transfer_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamiDescriptor>() == HAMI_TIME_TRANSFER_WIRE_LEN);

impl HamiDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMI_TIME_TRANSFER_WIRE_LEN] {
        let mut out = [0u8; HAMI_TIME_TRANSFER_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_sync_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_time_accuracy_picoseconds.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_orbital_slant_range_km.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_optical_carrier_freq_thz.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_doppler_compensation_ppm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_relativistic_jitter_femtoseconds.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.time_transfer_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMI_TIME_TRANSFER_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamiTimeTransferError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMI_TIME_TRANSFER_MAGIC {
            return Err(HamiTimeTransferError::MagicMismatch {
                expected: HAMI_TIME_TRANSFER_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMI_WIRE_VERSION {
            return Err(HamiTimeTransferError::VersionMismatch {
                expected: HAMI_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_HAMI_STAGES) != FLAG_ALL_HAMI_STAGES {
            return Err(HamiTimeTransferError::MissingFlags {
                expected: FLAG_ALL_HAMI_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamiTimeTransferError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMI_SYNC_NODES..=MAX_HAMI_SYNC_NODES).contains(&evaluated_nodes_count) {
            return Err(HamiTimeTransferError::OutOfBoundsEvaluatedNodes(
                evaluated_nodes_count,
            ));
        }

        let mean_sync_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMI_SYNC_FIDELITY_PERMILLE..=MAX_HAMI_SYNC_FIDELITY_PERMILLE)
            .contains(&mean_sync_fidelity_permille)
        {
            return Err(HamiTimeTransferError::OutOfBoundsSyncFidelity(
                mean_sync_fidelity_permille,
            ));
        }

        let mean_time_accuracy_picoseconds =
            u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMI_TIME_ACCURACY_PICOSECONDS..=MAX_HAMI_TIME_ACCURACY_PICOSECONDS)
            .contains(&mean_time_accuracy_picoseconds)
        {
            return Err(HamiTimeTransferError::OutOfBoundsTimeAccuracy(
                mean_time_accuracy_picoseconds,
            ));
        }

        let mean_orbital_slant_range_km =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMI_ORBITAL_SLANT_RANGE_KM..=MAX_HAMI_ORBITAL_SLANT_RANGE_KM)
            .contains(&mean_orbital_slant_range_km)
        {
            return Err(HamiTimeTransferError::OutOfBoundsOrbitalSlantRange(
                mean_orbital_slant_range_km,
            ));
        }

        let mean_optical_carrier_freq_thz =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMI_OPTICAL_CARRIER_FREQ_THZ..=MAX_HAMI_OPTICAL_CARRIER_FREQ_THZ)
            .contains(&mean_optical_carrier_freq_thz)
        {
            return Err(HamiTimeTransferError::OutOfBoundsOpticalCarrierFreq(
                mean_optical_carrier_freq_thz,
            ));
        }

        let mean_doppler_compensation_ppm =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMI_DOPPLER_COMPENSATION_PPM..=MAX_HAMI_DOPPLER_COMPENSATION_PPM)
            .contains(&mean_doppler_compensation_ppm)
        {
            return Err(HamiTimeTransferError::OutOfBoundsDopplerCompensation(
                mean_doppler_compensation_ppm,
            ));
        }

        let mean_relativistic_jitter_femtoseconds =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS..=MAX_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS)
            .contains(&mean_relativistic_jitter_femtoseconds)
        {
            return Err(HamiTimeTransferError::OutOfBoundsRelativisticJitter(
                mean_relativistic_jitter_femtoseconds,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMI_LATENCY_NS {
            return Err(HamiTimeTransferError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamiTimeTransferError::IdenticalEndpoints);
        }

        let mut ephemeris_calibration_merkle_root = [0u8; 32];
        ephemeris_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut time_transfer_telemetry_digest = [0u8; 32];
        time_transfer_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hami_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HamiTimeTransferError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_sync_fidelity_permille,
            mean_time_accuracy_picoseconds,
            mean_orbital_slant_range_km,
            mean_optical_carrier_freq_thz,
            mean_doppler_compensation_ppm,
            mean_relativistic_jitter_femtoseconds,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ephemeris_calibration_merkle_root,
            time_transfer_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hami_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(HAMI_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_hami_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_hami_node(id: u32) -> HamiEphemerisCalibrationEntry {
    HamiEphemerisCalibrationEntry {
        node_id: id,
        orbital_slant_range_km: 500 + (id % 50) * 100,
        optical_carrier_freq_thz: 150 + (id % 20) * 10,
        doppler_compensation_ppm: 50 + (id % 30) * 5,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamiTimeTransferError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyNodeList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedNodes(u32),
    OutOfBoundsSyncFidelity(u32),
    OutOfBoundsTimeAccuracy(u32),
    OutOfBoundsOrbitalSlantRange(u32),
    OutOfBoundsOpticalCarrierFreq(u32),
    OutOfBoundsDopplerCompensation(u32),
    OutOfBoundsRelativisticJitter(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for HamiTimeTransferError {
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
            Self::EmptyNodeList => write!(f, "Empty ephemeris calibration node list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedNodes(c) => write!(f, "Out of bounds evaluated nodes: {c}"),
            Self::OutOfBoundsSyncFidelity(sf) => {
                write!(f, "Out of bounds sync fidelity permille: {sf}")
            }
            Self::OutOfBoundsTimeAccuracy(ta) => {
                write!(f, "Out of bounds time accuracy picoseconds: {ta}")
            }
            Self::OutOfBoundsOrbitalSlantRange(sr) => {
                write!(f, "Out of bounds orbital slant range km: {sr}")
            }
            Self::OutOfBoundsOpticalCarrierFreq(cf) => {
                write!(f, "Out of bounds optical carrier freq THz: {cf}")
            }
            Self::OutOfBoundsDopplerCompensation(dc) => {
                write!(f, "Out of bounds Doppler compensation ppm: {dc}")
            }
            Self::OutOfBoundsRelativisticJitter(rj) => {
                write!(f, "Out of bounds relativistic jitter femtoseconds: {rj}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_HAMI_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for HamiTimeTransferError {}

// ============================================================================
// STAGE 292 ENGINE
// ============================================================================

pub struct HamiTimeTransferEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_nodes_count: u32,
    pub mean_sync_fidelity_permille: u32,
    pub mean_time_accuracy_picoseconds: u32,
    pub mean_orbital_slant_range_km: u32,
    pub mean_optical_carrier_freq_thz: u32,
    pub mean_doppler_compensation_ppm: u32,
    pub mean_relativistic_jitter_femtoseconds: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ephemeris_calibration_merkle_root: [u8; 32],
    pub time_transfer_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl HamiTimeTransferEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_nodes_count: 0,
            mean_sync_fidelity_permille: 0,
            mean_time_accuracy_picoseconds: 0,
            mean_orbital_slant_range_km: 0,
            mean_optical_carrier_freq_thz: 0,
            mean_doppler_compensation_ppm: 0,
            mean_relativistic_jitter_femtoseconds: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            ephemeris_calibration_merkle_root: [0u8; 32],
            time_transfer_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_time_transfer_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamiEphemerisCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamiTimeTransferError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(HamiTimeTransferError::InvalidProfile(profile_id));
        }

        if tx_master == rx_target {
            return Err(HamiTimeTransferError::IdenticalEndpoints);
        }

        if calibration.is_empty() {
            return Err(HamiTimeTransferError::EmptyNodeList);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAMI_SYNC_NODES..=MAX_HAMI_SYNC_NODES).contains(&count) {
            return Err(HamiTimeTransferError::OutOfBoundsEvaluatedNodes(count));
        }

        let mut sum_range: u64 = 0;
        let mut sum_freq: u64 = 0;
        let mut sum_doppler: u64 = 0;
        let mut leaf_hashes = Vec::with_capacity(calibration.len());

        for c in calibration {
            if !(MIN_HAMI_ORBITAL_SLANT_RANGE_KM..=MAX_HAMI_ORBITAL_SLANT_RANGE_KM)
                .contains(&c.orbital_slant_range_km)
            {
                return Err(HamiTimeTransferError::OutOfBoundsOrbitalSlantRange(
                    c.orbital_slant_range_km,
                ));
            }
            if !(MIN_HAMI_OPTICAL_CARRIER_FREQ_THZ..=MAX_HAMI_OPTICAL_CARRIER_FREQ_THZ)
                .contains(&c.optical_carrier_freq_thz)
            {
                return Err(HamiTimeTransferError::OutOfBoundsOpticalCarrierFreq(
                    c.optical_carrier_freq_thz,
                ));
            }
            if !(MIN_HAMI_DOPPLER_COMPENSATION_PPM..=MAX_HAMI_DOPPLER_COMPENSATION_PPM)
                .contains(&c.doppler_compensation_ppm)
            {
                return Err(HamiTimeTransferError::OutOfBoundsDopplerCompensation(
                    c.doppler_compensation_ppm,
                ));
            }

            sum_range += c.orbital_slant_range_km as u64;
            sum_freq += c.optical_carrier_freq_thz as u64;
            sum_doppler += c.doppler_compensation_ppm as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&c.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&c.orbital_slant_range_km.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&c.optical_carrier_freq_thz.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&c.doppler_compensation_ppm.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        self.ephemeris_calibration_merkle_root = compute_hami_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_nodes_count = count;
        self.mean_orbital_slant_range_km = (sum_range / count as u64) as u32;
        self.mean_optical_carrier_freq_thz = (sum_freq / count as u64) as u32;
        self.mean_doppler_compensation_ppm = (sum_doppler / count as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.flags |= FLAG_HAMI_SYNC_INITIALIZED;

        Ok(self.ephemeris_calibration_merkle_root)
    }

    pub fn record_time_transfer_telemetry(
        &mut self,
        telemetry: &[HamiTimeTransferTelemetryEntry],
    ) -> Result<[u8; 32], HamiTimeTransferError> {
        if (self.flags & FLAG_HAMI_SYNC_INITIALIZED) == 0 {
            return Err(HamiTimeTransferError::LifecycleOrderViolation(
                "Ephemeris calibration must precede telemetry resolution",
            ));
        }

        if telemetry.len() != self.evaluated_nodes_count as usize {
            return Err(HamiTimeTransferError::TelemetryCountMismatch {
                calib_len: self.evaluated_nodes_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_acc: u64 = 0;
        let mut sum_jitter: u64 = 0;
        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for t in telemetry {
            if !(MIN_HAMI_SYNC_FIDELITY_PERMILLE..=MAX_HAMI_SYNC_FIDELITY_PERMILLE)
                .contains(&t.sync_fidelity_permille)
            {
                return Err(HamiTimeTransferError::OutOfBoundsSyncFidelity(
                    t.sync_fidelity_permille,
                ));
            }
            if !(MIN_HAMI_TIME_ACCURACY_PICOSECONDS..=MAX_HAMI_TIME_ACCURACY_PICOSECONDS)
                .contains(&t.time_accuracy_picoseconds)
            {
                return Err(HamiTimeTransferError::OutOfBoundsTimeAccuracy(
                    t.time_accuracy_picoseconds,
                ));
            }
            if !(MIN_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS
                ..=MAX_HAMI_RELATIVISTIC_JITTER_FEMTOSECONDS)
                .contains(&t.relativistic_jitter_femtoseconds)
            {
                return Err(HamiTimeTransferError::OutOfBoundsRelativisticJitter(
                    t.relativistic_jitter_femtoseconds,
                ));
            }

            sum_fidelity += t.sync_fidelity_permille as u64;
            sum_acc += t.time_accuracy_picoseconds as u64;
            sum_jitter += t.relativistic_jitter_femtoseconds as u64;

            telem_bytes.extend_from_slice(&t.node_id.to_le_bytes());
            telem_bytes.extend_from_slice(&t.sync_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&t.time_accuracy_picoseconds.to_le_bytes());
            telem_bytes.extend_from_slice(&t.relativistic_jitter_femtoseconds.to_le_bytes());
        }

        let count = self.evaluated_nodes_count as u64;
        self.mean_sync_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_time_accuracy_picoseconds = (sum_acc / count) as u32;
        self.mean_relativistic_jitter_femtoseconds = (sum_jitter / count) as u32;
        self.time_transfer_telemetry_digest = blake3_hash(&telem_bytes);
        self.flags |= FLAG_HAMI_TELEMETRY_RESOLVED;

        Ok(self.time_transfer_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamiDescriptor), HamiTimeTransferError> {
        if (self.flags & FLAG_HAMI_TELEMETRY_RESOLVED) == 0 {
            return Err(HamiTimeTransferError::LifecycleOrderViolation(
                "Telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamiTimeTransferError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.ephemeris_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.time_transfer_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        self.latched_post_state_root = blake3_hash(&post_state_buf);

        self.flags |= FLAG_HAMI_STATE_LATCHED;
        self.flags |= FLAG_HAMI_DESCRIPTOR_SEALED;

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);

        if elapsed_ns > MAX_HAMI_LATENCY_NS {
            return Err(HamiTimeTransferError::ExecutionLatencyBudgetExceeded(
                elapsed_ns,
            ));
        }

        let mut desc = HamiDescriptor {
            magic: HAMI_TIME_TRANSFER_MAGIC,
            version: HAMI_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_sync_fidelity_permille: self.mean_sync_fidelity_permille,
            mean_time_accuracy_picoseconds: self.mean_time_accuracy_picoseconds,
            mean_orbital_slant_range_km: self.mean_orbital_slant_range_km,
            mean_optical_carrier_freq_thz: self.mean_optical_carrier_freq_thz,
            mean_doppler_compensation_ppm: self.mean_doppler_compensation_ppm,
            mean_relativistic_jitter_femtoseconds: self.mean_relativistic_jitter_femtoseconds,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ephemeris_calibration_merkle_root: self.ephemeris_calibration_merkle_root,
            time_transfer_telemetry_digest: self.time_transfer_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hami_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hami_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamiEphemerisCalibrationEntry],
        telemetry: &[HamiTimeTransferTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamiDescriptor, [u8; HAMI_TIME_TRANSFER_WIRE_LEN]), HamiTimeTransferError> {
        let t0 = Instant::now();
        self.initialize_time_transfer_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_time_transfer_telemetry(telemetry)?;
        let (_state, mut desc) = self.latch_state(target_epoch)?;

        let execution_latency_ns = t0.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_HAMI_LATENCY_NS {
            return Err(HamiTimeTransferError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hami_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 292 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage292_hami_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamiTimeTransferEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hami_node(1),
            make_test_hami_node(2),
            make_test_hami_node(3),
        ];

        let telemetry = vec![
            HamiTimeTransferTelemetryEntry {
                node_id: 1,
                sync_fidelity_permille: 980,
                time_accuracy_picoseconds: 100,
                relativistic_jitter_femtoseconds: 200,
            },
            HamiTimeTransferTelemetryEntry {
                node_id: 2,
                sync_fidelity_permille: 990,
                time_accuracy_picoseconds: 50,
                relativistic_jitter_femtoseconds: 150,
            },
            HamiTimeTransferTelemetryEntry {
                node_id: 3,
                sync_fidelity_permille: 975,
                time_accuracy_picoseconds: 120,
                relativistic_jitter_femtoseconds: 250,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hami_lifecycle(
                PROFILE_EPHEMERIS_CARRIER_MULTIPLEXING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), HAMI_TIME_TRANSFER_WIRE_LEN);
        let decoded = HamiDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage292_hami_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamiTimeTransferEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hami_node(1)];
        let telemetry = vec![HamiTimeTransferTelemetryEntry {
            node_id: 1,
            sync_fidelity_permille: 985,
            time_accuracy_picoseconds: 80,
            relativistic_jitter_femtoseconds: 180,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_hami_lifecycle(
                PROFILE_RELATIVISTIC_TIME_TRANSFER,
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
                HamiDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage292_hami_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                blake3_hash(&b)
            })
            .collect();
        let root = compute_hami_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_hami_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
