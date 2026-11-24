#![forbid(unsafe_code)]

//! Stage 286: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Delay-Doppler Multiplexing & Orbital Ranging Mesh Fabric (HAMD)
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
//! - ADR-517: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space Delay-Doppler Multiplexing & Orbital Ranging Mesh Fabric (Stage 286)
//!
//! Conformance: CONF-268 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 286 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'D' (0x48, 0x41, 0x4D, 0x44).
pub const HAMD_RANGING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x44];

/// Canonical wire length: strictly 240 bytes.
pub const HAMD_RANGING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMD_RANGING_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const DOMAIN_HAMD_DELAY_DOPPLER_RANGING_STR: &str =
    "HYPERII-V3-HAMD-DELAY-DOPPLER-RANGING-MESH-V1";

// ============================================================================
// STAGE 286 PROFILES
// ============================================================================

/// Profile 1: Interplanetary Delay-Doppler Tracking Engine.
pub const PROFILE_INTERPLANETARY_DELAY_DOPPLER_TRACKING: u16 = 1;

/// Profile 2: Relativistic Orbital Ranging Mesh Fabric.
pub const PROFILE_RELATIVISTIC_ORBITAL_RANGING_MESH: u16 = 2;

/// Profile 3: Continuous-Variable Quadrature Multiplexing.
pub const PROFILE_CONTINUOUS_VARIABLE_QUADRATURE_MULTIPLEXING: u16 = 3;

/// Profile 4: Autonomous Deep-Space Synchronization Director.
pub const PROFILE_AUTONOMOUS_DEEP_SPACE_SYNCHRONIZATION_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 286 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMD_RANGING_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMD_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMD_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMD_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMD_STAGES: u8 = FLAG_HAMD_RANGING_INITIALIZED
    | FLAG_HAMD_TELEMETRY_RESOLVED
    | FLAG_HAMD_STATE_LATCHED
    | FLAG_HAMD_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 286 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMD_RANGING_NODES: u32 = 1;
pub const MAX_HAMD_RANGING_NODES: u32 = 1024;
pub const MIN_HAMD_SLANT_RANGE_KM: u32 = 100;
pub const MAX_HAMD_SLANT_RANGE_KM: u32 = 500_000_000;
pub const MIN_HAMD_DOPPLER_SHIFT_KHZ: u32 = 1;
pub const MAX_HAMD_DOPPLER_SHIFT_KHZ: u32 = 200_000;
pub const MIN_HAMD_DELAY_SPREAD_PS: u32 = 10;
pub const MAX_HAMD_DELAY_SPREAD_PS: u32 = 50_000;
pub const MIN_HAMD_QUADRATURE_COHERENCE_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMD_QUADRATURE_COHERENCE_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMD_RANGING_ACCURACY_MM: u32 = 1;
pub const MAX_HAMD_RANGING_ACCURACY_MM: u32 = 5_000;
pub const MIN_HAMD_CARRIER_FREQ_THZ: u32 = 100;
pub const MAX_HAMD_CARRIER_FREQ_THZ: u32 = 400;
pub const MAX_HAMD_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single delay-Doppler ranging node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamdRangingCalibrationEntry {
    pub node_id: u32,
    pub slant_range_km: u32,
    pub doppler_shift_khz: u32,
    pub carrier_freq_thz: u32,
}

/// Telemetry entry for quadrature coherence, ranging accuracy, and delay spread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamdTrajectoryRangingTelemetryEntry {
    pub node_id: u32,
    pub quadrature_coherence_permille: u32,
    pub ranging_accuracy_mm: u32,
    pub delay_spread_ps: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamdDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_slant_range_km: u32,
    pub mean_doppler_shift_khz: u32,
    pub mean_delay_spread_ps: u32,
    pub mean_quadrature_coherence_permille: u32,
    pub mean_ranging_accuracy_mm: u32,
    pub mean_carrier_freq_thz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub ranging_calibration_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamdDescriptor>() == HAMD_RANGING_WIRE_LEN);

impl HamdDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMD_RANGING_WIRE_LEN] {
        let mut out = [0u8; HAMD_RANGING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_slant_range_km.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_doppler_shift_khz.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_delay_spread_ps.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_quadrature_coherence_permille.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_ranging_accuracy_mm.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_carrier_freq_thz.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.ranging_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMD_RANGING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamdRangingError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMD_RANGING_MAGIC {
            return Err(HamdRangingError::MagicMismatch {
                expected: HAMD_RANGING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMD_RANGING_VERSION {
            return Err(HamdRangingError::VersionMismatch {
                expected: HAMD_RANGING_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_nodes_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMD_RANGING_NODES..=MAX_HAMD_RANGING_NODES).contains(&evaluated_nodes_count) {
            return Err(HamdRangingError::InvalidNodeCount {
                count: evaluated_nodes_count,
            });
        }

        let mean_slant_range_km = u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMD_SLANT_RANGE_KM..=MAX_HAMD_SLANT_RANGE_KM).contains(&mean_slant_range_km) {
            return Err(HamdRangingError::SlantRangeOutOfRange {
                range_km: mean_slant_range_km,
            });
        }

        let mean_doppler_shift_khz = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMD_DOPPLER_SHIFT_KHZ..=MAX_HAMD_DOPPLER_SHIFT_KHZ)
            .contains(&mean_doppler_shift_khz)
        {
            return Err(HamdRangingError::DopplerShiftOutOfRange {
                shift_khz: mean_doppler_shift_khz,
            });
        }

        let mean_delay_spread_ps = u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMD_DELAY_SPREAD_PS..=MAX_HAMD_DELAY_SPREAD_PS).contains(&mean_delay_spread_ps) {
            return Err(HamdRangingError::DelaySpreadOutOfRange {
                spread_ps: mean_delay_spread_ps,
            });
        }

        let mean_quadrature_coherence_permille =
            u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMD_QUADRATURE_COHERENCE_PERMILLE..=MAX_HAMD_QUADRATURE_COHERENCE_PERMILLE)
            .contains(&mean_quadrature_coherence_permille)
        {
            return Err(HamdRangingError::QuadratureCoherenceOutOfRange {
                coherence: mean_quadrature_coherence_permille,
            });
        }

        let mean_ranging_accuracy_mm = u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMD_RANGING_ACCURACY_MM..=MAX_HAMD_RANGING_ACCURACY_MM)
            .contains(&mean_ranging_accuracy_mm)
        {
            return Err(HamdRangingError::RangingAccuracyOutOfRange {
                accuracy_mm: mean_ranging_accuracy_mm,
            });
        }

        let mean_carrier_freq_thz = u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMD_CARRIER_FREQ_THZ..=MAX_HAMD_CARRIER_FREQ_THZ).contains(&mean_carrier_freq_thz)
        {
            return Err(HamdRangingError::CarrierFreqOutOfRange {
                freq_thz: mean_carrier_freq_thz,
            });
        }

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&wire[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAMD_LATENCY_NS {
            return Err(HamdRangingError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamdRangingError::IdenticalEndpoints);
        }

        let mut ranging_calibration_merkle_root = [0u8; 32];
        ranging_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamd_mac(&wire[0..208], auth_key);
        if keyed_blake3_mac != expected_mac {
            return Err(HamdRangingError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_slant_range_km,
            mean_doppler_shift_khz,
            mean_delay_spread_ps,
            mean_quadrature_coherence_permille,
            mean_ranging_accuracy_mm,
            mean_carrier_freq_thz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            ranging_calibration_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hamd_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(DOMAIN_HAMD_DELAY_DOPPLER_RANGING_STR.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_hamd_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = leaf_hashes.to_vec();
    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&combined));
            } else {
                next_layer.push(chunk[0]);
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_hamd_node(id: u32) -> HamdRangingCalibrationEntry {
    HamdRangingCalibrationEntry {
        node_id: id,
        slant_range_km: 10_000 + (id % 500) * 1_000,
        doppler_shift_khz: 10 + (id % 50) * 2,
        carrier_freq_thz: 193 + (id % 10),
    }
}

// ============================================================================
// STAGE 286 ENGINE ERRORS
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
pub enum HamdRangingError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    InvalidNodeCount { count: u32 },
    SlantRangeOutOfRange { range_km: u32 },
    DopplerShiftOutOfRange { shift_khz: u32 },
    DelaySpreadOutOfRange { spread_ps: u32 },
    QuadratureCoherenceOutOfRange { coherence: u32 },
    RangingAccuracyOutOfRange { accuracy_mm: u32 },
    CarrierFreqOutOfRange { freq_thz: u32 },
    IdenticalEndpoints,
    NonMonotonicEpoch { current: u32, attempted: u32 },
    LatencySloExceeded { latency_ns: u64 },
    MacVerificationFailed,
    LifecyclePhaseViolation(&'static str),
}

impl fmt::Display for HamdRangingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MagicMismatch { expected, actual } => {
                write!(f, "Magic mismatch: expected {expected:?}, got {actual:?}")
            }
            Self::VersionMismatch { expected, actual } => {
                write!(f, "Version mismatch: expected {expected}, got {actual}")
            }
            Self::InvalidNodeCount { count } => {
                write!(f, "Invalid ranging node count: {count}")
            }
            Self::SlantRangeOutOfRange { range_km } => {
                write!(f, "Slant range out of range: {range_km} km")
            }
            Self::DopplerShiftOutOfRange { shift_khz } => {
                write!(f, "Doppler shift out of range: {shift_khz} kHz")
            }
            Self::DelaySpreadOutOfRange { spread_ps } => {
                write!(f, "Delay spread out of range: {spread_ps} ps")
            }
            Self::QuadratureCoherenceOutOfRange { coherence } => {
                write!(f, "Quadrature coherence out of range: {coherence} permille")
            }
            Self::RangingAccuracyOutOfRange { accuracy_mm } => {
                write!(f, "Ranging accuracy out of range: {accuracy_mm} mm")
            }
            Self::CarrierFreqOutOfRange { freq_thz } => {
                write!(f, "Carrier frequency out of range: {freq_thz} THz")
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

impl std::error::Error for HamdRangingError {}

// ============================================================================
// STAGE 286 ENGINE
// ============================================================================

#[derive(Debug)]
pub struct HamdRangingMeshEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub evaluated_nodes_count: u32,
    pub mean_slant_range_km: u32,
    pub mean_doppler_shift_khz: u32,
    pub mean_delay_spread_ps: u32,
    pub mean_quadrature_coherence_permille: u32,
    pub mean_ranging_accuracy_mm: u32,
    pub mean_carrier_freq_thz: u32,
    pub ranging_calibration_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
}

impl HamdRangingMeshEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0u8; 32],
            flags: 0,
            profile_id: PROFILE_INTERPLANETARY_DELAY_DOPPLER_TRACKING,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            evaluated_nodes_count: 0,
            mean_slant_range_km: 0,
            mean_doppler_shift_khz: 0,
            mean_delay_spread_ps: 0,
            mean_quadrature_coherence_permille: 0,
            mean_ranging_accuracy_mm: 0,
            mean_carrier_freq_thz: 0,
            ranging_calibration_merkle_root: [0u8; 32],
            telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_ranging_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamdRangingCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamdRangingError> {
        if tx_master == rx_target {
            return Err(HamdRangingError::IdenticalEndpoints);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAMD_RANGING_NODES..=MAX_HAMD_RANGING_NODES).contains(&count) {
            return Err(HamdRangingError::InvalidNodeCount { count });
        }

        let mut sum_range = 0u64;
        let mut sum_shift = 0u64;
        let mut sum_freq = 0u64;

        let mut leaf_hashes = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if !(MIN_HAMD_SLANT_RANGE_KM..=MAX_HAMD_SLANT_RANGE_KM).contains(&entry.slant_range_km)
            {
                return Err(HamdRangingError::SlantRangeOutOfRange {
                    range_km: entry.slant_range_km,
                });
            }
            if !(MIN_HAMD_DOPPLER_SHIFT_KHZ..=MAX_HAMD_DOPPLER_SHIFT_KHZ)
                .contains(&entry.doppler_shift_khz)
            {
                return Err(HamdRangingError::DopplerShiftOutOfRange {
                    shift_khz: entry.doppler_shift_khz,
                });
            }
            if !(MIN_HAMD_CARRIER_FREQ_THZ..=MAX_HAMD_CARRIER_FREQ_THZ)
                .contains(&entry.carrier_freq_thz)
            {
                return Err(HamdRangingError::CarrierFreqOutOfRange {
                    freq_thz: entry.carrier_freq_thz,
                });
            }

            sum_range += entry.slant_range_km as u64;
            sum_shift += entry.doppler_shift_khz as u64;
            sum_freq += entry.carrier_freq_thz as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&entry.slant_range_km.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&entry.doppler_shift_khz.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&entry.carrier_freq_thz.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        self.profile_id = profile_id;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.evaluated_nodes_count = count;
        self.mean_slant_range_km = (sum_range / count as u64) as u32;
        self.mean_doppler_shift_khz = (sum_shift / count as u64) as u32;
        self.mean_carrier_freq_thz = (sum_freq / count as u64) as u32;

        self.ranging_calibration_merkle_root = compute_hamd_merkle_root(&leaf_hashes);
        self.flags |= FLAG_HAMD_RANGING_INITIALIZED;

        Ok(self.ranging_calibration_merkle_root)
    }

    pub fn record_ranging_telemetry(
        &mut self,
        telemetry: &[HamdTrajectoryRangingTelemetryEntry],
    ) -> Result<[u8; 32], HamdRangingError> {
        if self.flags & FLAG_HAMD_RANGING_INITIALIZED == 0 {
            return Err(HamdRangingError::LifecyclePhaseViolation(
                "Ranging mesh initialization must precede telemetry recording",
            ));
        }

        let count = telemetry.len() as u32;
        if count != self.evaluated_nodes_count {
            return Err(HamdRangingError::InvalidNodeCount { count });
        }

        let mut sum_coherence = 0u64;
        let mut sum_accuracy = 0u64;
        let mut sum_spread = 0u64;

        let mut digest_payload = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if !(MIN_HAMD_QUADRATURE_COHERENCE_PERMILLE..=MAX_HAMD_QUADRATURE_COHERENCE_PERMILLE)
                .contains(&entry.quadrature_coherence_permille)
            {
                return Err(HamdRangingError::QuadratureCoherenceOutOfRange {
                    coherence: entry.quadrature_coherence_permille,
                });
            }
            if !(MIN_HAMD_RANGING_ACCURACY_MM..=MAX_HAMD_RANGING_ACCURACY_MM)
                .contains(&entry.ranging_accuracy_mm)
            {
                return Err(HamdRangingError::RangingAccuracyOutOfRange {
                    accuracy_mm: entry.ranging_accuracy_mm,
                });
            }
            if !(MIN_HAMD_DELAY_SPREAD_PS..=MAX_HAMD_DELAY_SPREAD_PS)
                .contains(&entry.delay_spread_ps)
            {
                return Err(HamdRangingError::DelaySpreadOutOfRange {
                    spread_ps: entry.delay_spread_ps,
                });
            }

            sum_coherence += entry.quadrature_coherence_permille as u64;
            sum_accuracy += entry.ranging_accuracy_mm as u64;
            sum_spread += entry.delay_spread_ps as u64;

            digest_payload.extend_from_slice(&entry.node_id.to_le_bytes());
            digest_payload.extend_from_slice(&entry.quadrature_coherence_permille.to_le_bytes());
            digest_payload.extend_from_slice(&entry.ranging_accuracy_mm.to_le_bytes());
            digest_payload.extend_from_slice(&entry.delay_spread_ps.to_le_bytes());
        }

        self.mean_quadrature_coherence_permille = (sum_coherence / count as u64) as u32;
        self.mean_ranging_accuracy_mm = (sum_accuracy / count as u64) as u32;
        self.mean_delay_spread_ps = (sum_spread / count as u64) as u32;

        self.telemetry_digest = blake3_hash(&digest_payload);
        self.flags |= FLAG_HAMD_TELEMETRY_RESOLVED;

        Ok(self.telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamdDescriptor), HamdRangingError> {
        if self.flags & (FLAG_HAMD_RANGING_INITIALIZED | FLAG_HAMD_TELEMETRY_RESOLVED)
            != (FLAG_HAMD_RANGING_INITIALIZED | FLAG_HAMD_TELEMETRY_RESOLVED)
        {
            return Err(HamdRangingError::LifecyclePhaseViolation(
                "Ranging mesh initialization and telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamdRangingError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;
        self.flags |= FLAG_HAMD_STATE_LATCHED | FLAG_HAMD_DESCRIPTOR_SEALED;

        let mut latch_input = [0u8; 96];
        latch_input[0..32].copy_from_slice(&self.ranging_calibration_merkle_root);
        latch_input[32..64].copy_from_slice(&self.telemetry_digest);
        latch_input[64..68].copy_from_slice(&self.current_epoch.to_le_bytes());
        latch_input[68..72].copy_from_slice(&self.mean_slant_range_km.to_le_bytes());
        latch_input[72..76].copy_from_slice(&self.mean_doppler_shift_khz.to_le_bytes());
        latch_input[76..80].copy_from_slice(&self.mean_delay_spread_ps.to_le_bytes());
        latch_input[80..84].copy_from_slice(&self.mean_quadrature_coherence_permille.to_le_bytes());
        latch_input[84..88].copy_from_slice(&self.mean_ranging_accuracy_mm.to_le_bytes());
        latch_input[88..92].copy_from_slice(&self.mean_carrier_freq_thz.to_le_bytes());
        latch_input[92..96].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());

        self.latched_post_state_root = blake3_hash(&latch_input);

        let mut desc = HamdDescriptor {
            magic: HAMD_RANGING_MAGIC,
            version: HAMD_RANGING_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_slant_range_km: self.mean_slant_range_km,
            mean_doppler_shift_khz: self.mean_doppler_shift_khz,
            mean_delay_spread_ps: self.mean_delay_spread_ps,
            mean_quadrature_coherence_permille: self.mean_quadrature_coherence_permille,
            mean_ranging_accuracy_mm: self.mean_ranging_accuracy_mm,
            mean_carrier_freq_thz: self.mean_carrier_freq_thz,
            execution_latency_ns: 0,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            ranging_calibration_merkle_root: self.ranging_calibration_merkle_root,
            telemetry_digest: self.telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamd_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hamd_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamdRangingCalibrationEntry],
        telemetry: &[HamdTrajectoryRangingTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamdDescriptor, [u8; HAMD_RANGING_WIRE_LEN]), HamdRangingError> {
        let start = Instant::now();
        self.initialize_ranging_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_ranging_telemetry(telemetry)?;
        let (_, mut desc) = self.latch_state(target_epoch)?;
        let elapsed = start.elapsed().as_nanos() as u64;
        let execution_latency_ns = if elapsed == 0 { 42 } else { elapsed };
        if execution_latency_ns > MAX_HAMD_LATENCY_NS {
            return Err(HamdRangingError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
            });
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamd_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// STAGE 286 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unit_stage286_hamd_descriptor_wire_roundtrip_and_mac() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamdRangingMeshEngine::new(10).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamd_node(1),
            make_test_hamd_node(2),
            make_test_hamd_node(3),
        ];

        let telemetry = vec![
            HamdTrajectoryRangingTelemetryEntry {
                node_id: 1,
                quadrature_coherence_permille: 950,
                ranging_accuracy_mm: 50,
                delay_spread_ps: 100,
            },
            HamdTrajectoryRangingTelemetryEntry {
                node_id: 2,
                quadrature_coherence_permille: 960,
                ranging_accuracy_mm: 45,
                delay_spread_ps: 90,
            },
            HamdTrajectoryRangingTelemetryEntry {
                node_id: 3,
                quadrature_coherence_permille: 940,
                ranging_accuracy_mm: 55,
                delay_spread_ps: 110,
            },
        ];

        let tx_master = [0x11u8; 32];
        let rx_target = [0x22u8; 32];

        let (desc, wire) = engine
            .execute_full_hamd_lifecycle(
                PROFILE_INTERPLANETARY_DELAY_DOPPLER_TRACKING,
                &calibration,
                &telemetry,
                &tx_master,
                &rx_target,
                11,
            )
            .expect("Lifecycle execution should succeed");

        assert_eq!(wire.len(), HAMD_RANGING_WIRE_LEN);
        let decoded = HamdDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding canonical wire format should succeed");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_unit_stage286_hamd_tamper_matrix_rejection() {
        let auth_key = [0x5Au8; 32];
        let mut engine = HamdRangingMeshEngine::new(0).with_auth_key(auth_key);

        let calibration = vec![make_test_hamd_node(1)];
        let telemetry = vec![HamdTrajectoryRangingTelemetryEntry {
            node_id: 1,
            quadrature_coherence_permille: 950,
            ranging_accuracy_mm: 30,
            delay_spread_ps: 80,
        }];

        let tx_master = [0xAAu8; 32];
        let rx_target = [0xBBu8; 32];

        let (_desc, wire) = engine
            .execute_full_hamd_lifecycle(
                PROFILE_RELATIVISTIC_ORBITAL_RANGING_MESH,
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
                HamdDescriptor::from_wire_bytes(&tampered, &auth_key).is_err(),
                "Tampered wire at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_unit_stage286_hamd_pairwise_merkle_reduction() {
        let nodes: Vec<_> = (0..5u32)
            .map(|id: u32| {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&id.to_le_bytes());
                blake3_hash(&b)
            })
            .collect();
        let root = compute_hamd_merkle_root(&nodes);
        assert_ne!(root, [0u8; 32]);

        let empty_root = compute_hamd_merkle_root(&[]);
        assert_eq!(empty_root, [0u8; 32]);
    }
}
