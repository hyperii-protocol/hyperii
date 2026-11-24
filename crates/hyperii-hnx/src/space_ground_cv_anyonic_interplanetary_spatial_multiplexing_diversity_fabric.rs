#![forbid(unsafe_code)]

//! Stage 290: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Spatial Multiplexing & Orbital Diversity Routing Mesh Fabric (HAMH)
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
//! - ADR-521: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Spatial Multiplexing & Orbital Diversity Routing Mesh Fabric (Stage 290)
//!
//! Conformance: CONF-272 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 290 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'H' (0x48, 0x41, 0x4D, 0x48).
pub const HAMH_SPATIAL_MULTIPLEXING_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x48];

/// Canonical wire length: strictly 240 bytes.
pub const HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMH_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMH_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMH-SPATIAL-MULTIPLEXING-DIVERSITY-ROUTING-V1";
pub const DOMAIN_HAMH_SPATIAL_MULTIPLEXING_DIVERSITY_ROUTING_STR: &str = HAMH_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 290 PROFILES
// ============================================================================

/// Profile 1: Spatial Multiplexing Diversity Fabric.
pub const PROFILE_SPATIAL_MULTIPLEXING_DIVERSITY_FABRIC: u16 = 1;

/// Profile 2: Orbital Diversity Routing Routine.
pub const PROFILE_ORBITAL_DIVERSITY_ROUTING_ROUTINE: u16 = 2;

/// Profile 3: Deep-Space High-Throughput Mesh.
pub const PROFILE_DEEP_SPACE_HIGH_THROUGHPUT_MESH: u16 = 3;

/// Profile 4: Autonomous Interplanetary Spatial Director.
pub const PROFILE_AUTONOMOUS_INTERPLANETARY_SPATIAL_DIRECTOR: u16 = 4;

// ============================================================================
// STAGE 290 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMH_SPATIAL_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMH_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMH_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMH_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMH_STAGES: u8 = FLAG_HAMH_SPATIAL_INITIALIZED
    | FLAG_HAMH_TELEMETRY_RESOLVED
    | FLAG_HAMH_STATE_LATCHED
    | FLAG_HAMH_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 290 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMH_SPATIAL_CHANNELS: u32 = 1;
pub const MAX_HAMH_SPATIAL_CHANNELS: u32 = 1024;
pub const MIN_HAMH_SPATIAL_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMH_SPATIAL_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMH_DIVERSITY_GAIN_MDB: u32 = 100; // 100 mB (0.1 dB)
pub const MAX_HAMH_DIVERSITY_GAIN_MDB: u32 = 40_000; // 40,000 mB (40 dB)
pub const MIN_HAMH_ORBITAL_ALTITUDE_KM: u32 = 200; // 200 km
pub const MAX_HAMH_ORBITAL_ALTITUDE_KM: u32 = 400_000_000; // 400M km
pub const MIN_HAMH_OPTICAL_THROUGHPUT_MBPS: u32 = 100; // 100 Mbps
pub const MAX_HAMH_OPTICAL_THROUGHPUT_MBPS: u32 = 10_000_000; // 10 Tbps
pub const MIN_HAMH_CROSS_TALK_SUPPRESSION_DB: u32 = 15; // 15 dB
pub const MAX_HAMH_CROSS_TALK_SUPPRESSION_DB: u32 = 80; // 80 dB
pub const MIN_HAMH_BEAM_DIVERGENCE_URAD: u32 = 1; // 1 urad
pub const MAX_HAMH_BEAM_DIVERGENCE_URAD: u32 = 500; // 500 urad
pub const MAX_HAMH_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single spatial multiplexing channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamhSpatialCalibrationEntry {
    pub channel_id: u32,
    pub orbital_altitude_km: u32,
    pub beam_divergence_urad: u32,
    pub cross_talk_suppression_db: u32,
}

/// Telemetry entry for spatial fidelity, diversity gain, and optical throughput.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamhDiversityTelemetryEntry {
    pub channel_id: u32,
    pub spatial_fidelity_permille: u32,
    pub diversity_gain_mdb: u32,
    pub optical_throughput_mbps: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamhDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_channels_count: u32,
    pub mean_spatial_fidelity_permille: u32,
    pub mean_diversity_gain_mdb: u32,
    pub mean_optical_throughput_mbps: u32,
    pub mean_orbital_altitude_km: u32,
    pub mean_beam_divergence_urad: u32,
    pub mean_cross_talk_suppression_db: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub spatial_calibration_merkle_root: [u8; 32],
    pub diversity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HamhDescriptor>() == HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN);

impl HamhDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN] {
        let mut out = [0u8; HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_channels_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_spatial_fidelity_permille.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_diversity_gain_mdb.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_optical_throughput_mbps.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_orbital_altitude_km.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_beam_divergence_urad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_cross_talk_suppression_db.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.spatial_calibration_merkle_root);
        out[144..176].copy_from_slice(&self.diversity_telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    pub fn from_wire_bytes(
        wire: &[u8; HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, HamhSpatialError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&wire[0..4]);
        if magic != HAMH_SPATIAL_MULTIPLEXING_MAGIC {
            return Err(HamhSpatialError::MagicMismatch {
                expected: HAMH_SPATIAL_MULTIPLEXING_MAGIC,
                actual: magic,
            });
        }

        let version = wire[4];
        if version != HAMH_WIRE_VERSION {
            return Err(HamhSpatialError::VersionMismatch {
                expected: HAMH_WIRE_VERSION,
                actual: version,
            });
        }

        let flags = wire[5];
        if (flags & FLAG_ALL_HAMH_STAGES) != FLAG_ALL_HAMH_STAGES {
            return Err(HamhSpatialError::MissingFlags {
                expected: FLAG_ALL_HAMH_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([wire[6], wire[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamhSpatialError::InvalidProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let evaluated_channels_count = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
        if !(MIN_HAMH_SPATIAL_CHANNELS..=MAX_HAMH_SPATIAL_CHANNELS)
            .contains(&evaluated_channels_count)
        {
            return Err(HamhSpatialError::OutOfBoundsEvaluatedChannels(
                evaluated_channels_count,
            ));
        }

        let mean_spatial_fidelity_permille =
            u32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]);
        if !(MIN_HAMH_SPATIAL_FIDELITY_PERMILLE..=MAX_HAMH_SPATIAL_FIDELITY_PERMILLE)
            .contains(&mean_spatial_fidelity_permille)
        {
            return Err(HamhSpatialError::OutOfBoundsSpatialFidelity(
                mean_spatial_fidelity_permille,
            ));
        }

        let mean_diversity_gain_mdb = u32::from_le_bytes([wire[20], wire[21], wire[22], wire[23]]);
        if !(MIN_HAMH_DIVERSITY_GAIN_MDB..=MAX_HAMH_DIVERSITY_GAIN_MDB)
            .contains(&mean_diversity_gain_mdb)
        {
            return Err(HamhSpatialError::OutOfBoundsDiversityGain(
                mean_diversity_gain_mdb,
            ));
        }

        let mean_optical_throughput_mbps =
            u32::from_le_bytes([wire[24], wire[25], wire[26], wire[27]]);
        if !(MIN_HAMH_OPTICAL_THROUGHPUT_MBPS..=MAX_HAMH_OPTICAL_THROUGHPUT_MBPS)
            .contains(&mean_optical_throughput_mbps)
        {
            return Err(HamhSpatialError::OutOfBoundsOpticalThroughput(
                mean_optical_throughput_mbps,
            ));
        }

        let mean_orbital_altitude_km = u32::from_le_bytes([wire[28], wire[29], wire[30], wire[31]]);
        if !(MIN_HAMH_ORBITAL_ALTITUDE_KM..=MAX_HAMH_ORBITAL_ALTITUDE_KM)
            .contains(&mean_orbital_altitude_km)
        {
            return Err(HamhSpatialError::OutOfBoundsOrbitalAltitude(
                mean_orbital_altitude_km,
            ));
        }

        let mean_beam_divergence_urad =
            u32::from_le_bytes([wire[32], wire[33], wire[34], wire[35]]);
        if !(MIN_HAMH_BEAM_DIVERGENCE_URAD..=MAX_HAMH_BEAM_DIVERGENCE_URAD)
            .contains(&mean_beam_divergence_urad)
        {
            return Err(HamhSpatialError::OutOfBoundsBeamDivergence(
                mean_beam_divergence_urad,
            ));
        }

        let mean_cross_talk_suppression_db =
            u32::from_le_bytes([wire[36], wire[37], wire[38], wire[39]]);
        if !(MIN_HAMH_CROSS_TALK_SUPPRESSION_DB..=MAX_HAMH_CROSS_TALK_SUPPRESSION_DB)
            .contains(&mean_cross_talk_suppression_db)
        {
            return Err(HamhSpatialError::OutOfBoundsCrossTalkSuppression(
                mean_cross_talk_suppression_db,
            ));
        }

        let execution_latency_ns = u64::from_le_bytes([
            wire[40], wire[41], wire[42], wire[43], wire[44], wire[45], wire[46], wire[47],
        ]);
        if execution_latency_ns > MAX_HAMH_LATENCY_NS {
            return Err(HamhSpatialError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&wire[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&wire[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamhSpatialError::IdenticalEndpoints);
        }

        let mut spatial_calibration_merkle_root = [0u8; 32];
        spatial_calibration_merkle_root.copy_from_slice(&wire[112..144]);

        let mut diversity_telemetry_digest = [0u8; 32];
        diversity_telemetry_digest.copy_from_slice(&wire[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&wire[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&wire[208..240]);

        let expected_mac = compute_hamh_mac(&wire[0..208], auth_key);
        if expected_mac != keyed_blake3_mac {
            return Err(HamhSpatialError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_channels_count,
            mean_spatial_fidelity_permille,
            mean_diversity_gain_mdb,
            mean_optical_throughput_mbps,
            mean_orbital_altitude_km,
            mean_beam_divergence_urad,
            mean_cross_talk_suppression_db,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            spatial_calibration_merkle_root,
            diversity_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

pub fn compute_hamh_mac(payload: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut context_key = [0u8; 32];
    let dom = blake3_hash(HAMH_DOMAIN_CONTEXT.as_bytes());
    for i in 0..32 {
        context_key[i] = auth_key[i] ^ dom[i];
    }
    blake3_keyed_hash(&context_key, payload)
}

pub fn compute_hamh_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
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

pub fn make_test_hamh_channel(id: u32) -> HamhSpatialCalibrationEntry {
    HamhSpatialCalibrationEntry {
        channel_id: id,
        orbital_altitude_km: 500 + (id % 50) * 100,
        beam_divergence_urad: 10 + (id % 20) * 5,
        cross_talk_suppression_db: 25 + (id % 15) * 2,
    }
}

// ============================================================================
// ERROR ENUM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamhSpatialError {
    MagicMismatch { expected: [u8; 4], actual: [u8; 4] },
    VersionMismatch { expected: u8, actual: u8 },
    MissingFlags { expected: u8, actual: u8 },
    InvalidProfile(u16),
    NonMonotonicEpoch { current: u32, attempted: u32 },
    IdenticalEndpoints,
    EmptyChannelList,
    TelemetryCountMismatch { calib_len: usize, telem_len: usize },
    OutOfBoundsEvaluatedChannels(u32),
    OutOfBoundsSpatialFidelity(u32),
    OutOfBoundsDiversityGain(u32),
    OutOfBoundsOpticalThroughput(u32),
    OutOfBoundsOrbitalAltitude(u32),
    OutOfBoundsBeamDivergence(u32),
    OutOfBoundsCrossTalkSuppression(u32),
    ExecutionLatencyBudgetExceeded(u64),
    MacVerificationFailed,
    LifecycleOrderViolation(&'static str),
}

impl fmt::Display for HamhSpatialError {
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
            Self::EmptyChannelList => write!(f, "Empty spatial calibration channel list"),
            Self::TelemetryCountMismatch {
                calib_len,
                telem_len,
            } => write!(
                f,
                "Calibration count ({calib_len}) does not match telemetry count ({telem_len})"
            ),
            Self::OutOfBoundsEvaluatedChannels(c) => {
                write!(f, "Out of bounds evaluated channels: {c}")
            }
            Self::OutOfBoundsSpatialFidelity(sf) => {
                write!(f, "Out of bounds spatial fidelity permille: {sf}")
            }
            Self::OutOfBoundsDiversityGain(dg) => {
                write!(f, "Out of bounds diversity gain mdB: {dg}")
            }
            Self::OutOfBoundsOpticalThroughput(ot) => {
                write!(f, "Out of bounds optical throughput Mbps: {ot}")
            }
            Self::OutOfBoundsOrbitalAltitude(alt) => {
                write!(f, "Out of bounds orbital altitude km: {alt}")
            }
            Self::OutOfBoundsBeamDivergence(bd) => {
                write!(f, "Out of bounds beam divergence urad: {bd}")
            }
            Self::OutOfBoundsCrossTalkSuppression(ct) => {
                write!(f, "Out of bounds cross talk suppression dB: {ct}")
            }
            Self::ExecutionLatencyBudgetExceeded(lat) => {
                write!(
                    f,
                    "Execution latency {lat} ns exceeded budget {MAX_HAMH_LATENCY_NS} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecycleOrderViolation(msg) => write!(f, "Lifecycle order violation: {msg}"),
        }
    }
}

impl std::error::Error for HamhSpatialError {}

// ============================================================================
// STAGE 290 ENGINE
// ============================================================================

pub struct HamhSpatialMeshEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub flags: u8,
    pub profile_id: u16,
    pub evaluated_channels_count: u32,
    pub mean_spatial_fidelity_permille: u32,
    pub mean_diversity_gain_mdb: u32,
    pub mean_optical_throughput_mbps: u32,
    pub mean_orbital_altitude_km: u32,
    pub mean_beam_divergence_urad: u32,
    pub mean_cross_talk_suppression_db: u32,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub spatial_calibration_merkle_root: [u8; 32],
    pub diversity_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub execution_start_time: Option<Instant>,
}

impl HamhSpatialMeshEngine {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            current_epoch,
            auth_key: [0x5Au8; 32],
            flags: 0,
            profile_id: 0,
            evaluated_channels_count: 0,
            mean_spatial_fidelity_permille: 0,
            mean_diversity_gain_mdb: 0,
            mean_optical_throughput_mbps: 0,
            mean_orbital_altitude_km: 0,
            mean_beam_divergence_urad: 0,
            mean_cross_talk_suppression_db: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            spatial_calibration_merkle_root: [0u8; 32],
            diversity_telemetry_digest: [0u8; 32],
            latched_post_state_root: [0u8; 32],
            execution_start_time: None,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    pub fn initialize_spatial_mesh_and_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamhSpatialCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], HamhSpatialError> {
        self.execution_start_time = Some(Instant::now());

        if !(1..=4).contains(&profile_id) {
            return Err(HamhSpatialError::InvalidProfile(profile_id));
        }

        if tx_master == rx_target {
            return Err(HamhSpatialError::IdenticalEndpoints);
        }

        if calibration.is_empty() {
            return Err(HamhSpatialError::EmptyChannelList);
        }

        let count = calibration.len() as u32;
        if !(MIN_HAMH_SPATIAL_CHANNELS..=MAX_HAMH_SPATIAL_CHANNELS).contains(&count) {
            return Err(HamhSpatialError::OutOfBoundsEvaluatedChannels(count));
        }

        let mut sum_alt: u64 = 0;
        let mut sum_div: u64 = 0;
        let mut sum_ct: u64 = 0;
        let mut leaf_hashes = Vec::with_capacity(calibration.len());

        for c in calibration {
            if !(MIN_HAMH_ORBITAL_ALTITUDE_KM..=MAX_HAMH_ORBITAL_ALTITUDE_KM)
                .contains(&c.orbital_altitude_km)
            {
                return Err(HamhSpatialError::OutOfBoundsOrbitalAltitude(
                    c.orbital_altitude_km,
                ));
            }
            if !(MIN_HAMH_BEAM_DIVERGENCE_URAD..=MAX_HAMH_BEAM_DIVERGENCE_URAD)
                .contains(&c.beam_divergence_urad)
            {
                return Err(HamhSpatialError::OutOfBoundsBeamDivergence(
                    c.beam_divergence_urad,
                ));
            }
            if !(MIN_HAMH_CROSS_TALK_SUPPRESSION_DB..=MAX_HAMH_CROSS_TALK_SUPPRESSION_DB)
                .contains(&c.cross_talk_suppression_db)
            {
                return Err(HamhSpatialError::OutOfBoundsCrossTalkSuppression(
                    c.cross_talk_suppression_db,
                ));
            }

            sum_alt += c.orbital_altitude_km as u64;
            sum_div += c.beam_divergence_urad as u64;
            sum_ct += c.cross_talk_suppression_db as u64;

            let mut node_bytes = [0u8; 16];
            node_bytes[0..4].copy_from_slice(&c.channel_id.to_le_bytes());
            node_bytes[4..8].copy_from_slice(&c.orbital_altitude_km.to_le_bytes());
            node_bytes[8..12].copy_from_slice(&c.beam_divergence_urad.to_le_bytes());
            node_bytes[12..16].copy_from_slice(&c.cross_talk_suppression_db.to_le_bytes());
            leaf_hashes.push(blake3_hash(&node_bytes));
        }

        self.spatial_calibration_merkle_root = compute_hamh_merkle_root(&leaf_hashes);
        self.profile_id = profile_id;
        self.evaluated_channels_count = count;
        self.mean_orbital_altitude_km = (sum_alt / count as u64) as u32;
        self.mean_beam_divergence_urad = (sum_div / count as u64) as u32;
        self.mean_cross_talk_suppression_db = (sum_ct / count as u64) as u32;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;
        self.flags |= FLAG_HAMH_SPATIAL_INITIALIZED;

        Ok(self.spatial_calibration_merkle_root)
    }

    pub fn record_diversity_telemetry(
        &mut self,
        telemetry: &[HamhDiversityTelemetryEntry],
    ) -> Result<[u8; 32], HamhSpatialError> {
        if (self.flags & FLAG_HAMH_SPATIAL_INITIALIZED) == 0 {
            return Err(HamhSpatialError::LifecycleOrderViolation(
                "Spatial calibration must precede telemetry resolution",
            ));
        }

        if telemetry.len() != self.evaluated_channels_count as usize {
            return Err(HamhSpatialError::TelemetryCountMismatch {
                calib_len: self.evaluated_channels_count as usize,
                telem_len: telemetry.len(),
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_gain: u64 = 0;
        let mut sum_tp: u64 = 0;
        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);

        for t in telemetry {
            if !(MIN_HAMH_SPATIAL_FIDELITY_PERMILLE..=MAX_HAMH_SPATIAL_FIDELITY_PERMILLE)
                .contains(&t.spatial_fidelity_permille)
            {
                return Err(HamhSpatialError::OutOfBoundsSpatialFidelity(
                    t.spatial_fidelity_permille,
                ));
            }
            if !(MIN_HAMH_DIVERSITY_GAIN_MDB..=MAX_HAMH_DIVERSITY_GAIN_MDB)
                .contains(&t.diversity_gain_mdb)
            {
                return Err(HamhSpatialError::OutOfBoundsDiversityGain(
                    t.diversity_gain_mdb,
                ));
            }
            if !(MIN_HAMH_OPTICAL_THROUGHPUT_MBPS..=MAX_HAMH_OPTICAL_THROUGHPUT_MBPS)
                .contains(&t.optical_throughput_mbps)
            {
                return Err(HamhSpatialError::OutOfBoundsOpticalThroughput(
                    t.optical_throughput_mbps,
                ));
            }

            sum_fidelity += t.spatial_fidelity_permille as u64;
            sum_gain += t.diversity_gain_mdb as u64;
            sum_tp += t.optical_throughput_mbps as u64;

            telem_bytes.extend_from_slice(&t.channel_id.to_le_bytes());
            telem_bytes.extend_from_slice(&t.spatial_fidelity_permille.to_le_bytes());
            telem_bytes.extend_from_slice(&t.diversity_gain_mdb.to_le_bytes());
            telem_bytes.extend_from_slice(&t.optical_throughput_mbps.to_le_bytes());
        }

        let count = self.evaluated_channels_count as u64;
        self.mean_spatial_fidelity_permille = (sum_fidelity / count) as u32;
        self.mean_diversity_gain_mdb = (sum_gain / count) as u32;
        self.mean_optical_throughput_mbps = (sum_tp / count) as u32;
        self.diversity_telemetry_digest = blake3_hash(&telem_bytes);
        self.flags |= FLAG_HAMH_TELEMETRY_RESOLVED;

        Ok(self.diversity_telemetry_digest)
    }

    pub fn latch_state(
        &mut self,
        target_epoch: u32,
    ) -> Result<([u8; 32], HamhDescriptor), HamhSpatialError> {
        if (self.flags & FLAG_HAMH_TELEMETRY_RESOLVED) == 0 {
            return Err(HamhSpatialError::LifecycleOrderViolation(
                "Telemetry resolution must precede state latching",
            ));
        }

        if target_epoch <= self.current_epoch {
            return Err(HamhSpatialError::NonMonotonicEpoch {
                current: self.current_epoch,
                attempted: target_epoch,
            });
        }

        self.current_epoch = target_epoch;

        let mut post_state_buf = [0u8; 96];
        post_state_buf[0..32].copy_from_slice(&self.spatial_calibration_merkle_root);
        post_state_buf[32..64].copy_from_slice(&self.diversity_telemetry_digest);
        post_state_buf[64..96].copy_from_slice(&self.tx_master_hgei);
        self.latched_post_state_root = blake3_hash(&post_state_buf);

        self.flags |= FLAG_HAMH_STATE_LATCHED;
        self.flags |= FLAG_HAMH_DESCRIPTOR_SEALED;

        let elapsed_ns = self
            .execution_start_time
            .map(|t| t.elapsed().as_nanos() as u64)
            .unwrap_or(0);

        if elapsed_ns > MAX_HAMH_LATENCY_NS {
            return Err(HamhSpatialError::ExecutionLatencyBudgetExceeded(elapsed_ns));
        }

        let mut desc = HamhDescriptor {
            magic: HAMH_SPATIAL_MULTIPLEXING_MAGIC,
            version: HAMH_WIRE_VERSION,
            flags: self.flags,
            profile_id: self.profile_id,
            epoch: self.current_epoch,
            evaluated_channels_count: self.evaluated_channels_count,
            mean_spatial_fidelity_permille: self.mean_spatial_fidelity_permille,
            mean_diversity_gain_mdb: self.mean_diversity_gain_mdb,
            mean_optical_throughput_mbps: self.mean_optical_throughput_mbps,
            mean_orbital_altitude_km: self.mean_orbital_altitude_km,
            mean_beam_divergence_urad: self.mean_beam_divergence_urad,
            mean_cross_talk_suppression_db: self.mean_cross_talk_suppression_db,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            spatial_calibration_merkle_root: self.spatial_calibration_merkle_root,
            diversity_telemetry_digest: self.diversity_telemetry_digest,
            latched_post_state_root: self.latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let pre_mac_bytes = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamh_mac(&pre_mac_bytes[0..208], &self.auth_key);

        Ok((self.latched_post_state_root, desc))
    }

    pub fn execute_full_hamh_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamhSpatialCalibrationEntry],
        telemetry: &[HamhDiversityTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        target_epoch: u32,
    ) -> Result<(HamhDescriptor, [u8; HAMH_SPATIAL_MULTIPLEXING_WIRE_LEN]), HamhSpatialError> {
        let t0 = Instant::now();
        self.initialize_spatial_mesh_and_calibration(
            profile_id,
            calibration,
            tx_master,
            rx_target,
        )?;
        self.record_diversity_telemetry(telemetry)?;
        let (_state, mut desc) = self.latch_state(target_epoch)?;

        let execution_latency_ns = t0.elapsed().as_nanos() as u64;
        if execution_latency_ns > MAX_HAMH_LATENCY_NS {
            return Err(HamhSpatialError::ExecutionLatencyBudgetExceeded(
                execution_latency_ns,
            ));
        }
        desc.execution_latency_ns = execution_latency_ns;
        let mut wire = desc.to_wire_bytes();
        desc.keyed_blake3_mac = compute_hamh_mac(&wire[0..208], &self.auth_key);
        wire[208..240].copy_from_slice(&desc.keyed_blake3_mac);
        Ok((desc, wire))
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hamh_roundtrip_wire_encoding() {
        let auth_key = [0x7Cu8; 32];
        let mut engine = HamhSpatialMeshEngine::new(100).with_auth_key(auth_key);

        let calibration = vec![
            make_test_hamh_channel(1),
            make_test_hamh_channel(2),
            make_test_hamh_channel(3),
            make_test_hamh_channel(4),
        ];

        let tx = [0x11u8; 32];
        let rx = [0x22u8; 32];

        assert!(engine
            .initialize_spatial_mesh_and_calibration(
                PROFILE_SPATIAL_MULTIPLEXING_DIVERSITY_FABRIC,
                &calibration,
                &tx,
                &rx,
            )
            .is_ok());

        let telemetry = vec![
            HamhDiversityTelemetryEntry {
                channel_id: 1,
                spatial_fidelity_permille: 980,
                diversity_gain_mdb: 5_000,
                optical_throughput_mbps: 10_000,
            },
            HamhDiversityTelemetryEntry {
                channel_id: 2,
                spatial_fidelity_permille: 975,
                diversity_gain_mdb: 6_000,
                optical_throughput_mbps: 20_000,
            },
            HamhDiversityTelemetryEntry {
                channel_id: 3,
                spatial_fidelity_permille: 990,
                diversity_gain_mdb: 7_500,
                optical_throughput_mbps: 50_000,
            },
            HamhDiversityTelemetryEntry {
                channel_id: 4,
                spatial_fidelity_permille: 965,
                diversity_gain_mdb: 4_500,
                optical_throughput_mbps: 15_000,
            },
        ];

        assert!(engine.record_diversity_telemetry(&telemetry).is_ok());

        let (latched_root, desc) = engine.latch_state(101).expect("Latch state failed");
        assert_eq!(desc.latched_post_state_root, latched_root);

        let wire = desc.to_wire_bytes();
        let decoded = HamhDescriptor::from_wire_bytes(&wire, &auth_key)
            .expect("Decoding wire bytes must succeed");

        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_hamh_lifecycle_success() {
        let mut engine = HamhSpatialMeshEngine::new(42);
        let calibration = vec![make_test_hamh_channel(10)];
        let tx = [0xAAu8; 32];
        let rx = [0xBBu8; 32];

        let merkle = engine
            .initialize_spatial_mesh_and_calibration(
                PROFILE_ORBITAL_DIVERSITY_ROUTING_ROUTINE,
                &calibration,
                &tx,
                &rx,
            )
            .expect("Init failed");
        assert_ne!(merkle, [0u8; 32]);

        let telemetry = vec![HamhDiversityTelemetryEntry {
            channel_id: 10,
            spatial_fidelity_permille: 950,
            diversity_gain_mdb: 3_000,
            optical_throughput_mbps: 5_000,
        }];

        let digest = engine
            .record_diversity_telemetry(&telemetry)
            .expect("Telemetry recording failed");
        assert_ne!(digest, [0u8; 32]);

        let (state_root, desc) = engine.latch_state(43).expect("Latch state failed");
        assert_eq!(desc.epoch, 43);
        assert_eq!(desc.latched_post_state_root, state_root);
        assert_eq!(desc.flags, FLAG_ALL_HAMH_STAGES);
    }

    #[test]
    fn test_hamh_non_monotonic_epoch_rejection() {
        let mut engine = HamhSpatialMeshEngine::new(50);
        let calibration = vec![make_test_hamh_channel(1)];
        let tx = [1u8; 32];
        let rx = [2u8; 32];

        engine
            .initialize_spatial_mesh_and_calibration(
                PROFILE_DEEP_SPACE_HIGH_THROUGHPUT_MESH,
                &calibration,
                &tx,
                &rx,
            )
            .unwrap();

        let telemetry = vec![HamhDiversityTelemetryEntry {
            channel_id: 1,
            spatial_fidelity_permille: 920,
            diversity_gain_mdb: 1_000,
            optical_throughput_mbps: 1_000,
        }];
        engine.record_diversity_telemetry(&telemetry).unwrap();

        let err = engine.latch_state(50).unwrap_err();
        match err {
            HamhSpatialError::NonMonotonicEpoch { current, attempted } => {
                assert_eq!(current, 50);
                assert_eq!(attempted, 50);
            }
            other => panic!("Expected NonMonotonicEpoch, got {other:?}"),
        }
    }
}
