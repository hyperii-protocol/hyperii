#![forbid(unsafe_code)]

//! Stage 300: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Ultra-Broadband Optical Frequency Comb Channelization & Sub-Carrier Demultiplexing Fabric (HAMU)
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
//! - ADR-531: Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Deep-Space High-Throughput Ultra-Broadband Optical Frequency Comb Channelization & Sub-Carrier Demultiplexing Fabric (Stage 300)
//!
//! Conformance: CONF-282 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 300 CONSTANTS & IDENTIFIERS
// ============================================================================

/// Wire Magic: ASCII bytes 'H', 'A', 'M', 'U' (0x48, 0x41, 0x4D, 0x55).
pub const HAMU_COMB_MAGIC: [u8; 4] = [0x48, 0x41, 0x4D, 0x55];

/// Canonical wire length: strictly 240 bytes.
pub const HAMU_COMB_WIRE_LEN: usize = 240;

/// Wire descriptor version.
pub const HAMU_WIRE_VERSION: u8 = 1;

/// Cryptographic domain separation context for Keyed BLAKE3 MAC.
pub const HAMU_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAMU-FREQUENCY-COMB-CHANNELIZATION-V1";
pub const DOMAIN_HAMU_FREQUENCY_COMB_STR: &str = HAMU_DOMAIN_CONTEXT;

// ============================================================================
// STAGE 300 PROFILES
// ============================================================================

/// Profile 1: Kerr Soliton Microcomb Channelization Routine.
pub const PROFILE_KERR_SOLITON_MICROCOMB_CHANNELIZATION: u16 = 1;

/// Profile 2: Electro-Optic Frequency Comb Slicing Routine.
pub const PROFILE_ELECTRO_OPTIC_FREQUENCY_COMB_SLICING: u16 = 2;

/// Profile 3: Anyonic Continuous-Variable Sub-Carrier Demultiplexing Routine.
pub const PROFILE_ANYONIC_CV_SUBCARRIER_DEMULTIPLEXING: u16 = 3;

/// Profile 4: Interplanetary Broadband Optical Comb Routing Fabric.
pub const PROFILE_INTERPLANETARY_BROADBAND_COMB_ROUTING: u16 = 4;

// ============================================================================
// STAGE 300 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_HAMU_COMB_INITIALIZED: u8 = 0x01;
pub const FLAG_HAMU_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_HAMU_STATE_LATCHED: u8 = 0x04;
pub const FLAG_HAMU_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_HAMU_STAGES: u8 = FLAG_HAMU_COMB_INITIALIZED
    | FLAG_HAMU_TELEMETRY_RESOLVED
    | FLAG_HAMU_STATE_LATCHED
    | FLAG_HAMU_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 300 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_HAMU_NODES: u32 = 1;
pub const MAX_HAMU_NODES: u32 = 1024;
pub const MIN_HAMU_COMB_FIDELITY_PERMILLE: u32 = 900; // 90.0%
pub const MAX_HAMU_COMB_FIDELITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_HAMU_SUBCARRIER_COUNT: u32 = 16;
pub const MAX_HAMU_SUBCARRIER_COUNT: u32 = 4096;
pub const MIN_HAMU_CHANNEL_SPACING_GHZ: u32 = 10;
pub const MAX_HAMU_CHANNEL_SPACING_GHZ: u32 = 200;
pub const MIN_HAMU_OPTICAL_BANDWIDTH_NM: u32 = 10;
pub const MAX_HAMU_OPTICAL_BANDWIDTH_NM: u32 = 200;
pub const MIN_HAMU_CROSSTALK_SUPPRESSION_DB: u32 = 25;
pub const MAX_HAMU_CROSSTALK_SUPPRESSION_DB: u32 = 80;
pub const MIN_HAMU_CARRIER_OFFSET_HZ: u32 = 1;
pub const MAX_HAMU_CARRIER_OFFSET_HZ: u32 = 100_000;
pub const MAX_HAMU_LATENCY_NS: u64 = 10_000_000; // 10.00 ms budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for optical frequency comb channelization profiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamuCombCalibrationEntry {
    pub node_id: u32,
    pub subcarrier_count: u32,
    pub channel_spacing_ghz: u32,
    pub optical_bandwidth_nm: u32,
}

/// Telemetry entry for comb fidelity, crosstalk suppression, and carrier offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamuCombTelemetryEntry {
    pub node_id: u32,
    pub comb_fidelity_permille: u32,
    pub crosstalk_suppression_db: u32,
    pub carrier_offset_hz: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 300 (HAMU).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HamuDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_subcarrier_count: u32,
    pub mean_channel_spacing_ghz: u32,
    pub mean_optical_bandwidth_nm: u32,
    pub mean_comb_fidelity_permille: u32,
    pub mean_crosstalk_suppression_db: u32,
    pub mean_carrier_offset_hz: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub comb_calibration_merkle_root: [u8; 32],
    pub channelization_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

// Compile-time assertion of exactly 240 bytes
const _: () = assert!(core::mem::size_of::<HamuDescriptor>() == 240);

impl HamuDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; HAMU_COMB_WIRE_LEN] {
        let mut bytes = [0u8; HAMU_COMB_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.mean_subcarrier_count.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_channel_spacing_ghz.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_optical_bandwidth_nm.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_comb_fidelity_permille.to_le_bytes());
        bytes[32..36].copy_from_slice(&self.mean_crosstalk_suppression_db.to_le_bytes());
        bytes[36..40].copy_from_slice(&self.mean_carrier_offset_hz.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.comb_calibration_merkle_root);
        bytes[144..176].copy_from_slice(&self.channelization_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn from_wire_bytes(bytes: &[u8], auth_key: &[u8; 32]) -> Result<Self, HamuCombError> {
        if bytes.len() != HAMU_COMB_WIRE_LEN {
            return Err(HamuCombError::InvalidWireLength(bytes.len()));
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAMU_COMB_MAGIC {
            return Err(HamuCombError::InvalidMagic(magic));
        }

        let expected_mac = compute_hamu_mac(&bytes[0..208], auth_key);
        if expected_mac != bytes[208..240] {
            return Err(HamuCombError::MacVerificationFailed);
        }

        let version = bytes[4];
        if version != HAMU_WIRE_VERSION {
            return Err(HamuCombError::InvalidVersion(version));
        }

        let flags = bytes[5];
        if (flags & FLAG_ALL_HAMU_STAGES) != FLAG_ALL_HAMU_STAGES {
            return Err(HamuCombError::MissingLifecycleFlags {
                required: FLAG_ALL_HAMU_STAGES,
                actual: flags,
            });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&profile_id) {
            return Err(HamuCombError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_subcarrier_count =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_channel_spacing_ghz =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_optical_bandwidth_nm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_comb_fidelity_permille =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_crosstalk_suppression_db =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_carrier_offset_hz =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

        let mut latency_bytes = [0u8; 8];
        latency_bytes.copy_from_slice(&bytes[40..48]);
        let execution_latency_ns = u64::from_le_bytes(latency_bytes);
        if execution_latency_ns > MAX_HAMU_LATENCY_NS {
            return Err(HamuCombError::LatencyBudgetExceeded {
                actual_ns: execution_latency_ns,
                max_budget_ns: MAX_HAMU_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);

        if tx_master_hgei == rx_target_hgei {
            return Err(HamuCombError::IdenticalEndpoints);
        }

        let mut comb_calibration_merkle_root = [0u8; 32];
        comb_calibration_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut channelization_telemetry_digest = [0u8; 32];
        channelization_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_subcarrier_count,
            mean_channel_spacing_ghz,
            mean_optical_bandwidth_nm,
            mean_comb_fidelity_permille,
            mean_crosstalk_suppression_db,
            mean_carrier_offset_hz,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            comb_calibration_merkle_root,
            channelization_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }
}

// ============================================================================
// STAGE 300 ERROR TYPES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HamuCombError {
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidWireLength(usize),
    MissingLifecycleFlags {
        required: u8,
        actual: u8,
    },
    UnknownProfile(u16),
    EmptyNodeList,
    ExcessiveNodeCount {
        count: u32,
        max: u32,
    },
    IdenticalEndpoints,
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    SubcarrierCountOutOfRange {
        actual: u32,
        min: u32,
        max: u32,
    },
    ChannelSpacingOutOfRange {
        actual_ghz: u32,
        min_ghz: u32,
        max_ghz: u32,
    },
    OpticalBandwidthOutOfRange {
        actual_nm: u32,
        min_nm: u32,
        max_nm: u32,
    },
    CombFidelityBelowMinimum {
        actual_permille: u32,
        min_permille: u32,
    },
    CrosstalkSuppressionOutOfRange {
        actual_db: u32,
        min_db: u32,
        max_db: u32,
    },
    CarrierOffsetOutOfRange {
        actual_hz: u32,
        min_hz: u32,
        max_hz: u32,
    },
    LatencyBudgetExceeded {
        actual_ns: u64,
        max_budget_ns: u64,
    },
    MacVerificationFailed,
    LifecyclePhaseOutOfSequence(&'static str),
}

impl fmt::Display for HamuCombError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid HAMU wire magic: {m:?}"),
            Self::InvalidVersion(v) => write!(f, "Invalid HAMU wire version: {v}"),
            Self::InvalidWireLength(len) => write!(f, "Invalid HAMU wire length: {len} != 240"),
            Self::MissingLifecycleFlags { required, actual } => {
                write!(
                    f,
                    "Missing lifecycle flags: required {required:#x}, actual {actual:#x}"
                )
            }
            Self::UnknownProfile(p) => write!(f, "Unknown HAMU profile ID: {p}"),
            Self::EmptyNodeList => write!(f, "HAMU node list cannot be empty"),
            Self::ExcessiveNodeCount { count, max } => {
                write!(f, "HAMU node count {count} exceeds maximum {max}")
            }
            Self::IdenticalEndpoints => write!(
                f,
                "HAMU identical endpoints: tx_master cannot equal rx_target"
            ),
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch transition: {next} <= {current}")
            }
            Self::SubcarrierCountOutOfRange { actual, min, max } => {
                write!(f, "Subcarrier count {actual} outside [{min}, {max}]")
            }
            Self::ChannelSpacingOutOfRange {
                actual_ghz,
                min_ghz,
                max_ghz,
            } => {
                write!(
                    f,
                    "Channel spacing {actual_ghz} GHz outside [{min_ghz}, {max_ghz}]"
                )
            }
            Self::OpticalBandwidthOutOfRange {
                actual_nm,
                min_nm,
                max_nm,
            } => {
                write!(
                    f,
                    "Optical bandwidth {actual_nm} nm outside [{min_nm}, {max_nm}]"
                )
            }
            Self::CombFidelityBelowMinimum {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Comb fidelity {actual_permille} permille below minimum {min_permille}"
                )
            }
            Self::CrosstalkSuppressionOutOfRange {
                actual_db,
                min_db,
                max_db,
            } => {
                write!(
                    f,
                    "Crosstalk suppression {actual_db} dB outside [{min_db}, {max_db}]"
                )
            }
            Self::CarrierOffsetOutOfRange {
                actual_hz,
                min_hz,
                max_hz,
            } => {
                write!(
                    f,
                    "Carrier offset {actual_hz} Hz outside [{min_hz}, {max_hz}]"
                )
            }
            Self::LatencyBudgetExceeded {
                actual_ns,
                max_budget_ns,
            } => {
                write!(
                    f,
                    "Execution latency {actual_ns} ns exceeded SLO {max_budget_ns} ns"
                )
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::LifecyclePhaseOutOfSequence(phase) => {
                write!(f, "Lifecycle phase out of sequence: {phase}")
            }
        }
    }
}

impl std::error::Error for HamuCombError {}

pub type HamuError = HamuCombError;

// ============================================================================
// MERKLE TREE & MAC DERIVATION HELPERS
// ============================================================================

pub fn derive_merkle_root_hamu(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return blake3_hash(b"HYPERII-V3-HAMU-EMPTY-MERKLE-ROOT");
    }
    let mut current = leaves.to_vec();
    while current.len() > 1 {
        let mut next = Vec::with_capacity(current.len().div_ceil(2));
        for chunk in current.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next.push(blake3_hash(&concat));
            } else {
                next.push(chunk[0]);
            }
        }
        current = next;
    }
    current[0]
}

pub fn compute_hamu_mac(data: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut payload = Vec::with_capacity(HAMU_DOMAIN_CONTEXT.len() + data.len());
    payload.extend_from_slice(HAMU_DOMAIN_CONTEXT.as_bytes());
    payload.extend_from_slice(data);
    blake3_keyed_hash(key, &payload)
}

// ============================================================================
// STAGE 300 EXECUTION ENGINE
// ============================================================================

#[derive(Debug, Clone)]
pub struct HamuCombChannelizationEngine {
    pub current_epoch: u32,
    pub auth_key: [u8; 32],
    pub step1_merkle_root: Option<[u8; 32]>,
    pub step2_telemetry_digest: Option<[u8; 32]>,
    pub evaluated_nodes_count: u32,
    pub mean_subcarrier_count: u32,
    pub mean_channel_spacing_ghz: u32,
    pub mean_optical_bandwidth_nm: u32,
    pub mean_comb_fidelity_permille: u32,
    pub mean_crosstalk_suppression_db: u32,
    pub mean_carrier_offset_hz: u32,
}

pub type HamuCombEngine = HamuCombChannelizationEngine;
pub type HamuEngine = HamuCombChannelizationEngine;
pub type HamuCalibrationEntry = HamuCombCalibrationEntry;
pub type HamuTelemetryEntry = HamuCombTelemetryEntry;

pub fn make_test_hamu_node(id: u32) -> HamuCombCalibrationEntry {
    HamuCombCalibrationEntry {
        node_id: id,
        subcarrier_count: 64,
        channel_spacing_ghz: 50,
        optical_bandwidth_nm: 40,
    }
}

impl HamuCombChannelizationEngine {
    pub fn new(epoch: u32) -> Self {
        Self {
            current_epoch: epoch,
            auth_key: [0x5Au8; 32],
            step1_merkle_root: None,
            step2_telemetry_digest: None,
            evaluated_nodes_count: 0,
            mean_subcarrier_count: 0,
            mean_channel_spacing_ghz: 0,
            mean_optical_bandwidth_nm: 0,
            mean_comb_fidelity_permille: 0,
            mean_crosstalk_suppression_db: 0,
            mean_carrier_offset_hz: 0,
        }
    }

    pub fn with_auth_key(mut self, key: [u8; 32]) -> Self {
        self.auth_key = key;
        self
    }

    /// Step 1: Calibration profile verification & Merkle tree root calculation.
    pub fn execute_step1_verify_calibration(
        &mut self,
        profile_id: u16,
        calibration: &[HamuCombCalibrationEntry],
    ) -> Result<[u8; 32], HamuCombError> {
        if !(1..=4).contains(&profile_id) {
            return Err(HamuCombError::UnknownProfile(profile_id));
        }
        if calibration.is_empty() {
            return Err(HamuCombError::EmptyNodeList);
        }
        if calibration.len() > MAX_HAMU_NODES as usize {
            return Err(HamuCombError::ExcessiveNodeCount {
                count: calibration.len() as u32,
                max: MAX_HAMU_NODES,
            });
        }

        let mut sum_subcarrier: u64 = 0;
        let mut sum_spacing: u64 = 0;
        let mut sum_bandwidth: u64 = 0;

        let mut leaf_digests = Vec::with_capacity(calibration.len());
        for entry in calibration {
            if entry.subcarrier_count < MIN_HAMU_SUBCARRIER_COUNT
                || entry.subcarrier_count > MAX_HAMU_SUBCARRIER_COUNT
            {
                return Err(HamuCombError::SubcarrierCountOutOfRange {
                    actual: entry.subcarrier_count,
                    min: MIN_HAMU_SUBCARRIER_COUNT,
                    max: MAX_HAMU_SUBCARRIER_COUNT,
                });
            }
            if entry.channel_spacing_ghz < MIN_HAMU_CHANNEL_SPACING_GHZ
                || entry.channel_spacing_ghz > MAX_HAMU_CHANNEL_SPACING_GHZ
            {
                return Err(HamuCombError::ChannelSpacingOutOfRange {
                    actual_ghz: entry.channel_spacing_ghz,
                    min_ghz: MIN_HAMU_CHANNEL_SPACING_GHZ,
                    max_ghz: MAX_HAMU_CHANNEL_SPACING_GHZ,
                });
            }
            if entry.optical_bandwidth_nm < MIN_HAMU_OPTICAL_BANDWIDTH_NM
                || entry.optical_bandwidth_nm > MAX_HAMU_OPTICAL_BANDWIDTH_NM
            {
                return Err(HamuCombError::OpticalBandwidthOutOfRange {
                    actual_nm: entry.optical_bandwidth_nm,
                    min_nm: MIN_HAMU_OPTICAL_BANDWIDTH_NM,
                    max_nm: MAX_HAMU_OPTICAL_BANDWIDTH_NM,
                });
            }

            sum_subcarrier += entry.subcarrier_count as u64;
            sum_spacing += entry.channel_spacing_ghz as u64;
            sum_bandwidth += entry.optical_bandwidth_nm as u64;

            let mut node_leaf = [0u8; 16];
            node_leaf[0..4].copy_from_slice(&entry.node_id.to_le_bytes());
            node_leaf[4..8].copy_from_slice(&entry.subcarrier_count.to_le_bytes());
            node_leaf[8..12].copy_from_slice(&entry.channel_spacing_ghz.to_le_bytes());
            node_leaf[12..16].copy_from_slice(&entry.optical_bandwidth_nm.to_le_bytes());
            leaf_digests.push(blake3_hash(&node_leaf));
        }

        let n = calibration.len() as u64;
        self.mean_subcarrier_count = (sum_subcarrier / n) as u32;
        self.mean_channel_spacing_ghz = (sum_spacing / n) as u32;
        self.mean_optical_bandwidth_nm = (sum_bandwidth / n) as u32;

        let root = derive_merkle_root_hamu(&leaf_digests);
        self.step1_merkle_root = Some(root);
        Ok(root)
    }

    /// Step 2: Telemetry verification & state digest resolution.
    pub fn execute_step2_resolve_telemetry(
        &mut self,
        telemetry: &[HamuCombTelemetryEntry],
    ) -> Result<[u8; 32], HamuCombError> {
        if self.step1_merkle_root.is_none() {
            return Err(HamuCombError::LifecyclePhaseOutOfSequence(
                "Step 1 calibration must be executed prior to Step 2 telemetry",
            ));
        }
        if telemetry.is_empty() {
            return Err(HamuCombError::EmptyNodeList);
        }
        if telemetry.len() > MAX_HAMU_NODES as usize {
            return Err(HamuCombError::ExcessiveNodeCount {
                count: telemetry.len() as u32,
                max: MAX_HAMU_NODES,
            });
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_suppression: u64 = 0;
        let mut sum_offset: u64 = 0;

        let mut raw_bytes = Vec::with_capacity(telemetry.len() * 16);
        for entry in telemetry {
            if entry.comb_fidelity_permille < MIN_HAMU_COMB_FIDELITY_PERMILLE
                || entry.comb_fidelity_permille > MAX_HAMU_COMB_FIDELITY_PERMILLE
            {
                return Err(HamuCombError::CombFidelityBelowMinimum {
                    actual_permille: entry.comb_fidelity_permille,
                    min_permille: MIN_HAMU_COMB_FIDELITY_PERMILLE,
                });
            }
            if entry.crosstalk_suppression_db < MIN_HAMU_CROSSTALK_SUPPRESSION_DB
                || entry.crosstalk_suppression_db > MAX_HAMU_CROSSTALK_SUPPRESSION_DB
            {
                return Err(HamuCombError::CrosstalkSuppressionOutOfRange {
                    actual_db: entry.crosstalk_suppression_db,
                    min_db: MIN_HAMU_CROSSTALK_SUPPRESSION_DB,
                    max_db: MAX_HAMU_CROSSTALK_SUPPRESSION_DB,
                });
            }
            if entry.carrier_offset_hz < MIN_HAMU_CARRIER_OFFSET_HZ
                || entry.carrier_offset_hz > MAX_HAMU_CARRIER_OFFSET_HZ
            {
                return Err(HamuCombError::CarrierOffsetOutOfRange {
                    actual_hz: entry.carrier_offset_hz,
                    min_hz: MIN_HAMU_CARRIER_OFFSET_HZ,
                    max_hz: MAX_HAMU_CARRIER_OFFSET_HZ,
                });
            }

            sum_fidelity += entry.comb_fidelity_permille as u64;
            sum_suppression += entry.crosstalk_suppression_db as u64;
            sum_offset += entry.carrier_offset_hz as u64;

            raw_bytes.extend_from_slice(&entry.node_id.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.comb_fidelity_permille.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.crosstalk_suppression_db.to_le_bytes());
            raw_bytes.extend_from_slice(&entry.carrier_offset_hz.to_le_bytes());
        }

        let n = telemetry.len() as u64;
        self.evaluated_nodes_count = telemetry.len() as u32;
        self.mean_comb_fidelity_permille = (sum_fidelity / n) as u32;
        self.mean_crosstalk_suppression_db = (sum_suppression / n) as u32;
        self.mean_carrier_offset_hz = (sum_offset / n) as u32;

        let digest = blake3_hash(&raw_bytes);
        self.step2_telemetry_digest = Some(digest);
        Ok(digest)
    }

    /// Step 3: State latching, monotonic epoch progression, and keyed BLAKE3 signing.
    pub fn execute_step3_latch_and_sign(
        &mut self,
        profile_id: u16,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
        elapsed_ns: u64,
    ) -> Result<(HamuDescriptor, [u8; HAMU_COMB_WIRE_LEN]), HamuCombError> {
        let merkle_root =
            self.step1_merkle_root
                .ok_or(HamuCombError::LifecyclePhaseOutOfSequence(
                    "Step 1 must be completed prior to Step 3",
                ))?;
        let telemetry_digest =
            self.step2_telemetry_digest
                .ok_or(HamuCombError::LifecyclePhaseOutOfSequence(
                    "Step 2 must be completed prior to Step 3",
                ))?;

        if next_epoch <= self.current_epoch {
            return Err(HamuCombError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if tx_master == rx_target {
            return Err(HamuCombError::IdenticalEndpoints);
        }
        if elapsed_ns > MAX_HAMU_LATENCY_NS {
            return Err(HamuCombError::LatencyBudgetExceeded {
                actual_ns: elapsed_ns,
                max_budget_ns: MAX_HAMU_LATENCY_NS,
            });
        }

        // Post-state root anchoring
        let mut state_material = [0u8; 104];
        state_material[0..32].copy_from_slice(&merkle_root);
        state_material[32..64].copy_from_slice(&telemetry_digest);
        state_material[64..96].copy_from_slice(tx_master);
        state_material[96..100].copy_from_slice(&next_epoch.to_le_bytes());
        state_material[100..104].copy_from_slice(&(profile_id as u32).to_le_bytes());
        let latched_post_state_root = blake3_hash(&state_material);

        let mut desc = HamuDescriptor {
            magic: HAMU_COMB_MAGIC,
            version: HAMU_WIRE_VERSION,
            flags: FLAG_ALL_HAMU_STAGES,
            profile_id,
            epoch: next_epoch,
            evaluated_nodes_count: self.evaluated_nodes_count,
            mean_subcarrier_count: self.mean_subcarrier_count,
            mean_channel_spacing_ghz: self.mean_channel_spacing_ghz,
            mean_optical_bandwidth_nm: self.mean_optical_bandwidth_nm,
            mean_comb_fidelity_permille: self.mean_comb_fidelity_permille,
            mean_crosstalk_suppression_db: self.mean_crosstalk_suppression_db,
            mean_carrier_offset_hz: self.mean_carrier_offset_hz,
            execution_latency_ns: elapsed_ns,
            tx_master_hgei: *tx_master,
            rx_target_hgei: *rx_target,
            comb_calibration_merkle_root: merkle_root,
            channelization_telemetry_digest: telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_without_mac = desc.to_wire_bytes();
        let mac = compute_hamu_mac(&raw_without_mac[0..208], &self.auth_key);
        desc.keyed_blake3_mac = mac;

        self.current_epoch = next_epoch;
        Ok((desc, desc.to_wire_bytes()))
    }

    /// Full canonical 3-step orchestration with duration measurement.
    pub fn execute_full_hamu_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[HamuCombCalibrationEntry],
        telemetry: &[HamuCombTelemetryEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
        next_epoch: u32,
    ) -> Result<(HamuDescriptor, [u8; HAMU_COMB_WIRE_LEN]), HamuCombError> {
        let start = Instant::now();
        self.execute_step1_verify_calibration(profile_id, calibration)?;
        self.execute_step2_resolve_telemetry(telemetry)?;
        let elapsed_ns = start.elapsed().as_nanos() as u64;
        self.execute_step3_latch_and_sign(profile_id, tx_master, rx_target, next_epoch, elapsed_ns)
    }
}

// ============================================================================
// STAGE 300 UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_keys() -> ([u8; 32], [u8; 32], [u8; 32]) {
        ([0x11u8; 32], [0x22u8; 32], [0x5Au8; 32])
    }

    fn sample_calibration() -> Vec<HamuCombCalibrationEntry> {
        vec![
            HamuCombCalibrationEntry {
                node_id: 1,
                subcarrier_count: 64,
                channel_spacing_ghz: 50,
                optical_bandwidth_nm: 40,
            },
            HamuCombCalibrationEntry {
                node_id: 2,
                subcarrier_count: 128,
                channel_spacing_ghz: 25,
                optical_bandwidth_nm: 80,
            },
        ]
    }

    fn sample_telemetry() -> Vec<HamuCombTelemetryEntry> {
        vec![
            HamuCombTelemetryEntry {
                node_id: 1,
                comb_fidelity_permille: 985,
                crosstalk_suppression_db: 45,
                carrier_offset_hz: 500,
            },
            HamuCombTelemetryEntry {
                node_id: 2,
                comb_fidelity_permille: 990,
                crosstalk_suppression_db: 55,
                carrier_offset_hz: 250,
            },
        ]
    }

    #[test]
    fn test_stage300_hamu_full_lifecycle_success() {
        let (tx, rx, key) = dummy_keys();
        let mut engine = HamuCombChannelizationEngine::new(0).with_auth_key(key);
        let (desc, wire) = engine
            .execute_full_hamu_lifecycle(
                PROFILE_KERR_SOLITON_MICROCOMB_CHANNELIZATION,
                &sample_calibration(),
                &sample_telemetry(),
                &tx,
                &rx,
                1,
            )
            .expect("lifecycle ok");

        assert_eq!(desc.magic, HAMU_COMB_MAGIC);
        assert_eq!(desc.version, HAMU_WIRE_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_HAMU_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_subcarrier_count, 96);
        assert_eq!(desc.mean_comb_fidelity_permille, 987);
        assert_eq!(desc.mean_crosstalk_suppression_db, 50);
        assert_eq!(wire.len(), HAMU_COMB_WIRE_LEN);

        let decoded = HamuDescriptor::from_wire_bytes(&wire, &key).expect("decode ok");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_stage300_hamu_tamper_matrix_rejection() {
        let (tx, rx, key) = dummy_keys();
        let mut engine = HamuCombChannelizationEngine::new(0).with_auth_key(key);
        let (_desc, wire) = engine
            .execute_full_hamu_lifecycle(
                PROFILE_ELECTRO_OPTIC_FREQUENCY_COMB_SLICING,
                &sample_calibration(),
                &sample_telemetry(),
                &tx,
                &rx,
                1,
            )
            .expect("lifecycle ok");

        // 16-point adversarial bit-tamper matrix across distinct byte offsets
        let tamper_offsets = [
            0, 3, 4, 5, 6, 8, 12, 40, 48, 80, 112, 144, 176, 196, 207, 239,
        ];
        for &offset in &tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            let res = HamuDescriptor::from_wire_bytes(&tampered, &key);
            assert!(
                res.is_err(),
                "Tampering at offset {offset} must fail verification"
            );
        }
    }

    #[test]
    fn test_stage300_hamu_epoch_regression_and_endpoint_collision() {
        let (tx, rx, key) = dummy_keys();
        let mut engine = HamuCombChannelizationEngine::new(0).with_auth_key(key);
        let collision_res = engine.execute_full_hamu_lifecycle(
            PROFILE_ANYONIC_CV_SUBCARRIER_DEMULTIPLEXING,
            &sample_calibration(),
            &sample_telemetry(),
            &tx,
            &tx, // identical endpoints
            1,
        );
        assert_eq!(collision_res.err(), Some(HamuCombError::IdenticalEndpoints));

        let mut engine2 = HamuCombChannelizationEngine::new(5).with_auth_key(key);
        let reg_res = engine2.execute_full_hamu_lifecycle(
            PROFILE_INTERPLANETARY_BROADBAND_COMB_ROUTING,
            &sample_calibration(),
            &sample_telemetry(),
            &tx,
            &rx,
            5, // proposed epoch <= current epoch
        );
        assert!(matches!(
            reg_res.err(),
            Some(HamuCombError::NonMonotonicEpoch {
                current: 5,
                next: 5
            })
        ));
    }
}
