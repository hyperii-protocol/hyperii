#![forbid(unsafe_code)]
//! # Stage 230: Trans-Atmospheric Space-Ground Coherent Orbital Angular Momentum (OAM) Feeder Fabric (`OAMF`)
//!
//! Normative References:
//! - ADR-001: Cryptographic Separation, Key Derivation & Canonical Wire Layout
//! - ADR-005: Line-Rate Frame Processing & Ingress Offload Validation
//! - ADR-011: Monotonic Epoch Progression & Anti-Replay Ratchet Guards
//! - ADR-309: Wire Layout, Byte Packing & Alignment Invariants
//! - ADR-311: Class-Partitioned Credit Pool Isolation
//! - ADR-360: High-Capacity Free-Space Optical Transmission & Spatial Multiplexing
//! - ADR-397: Trans-Atmospheric Spiral Wavefront Correction & Adaptive Optics
//! - ADR-461: Space-Ground Coherent OAM Multiplexed Free-Space Optical Feeder Mesh Fabric (Stage 230)
//!
//! Conformance: CONF-212 (IETF draft-hyperii-core-protocol-03)

use core::fmt;
use hyperii_crypto::{blake3_hash, blake3_keyed_hash};
use std::time::Instant;

// ============================================================================
// STAGE 230 CONSTANTS & MAGIC
// ============================================================================

/// Wire Magic: ASCII bytes "OAMF" (0x4F, 0x41, 0x4D, 0x46).
pub const OAMF_FEEDER_FABRIC_MAGIC: [u8; 4] = [0x4F, 0x41, 0x4D, 0x46];

/// Current Protocol Version for Stage 230.
pub const OAMF_FEEDER_FABRIC_VERSION: u8 = 1;

/// Canonical wire length for Stage 230: strictly 240 bytes.
pub const OAMF_FEEDER_FABRIC_WIRE_LEN: usize = 240;

/// Domain separation context string for keyed BLAKE3 MAC attestation.
pub const DOMAIN_OAMF_FEEDER_FABRIC_STR: &str = "HYPERII-V3-OAMF-FEEDER-FABRIC-V1";

// ============================================================================
// STAGE 230 PROFILES
// ============================================================================

/// Profile 1: LEO Feeder Uplink Turbulence-Compensated (vortex beam mode sorting, adaptive optics).
pub const PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED: u16 = 1;

/// Profile 2: GEO Feeder Downlink High-Throughput OAM (ultra-dense multi-state OAM multiplexing).
pub const PROFILE_GEO_FEEDER_DOWNLINK_HIGH_THROUGHPUT_OAM: u16 = 2;

/// Profile 3: Inter-Satellite Cross-Link OAM Fabric (vacuum transmission, high topological charge).
pub const PROFILE_INTER_SATELLITE_CROSS_LINK_OAM_FABRIC: u16 = 3;

/// Profile 4: Ground Station Adaptive Spiral Phase Recovery (complex phase retrieval & demux).
pub const PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY: u16 = 4;

// ============================================================================
// STAGE 230 LIFECYCLE FLAGS
// ============================================================================

pub const FLAG_OAMF_VORTEX_ARRAY_INITIALIZED: u8 = 0x01;
pub const FLAG_OAMF_FEEDER_TELEMETRY_RESOLVED: u8 = 0x02;
pub const FLAG_OAMF_STATE_LATCHED: u8 = 0x04;
pub const FLAG_OAMF_DESCRIPTOR_SEALED: u8 = 0x08;
pub const FLAG_ALL_OAMF_STAGES: u8 = FLAG_OAMF_VORTEX_ARRAY_INITIALIZED
    | FLAG_OAMF_FEEDER_TELEMETRY_RESOLVED
    | FLAG_OAMF_STATE_LATCHED
    | FLAG_OAMF_DESCRIPTOR_SEALED;

// ============================================================================
// STAGE 230 BOUNDS & BUDGETS
// ============================================================================

pub const MIN_OAMF_VORTEX_MODES: u32 = 1;
pub const MAX_OAMF_VORTEX_MODES: u32 = 128;
pub const MIN_OAMF_THROUGHPUT_GBPS: u32 = 10;
pub const MAX_OAMF_THROUGHPUT_GBPS: u32 = 10_000; // 10 Tbps
pub const MIN_OAMF_MODE_PURITY_PERMILLE: u32 = 700; // 70.0%
pub const MAX_OAMF_MODE_PURITY_PERMILLE: u32 = 1000; // 100.0%
pub const MIN_OAMF_CROSSTALK_DB_SCALED_100: u32 = 1000; // 10.00 dB isolation
pub const MAX_OAMF_CROSSTALK_DB_SCALED_100: u32 = 5000; // 50.00 dB isolation
pub const MIN_OAMF_COUPLING_EFFICIENCY_PERMILLE: u32 = 500; // 50.0%
pub const MAX_OAMF_COUPLING_EFFICIENCY_PERMILLE: u32 = 1000; // 100.0%
pub const MAX_OAMF_LATENCY_NS: u64 = 10_000_000; // 10.00 ms SLO budget

// ============================================================================
// ENTRY STRUCTS
// ============================================================================

/// Calibration entry for a single vortex beam generation and phase mask channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OamfVortexCalibrationEntry {
    pub vortex_mode_id: u32,
    pub topological_charge_encoded: u32,
    pub aperture_diameter_mm: u32,
    pub initial_phase_offset_mrad: u32,
}

/// Telemetry entry for spatial modal demultiplexing, purity, and inter-modal crosstalk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OamfTelemetryEntry {
    pub beam_index: u32,
    pub mode_purity_permille: u32,
    pub inter_modal_crosstalk_db_scaled_100: u32,
    pub received_optical_snr_cb: u32,
}

// ============================================================================
// CANONICAL 240-BYTE WIRE DESCRIPTOR
// ============================================================================

/// Canonical 240-byte wire descriptor for Stage 230 OAM Feeder Fabric.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OamfDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_vortex_modes_count: u32,
    pub aggregate_feeder_throughput_gbps: u32,
    pub mean_mode_purity_permille: u32,
    pub mean_inter_modal_crosstalk_db_scaled_100: u32,
    pub mean_spiral_wavefront_residual_mrad: u32,
    pub mean_turbulence_scintillation_index_scaled_1e4: u32,
    pub mean_coupling_efficiency_permille: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub vortex_array_merkle_root: [u8; 32],
    pub feeder_telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<OamfDescriptor>() == OAMF_FEEDER_FABRIC_WIRE_LEN);

impl OamfDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; OAMF_FEEDER_FABRIC_WIRE_LEN] {
        let mut bytes = [0u8; OAMF_FEEDER_FABRIC_WIRE_LEN];
        bytes[0..4].copy_from_slice(&self.magic);
        bytes[4] = self.version;
        bytes[5] = self.flags;
        bytes[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.evaluated_vortex_modes_count.to_le_bytes());
        bytes[16..20].copy_from_slice(&self.aggregate_feeder_throughput_gbps.to_le_bytes());
        bytes[20..24].copy_from_slice(&self.mean_mode_purity_permille.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.mean_inter_modal_crosstalk_db_scaled_100.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.mean_spiral_wavefront_residual_mrad.to_le_bytes());
        bytes[32..36].copy_from_slice(
            &self
                .mean_turbulence_scintillation_index_scaled_1e4
                .to_le_bytes(),
        );
        bytes[36..40].copy_from_slice(&self.mean_coupling_efficiency_permille.to_le_bytes());
        bytes[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.tx_master_hgei);
        bytes[80..112].copy_from_slice(&self.rx_target_hgei);
        bytes[112..144].copy_from_slice(&self.vortex_array_merkle_root);
        bytes[144..176].copy_from_slice(&self.feeder_telemetry_digest);
        bytes[176..208].copy_from_slice(&self.latched_post_state_root);
        bytes[208..240].copy_from_slice(&self.keyed_blake3_mac);
        bytes
    }

    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let wire = self.to_wire_bytes();
        compute_oamf_mac(&wire[0..208], auth_key)
    }

    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let computed = self.compute_mac(auth_key);
        computed == self.keyed_blake3_mac
    }

    pub fn from_wire_bytes(
        bytes: &[u8; OAMF_FEEDER_FABRIC_WIRE_LEN],
        auth_key: &[u8; 32],
    ) -> Result<Self, OamfFeederFabricError> {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != OAMF_FEEDER_FABRIC_MAGIC {
            return Err(OamfFeederFabricError::InvalidMagic { found: magic });
        }

        let version = bytes[4];
        if version != OAMF_FEEDER_FABRIC_VERSION {
            return Err(OamfFeederFabricError::UnsupportedVersion { found: version });
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_OAMF_STAGES {
            return Err(OamfFeederFabricError::InvalidFlags { found: flags });
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED
            ..=PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY)
            .contains(&profile_id)
        {
            return Err(OamfFeederFabricError::InvalidProfileId { profile_id });
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_vortex_modes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_OAMF_VORTEX_MODES..=MAX_OAMF_VORTEX_MODES).contains(&evaluated_vortex_modes_count)
        {
            return Err(OamfFeederFabricError::VortexModesOutOfBounds {
                count: evaluated_vortex_modes_count,
            });
        }

        let aggregate_feeder_throughput_gbps =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_OAMF_THROUGHPUT_GBPS..=MAX_OAMF_THROUGHPUT_GBPS)
            .contains(&aggregate_feeder_throughput_gbps)
        {
            return Err(OamfFeederFabricError::ThroughputOutOfBounds {
                throughput_gbps: aggregate_feeder_throughput_gbps,
            });
        }

        let mean_mode_purity_permille =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if !(MIN_OAMF_MODE_PURITY_PERMILLE..=MAX_OAMF_MODE_PURITY_PERMILLE)
            .contains(&mean_mode_purity_permille)
        {
            return Err(OamfFeederFabricError::ModePurityOutOfBounds {
                purity_permille: mean_mode_purity_permille,
            });
        }

        let mean_inter_modal_crosstalk_db_scaled_100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_OAMF_CROSSTALK_DB_SCALED_100..=MAX_OAMF_CROSSTALK_DB_SCALED_100)
            .contains(&mean_inter_modal_crosstalk_db_scaled_100)
        {
            return Err(OamfFeederFabricError::CrosstalkOutOfBounds {
                crosstalk_scaled: mean_inter_modal_crosstalk_db_scaled_100,
            });
        }

        let mean_spiral_wavefront_residual_mrad =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_turbulence_scintillation_index_scaled_1e4 =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_coupling_efficiency_permille =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        if !(MIN_OAMF_COUPLING_EFFICIENCY_PERMILLE..=MAX_OAMF_COUPLING_EFFICIENCY_PERMILLE)
            .contains(&mean_coupling_efficiency_permille)
        {
            return Err(OamfFeederFabricError::CouplingEfficiencyOutOfBounds {
                efficiency_permille: mean_coupling_efficiency_permille,
            });
        }

        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_OAMF_LATENCY_NS {
            return Err(OamfFeederFabricError::ExecutionLatencyExceeded {
                latency_ns: execution_latency_ns,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);

        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        if tx_master_hgei == rx_target_hgei {
            return Err(OamfFeederFabricError::EndpointIdentityCollision);
        }

        let mut vortex_array_merkle_root = [0u8; 32];
        vortex_array_merkle_root.copy_from_slice(&bytes[112..144]);

        let mut feeder_telemetry_digest = [0u8; 32];
        feeder_telemetry_digest.copy_from_slice(&bytes[144..176]);

        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);

        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_vortex_modes_count,
            aggregate_feeder_throughput_gbps,
            mean_mode_purity_permille,
            mean_inter_modal_crosstalk_db_scaled_100,
            mean_spiral_wavefront_residual_mrad,
            mean_turbulence_scintillation_index_scaled_1e4,
            mean_coupling_efficiency_permille,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            vortex_array_merkle_root,
            feeder_telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if !desc.verify_mac(auth_key) {
            return Err(OamfFeederFabricError::MacVerificationFailed);
        }

        Ok(desc)
    }
}

// ============================================================================
// STAGE 230 ERROR TYPE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OamfFeederFabricError {
    InvalidMagic {
        found: [u8; 4],
    },
    UnsupportedVersion {
        found: u8,
    },
    InvalidFlags {
        found: u8,
    },
    InvalidProfileId {
        profile_id: u16,
    },
    EmptyCalibrationEntries,
    EmptyTelemetryEntries,
    VortexModesOutOfBounds {
        count: u32,
    },
    ThroughputOutOfBounds {
        throughput_gbps: u32,
    },
    ModePurityOutOfBounds {
        purity_permille: u32,
    },
    CrosstalkOutOfBounds {
        crosstalk_scaled: u32,
    },
    CouplingEfficiencyOutOfBounds {
        efficiency_permille: u32,
    },
    MismatchedEntryCount {
        calibration_count: usize,
        telemetry_count: usize,
    },
    NonMonotonicEpoch {
        current: u32,
        next: u32,
    },
    EndpointIdentityCollision,
    ExecutionLatencyExceeded {
        latency_ns: u64,
    },
    MacVerificationFailed,
    InvalidLifecycleOrder {
        required: u8,
        current: u8,
    },
}

impl fmt::Display for OamfFeederFabricError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic { found } => write!(f, "Invalid OAMF magic bytes: {:?}", found),
            Self::UnsupportedVersion { found } => write!(f, "Unsupported OAMF version: {}", found),
            Self::InvalidFlags { found } => write!(f, "Invalid OAMF flags: 0x{:02x}", found),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid OAMF profile ID: {}", profile_id)
            }
            Self::EmptyCalibrationEntries => write!(f, "Calibration entries cannot be empty"),
            Self::EmptyTelemetryEntries => write!(f, "Telemetry entries cannot be empty"),
            Self::VortexModesOutOfBounds { count } => {
                write!(f, "Vortex modes out of bounds: {}", count)
            }
            Self::ThroughputOutOfBounds { throughput_gbps } => {
                write!(f, "Throughput out of bounds: {} Gbps", throughput_gbps)
            }
            Self::ModePurityOutOfBounds { purity_permille } => {
                write!(f, "Mode purity out of bounds: {} permille", purity_permille)
            }
            Self::CrosstalkOutOfBounds { crosstalk_scaled } => {
                write!(f, "Crosstalk out of bounds: {} dB/100", crosstalk_scaled)
            }
            Self::CouplingEfficiencyOutOfBounds {
                efficiency_permille,
            } => write!(
                f,
                "Coupling efficiency out of bounds: {} permille",
                efficiency_permille
            ),
            Self::MismatchedEntryCount {
                calibration_count,
                telemetry_count,
            } => write!(
                f,
                "Entry count mismatch: cal={}, telem={}",
                calibration_count, telemetry_count
            ),
            Self::NonMonotonicEpoch { current, next } => {
                write!(f, "Non-monotonic epoch: current={}, next={}", current, next)
            }
            Self::EndpointIdentityCollision => {
                write!(f, "Tx master and Rx target identities cannot be identical")
            }
            Self::ExecutionLatencyExceeded { latency_ns } => {
                write!(f, "Execution latency exceeded SLO: {} ns", latency_ns)
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::InvalidLifecycleOrder { required, current } => write!(
                f,
                "Invalid lifecycle order: required 0x{:02x}, current 0x{:02x}",
                required, current
            ),
        }
    }
}

impl std::error::Error for OamfFeederFabricError {}

// ============================================================================
// MERKLE & MAC HELPERS
// ============================================================================

pub fn compute_oamf_mac(data: &[u8], auth_key: &[u8; 32]) -> [u8; 32] {
    let mut prefixed = Vec::with_capacity(DOMAIN_OAMF_FEEDER_FABRIC_STR.len() + data.len());
    prefixed.extend_from_slice(DOMAIN_OAMF_FEEDER_FABRIC_STR.as_bytes());
    prefixed.extend_from_slice(data);
    blake3_keyed_hash(auth_key, &prefixed)
}

pub fn compute_oamf_merkle_root(entries: &[OamfVortexCalibrationEntry]) -> [u8; 32] {
    if entries.is_empty() {
        return [0u8; 32];
    }
    let mut current_layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&e.vortex_mode_id.to_le_bytes());
            buf[4..8].copy_from_slice(&e.topological_charge_encoded.to_le_bytes());
            buf[8..12].copy_from_slice(&e.aperture_diameter_mm.to_le_bytes());
            buf[12..16].copy_from_slice(&e.initial_phase_offset_mrad.to_le_bytes());
            blake3_hash(&buf)
        })
        .collect();

    while current_layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
        for chunk in current_layer.chunks(2) {
            if chunk.len() == 2 {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[1]);
                next_layer.push(blake3_hash(&combined));
            } else {
                let mut combined = [0u8; 64];
                combined[0..32].copy_from_slice(&chunk[0]);
                combined[32..64].copy_from_slice(&chunk[0]);
                next_layer.push(blake3_hash(&combined));
            }
        }
        current_layer = next_layer;
    }
    current_layer[0]
}

pub fn make_test_oamf_node(b: u8) -> [u8; 32] {
    let mut id = [b; 32];
    id[0] = 0xBB;
    id[31] = b;
    id
}

// ============================================================================
// STAGE 230 STATE MACHINE ENGINE
// ============================================================================

/// Deterministic 3-step state machine engine for Stage 230 OAM Feeder Fabric.
pub struct OamfFeederFabricEngine {
    current_epoch: u32,
    lifecycle_flags: u8,
    profile_id: u16,
    evaluated_vortex_modes: u32,
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    vortex_array_merkle_root: [u8; 32],
    feeder_telemetry_digest: [u8; 32],
    auth_key: [u8; 32],
    pub aggregate_feeder_throughput_gbps: u32,
    pub mean_mode_purity_permille: u32,
    pub mean_inter_modal_crosstalk_db_scaled_100: u32,
    pub mean_spiral_wavefront_residual_mrad: u32,
    pub mean_turbulence_scintillation_index_scaled_1e4: u32,
    pub mean_coupling_efficiency_permille: u32,
}

impl OamfFeederFabricEngine {
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            current_epoch: initial_epoch,
            lifecycle_flags: 0,
            profile_id: 0,
            evaluated_vortex_modes: 0,
            tx_master_hgei: [0u8; 32],
            rx_target_hgei: [0u8; 32],
            vortex_array_merkle_root: [0u8; 32],
            feeder_telemetry_digest: [0u8; 32],
            auth_key: [0x5Au8; 32],
            aggregate_feeder_throughput_gbps: 0,
            mean_mode_purity_permille: 0,
            mean_inter_modal_crosstalk_db_scaled_100: 0,
            mean_spiral_wavefront_residual_mrad: 0,
            mean_turbulence_scintillation_index_scaled_1e4: 0,
            mean_coupling_efficiency_permille: 0,
        }
    }

    pub fn with_auth_key(mut self, auth_key: [u8; 32]) -> Self {
        self.auth_key = auth_key;
        self
    }

    /// Step 1: Initialize vortex array and wavefront calibration.
    pub fn initialize_vortex_array_and_feeder(
        &mut self,
        profile_id: u16,
        entries: &[OamfVortexCalibrationEntry],
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<[u8; 32], OamfFeederFabricError> {
        if !(PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED
            ..=PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY)
            .contains(&profile_id)
        {
            return Err(OamfFeederFabricError::InvalidProfileId { profile_id });
        }
        if entries.is_empty() {
            return Err(OamfFeederFabricError::EmptyCalibrationEntries);
        }
        let count = entries.len() as u32;
        if !(MIN_OAMF_VORTEX_MODES..=MAX_OAMF_VORTEX_MODES).contains(&count) {
            return Err(OamfFeederFabricError::VortexModesOutOfBounds { count });
        }
        if tx_master == rx_target {
            return Err(OamfFeederFabricError::EndpointIdentityCollision);
        }

        self.profile_id = profile_id;
        self.evaluated_vortex_modes = count;
        self.tx_master_hgei = *tx_master;
        self.rx_target_hgei = *rx_target;

        let total_phase: u64 = entries
            .iter()
            .map(|e| e.initial_phase_offset_mrad as u64)
            .sum();
        let avg_phase = (total_phase / count as u64) as u32;

        // Spiral wavefront residual from phase calibration
        self.mean_spiral_wavefront_residual_mrad = (avg_phase + 40).min(500);

        // Turbulence scintillation index from profile
        self.mean_turbulence_scintillation_index_scaled_1e4 = match profile_id {
            PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED => 1800,
            PROFILE_GEO_FEEDER_DOWNLINK_HIGH_THROUGHPUT_OAM => 1200,
            PROFILE_INTER_SATELLITE_CROSS_LINK_OAM_FABRIC => 100, // Near zero in vacuum
            PROFILE_GROUND_STATION_ADAPTIVE_SPIRAL_PHASE_RECOVERY => 2200,
            _ => 1500,
        };

        let root = compute_oamf_merkle_root(entries);
        self.vortex_array_merkle_root = root;
        self.lifecycle_flags |= FLAG_OAMF_VORTEX_ARRAY_INITIALIZED;
        Ok(root)
    }

    /// Step 2: Resolve feeder telemetry, calculate aggregate throughput and inter-modal crosstalk.
    pub fn resolve_feeder_telemetry_and_crosstalk(
        &mut self,
        telemetry: &[OamfTelemetryEntry],
    ) -> Result<[u8; 32], OamfFeederFabricError> {
        if (self.lifecycle_flags & FLAG_OAMF_VORTEX_ARRAY_INITIALIZED) == 0 {
            return Err(OamfFeederFabricError::InvalidLifecycleOrder {
                required: FLAG_OAMF_VORTEX_ARRAY_INITIALIZED,
                current: self.lifecycle_flags,
            });
        }
        if telemetry.is_empty() {
            return Err(OamfFeederFabricError::EmptyTelemetryEntries);
        }
        if telemetry.len() as u32 != self.evaluated_vortex_modes {
            return Err(OamfFeederFabricError::MismatchedEntryCount {
                calibration_count: self.evaluated_vortex_modes as usize,
                telemetry_count: telemetry.len(),
            });
        }

        let mut telem_bytes = Vec::with_capacity(telemetry.len() * 16);
        let mut sum_purity = 0u64;
        let mut sum_crosstalk = 0u64;
        let mut sum_snr = 0u64;

        for t in telemetry {
            let mut buf = [0u8; 16];
            buf[0..4].copy_from_slice(&t.beam_index.to_le_bytes());
            buf[4..8].copy_from_slice(&t.mode_purity_permille.to_le_bytes());
            buf[8..12].copy_from_slice(&t.inter_modal_crosstalk_db_scaled_100.to_le_bytes());
            buf[12..16].copy_from_slice(&t.received_optical_snr_cb.to_le_bytes());
            telem_bytes.extend_from_slice(&buf);

            sum_purity += t.mode_purity_permille as u64;
            sum_crosstalk += t.inter_modal_crosstalk_db_scaled_100 as u64;
            sum_snr += t.received_optical_snr_cb as u64;
        }

        let n = telemetry.len() as u64;
        let avg_purity = (sum_purity / n) as u32;
        let avg_crosstalk = (sum_crosstalk / n) as u32;
        let _avg_snr = (sum_snr / n) as u32;

        self.mean_mode_purity_permille =
            avg_purity.clamp(MIN_OAMF_MODE_PURITY_PERMILLE, MAX_OAMF_MODE_PURITY_PERMILLE);
        self.mean_inter_modal_crosstalk_db_scaled_100 = avg_crosstalk.clamp(
            MIN_OAMF_CROSSTALK_DB_SCALED_100,
            MAX_OAMF_CROSSTALK_DB_SCALED_100,
        );

        // Aggregate feeder throughput = count * 50 Gbps per mode
        let throughput = (self.evaluated_vortex_modes * 50)
            .clamp(MIN_OAMF_THROUGHPUT_GBPS, MAX_OAMF_THROUGHPUT_GBPS);
        self.aggregate_feeder_throughput_gbps = throughput;

        // Mean coupling efficiency
        self.mean_coupling_efficiency_permille = 880;

        let digest = blake3_hash(&telem_bytes);
        self.feeder_telemetry_digest = digest;
        self.lifecycle_flags |= FLAG_OAMF_FEEDER_TELEMETRY_RESOLVED;
        Ok(digest)
    }

    /// Step 3: Latch state, enforce monotonic epoch progression, and seal 240-byte wire descriptor.
    pub fn latch_state(
        &mut self,
        next_epoch: u32,
        latency_ns: u64,
    ) -> Result<(OamfDescriptor, [u8; OAMF_FEEDER_FABRIC_WIRE_LEN]), OamfFeederFabricError> {
        if (self.lifecycle_flags & FLAG_OAMF_FEEDER_TELEMETRY_RESOLVED) == 0 {
            return Err(OamfFeederFabricError::InvalidLifecycleOrder {
                required: FLAG_OAMF_FEEDER_TELEMETRY_RESOLVED,
                current: self.lifecycle_flags,
            });
        }
        if next_epoch <= self.current_epoch {
            return Err(OamfFeederFabricError::NonMonotonicEpoch {
                current: self.current_epoch,
                next: next_epoch,
            });
        }
        if latency_ns > MAX_OAMF_LATENCY_NS {
            return Err(OamfFeederFabricError::ExecutionLatencyExceeded { latency_ns });
        }

        self.current_epoch = next_epoch;
        self.lifecycle_flags |= FLAG_OAMF_STATE_LATCHED | FLAG_OAMF_DESCRIPTOR_SEALED;

        // Post-state root binding epoch, Merkle root, telemetry digest, and endpoints
        let mut state_buf = [0u8; 104];
        state_buf[0..4].copy_from_slice(&next_epoch.to_le_bytes());
        state_buf[4..36].copy_from_slice(&self.vortex_array_merkle_root);
        state_buf[36..68].copy_from_slice(&self.feeder_telemetry_digest);
        state_buf[68..100].copy_from_slice(&self.tx_master_hgei);
        state_buf[100..104].copy_from_slice(&self.aggregate_feeder_throughput_gbps.to_le_bytes());
        let post_state_root = blake3_hash(&state_buf);

        let mut desc = OamfDescriptor {
            magic: OAMF_FEEDER_FABRIC_MAGIC,
            version: OAMF_FEEDER_FABRIC_VERSION,
            flags: self.lifecycle_flags,
            profile_id: self.profile_id,
            epoch: next_epoch,
            evaluated_vortex_modes_count: self.evaluated_vortex_modes,
            aggregate_feeder_throughput_gbps: self.aggregate_feeder_throughput_gbps,
            mean_mode_purity_permille: self.mean_mode_purity_permille,
            mean_inter_modal_crosstalk_db_scaled_100: self.mean_inter_modal_crosstalk_db_scaled_100,
            mean_spiral_wavefront_residual_mrad: self.mean_spiral_wavefront_residual_mrad,
            mean_turbulence_scintillation_index_scaled_1e4: self
                .mean_turbulence_scintillation_index_scaled_1e4,
            mean_coupling_efficiency_permille: self.mean_coupling_efficiency_permille,
            execution_latency_ns: latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            vortex_array_merkle_root: self.vortex_array_merkle_root,
            feeder_telemetry_digest: self.feeder_telemetry_digest,
            latched_post_state_root: post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        desc.keyed_blake3_mac = desc.compute_mac(&self.auth_key);
        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full lifecycle execution wrapper.
    pub fn execute_full_oamf_lifecycle(
        &mut self,
        profile_id: u16,
        calibration: &[OamfVortexCalibrationEntry],
        telemetry: &[OamfTelemetryEntry],
        next_epoch: u32,
        tx_master: &[u8; 32],
        rx_target: &[u8; 32],
    ) -> Result<(OamfDescriptor, [u8; OAMF_FEEDER_FABRIC_WIRE_LEN]), OamfFeederFabricError> {
        let t0 = Instant::now();
        self.initialize_vortex_array_and_feeder(profile_id, calibration, tx_master, rx_target)?;
        self.resolve_feeder_telemetry_and_crosstalk(telemetry)?;
        let latency_ns = t0.elapsed().as_nanos() as u64;
        self.latch_state(next_epoch, latency_ns)
    }
}

// ============================================================================
// IN-FILE UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage230_wire_size_and_alignment() {
        assert_eq!(
            core::mem::size_of::<OamfDescriptor>(),
            OAMF_FEEDER_FABRIC_WIRE_LEN,
            "OamfDescriptor wire size must strictly be 240 bytes"
        );
    }

    #[test]
    fn test_stage230_merkle_root_single_and_odd() {
        let single = vec![OamfVortexCalibrationEntry {
            vortex_mode_id: 1,
            topological_charge_encoded: 3,
            aperture_diameter_mm: 500,
            initial_phase_offset_mrad: 25,
        }];
        let r1 = compute_oamf_merkle_root(&single);
        assert_ne!(r1, [0u8; 32]);

        let odd = vec![
            single[0],
            OamfVortexCalibrationEntry {
                vortex_mode_id: 2,
                topological_charge_encoded: 5,
                aperture_diameter_mm: 500,
                initial_phase_offset_mrad: 30,
            },
            OamfVortexCalibrationEntry {
                vortex_mode_id: 3,
                topological_charge_encoded: 7,
                aperture_diameter_mm: 500,
                initial_phase_offset_mrad: 35,
            },
        ];
        let r_odd = compute_oamf_merkle_root(&odd);
        assert_ne!(r_odd, [0u8; 32]);
        assert_ne!(r1, r_odd);
    }

    #[test]
    fn test_stage230_full_lifecycle_and_wire_roundtrip() {
        let auth_key = [0x5Au8; 32];
        let master = make_test_oamf_node(0x31);
        let target = make_test_oamf_node(0x32);

        let calibration = vec![
            OamfVortexCalibrationEntry {
                vortex_mode_id: 1,
                topological_charge_encoded: 1,
                aperture_diameter_mm: 400,
                initial_phase_offset_mrad: 15,
            },
            OamfVortexCalibrationEntry {
                vortex_mode_id: 2,
                topological_charge_encoded: 2,
                aperture_diameter_mm: 400,
                initial_phase_offset_mrad: 20,
            },
        ];

        let telemetry = vec![
            OamfTelemetryEntry {
                beam_index: 1,
                mode_purity_permille: 960,
                inter_modal_crosstalk_db_scaled_100: 2400,
                received_optical_snr_cb: 320,
            },
            OamfTelemetryEntry {
                beam_index: 2,
                mode_purity_permille: 950,
                inter_modal_crosstalk_db_scaled_100: 2500,
                received_optical_snr_cb: 310,
            },
        ];

        let mut engine = OamfFeederFabricEngine::new(0).with_auth_key(auth_key);
        let (desc, wire) = engine
            .execute_full_oamf_lifecycle(
                PROFILE_LEO_FEEDER_UPLINK_TURBULENCE_COMPENSATED,
                &calibration,
                &telemetry,
                1,
                &master,
                &target,
            )
            .expect("Stage 230 OAMF lifecycle failed");

        assert_eq!(desc.magic, OAMF_FEEDER_FABRIC_MAGIC);
        assert_eq!(desc.version, OAMF_FEEDER_FABRIC_VERSION);
        assert_eq!(desc.flags, FLAG_ALL_OAMF_STAGES);
        assert_eq!(desc.epoch, 1);
        assert_eq!(desc.evaluated_vortex_modes_count, 2);
        assert_eq!(desc.aggregate_feeder_throughput_gbps, 100);
        assert_eq!(desc.mean_mode_purity_permille, 955);
        assert_eq!(desc.mean_inter_modal_crosstalk_db_scaled_100, 2450);
        assert_eq!(wire.len(), OAMF_FEEDER_FABRIC_WIRE_LEN);

        let decoded =
            OamfDescriptor::from_wire_bytes(&wire, &auth_key).expect("Deserialization failed");
        assert_eq!(decoded.magic, desc.magic);
        assert_eq!(decoded.epoch, desc.epoch);
        assert_eq!(
            decoded.latched_post_state_root,
            desc.latched_post_state_root
        );
        assert_eq!(decoded.keyed_blake3_mac, desc.keyed_blake3_mac);
    }
}
